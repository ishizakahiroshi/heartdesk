package alerts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// この中央が、いま知らせる役をしているか（GET /healthz/duty で返す）。
//
// もう 1 台の中央（notify_when = "peer_down"）は、これを見て自分の知らせを控える。「画面が応答する」
// だけで控えると、こちらの評価が止まっている・知らせ先が無い・どちらも peer_down、のときに、
// 両方とも黙ってしまう。
//
// 評価をするのはスケジューラ、答えるのは画面のプロセスなので、ファイルを間に置く。

const (
	// dutyFresh より前の評価しか無ければ、知らせる役をしているとはみなさない。
	dutyFresh = 15 * time.Minute
	// dutyFuture は、相手の時計の進みとして許す幅。
	dutyFuture = 5 * time.Minute
	// notifierProven は、送り先を答えられない通知経路を「届く」とみなす、最後に届いてからの長さ。
	notifierProven = 30 * 24 * time.Hour
)

// Duty は GET /healthz/duty の返事。名前・宛先・設定の中身は入れない（認証が要らない口のため）。
type Duty struct {
	Status string `json:"status"` // いつも "ok"
	Duty   string `json:"duty"`   // "always" / "peer_down" / ""（まだ 1 度も評価していない）
	// EvaluatedAt は、評価が最後に成功した時刻。
	EvaluatedAt time.Time `json:"evaluated_at,omitzero"`
	// Destination は、知らせ先があり、最後に送った知らせが届いているか。
	Destination bool `json:"destination"`
	// Waiting は、1 日の数の上限のために待たせている知らせの印（digest_pace.go）。もう 1 台の中央が、自分の
	// 控えた知らせのうち、こちらがまだ送っていない物を見分けるのに使う。端末の ID と起きたことのハッシュで、
	// 名前や中身をそのまま読むことはできないが、端末の ID を知っている人は、当てはめて確かめられる。
	Waiting []string `json:"waiting,omitempty"`
	// WallDestination は、監視ボードの ntfy の送り先があるか（画面のプロセスが入れる）。
	WallDestination bool `json:"wall_destination"`
	// Instance は起動ごとに変わる印。相手の設定が自分自身を指していないかを確かめるのに使う。
	Instance string `json:"instance"`
}

// dutyRecord は data/json/alert_duty.json。
type dutyRecord struct {
	Duty        string    `json:"duty"`
	EvaluatedAt time.Time `json:"evaluated_at,omitzero"`
	Destination bool      `json:"destination"`
	// NoDestination は、有効なのに知らせ先が 1 つも無いルール（画面に出す）。
	NoDestination   []string  `json:"no_destination,omitempty"`
	AnyDestination  *bool     `json:"any_destination,omitempty"` // 有効なルールの、どれか 1 つにでも知らせ先があるか（前の版の記録には無い）
	Waiting         []string  `json:"waiting,omitempty"`
	LastDeliveredAt time.Time `json:"last_delivered_at,omitzero"`
	LastFailedAt    time.Time `json:"last_failed_at,omitzero"`
}

func dutyPath() string     { return heartdesk.PathOrDefault("data/json/alert_duty.json") }
func instancePath() string { return heartdesk.PathOrDefault("data/json/monitor_instance.json") }

func readDutyRecord() dutyRecord {
	rec, _ := tryReadDutyRecord()
	return rec
}

func tryReadDutyRecord() (dutyRecord, error) {
	raw, err := os.ReadFile(dutyPath())
	if err != nil {
		return dutyRecord{}, err
	}
	var rec dutyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return dutyRecord{}, err
	}
	return rec, nil
}

// LastDuty は、知らせるかどうかの判定が最後に成功した時刻と、知らせが最後に届いた・全部の経路で届かなかった時刻、知らせ先の有無。
type LastDuty struct {
	Evaluated, Delivered, Failed time.Time
	NoDestination                int  // 有効なのに知らせ先の無いルールの数
	AnyDestination               bool // 知らせ先のあるルールが 1 つでもあるか。分からなければ true
}

// ReadLastDuty は、最後の評価の記録を読む。まだ 1 度も評価していなければ、全部ゼロ値。
func ReadLastDuty() (LastDuty, error) {
	rec, err := tryReadDutyRecord()
	if os.IsNotExist(err) {
		err = nil
	}
	return LastDuty{
		Evaluated: rec.EvaluatedAt, Delivered: rec.LastDeliveredAt, Failed: rec.LastFailedAt,
		NoDestination: len(rec.NoDestination), AnyDestination: rec.AnyDestination == nil || *rec.AnyDestination,
	}, err
}

// delivery は、このプロセスで最後に届いた・全部の経路で失敗した時刻（評価の終わりにファイルへ移す）。
var delivery struct {
	sync.Mutex
	delivered, failed time.Time
}

func noteDelivery(result DeliveryResult) {
	if !result.Attempted {
		return
	}
	delivery.Lock()
	defer delivery.Unlock()
	if result.Delivered {
		delivery.delivered = nowFn()
	} else {
		delivery.failed = nowFn()
	}
}

// egressRules は、端末から外へ出た通信（egress）のルール。
var egressRules = []string{"egress_new_peer", "egress_volume", "egress_scan", "egress_gap"}

// lanRules は、家の網（lan_watch）のルール。
var lanRules = []string{"lan_sweep", "lan_knock", "lan_new_device", "lan_gap"}

// EgressRecorded・LanRecorded は、外へ出た通信・家の網の記録が 1 台分でも届いているか（core/monitor の
// watch_log.go が置く）。
func EgressRecorded() bool { return anyRecorded("data/egress_log") }

func LanRecorded() bool { return anyRecorded("data/lan_log") }

func anyRecorded(dir string) bool {
	agents, err := os.ReadDir(heartdesk.PathOrDefault(dir))
	return err == nil && len(agents) > 0
}

// ruleCanFire は、有効なルールの知らせが起きうるか。起きないルールの知らせ先が無くても、「知らせ先が無い」に
// 数えない（初めから有効なルールを足した版に上げただけで、2 台目の中央が控えるのをやめないように）。
func ruleCanFire(cfg *config.AppConfig, ruleID string) bool {
	switch {
	case ruleID == RulePeerMonitorDown:
		return cfg != nil && cfg.Peer.Configured()
	case ruleID == RuleAgentResourceHigh:
		return len(AgentResourceMetrics(cfg)) > 0
	case slices.Contains(egressRules, ruleID):
		return EgressRecorded()
	case slices.Contains(lanRules, ruleID):
		return LanRecorded()
	}
	return true
}

// noteEvaluated は、評価が成功したことを残す（Run の終わりに呼ぶ）。
func noteEvaluated(cfg *config.AppConfig, rules AlertRules, state *AlertState) {
	now := nowFn()
	rec := readDutyRecord()
	rec.Duty, rec.EvaluatedAt, rec.Waiting = notifyAlways, now, state.waitingTags()
	if peerDownRole(cfg) {
		rec.Duty = notifyPeerDown
	}
	delivery.Lock()
	if delivery.delivered.After(rec.LastDeliveredAt) {
		rec.LastDeliveredAt = delivery.delivered
	}
	if delivery.failed.After(rec.LastFailedAt) {
		rec.LastFailedAt = delivery.failed
	}
	delivery.Unlock()

	reachable := false
	rec.NoDestination, rec.AnyDestination = nil, &reachable
	observed := false // 両方の中央から見える観測のルールが 1 つでも有効か
	rec.Destination = !rec.LastFailedAt.After(rec.LastDeliveredAt)
	for id, rule := range rules.Rules {
		if !rule.Enabled || !ruleCanFire(cfg, id) {
			continue
		}
		where := destinationFor(rules, id)
		if where == DestinationNone {
			rec.NoDestination = append(rec.NoDestination, id)
		} else {
			reachable = true
		}
		if !heldForPeer(id) {
			continue
		}
		observed = true
		if where == DestinationNone || (where == DestinationUnknown && now.Sub(rec.LastDeliveredAt) > notifierProven) {
			rec.Destination = false
		}
	}
	rec.Destination = rec.Destination && observed
	sort.Strings(rec.NoDestination)

	data, err := json.MarshalIndent(rec, "", "  ")
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(dutyPath()), 0o755); err == nil {
			err = WriteFileAtomic(dutyPath(), data, 0o600)
		}
	}
	if err != nil {
		log.Printf("alerts: save duty: %v", err) // 残せなければ、相手は控えずに送る
	}
}

// ReadDuty は、この中央の役と、最後の評価のようすを返す。
func ReadDuty() Duty {
	rec := readDutyRecord()
	return Duty{Status: "ok", Duty: rec.Duty, EvaluatedAt: rec.EvaluatedAt, Destination: rec.Destination, Waiting: rec.Waiting, Instance: instance.id()}
}

// NoDestination は、最後の評価の時点で、有効なのに知らせ先が 1 つも無かったルールを返す。
func NoDestination() (ruleIDs []string, at time.Time) {
	rec := readDutyRecord()
	return rec.NoDestination, rec.EvaluatedAt
}

// ---- 起動ごとに変わる印 ----

type instanceMark struct {
	sync.Mutex
	value string
}

var instance instanceMark

func (m *instanceMark) id() string {
	m.Lock()
	defer m.Unlock()
	return m.value
}

// StartInstance は、画面のプロセスが起動したときに 1 回呼ぶ。印を作り、相手を確かめる係（スケジューラ）が
// 読めるようにファイルへ置く。置けなければ、相手が自分自身でないと確かめられず、控えずに送る。
func StartInstance() {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		log.Printf("alerts: instance mark: %v", err)
		return
	}
	value := hex.EncodeToString(raw)
	instance.Lock()
	instance.value = value
	instance.Unlock()
	data, _ := json.Marshal(map[string]string{"instance": value})
	err := os.MkdirAll(filepath.Dir(instancePath()), 0o755)
	if err == nil {
		err = WriteFileAtomic(instancePath(), data, 0o600)
	}
	if err != nil {
		log.Printf("alerts: save instance mark: %v", err)
	}
}

// localInstance は、この中央の画面のプロセスの印を返す（分からなければ空）。
func localInstance() string {
	raw, err := os.ReadFile(instancePath())
	if err != nil {
		return ""
	}
	var f struct {
		Instance string `json:"instance"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return ""
	}
	return strings.TrimSpace(f.Instance)
}
