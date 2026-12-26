package monitor

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// サーバーのメモリ・ディスクなどが、しきい値を超えたまま続いていることの知らせ（agent_resource_high）。
//
// 超えたかどうかは、報告が届いた時に画面のプロセスが決めて wall_alert_state.json に残す
// （wall_resource_alerts.go）。ここはそれを読むだけで、書かない。書くと、画面のプロセスの変更を消してしまう。
// 届いた印は、ほかのまとめて送る知らせと同じに alert_state.json の側に残る。

const (
	// resourceDigestGroup は、全部のサーバーをまとめる 1 つの Group。端末の ID と重ならないよう空白を入れる。
	resourceDigestGroup = "all resources"
	// resourceNotifyLines は 1 通に並べる数。1 行は長くても 130 文字ほどで、LINE の 1 通（1,000 文字）に収まる。
	resourceNotifyLines = 6
)

// ResourceAlertDigests は、[alerts] agent_resources に書いた指標がしきい値を超えたまま続いているサーバーを、
// 全部まとめて 1 通の知らせにする。設定に書いていなければ何も返さない。
//
// 記録が無い・壊れているときもエラーは返さない。返すと評価が失敗したことになり、もう 1 台の中央が控えるのを
// やめて、どの知らせも 2 通ずつ届く。
func ResourceAlertDigests(cfg *config.AppConfig, status alerts.DigestStatus) ([]alerts.Digest, error) {
	metrics := alerts.AgentResourceMetrics(cfg)
	if len(metrics) == 0 || !status.Enabled(alerts.RuleAgentResourceHigh) {
		return nil, nil
	}
	breaches, err := readResourceBreaches()
	resourceReadLog.note(err)
	if len(breaches) == 0 {
		return nil, nil
	}
	thresholds, err := alerts.LoadResourceThresholds(alertRulesPath(cfg))
	if err != nil {
		log.Printf("WARN: resource alerts: resource_thresholds を読めないため既定値で見ます: %v", err)
	}
	rules := LoadAlertRules(cfg).Rules

	type item struct {
		id, text string
		at       time.Time
	}
	var tell []item
	now := wallAlertNowFn()
	if !slices.ContainsFunc(metrics, func(def alerts.ResourceMetricDef) bool { return def.Key == diskMetricKey }) {
		wholeDiskFrom = time.Time{}
	} else if wholeDiskFrom.IsZero() {
		wholeDiskFrom = now
	}
	for id := range cfg.Agents {
		if _, whole := breaches[id+"|"+diskMetricKey]; whole && !wholeDiskFrom.IsZero() {
			noteWholeDisk(id)
		}
		for _, key := range slices.Sorted(maps.Keys(breaches)) {
			def, ok := breachMetric(key, id, metrics)
			breach := breaches[key]
			if !ok || !breach.Active {
				continue
			}
			at, _ := time.Parse(time.RFC3339, breach.LastAlert)
			// 2 台の中央で決めた時刻は数秒ずれるので、1 時間の単位で同じとみなす。
			it := item{id: strings.Join([]string{key, at.UTC().Truncate(time.Hour).Format(time.RFC3339)}, "\x00"), at: at}
			// 届いた印は、聞かれなくなると 48 時間で消える。下で飛ばす物も先に聞いて、印を残しておく。
			if status.Done(alerts.RuleAgentResourceHigh, it.id) {
				continue
			}
			// 判定を切ったあとも、外したドライブも、超えた時の記録は残る。今も見ていて、報告も届いている物だけを知らせる。
			if rule := rules[def.ID]; breach.Gone != "" || !rule.Enabled || !thresholds.Resolve(id, def, rule.Threshold).Enabled || !agentReportsNow(cfg, id, now) {
				continue
			}
			label := agentNoticeLabel(cfg, id, 40)
			it.text = resourceBreachText(label, def, breach)
			tell = append(tell, it)
		}
	}
	if len(tell) == 0 {
		return nil, nil
	}
	sort.Slice(tell, func(i, j int) bool {
		if !tell[i].at.Equal(tell[j].at) {
			return tell[i].at.Before(tell[j].at)
		}
		return tell[i].id < tell[j].id
	})
	digest := alerts.Digest{Group: resourceDigestGroup}
	var lines []string
	for _, it := range tell {
		digest.Items = append(digest.Items, alerts.DigestItem{RuleID: alerts.RuleAgentResourceHigh, ID: it.id})
		if len(lines) < resourceNotifyLines {
			lines = append(lines, it.text)
		}
	}
	if rest := len(tell) - len(lines); rest > 0 {
		lines = append(lines, fmt.Sprintf("ほか %d 件（監視ボードで確かめてください）", rest))
	}
	digest.Message = func(waited bool) string {
		text := "しきい値を超えたまま続いています: " + strings.Join(lines, "、")
		if waited {
			text += "。知らせの数を抑えるため、待たせていた分を含みます"
		}
		return text
	}
	return []alerts.Digest{digest}, nil
}

// wholeDiskLog は noteWholeDisk の行を、動いている間に 1 回だけにする。wholeDiskFrom は、ディスクも知らせる設定を
// このプロセスが初めて見た時刻。どちらも、知らせの評価（1 つずつ順に動く）だけが触る。
var (
	wholeDiskLog  sync.Once
	wholeDiskFrom time.Time
)

// noteWholeDisk は、ディスクを 1 つずつ見る設定なのに、そのあとに届いたディスクの値も、まとめて判定されていること
// をログに残す。設定は、ここでは評価のたびに読むが、画面のプロセスは起動した時の物を使い続ける。何も言わないと、
// メモリは知らせるのに、ディスクだけが黙って届かない。
func noteWholeDisk(agentID string) {
	// 最後の 1 通ではなく、ディスクの値が入っていた最後の報告を見る。間の報告では、記録は変わらない。
	f, ok := loadAgentLatestFile(agentID)
	if !ok {
		return
	}
	entry := f.Collectors["system"]
	sys, ok := decodeSystemCollectorResult(entry.Value)
	if !ok || len(diskReadings(sys)) == 0 || !entry.stamp().ReceivedAt.After(wholeDiskFrom) {
		return
	}
	wholeDiskLog.Do(func() {
		log.Printf("WARN: resource alerts: %s のディスクは 1 つずつ見ていないので、知らせません。[alerts] agent_resources を書いたあとは、画面のプロセスも起動し直してください", agentID)
	})
}

// breachMetric は、記録のキーがこのサーバーの、知らせる指標の物なら、その指標を返す。
func breachMetric(key, agentID string, metrics []alerts.ResourceMetricDef) (alerts.ResourceMetricDef, bool) {
	rest, ok := strings.CutPrefix(key, agentID+"|")
	if !ok {
		return alerts.ResourceMetricDef{}, false
	}
	name, _, oneDisk := strings.Cut(rest, "|")
	i := slices.IndexFunc(metrics, func(def alerts.ResourceMetricDef) bool { return def.Key == name })
	// 場所の無いディスクの記録は、1 つずつ見る前の物。今どうなのかが分からない。
	if i < 0 || oneDisk != (name == diskMetricKey) {
		return alerts.ResourceMetricDef{}, false
	}
	return metrics[i], true
}

// agentReportsNow は、いま報告が届いているサーバーか。止まったサーバーの値は、今どうなのかが分からない。
func agentReportsNow(cfg *config.AppConfig, agentID string, now time.Time) bool {
	rec := loadLatestAgentRecord(agentID)
	if rec == nil {
		return false
	}
	at, err := time.Parse(time.RFC3339, rec.ReceivedAt)
	return err == nil && !agentReportSilent(at, now, cfg.EffectiveAgentType(agentID, rec.AgentType), cfg)
}

// resourceBreachText は「どのサーバーの・何が・何 %・しきい値・いつから・いつの値か」。
func resourceBreachText(label string, def alerts.ResourceMetricDef, breach resourceBreachState) string {
	what := strings.TrimSuffix(strings.TrimSuffix(def.Label, "高騰"), "逼迫")
	if breach.Where != "" {
		what += "「" + cleanStateText(breach.Where, 32) + "」" // 中の「」は [ ] になるので、囲みを閉じられない
	}
	at := func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return "不明"
		}
		return t.In(heartdesk.JST()).Format("01/02 15:04")
	}
	if breach.Value <= 0 { // 値を残していなかった版の記録
		return fmt.Sprintf("%s の%s（%s から）", label, what, at(breach.Since))
	}
	value := func(v float64) string { return cleanStateText(alerts.FormatResourceValue(def, v), 12) }
	return fmt.Sprintf("%s の%sが %s（しきい値 %s、%s から。値は %s のもの）", label, what, value(breach.Value), value(breach.Limit), at(breach.Since), at(breach.ValueAt))
}

// readResourceBreaches は、画面のプロセスが書いた記録から、しきい値を超えている状態だけを読む。
func readResourceBreaches() (map[string]resourceBreachState, error) {
	raw, err := os.ReadFile(wallAlertStatePath())
	if err != nil {
		return nil, err
	}
	var st struct {
		ResourceBreaches map[string]resourceBreachState `json:"resource_breaches"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return st.ResourceBreaches, nil
}

// resourceReadLog は、読めない理由が変わった時だけログに残す（評価のたびに同じ行を書かない）。
var resourceReadLog readLog

type readLog struct {
	mu   sync.Mutex
	last string
}

func (l *readLog) note(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if text != "" && text != l.last {
		log.Printf("WARN: resource alerts: wall_alert_state.json を読めません（報告が届くと作り直されます）: %s", text)
	}
	l.last = text
}
