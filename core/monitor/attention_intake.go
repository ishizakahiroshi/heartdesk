package monitor

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartpost/agentsig"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 報告の受け口で起きたことの覚え（「いま手を打つこと」の材料）。
//
// 断った報告と保存できなかった報告は、報告の記録に残らない。ログのほかに、台ごとに最後の 1 回だけを覚える。
// メモリだけに持つ。起動し直すと忘れるが、続いていることなら次の報告（ふつう 5 分以内）でまた覚える。
// それまでの間は、前から黙っていた台は赤のまま、ほかの台は「分からない」になり、正常には見えない。

// agentIntake は 1 台分の覚え。
type agentIntake struct {
	saveFailedAt  time.Time
	refusedAt     time.Time
	refusedReason attention.Refusal
	// clockOffAt は、鍵は合っているのに時計がずれている報告を、最後に断った時刻。signedTS は、証拠に数えた報告が
	// 名乗った時刻のうち、いちばん先の物。
	clockOffAt time.Time
	signedTS   int64
}

var (
	agentIntakeMu sync.Mutex
	agentIntakes  = map[string]agentIntake{}
)

// agentRegistered は、設定か鍵に書いてある台か。書いていない ID では何も覚えない
// （外から送るだけで、覚えが増えないようにする）。
func agentRegistered(cfg *config.AppConfig, agentID string) bool {
	if cfg == nil {
		return false
	}
	_, listed := cfg.Agents[agentID]
	return listed || cfg.AgentKeys[agentID] != "" || cfg.AggregatorAgentKeys[agentID] != ""
}

func noteAgentIntake(cfg *config.AppConfig, agentID string, change func(*agentIntake)) {
	if !agentRegistered(cfg, agentID) {
		return
	}
	agentIntakeMu.Lock()
	defer agentIntakeMu.Unlock()
	note := agentIntakes[agentID]
	change(&note)
	agentIntakes[agentID] = note
}

// noteAgentRefused は、報告を断ったことを覚える。鍵が合っているとは限らないので、添え書きにだけ使う。
func noteAgentRefused(cfg *config.AppConfig, agentID string, reason attention.Refusal) {
	now := time.Now()
	noteAgentIntake(cfg, agentID, func(note *agentIntake) { note.refusedAt, note.refusedReason = now, reason })
}

// noteAgentSaveFailed は、受け付けた報告を保存できなかったことを覚える。
func noteAgentSaveFailed(cfg *config.AppConfig, agentID string) {
	now := time.Now()
	noteAgentIntake(cfg, agentID, func(note *agentIntake) { note.saveFailedAt = now })
}

// noteAgentAccepted は、報告を保存できたので、その台の覚えを消す。時計のずれの証拠に数えた報告の時刻だけは残す。
// 消すと、時計を直したあとに台が止まったとき、前に数えた報告の写しをもう 1 度送って、赤を弱められる。
func noteAgentAccepted(agentID string) {
	agentIntakeMu.Lock()
	defer agentIntakeMu.Unlock()
	if ts := agentIntakes[agentID].signedTS; ts != 0 {
		agentIntakes[agentID] = agentIntake{signedTS: ts}
		return
	}
	delete(agentIntakes, agentID)
}

func agentIntakeOf(agentID string) agentIntake {
	agentIntakeMu.Lock()
	defer agentIntakeMu.Unlock()
	return agentIntakes[agentID]
}

// noteAgentUnverified は、verifyAgentHMAC が断った報告を覚える。
//
// verifyAgentHMAC は、鍵を比べる前に時計のずれで断る。ずれている報告を、そのまま「時計がずれているだけ」と
// 読むと、鍵を持たない人が、止まったサーバーの赤を弱められる。ここで鍵が合うかを確かめ直し、合った物だけを
// clockOffAt に入れる。
//
// 鍵が合っても、前に受け付けた報告の写しをあとから送り直しただけのことがある。最後に受け付けた報告より後に
// 作られたと言える物（名乗った時刻が、最後に受け付けた時刻に許すずれを足したより後）だけを数え、同じ物は
// 見張りを起動し直すまで 1 度しか数えない。大きく遅れている時計は、その分だけ時間が経つまで数えられず、赤のままになる。
// ずっと先の時刻を 1 度名乗った台も、その時刻を過ぎるか見張りを起動し直すまで、同じように赤のままになる。
func noteAgentUnverified(cfg *config.AppConfig, agentID string, header http.Header, body []byte) {
	now := time.Now()
	reason := attention.RefusedKey
	ts, signed := agentClockOffTimestamp(cfg, agentID, header, body, now)
	var accepted int64
	if signed {
		reason = attention.RefusedOld
		if seen, at := attentionLastReport(agentID); seen == attention.SeenYes && !at.IsZero() {
			accepted = at.Unix() + agentTimestampSkewSec(cfg)
		}
	}
	noteAgentIntake(cfg, agentID, func(note *agentIntake) {
		note.refusedAt, note.refusedReason = now, reason
		if signed && ts > accepted && ts > note.signedTS {
			note.clockOffAt, note.signedTS = now, ts
		}
	})
}

// agentClockOffTimestamp は、時計のずれだけで断られた報告（その台の鍵で署名が合う物）が名乗った時刻を返す。
func agentClockOffTimestamp(cfg *config.AppConfig, agentID string, header http.Header, body []byte, now time.Time) (int64, bool) {
	tsStr := strings.TrimSpace(header.Get("X-Agent-Timestamp"))
	sig := strings.TrimSpace(header.Get("X-Agent-Signature"))
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if skew := agentTimestampSkewSec(cfg); err != nil || sig == "" || (ts >= now.Unix()-skew && ts <= now.Unix()+skew) {
		return 0, false // 時計が合っている報告が断られたのは、鍵が合わないため
	}
	for _, key := range agentKeyCandidates(cfg, agentID) {
		if agentsig.Verify(key, tsStr, body, sig) {
			return ts, true
		}
	}
	return 0, false
}

// agentKeyCandidates は、その台の報告を確かめる鍵を、試す順に返す（自分の鍵 → 集約の鍵）。
func agentKeyCandidates(cfg *config.AppConfig, agentID string) []string {
	var keys []string
	for _, key := range []string{cfg.AgentKeys[agentID], cfg.AggregatorAgentKeys[agentID]} {
		if key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

// agentTimestampSkewSec は、報告の時計に許すずれ（秒）。
func agentTimestampSkewSec(cfg *config.AppConfig) int64 {
	if skew := cfg.AgentReport.TimestampSkewSec; skew > 0 {
		return int64(skew)
	}
	return 120
}

// ---- 見張りの本体が動いていた時刻 ----

// monitorAliveEvery は、動いている印を書く間隔。変えるのは試験だけ。
var monitorAliveEvery = time.Minute

// monitorWatch は、この回に起動した時刻と、前の回に動いていたことが分かっている最後の時刻。
var monitorWatch struct {
	sync.Mutex
	startedAt, aliveUntil time.Time
}

type monitorAliveFile struct {
	AliveAt time.Time `json:"alive_at"`
}

func monitorAlivePath() string { return heartdesk.Path("data/json/monitor_alive.json") }

// StartMonitorWatch は、報告を受け始める前に 1 回呼ぶ。起動した時刻を覚え、前の回が最後に動いていた時刻を読む。
// 返した関数は、ctx が終わるまで、動いている印を 1 分ごとに書く。
//
// 見張りが止まっていた間に届かなかった報告を、サーバーが止まったと読み違えないためと、見張りを入れ替えても、
// 前から黙っていたサーバーの赤を消さないために使う。
func StartMonitorWatch() func(context.Context) {
	started := time.Now().Truncate(time.Second) // 最後の報告の時刻（秒まで）と比べる
	var before monitorAliveFile
	if raw, err := os.ReadFile(monitorAlivePath()); err == nil {
		if json.Unmarshal(raw, &before) != nil {
			before = monitorAliveFile{}
		}
	}
	monitorWatch.Lock()
	monitorWatch.startedAt, monitorWatch.aliveUntil = started, before.AliveAt
	monitorWatch.Unlock()

	return func(ctx context.Context) {
		ticker := time.NewTicker(monitorAliveEvery)
		defer ticker.Stop()
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			err := saveMonitorAlive(time.Now())
			if err != nil && !failing {
				log.Printf("WARN: monitor_alive: save failed: %v", err)
			}
			failing = err != nil
		}
	}
}

func saveMonitorAlive(now time.Time) error {
	data, err := json.Marshal(monitorAliveFile{AliveAt: now.In(heartdesk.JST()).Truncate(time.Second)})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(monitorAlivePath()), 0o755); err != nil {
		return err
	}
	return replaceFile(monitorAlivePath(), data)
}

func attentionWatcher() attention.Watcher {
	monitorWatch.Lock()
	defer monitorWatch.Unlock()
	return attention.Watcher{StartedAt: monitorWatch.startedAt, AliveUntil: monitorWatch.aliveUntil}
}
