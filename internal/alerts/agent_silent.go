package alerts

import (
	"fmt"
	"log"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartpost/liveness"
)

// RuleAgentSilent は「サーバー（Agent）からの報告が止まった」を知らせるルールの ID。
//
// 止まった・戻ったの判定は heartpost の liveness（計算だけの部品）に任せる。
// 同じ計算をここへ写さない。ここが持つのは、状態の保存と、知らせを送ることだけ。
const RuleAgentSilent = "agent_silent"

// defaultRules は「alert_rules.json に書いていなければ、この設定で動く」ルール。
//
// ほかのルールは、設定に書いて有効にしたものだけが動く。agent_silent だけは、
// 版を上げた時から届くようにする（報告が止まったことは、ほかのどのルールでも分からない）。
// 画面の側の既定（core/monitor の AlertRuleDefs の DefaultEnabled）と同じにしておく。
// ずれは core/monitor 側の parity テストで見る。
var defaultRules = map[string]AlertRule{
	RuleAgentSilent: {Enabled: true, NotifyRecovery: true},
}

// DefaultRules は defaultRules の写しを返す（照合専用。NotifyRuleLabels と同じ使い方）。
func DefaultRules() map[string]AlertRule {
	out := make(map[string]AlertRule, len(defaultRules))
	for k, v := range defaultRules {
		out[k] = v
	}
	return out
}

// applyDefaultRules は、設定に書かれていないルールへ defaultRules の値を入れる。
// 設定に書いてあるルール（無効にしたものを含む）は変えない。
func applyDefaultRules(rules *AlertRules) {
	if rules.Rules == nil {
		rules.Rules = map[string]AlertRule{}
	}
	for id, def := range defaultRules {
		if _, saved := rules.Rules[id]; !saved {
			rules.Rules[id] = def
		}
	}
}

// AgentLiveness は 1 つの Agent についての判定の材料。
type AgentLiveness struct {
	AgentID string
	// Label は知らせの文に出す名前。空なら AgentID を出す。
	Label string
	// LastSeen は最後に報告を受け取った時刻。ゼロ値は「1 通も受け取っていない」で、判定しない。
	LastSeen time.Time
	// Threshold は欠報と判定するまでの無通信時間。0 以下の Agent は判定しない。
	Threshold time.Duration
}

// AgentLivenessSource は、設定にある Agent の判定の材料を返す。
//
// internal/alerts から core/monitor は参照できない（取り込みが輪になる）ので、
// 最後の受信時刻を知っている側が、起動時に RegisterAgentLivenessSource で登録する。
// 画面を出すプロセスとは別のプロセスで評価が動くことがあるので、登録する側は
// メモリの中の値ではなく、保存した報告から読む。
type AgentLivenessSource func(*config.AppConfig) ([]AgentLiveness, error)

var agentLivenessSource AgentLivenessSource

// RegisterAgentLivenessSource は判定の材料の出どころを登録する。起動時（Run を呼ぶ前）に呼ぶ。
func RegisterAgentLivenessSource(source AgentLivenessSource) {
	sourcesMu.Lock()
	agentLivenessSource = source
	sourcesMu.Unlock()
}

func currentAgentLivenessSource() AgentLivenessSource {
	sourcesMu.RLock()
	defer sourcesMu.RUnlock()
	return agentLivenessSource
}

// AgentLivenessSourceRegistered は、判定の材料の出どころが登録済みかを返す。
// 登録を忘れると agent_silent は黙って何も評価しないので、起動のテストがこれを見る。
func AgentLivenessSourceRegistered() bool {
	return currentAgentLivenessSource() != nil
}

// AgentSilentState は Agent ごとの「どちらを知らせ済みか」と「欠報と判定した時刻」。
// 再起動をまたいで保存するので、知らせ済みの欠報をもう一度知らせない。
type AgentSilentState struct {
	// Notified は liveness.Notified の値（"" / "down" / "up"）。
	Notified string `json:"notified,omitempty"`
	// DownSince は欠報と判定した時刻。報告が届いているあいだはゼロ値。
	DownSince time.Time `json:"down_since,omitzero"`
}

// evaluateAgentSilent は agent_silent を評価する。
//
//   - 報告が止まった（しきい値を超えた）→ 1 回だけ知らせる。止まったままなら知らせ直さない
//   - 報告が戻った → 止まったことを知らせてあれば、1 回だけ知らせる（NotifyRecovery が有効なとき）
//   - 1 通も報告の無い Agent → 知らせない（建てたばかりの時に一斉に鳴らさない）
//
// 送ろうとして全部の経路で失敗した知らせは「知らせ済み」にせず、次の評価でもう一度試す
// （sender の決まり。送り先が 1 つも設定されていないときは、試すものが無いので進める）。
func evaluateAgentSilent(cfg *config.AppConfig, rules AlertRules, state *AlertState) []string {
	rule, defined := rules.Rules[RuleAgentSilent]
	if !defined || !rule.Enabled {
		return nil
	}
	source := currentAgentLivenessSource()
	if source == nil {
		return nil
	}
	agents, err := source(cfg)
	if err != nil {
		// 読めた Agent だけ評価する。読めなかった Agent の状態は消さない。
		log.Printf("alerts: agent liveness source: %v", err)
	}
	if state.AgentSilent == nil {
		state.AgentSilent = map[string]*AgentSilentState{}
	}

	now := nowFn()
	var out []string
	anyDown := false
	listed := make(map[string]struct{}, len(agents))

	for _, a := range agents {
		if a.AgentID == "" {
			continue
		}
		listed[a.AgentID] = struct{}{}
		if a.Threshold <= 0 {
			continue
		}

		in := liveness.Input{LastSeen: a.LastSeen, Threshold: a.Threshold, Now: now}
		if prev := state.AgentSilent[a.AgentID]; prev != nil {
			in.DownSince = prev.DownSince
			in.Notified = liveness.Notified(prev.Notified)
		}
		res := liveness.Decide(in)
		if !res.Judged {
			continue
		}
		if res.Down {
			anyDown = true
		}

		notified := in.Notified
		switch res.Notify {
		case liveness.KindDown:
			msg, ok := fireDelivered(rules, RuleAgentSilent, agentSilentDownMessage(a, res.Silence))
			if ok {
				out = append(out, msg)
				notified = liveness.After(notified, res.Notify)
			} else {
				log.Printf("alerts: delivery failed for %s agent=%s; will retry on next evaluation", RuleAgentSilent, a.AgentID)
			}
		case liveness.KindRecovered:
			delivered := true
			if rule.NotifyRecovery {
				var msg string
				msg, delivered = fireDelivered(rules, RuleAgentSilent, agentSilentRecoveredMessage(a, in.DownSince))
				if delivered {
					out = append(out, msg)
				} else {
					log.Printf("alerts: recovery delivery failed for %s agent=%s; will retry on next evaluation", RuleAgentSilent, a.AgentID)
				}
			}
			// 戻った知らせを送らない設定でも、次に止まったときに知らせ直せるよう、状態は進める。
			if delivered {
				notified = liveness.After(notified, res.Notify)
			}
		}

		if notified == liveness.NotifiedNone && res.DownSince.IsZero() {
			delete(state.AgentSilent, a.AgentID)
		} else {
			state.AgentSilent[a.AgentID] = &AgentSilentState{Notified: string(notified), DownSince: res.DownSince}
		}
	}

	// 設定から消えた Agent の状態は捨てる（材料を読めなかった回は、何も捨てない）。
	if err == nil {
		for id := range state.AgentSilent {
			if _, ok := listed[id]; !ok {
				delete(state.AgentSilent, id)
			}
		}
	}

	// 画面の「発報中」は、止まっている Agent が 1 つでもあれば立てる。
	state.Active[RuleAgentSilent] = anyDown
	return out
}

func agentSilentName(a AgentLiveness) string {
	if a.Label == "" || a.Label == a.AgentID {
		return a.AgentID
	}
	return a.Label + "（" + a.AgentID + "）"
}

func agentSilentDownMessage(a AgentLiveness, silence time.Duration) string {
	return fmt.Sprintf("サーバーからの報告が止まっています: %s（最後の報告は %s・%d 分前。%d 分を超えたので知らせています）",
		agentSilentName(a),
		heartdesk.FormatDatetime(a.LastSeen.In(heartdesk.JST())),
		int(silence/time.Minute),
		int(a.Threshold/time.Minute))
}

func agentSilentRecoveredMessage(a AgentLiveness, downSince time.Time) string {
	if downSince.IsZero() {
		return fmt.Sprintf("サーバーからの報告が戻りました: %s", agentSilentName(a))
	}
	return fmt.Sprintf("サーバーからの報告が戻りました: %s（止まったと判定した時刻は %s）",
		agentSilentName(a),
		heartdesk.FormatDatetime(downSince.In(heartdesk.JST())))
}
