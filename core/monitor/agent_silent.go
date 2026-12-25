package monitor

import (
	"sort"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartpost/liveness"
)

// agentSilenceThreshold は、報告がこの時間を超えて届かなければ「止まった」とみなす時間を返す。
// 画面の赤い表示（is_alert）と、通知（agent_silent）の両方がこの値を使う。
func agentSilenceThreshold(agentType string, cfg *config.AppConfig) time.Duration {
	return time.Duration(alertThresholdMin(agentType, cfg)) * time.Minute
}

// agentReportSilent は、最後の報告 lastSeen が now の時点で「止まった」に当たるかを返す。
//
// 計算は heartpost の liveness に任せる（通知の agent_silent と同じ計算）。
// 画面と通知で境目がずれないように、ここで別の比べ方を書かない。
func agentReportSilent(lastSeen, now time.Time, agentType string, cfg *config.AppConfig) bool {
	return liveness.Decide(liveness.Input{
		LastSeen:  lastSeen,
		Threshold: agentSilenceThreshold(agentType, cfg),
		Now:       now,
	}).Down
}

// AgentLivenessForAlerts は、設定にある Agent ごとの「最後に報告を受け取った時刻」と
// 「止まったとみなすまでの時間」を返す（通知の agent_silent の材料）。
//
// メモリの中の最終受信（agentLastSeen）ではなく、保存した報告から読む。通知の評価は
// 画面とは別のプロセス（スケジューラだけの起動）で動くことがあり、そのプロセスには
// 報告が届かないので、メモリの値は古いままになる。
//
// 設定（[agent.<id>]）に無い Agent は返さない。1 通も報告の無い Agent は LastSeen が
// ゼロ値で、評価側は判定しない（画面は赤く出すが、知らせは出さない）。
func AgentLivenessForAlerts(cfg *config.AppConfig) ([]alerts.AgentLiveness, error) {
	return agentLivenessForAlerts(cfg, loadLatestAgentRecord)
}

func agentLivenessForAlerts(cfg *config.AppConfig, latest func(string) *agentReportRecord) ([]alerts.AgentLiveness, error) {
	if cfg == nil {
		return nil, nil
	}
	ids := make([]string, 0, len(cfg.Agents))
	for id := range cfg.Agents {
		// 電源を切るのがふだんの機械（intermittent）は、止まっても知らせない。
		if isValidAgentID(id) && !cfg.IsIntermittentAgent(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	out := make([]alerts.AgentLiveness, 0, len(ids))
	for _, id := range ids {
		var lastSeen time.Time
		reportedType, reportedLabel := "", ""
		if rec := latest(id); rec != nil {
			reportedType, reportedLabel = rec.AgentType, rec.AgentLabel
			// 読めない時刻は「受け取っていない」と同じに扱う（知らせない）。画面は赤く出す。
			if t, err := time.Parse(time.RFC3339, rec.ReceivedAt); err == nil {
				lastSeen = t
			}
		}
		out = append(out, alerts.AgentLiveness{
			AgentID:   id,
			Label:     resolveAgentDisplayLabel(cfg, id, reportedLabel),
			LastSeen:  lastSeen,
			Threshold: agentSilenceThreshold(cfg.EffectiveAgentType(id, reportedType), cfg),
		})
	}
	return out, nil
}
