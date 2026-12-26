package monitor

import (
	"log"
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
//
// ファイルの新しさで見る相手（[[watch_files]]）も一緒に返す。
func AgentLivenessForAlerts(cfg *config.AppConfig) ([]alerts.AgentLiveness, error) {
	// 失効した Agent も、報告が止まったことは知らせる（名前に「失効中」と付く。押し間違いに気づけるように）。
	// 評価だけのプロセスには画面の操作が届かないので、一覧はここでファイルから読む。
	if err := RestoreRevokedAgents(); err != nil {
		log.Printf("WARN: agent_silent: %v", err)
	}
	out, err := agentLivenessForAlerts(cfg, loadLatestAgentRecord, agentBootTime)
	if err != nil || cfg == nil {
		return out, err
	}
	// 起動したあとに設定が書き間違えられたら、ファイルの分だけ見ない。エラーを返すので、知らせ済みの印は残る。
	if err := cfg.CheckWatchFiles(); err != nil {
		return out, err
	}
	return append(out, fileLivenessForAlerts(cfg, time.Now())...), nil
}

// agentUptimeMax より長い起動時間は、読み違いとみなす（端末から届く数なので、掛け算があふれないようにする）。
const agentUptimeMax = 10 * 365 * 24 * time.Hour

// agentBootTime は、Agent の機械が起動した時刻を返す（分からなければゼロ値）。
//
// 最後の 1 通ではなく、起動してからの長さが入っていた最後の報告から出す。Agent は system を 5 分おきにだけ送り、
// その間の報告には入れない。長さは、それを測った時刻から引く（受け取った時刻や今から引くと、起動した時刻が
// 報告のたびに進んでしまう）。
func agentBootTime(agentID string) time.Time {
	f, ok := loadAgentLatestFile(agentID)
	if !ok {
		return time.Time{}
	}
	entry := f.Collectors["system"]
	sys, ok := decodeSystemCollectorResult(entry.Value)
	at := entry.stamp().measuredAt()
	if sec := sys.Uptime.UptimeSeconds; ok && !at.IsZero() && sec > 0 && sec <= int64(agentUptimeMax/time.Second) {
		return at.Add(-time.Duration(sec) * time.Second)
	}
	return time.Time{}
}

func agentLivenessForAlerts(cfg *config.AppConfig, latest func(string) *agentReportRecord, booted func(string) time.Time) ([]alerts.AgentLiveness, error) {
	if cfg == nil {
		return nil, nil
	}
	ids := make([]string, 0, len(cfg.Agents))
	for id := range cfg.Agents {
		if isValidAgentID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	seen := make(map[string]time.Time, len(ids))
	out := make([]alerts.AgentLiveness, 0, len(ids))
	for _, id := range ids {
		var lastSeen time.Time
		reportedType, reportedLabel := "", ""
		if rec := latest(id); rec != nil {
			reportedType, reportedLabel = rec.AgentType, cleanStateText(rec.AgentLabel, 64) // 端末から届いた名前
			// 読めない時刻は「受け取っていない」と同じに扱う（知らせない）。画面は赤く出す。
			if t, err := time.Parse(time.RFC3339, rec.ReceivedAt); err == nil {
				lastSeen = t
			}
		}
		seen[id] = lastSeen
		threshold := agentSilenceThreshold(cfg.EffectiveAgentType(id, reportedType), cfg)
		awakeWith := len(cfg.AwakeWith(id)) > 0
		if cfg.IsIntermittentAgent(id) && !awakeWith {
			threshold = 0 // 0 は判定しない（知らせない）
		}
		out = append(out, alerts.AgentLiveness{
			AgentID:   id,
			Label:     resolveAgentDisplayLabel(cfg, id, reportedLabel),
			LastSeen:  lastSeen,
			Threshold: threshold,
			AwakeWith: awakeWith,
		})
	}
	for i := range out {
		out[i].PartnerSeen = awakePartnerSeen(cfg, out[i].AgentID, func(id string) time.Time { return seen[id] })
		out[i].PartnerBoot = awakePartnerSeen(cfg, out[i].AgentID, booted)
	}
	return out, nil
}

// awakePartnerSeen は、awake_with に書いた Agent の最後の受信のうち、いちばん新しい時刻を返す（無ければゼロ値）。
func awakePartnerSeen(cfg *config.AppConfig, agentID string, seen func(string) time.Time) time.Time {
	var newest time.Time
	for _, id := range cfg.AwakeWith(agentID) {
		if at := seen(id); at.After(newest) {
			newest = at
		}
	}
	return newest
}

// awakeButSilent は、同じ機械の別の Agent の報告は届いているのに、agentID の報告だけが止まっているかを返す
// （画面用）。知らせは、別の Agent の報告が続けて届いている長さも見るので、画面のほうが先に変わる。
func awakeButSilent(cfg *config.AppConfig, agentID, reportedType string, lastSeen, now time.Time) bool {
	partner := awakePartnerSeen(cfg, agentID, func(id string) time.Time {
		if seen := GetAgentLastSeenByID(id); seen != nil {
			at, _ := time.Parse(time.RFC3339, seen.ReceivedAt)
			return at
		}
		return time.Time{}
	})
	return !lastSeen.IsZero() && now.Sub(partner) <= alerts.AwakePartnerFresh &&
		// 別の Agent の最後の報告の時に、もう止まっていたか。now と比べると、眠っただけの PC が数分赤くなる。
		agentReportSilent(lastSeen, partner, cfg.EffectiveAgentType(agentID, reportedType), cfg)
}
