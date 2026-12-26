package monitor

import (
	"slices"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// 「いま手を打つこと」を見る台の範囲と、1 台分の材料。会社で絞るのは、このあと（attention.Report.For）。
//
//   - 自分の台: 自分の設定の [agent."<id>"]。tenants.toml のある構成では、ID の会社が自分の会社の台だけ
//     （agent.toml が 1 枚も無いと、共通の設定にあるほかの会社の台も残るため）。見張りの会社が tenants.toml に
//     載っていない構成では、自分の会社の台というものが無いので、自分の設定にある台の全部
//   - 集約の台: 自分の設定に集約の鍵があり、その台の会社の設定にも載っている台。ほかの会社の設定にある集約の鍵は見ない
//   - 自分の設定に残ったほかの会社の台: 報告が来たことがあれば見る。死活のカードと知らせ（agent_silent）が、
//     止まったと言う台なので、ここだけが正常と言わないようにする
//   - 起動したときの設定にも鍵にも無いのに、報告を受け付けた台: 受け口がいまも受け付ける台なら見る（設定の読み直しで
//     足した台と、その会社の設定だけで受け付けている台）。黙っても消さない。自分の設定に空の集約の鍵を書いた台は、
//     集約をやめた台なので、設定に無い台に数える
//   - 会社の設定を読めない台: 「設定に無い」と分けて残す。消すと「手を打つことはありません」に化ける。鍵の無い台も、
//     その会社の設定だけで受け付けていた台かもしれないので、最後の報告から attention.KeepWatching の間は残す
//   - 設定に無い台（Unlisted）: 鍵だけが残っている台、1 度も届いていないほかの会社の台、この回に報告を受け付けたが
//     いまは設定にも鍵にも無い台。報告が来ていれば「分からない」に、来ていなければ数だけになる
//
// 設定から外した台は、報告の記録が残っていても、見張りを起動し直したあとは数にも入れない。
//
// 起動したあとに読み直した設定（SIGHUP）は、起動し直すまで、画面の赤い表示は使わず、知らせ（agent_silent）は使う。
// ここでは、起動したときの設定と、いまの設定のそれぞれで上の分け方を決めて、厳しい方を採る。どちらかで見ている台を
// 見て、止まったとみなす長さは短い方、ふだん電源を切る台とみなすのはどちらもそう言うときだけ。止まった台について、
// 起動し直したときよりも、画面の赤い表示や知らせよりも、甘い答えを出さないため（報告が届いている間は、設定から外した台を、
// 起動し直すまで正常に数える）。名前や測らない項目は、いまの設定で決めた方から取る。
//
// ファイルを書き換えただけで、SIGHUP も起動し直しもまだの間は、知らせだけが新しい設定で動く（評価のたびにファイルを
// 読むため）。ここと受け口は、読み直すまで前の設定のまま。

// attentionScope は、台を集める間に使う物。
type attentionScope struct {
	// cfg は起動したときの自分の設定。current は、いまの自分の設定（読めなければ nil）。
	cfg, current *config.AppConfig
	company      string // 自分の会社
	everyone     bool   // 会社で分けない構成か
	// ownAll は、会社によらず、自分の設定にある台を全部、自分の台とみなすか。
	ownAll    bool
	now       time.Time
	startedAt time.Time
	receivers map[string]receiverSettings
	rules     resourceRuleFiles
	machines  []attention.Machine
}

// receiverSettings は、受け口が、ある会社の報告に使う設定。
type receiverSettings struct {
	cfg *config.AppConfig
	err error
}

// attentionMachines は、cfg（起動したときの自分の設定）の見張りが見る台を、会社で絞らずに返す。
// everyone は、tenants.toml の無い構成（会社で分けない）か。
func attentionMachines(cfg *config.AppConfig, everyone bool, now time.Time) []attention.Machine {
	if cfg == nil {
		cfg = &config.AppConfig{}
	}
	s := &attentionScope{
		cfg: cfg, company: monitorTenantID(cfg), everyone: everyone, now: now,
		startedAt: attentionWatcher().StartedAt, receivers: map[string]receiverSettings{}, rules: resourceRuleFiles{},
	}
	s.ownAll = ownsEveryServer(everyone, s.company)
	if current, err := config.CachedAppConfigForTenant(s.company); err == nil {
		s.current = current
	}
	ids := map[string]bool{}
	for _, settings := range s.ownSettings() {
		for id := range settings.Agents {
			ids[id] = true
		}
		for id, key := range settings.AggregatorAgentKeys {
			if key != "" {
				ids[id] = true
			}
		}
	}
	for _, id := range receivedAgentIDs() {
		ids[id] = true
	}
	for id := range ids {
		s.place(id)
	}
	return s.machines
}

// placement は、1 台の分け方。大きいほど厳しい。
type placement int

const (
	placeNone     placement = iota // 見ない
	placeUnlisted                  // 設定に無い台
	placeWatched                   // 見ている台
)

// placeBy は、自分の設定が own のときの 1 台の分け方と、その台の設定（名前・種類・測らない項目）を読む設定を返す。
func (s *attentionScope) placeBy(own *config.AppConfig, id string, reported bool, last time.Time) (placement, *config.AppConfig) {
	company := agentCompany(id)
	receiver, err := s.receiver(company)
	mine, listed := listsAgent(own, id), listsAgent(receiver, id)
	disabled := s.disabled(id)
	keyed := own.AggregatorAgentKeys[id] != "" && !disabled

	switch {
	case mine && (s.ownAll || company == "" || company == s.company):
		return placeWatched, own
	case keyed && company != "" && err != nil:
		return placeWatched, own // その会社の設定を読めない。ConfigUnreadable が付く
	case keyed && listed:
		return placeWatched, receiver
	case (mine || s.unregistered(own)) && reported:
		return placeWatched, own
	case mine || keyed:
		return placeUnlisted, own

	// ここから下は、自分の設定にも集約の鍵にも無い台。
	case !reported:
		return placeNone, nil
	case err != nil || (listed && len(agentKeyCandidates(receiver, id)) > 0 && isKnownAgentTenant(company)):
		// いま届けば受け付ける。設定を読めないときは、受け付けるかを確かめられないので残す。
		if disabled || !last.IsZero() && s.now.Sub(last) > attention.KeepWatching {
			return placeUnlisted, receiver
		}
		return placeWatched, receiver
	case !last.Before(s.startedAt):
		return placeUnlisted, own
	}
	return placeNone, nil
}

// unregistered は、台を 1 つも設定に書いていない構成か。死活のカードと同じく、届いた台を全部見る。
func (s *attentionScope) unregistered(own *config.AppConfig) bool {
	return len(own.Agents) == 0 && (s.everyone || len(own.AggregatorAgentKeys) == 0)
}

// ownSettings は、自分の設定を、いまの物・起動したときの物の順に返す。いまの物を読めなければ、起動したときの物だけ。
func (s *attentionScope) ownSettings() []*config.AppConfig {
	if s.current == nil {
		return []*config.AppConfig{s.cfg}
	}
	return []*config.AppConfig{s.current, s.cfg}
}

// disabled は、自分のいまの設定に、id の空の集約の鍵（集約をやめる印）が書いてあるか。受け口はいまの設定の鍵を
// 使うので、起動したときの設定に本物の鍵があっても、起動し直すのを待たずに効かせる。
func (s *attentionScope) disabled(id string) bool {
	key, written := s.ownSettings()[0].AggregatorAgentKeys[id]
	return written && key == ""
}

// receiver は、受け口がその会社の報告に使う設定を返す。読めなければ、届いた報告を全部断っている。
// 1 回の返事の間は、会社ごとに 1 回だけ読む（壊れた設定は覚えられないので、台の数だけ読み直してしまう）。
func (s *attentionScope) receiver(company string) (*config.AppConfig, error) {
	if company == "" {
		return nil, nil
	}
	settings, known := s.receivers[company]
	if !known {
		settings.cfg, settings.err = agentReportConfigForTenant(company)
		if settings.err != nil {
			settings.cfg = nil
		}
		s.receivers[company] = settings
	}
	return settings.cfg, settings.err
}

// place は、1 台を、起動したときの設定といまの設定のそれぞれで分け、厳しい方で材料を作って足す。
func (s *attentionScope) place(id string) {
	company := agentCompany(id)
	report, reported := lastAgentReport(id)
	_, last := attentionLastReport(id)

	settings := s.ownSettings()
	places, owners := make([]placement, len(settings)), make([]*config.AppConfig, len(settings))
	for i, own := range settings {
		places[i], owners[i] = s.placeBy(own, id, reported, last)
	}
	placed := slices.Max(places)
	if placed == placeNone {
		return
	}
	owner := owners[slices.Index(places, placed)]
	if owner == nil {
		owner = s.cfg // 会社の設定を読めない
	}
	extra, intermittent := true, true
	var line time.Duration
	for i, own := range settings {
		mine, from := listsAgent(own, id), owners[i]
		extra = extra && !mine && !(s.unregistered(own) && reported)
		if places[i] != placed {
			continue // 甘い方。設定から外した PC を、外したほうの設定に印が無いからと、赤くしない
		}
		// 自分の設定にも書いてある台は、画面の赤い表示と知らせが、自分の設定の印と種類で動く。
		intermittent = intermittent && from.IsIntermittentAgent(id) && (!mine || own.IsIntermittentAgent(id))
		if mine {
			from = own
		}
		// 線は、画面の赤い表示・知らせと同じ、見張りの設定の [agent_health]。
		if l := agentSilenceThreshold(from.EffectiveAgentType(id, report.AgentType), own); line == 0 || l < line {
			line = l
		}
	}
	agent := owner.Agents[id]

	m := attention.Machine{
		ID: id, Kind: owner.EffectiveAgentType(id, report.AgentType),
		Unlisted: placed == placeUnlisted, Extra: extra,
		Company:      attention.Company{ID: company},
		Primary:      isMonitorHost(s.cfg, id, s.ownAll),
		Intermittent: intermittent,
		NotMeasured:  agent.NotMeasured,
		Report:       attentionReport(line, id),
		Latest:       map[string]attention.Sample{},
	}
	for _, name := range []string{agent.ShortName, agent.AgentLabel, cleanStateText(report.AgentLabel, attentionNameMax), id} {
		if m.Name = strings.TrimSpace(name); m.Name != "" {
			break
		}
	}
	m.Name = markRevoked(id, m.Name)
	if t := routing.GetTenantByID(company); t != nil {
		m.Company.Name = strings.TrimSpace(t.Name)
	}
	receiver, err := s.receiver(company)
	m.Report.ConfigUnreadable = err != nil
	m.SecurityPackages = securityPackages(id, receiver, settings[0])
	for name, sample := range latestSamples(id) {
		m.Latest[name] = sample
	}
	// 会社の設定を読めない台の線は、最後の報告を受けたときの物にする（fillAttentionTrack）。見張り自身の線で見ると、
	// ほかの会社の線が窓口の人に出て、件が点いたり消えたりする。
	if err == nil {
		if receiver == nil {
			receiver = settings[0] // ID から会社の分からない台
		}
		m.Levels = attentionLevels(s.rules.of(receiver), s.rules.of(settings[0]), id, s.monitorHost(id))
	}
	fillAttentionTrack(&m)
	s.machines = append(s.machines, m)
}

// securityPackages は、守りの更新に数えるパッケージの名前の形。その台の会社の設定と、見張り自身の設定の、両方に書いてある物を
// 合わせる。返事と「いつから」の記録が、同じ形で数えるため（違うと、自動で更新が入る台の 48 時間がいつまでも始まらない）。
func securityPackages(id string, settings ...*config.AppConfig) []string {
	var patterns []string
	for _, cfg := range settings {
		if cfg != nil {
			patterns = append(patterns, cfg.Agents[id].SecurityPackages...)
		}
	}
	slices.Sort(patterns)
	return slices.Compact(patterns)
}

// monitorHost は、id を見張りの本体の台の線で見るか。知らせはいまの設定で動き、台の印（Primary）は起動したときの設定で
// 決まるので、どちらかが本体と言えば、本体の線も見る（線は低い方、秒数は短い方になる）。
func (s *attentionScope) monitorHost(id string) bool {
	return slices.ContainsFunc(s.ownSettings(), func(own *config.AppConfig) bool { return isMonitorHost(own, id, s.ownAll) })
}

// latestSamples は、収集ごとの、最後に届いた値と時刻。
func latestSamples(id string) map[string]attention.Sample {
	values, stamps := agentLatestSnapshot(id)
	samples := make(map[string]attention.Sample, len(values))
	for name, raw := range values {
		stamp := stamps[name]
		samples[name] = attention.Sample{Raw: raw, MeasuredAt: stamp.measuredAt(), ReceivedAt: stamp.ReceivedAt, ReportedAt: stamp.ReportedAt}
	}
	return samples
}

// ownsEveryServer は、会社によらず、自分の設定にある台を全部、自分の台とみなす構成か。
func ownsEveryServer(everyone bool, company string) bool {
	return everyone || (len(routing.AllTenants()) > 0 && routing.GetTenantByID(company) == nil)
}

// isMonitorHost は、自分の設定 own で、id が見張りの本体の載っている台か。
// 会社の設定には、どの会社にも is_primary = true の台が 1 つずつあるので、自分の台のほかは見ない。
func isMonitorHost(own *config.AppConfig, id string, ownAll bool) bool {
	return own.IsLocalAgent(id) && (ownAll || agentCompany(id) == monitorTenantID(own))
}

func listsAgent(cfg *config.AppConfig, id string) bool {
	if cfg == nil {
		return false
	}
	_, listed := cfg.Agents[id]
	return listed
}

// attentionNameMax は、端末が名乗った名前を画面に出す長さの上限（文字）。
const attentionNameMax = 64

// monitorTenantID は、この見張り自身の会社。
func monitorTenantID(cfg *config.AppConfig) string {
	if cfg.TenantID != "" {
		return cfg.TenantID
	}
	return config.ResolveTenantID(heartdesk.Env("HEARTDESK_TENANT_ID"))
}

// agentCompany は台の会社。ID の形が違えば空（vendor_staff にだけ見せる）。
func agentCompany(agentID string) string {
	company, err := validateAgentIDTenant(agentID)
	if err != nil || strings.TrimSpace(agentID) != agentID {
		return ""
	}
	return company
}

// receivedAgentIDs は、報告を受けたことのある台の ID を返す。
func receivedAgentIDs() []string {
	agentLastSeenMu.RLock()
	defer agentLastSeenMu.RUnlock()
	ids := make([]string, 0, len(agentLastSeen))
	for id := range agentLastSeen {
		ids = append(ids, id)
	}
	return ids
}

// lastAgentReport は、最後に受けた報告のようすを、メモリ → 台ごとのファイルの順に探す。報告の記録はさかのぼらない。
func lastAgentReport(agentID string) (AgentLastSeen, bool) {
	seen := GetAgentLastSeenByID(agentID)
	if seen != nil {
		if _, err := time.Parse(time.RFC3339, seen.ReceivedAt); err == nil {
			return *seen, true
		}
	}
	if f, ok := loadAgentLatestFile(agentID); ok {
		return AgentLastSeen{AgentID: agentID, AgentLabel: f.AgentLabel, AgentType: f.AgentType, ReceivedAt: f.ReceivedAt}, true
	}
	if seen != nil {
		return *seen, true
	}
	return AgentLastSeen{}, false
}

// attentionLastReport は、最後に受けた報告の時刻を返す。時刻が読めなければゼロ値。
func attentionLastReport(agentID string) (attention.Seen, time.Time) {
	seen, ok := lastAgentReport(agentID)
	if !ok {
		return attention.SeenNever, time.Time{}
	}
	at, err := time.Parse(time.RFC3339, seen.ReceivedAt)
	if err != nil {
		at = time.Time{}
	}
	return attention.SeenYes, at
}

// attentionReport は、報告が届いているかの材料。
func attentionReport(line time.Duration, agentID string) attention.ReportFacts {
	seen, at := attentionLastReport(agentID)
	note := agentIntakeOf(agentID)
	return attention.ReportFacts{
		Seen: seen, LastAt: at, Line: line, Revoked: isAgentRevoked(agentID),
		ClockOffAt: note.clockOffAt, SaveFailedAt: note.saveFailedAt,
		RefusedAt: note.refusedAt, RefusedReason: note.refusedReason,
	}
}
