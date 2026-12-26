package monitor

// 「報告が止まった」（agent_silent）の、画面の側のテスト。
//   - 通知の材料（最後の受信時刻・待つ時間）を、保存した報告から作ること
//   - 画面の赤い表示（is_alert）が、通知と同じ計算・同じ待つ時間を使うこと
//   - このルールだけ、設定に書く前から有効として画面に出て、保存しても有効のままであること

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func TestAlertThresholdDefaultsToFifteenMinutes(t *testing.T) {
	cfg := &config.AppConfig{}
	for _, typ := range []string{"vps", "rental", ""} {
		if got := alertThresholdMin(typ, cfg); got != 15 {
			t.Errorf("default threshold for %q = %d, want 15", typ, got)
		}
	}
	if got := alertThresholdMin("vps", nil); got != 15 {
		t.Errorf("default threshold with nil config = %d, want 15", got)
	}

	cfg.AgentHealth.VPSAlertMin = 7
	cfg.AgentHealth.RentalAlertMin = 30
	if got := alertThresholdMin("vps", cfg); got != 7 {
		t.Errorf("configured vps threshold = %d, want 7", got)
	}
	if got := alertThresholdMin("rental", cfg); got != 30 {
		t.Errorf("configured rental threshold = %d, want 30", got)
	}
	if got := agentSilenceThreshold("rental", cfg); got != 30*time.Minute {
		t.Errorf("silence threshold = %v, want 30m", got)
	}
}

// 画面の赤い表示は「待つ時間を超えたら」。ちょうどの時刻は赤くしない（通知と同じ境目）。
func TestAgentReportSilentBoundary(t *testing.T) {
	cfg := &config.AppConfig{}
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		ago  time.Duration
		want bool
	}{
		{0, false},
		{5 * time.Minute, false},
		{15 * time.Minute, false},
		{15*time.Minute + time.Second, true},
		{time.Hour, true},
	}
	for _, c := range cases {
		if got := agentReportSilent(now.Add(-c.ago), now, "vps", cfg); got != c.want {
			t.Errorf("last report %v ago: silent = %v, want %v", c.ago, got, c.want)
		}
	}
}

// 既定のままの画面は、5 分ではなく 15 分を超えてから赤くなる。
func TestAgentStatusIsAlertUsesFifteenMinuteDefault(t *testing.T) {
	now := time.Now()
	cfg := &config.AppConfig{
		Agents: map[string]config.AgentConfig{
			"alpha-fresh": {AgentID: "alpha-fresh", AgentType: "vps"},
			"alpha-late":  {AgentID: "alpha-late", AgentType: "vps"},
			"alpha-gone":  {AgentID: "alpha-gone", AgentType: "rental"},
			"alpha-never": {AgentID: "alpha-never", AgentType: "vps"},
		},
	}
	received := map[string]time.Duration{
		"alpha-fresh": time.Minute,
		"alpha-late":  7 * time.Minute, // 前の既定（5 分）なら赤だった
		"alpha-gone":  16 * time.Minute,
	}

	agentLastSeenMu.Lock()
	original := agentLastSeen
	agentLastSeen = map[string]*AgentLastSeen{}
	for id, ago := range received {
		agentLastSeen[id] = &AgentLastSeen{AgentID: id, ReceivedAt: now.Add(-ago).Format(time.RFC3339)}
	}
	agentLastSeenMu.Unlock()
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		agentLastSeen = original
		agentLastSeenMu.Unlock()
	})

	want := map[string]bool{"alpha-fresh": false, "alpha-late": false, "alpha-gone": true, "alpha-never": true}
	seen := map[string]bool{}
	for _, row := range GetAgentStatusForConfig(cfg) {
		seen[row.AgentID] = true
		if row.IsAlert != want[row.AgentID] {
			t.Errorf("%s: is_alert = %v, want %v", row.AgentID, row.IsAlert, want[row.AgentID])
		}
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("%s: row missing", id)
		}
	}
}

func TestAgentLivenessForAlertsReadsStoredReports(t *testing.T) {
	seenAt := time.Date(2026, 5, 31, 11, 50, 0, 0, time.UTC)
	cfg := &config.AppConfig{
		Agents: map[string]config.AgentConfig{
			"alpha-vps":    {AgentID: "alpha-vps", AgentType: "vps", AgentLabel: "Alpha"},
			"alpha-rental": {AgentID: "alpha-rental", AgentType: "rental"}, // 報告は vps（設定が勝つ）
			"alpha-never":  {AgentID: "alpha-never", AgentType: "vps"},
			"alpha-broken": {AgentID: "alpha-broken", AgentType: "vps"},
			"bad id":       {AgentID: "bad id"},
		},
	}
	cfg.AgentHealth.RentalAlertMin = 30

	asked := []string{}
	latest := func(id string) *agentReportRecord {
		asked = append(asked, id)
		switch id {
		case "alpha-vps":
			return &agentReportRecord{AgentID: id, AgentType: "vps", ReceivedAt: seenAt.Format(time.RFC3339)}
		case "alpha-rental":
			return &agentReportRecord{AgentID: id, AgentType: "vps", ReceivedAt: seenAt.Format(time.RFC3339)}
		case "alpha-broken":
			return &agentReportRecord{AgentID: id, ReceivedAt: "not-a-time"}
		}
		return nil
	}

	got, err := agentLivenessForAlerts(cfg, latest, noBootTime)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("agents = %d, want 4 (an invalid agent id is skipped): %+v", len(got), got)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].AgentID >= got[i].AgentID {
			t.Fatalf("agents must be sorted by id: %+v", got)
		}
	}
	for _, id := range asked {
		if id == "bad id" {
			t.Fatal("an invalid agent id must not be looked up")
		}
	}

	byID := map[string]alerts.AgentLiveness{}
	for _, a := range got {
		byID[a.AgentID] = a
	}
	if a := byID["alpha-vps"]; !a.LastSeen.Equal(seenAt) || a.Threshold != 15*time.Minute || a.Label != "Alpha" {
		t.Errorf("alpha-vps = %+v, want last_seen from the stored report, 15m, label Alpha", a)
	}
	if a := byID["alpha-rental"]; !a.LastSeen.Equal(seenAt) || a.Threshold != 30*time.Minute {
		t.Errorf("alpha-rental = %+v, want the configured rental threshold (30m)", a)
	}
	if a := byID["alpha-never"]; !a.LastSeen.IsZero() || a.Threshold != 15*time.Minute {
		t.Errorf("alpha-never = %+v, want a zero last_seen (never reported)", a)
	}
	if a := byID["alpha-broken"]; !a.LastSeen.IsZero() {
		t.Errorf("alpha-broken = %+v, want a zero last_seen for an unreadable time", a)
	}

	if got, err := agentLivenessForAlerts(nil, latest, noBootTime); got != nil || err != nil {
		t.Errorf("nil config = %v, %v; want nil, nil", got, err)
	}
}

// ふだん電源を切る機械（intermittent）は、報告が止まっても知らせない。
func TestIntermittentAgentIsNotJudged(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	const id = "alpha-vps-pc"
	for _, intermittent := range []bool{true, false} {
		cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{id: {AgentID: id, Intermittent: intermittent}}}
		live, err := agentLivenessForAlerts(cfg, func(string) *agentReportRecord { return nil }, noBootTime)
		if err != nil || len(live) != 1 || (live[0].Threshold == 0) != intermittent {
			t.Errorf("intermittent=%v: %+v %v", intermittent, live, err)
		}
	}
}

// 初めから有効なルールは、画面の側（AlertRuleDefs）と評価の側（internal/alerts）で揃っていること。
func TestDefaultEnabledRulesMatchAlerts(t *testing.T) {
	evaluator := alerts.DefaultRules()
	for ruleID, def := range AlertRuleDefs {
		rule, on := evaluator[ruleID]
		if def.DefaultEnabled != (on && rule.Enabled) {
			t.Errorf("%s: 画面の DefaultEnabled=%v だが、評価側の既定は %+v（定義あり=%v）", ruleID, def.DefaultEnabled, rule, on)
		}
		if on && def.DefaultNotifyRecovery != rule.NotifyRecovery {
			t.Errorf("%s: 復旧通知の既定がずれている: 画面=%v 評価側=%v", ruleID, def.DefaultNotifyRecovery, rule.NotifyRecovery)
		}
	}
	for ruleID := range evaluator {
		if _, ok := AlertRuleDefs[ruleID]; !ok {
			t.Errorf("評価側が既定で動かすルール %s が、画面の定義に無い", ruleID)
		}
	}
	if def := AlertRuleDefs["agent_silent"]; !def.DefaultEnabled || !def.DefaultNotifyRecovery {
		t.Errorf("agent_silent は初めから有効・復旧通知ありのはず: %+v", def)
	}
}

// 設定に書いていない agent_silent は、画面に「有効」で出る。ほかのルールは今までどおり。
func TestLoadAlertRulesShowsAgentSilentEnabledWhenUnsaved(t *testing.T) {
	cfg := newPersistConfig(t) // memory_high と account_lockout だけが保存されている

	f := LoadAlertRules(cfg)
	if r, ok := f.Rules["agent_silent"]; !ok || !r.Enabled || !r.NotifyRecovery {
		t.Fatalf("unsaved agent_silent = %+v (present=%v), want enabled with recovery notice", r, ok)
	}
	if _, ok := f.Rules["nc_mass_access"]; ok {
		t.Fatal("other unsaved rules must not appear as saved")
	}
	// CPU・メモリ・ディスクなどのしきい値も、初めから有効（判定する側と同じ）。
	if r, ok := f.Rules["disk_high"]; !ok || !r.Enabled || !r.NotifyRecovery || r.Threshold != 92 || r.SustainSec != 900 {
		t.Fatalf("unsaved disk_high = %+v (present=%v), want enabled with its default threshold", r, ok)
	}
	if !f.Rules["memory_high"].Enabled {
		t.Fatal("saved rules must be kept")
	}

	// 設定ファイルが無いときも同じ。
	missing := &config.AppConfig{}
	missing.Alerts.RulesFile = filepath.Join(t.TempDir(), "nope.json")
	if r := LoadAlertRules(missing).Rules["agent_silent"]; !r.Enabled {
		t.Fatalf("no rules file: agent_silent = %+v, want enabled", r)
	}

	// 読み込んだだけでは、ファイルに書き足さない。
	var raw struct {
		Rules map[string]json.RawMessage `json:"rules"`
	}
	data, err := os.ReadFile(cfg.Alerts.RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, written := raw.Rules["agent_silent"]; written {
		t.Fatal("loading must not write the default into the file")
	}
}

// 画面から保存したとき:
//   - このルールの項目が無いフォーム（ルールを足す前に開いた画面）→ 有効のまま保存される
//   - 画面で切にして保存 → 切で保存され、次に読んでも切のまま
func TestSaveAlertRulesKeepsOrTurnsOffAgentSilent(t *testing.T) {
	cfg := newPersistConfig(t)

	oldForm := map[string]map[string]string{
		"memory_high": {"threshold": "90", "recovery": "80", "sustain_sec": "0", "cooldown_sec": "300", "enabled": "1"},
	}
	if ok, errs := SaveAlertRules(cfg, oldForm); !ok {
		t.Fatalf("save from an old form failed: %v", errs)
	}
	if r := LoadAlertRules(cfg).Rules["agent_silent"]; !r.Enabled || !r.NotifyRecovery {
		t.Fatalf("after a save without the rule in the form: agent_silent = %+v, want still enabled", r)
	}

	turnedOff := map[string]map[string]string{
		"agent_silent": {"cooldown_sec": "0"}, // チェックを外すと enabled / notify_recovery は送られない
	}
	if ok, errs := SaveAlertRules(cfg, turnedOff); !ok {
		t.Fatalf("turning the rule off failed: %v", errs)
	}
	if r, ok := LoadAlertRules(cfg).Rules["agent_silent"]; !ok || r.Enabled {
		t.Fatalf("after turning it off: agent_silent = %+v (present=%v), want saved as off", r, ok)
	}
	assertSMTPAndLockoutKept(t, cfg)
}
