package alerts

// agent_silent（サーバーからの報告が止まった・戻った）のテスト。
// 判定の計算そのもの（境目・通知済みの扱い）は heartpost の liveness のテストが見る。
// ここで見るのは、状態の保存・知らせの送り方・初めから有効であること。

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

const silentTestThreshold = 15 * time.Minute

// stubAgentLiveness は、テスト中だけ判定の材料の出どころを差し替える。
// 返したポインタの先を書き換えると、次の評価で読まれる値が変わる。
func stubAgentLiveness(t *testing.T, agents ...AgentLiveness) *[]AgentLiveness {
	t.Helper()
	orig := currentAgentLivenessSource()
	list := &agents
	RegisterAgentLivenessSource(func(*config.AppConfig) ([]AgentLiveness, error) {
		return append([]AgentLiveness(nil), (*list)...), nil
	})
	t.Cleanup(func() { RegisterAgentLivenessSource(orig) })
	return list
}

func silentRules() AlertRules {
	return AlertRules{Rules: map[string]AlertRule{RuleAgentSilent: {Enabled: true, NotifyRecovery: true}}}
}

func TestAgentSilent_NotifiesOnceOnDownAndOnceOnRecovery(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	list := stubAgentLiveness(t, AgentLiveness{
		AgentID: "alpha-vps", Label: "Alpha", LastSeen: now.Add(-16 * time.Minute), Threshold: silentTestThreshold,
	})
	rules := silentRules()
	state := newAlertState()

	// 止まった → 1 回だけ知らせる
	got := evaluateAgentSilent(nil, rules, state)
	if len(got) != 1 || !strings.Contains(got[0], "報告が止まっています") || !strings.Contains(got[0], "Alpha（alpha-vps）") {
		t.Fatalf("first evaluation = %v, want one down notice naming the agent", got)
	}
	st := state.AgentSilent["alpha-vps"]
	if st == nil || st.Notified != "down" || !st.DownSince.Equal(now) {
		t.Fatalf("state after down = %+v, want notified=down down_since=now", st)
	}
	if !state.Active[RuleAgentSilent] {
		t.Fatal("Active should be set while an agent is silent")
	}

	// 止まったまま → 鳴らない
	nowFn = fixedNow(now.Add(5 * time.Minute))
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("still silent must not notify again, got %v", got)
	}
	if st := state.AgentSilent["alpha-vps"]; st == nil || !st.DownSince.Equal(now) {
		t.Fatalf("down_since must keep the first judged time, got %+v", st)
	}

	// 戻った → 1 回だけ知らせる
	later := now.Add(10 * time.Minute)
	nowFn = fixedNow(later)
	(*list)[0].LastSeen = later.Add(-time.Minute)
	got = evaluateAgentSilent(nil, rules, state)
	if len(got) != 1 || !strings.Contains(got[0], "報告が戻りました") {
		t.Fatalf("recovery evaluation = %v, want one recovered notice", got)
	}
	st = state.AgentSilent["alpha-vps"]
	if st == nil || st.Notified != "up" || !st.DownSince.IsZero() {
		t.Fatalf("state after recovery = %+v, want notified=up and no down_since", st)
	}
	if state.Active[RuleAgentSilent] {
		t.Fatal("Active should be cleared once every agent reports again")
	}

	// 健全なまま → 鳴らない
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("healthy agent must not notify, got %v", got)
	}

	// もう一度止まった → もう一度知らせる
	again := later.Add(time.Hour)
	nowFn = fixedNow(again)
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 || !strings.Contains(got[0], "報告が止まっています") {
		t.Fatalf("second outage = %v, want one down notice", got)
	}
	if len(*captured) != 3 {
		t.Fatalf("sender calls = %d, want 3 (down, recovered, down): %v", len(*captured), *captured)
	}
	for _, c := range *captured {
		if !strings.HasPrefix(c, RuleAgentSilent+"|") {
			t.Fatalf("notice sent under the wrong rule: %s", c)
		}
	}
}

func TestAgentSilent_NeverReportedAgentIsNotNotified(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps-new", Threshold: silentTestThreshold})
	state := newAlertState()

	if got := evaluateAgentSilent(nil, silentRules(), state); len(got) != 0 || len(*captured) != 0 {
		t.Fatalf("an agent that never reported must not notify, got %v", got)
	}
	if len(state.AgentSilent) != 0 || state.Active[RuleAgentSilent] {
		t.Fatalf("no state should be kept for an agent that never reported: %+v", state.AgentSilent)
	}
}

func TestAgentSilent_ExactlyAtThresholdIsNotSilent(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-silentTestThreshold), Threshold: silentTestThreshold})
	if got := evaluateAgentSilent(nil, silentRules(), newAlertState()); len(got) != 0 {
		t.Fatalf("silence equal to the threshold must not notify, got %v", got)
	}
}

// 送ろうとして全部失敗した知らせは「知らせ済み」にしない。次の評価でもう一度試す。
func TestAgentSilent_FailedDeliveryIsRetried(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	list := stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})
	rules := silentRules()
	state := newAlertState()

	deliver := false
	calls := 0
	sender = func(AlertRules, string, string) bool { calls++; return deliver }

	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("a failed delivery must not be reported as fired, got %v", got)
	}
	st := state.AgentSilent["alpha-vps"]
	if st == nil || st.Notified != "" || !st.DownSince.Equal(now) {
		t.Fatalf("state after failed delivery = %+v, want notified empty and down_since kept", st)
	}

	deliver = true
	nowFn = fixedNow(now.Add(5 * time.Minute))
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 {
		t.Fatalf("the next evaluation must retry, got %v", got)
	}
	if st := state.AgentSilent["alpha-vps"]; st == nil || st.Notified != "down" || !st.DownSince.Equal(now) {
		t.Fatalf("state after retry = %+v, want notified=down with the first down_since", st)
	}
	if calls != 2 {
		t.Fatalf("sender calls = %d, want 2", calls)
	}

	// 戻った知らせが届かなかったときも、次の評価でもう一度試す。
	deliver = false
	(*list)[0].LastSeen = now.Add(9 * time.Minute)
	nowFn = fixedNow(now.Add(10 * time.Minute))
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("a failed recovery delivery must not be reported as fired, got %v", got)
	}
	if st := state.AgentSilent["alpha-vps"]; st == nil || st.Notified != "down" {
		t.Fatalf("state after failed recovery = %+v, want notified=down so it is retried", st)
	}
	deliver = true
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 || !strings.Contains(got[0], "報告が戻りました") {
		t.Fatalf("recovery retry = %v, want one recovered notice", got)
	}
}

// 再起動（state ファイルの読み直し）をまたいでも、知らせ済みの欠報を知らせ直さない。
func TestAgentSilent_DoesNotRenotifyAfterRestart(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})
	rules := silentRules()
	path := filepath.Join(t.TempDir(), "alert_state.json")

	state := newAlertState()
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 {
		t.Fatalf("first evaluation = %v, want one notice", got)
	}
	if err := saveAlertState(path, state); err != nil {
		t.Fatal(err)
	}

	restored, err := loadAlertState(path)
	if err != nil {
		t.Fatal(err)
	}
	nowFn = fixedNow(now.Add(5 * time.Minute))
	if got := evaluateAgentSilent(nil, rules, restored); len(got) != 0 {
		t.Fatalf("after a restart the same outage must not notify again, got %v", got)
	}
	if st := restored.AgentSilent["alpha-vps"]; st == nil || st.Notified != "down" || !st.DownSince.Equal(now) {
		t.Fatalf("restored state = %+v, want notified=down down_since=first", st)
	}
}

// 古い state ファイル（agent_silent の項目が無い）も読める。
func TestAgentSilent_OldStateFileLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alert_state.json")
	if err := os.WriteFile(path, []byte(`{"active":{"memory_high":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := loadAlertState(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.AgentSilent == nil || len(st.AgentSilent) != 0 || !st.Active["memory_high"] {
		t.Fatalf("old state = %+v, want an empty agent_silent map and the old values kept", st)
	}
}

func TestAgentSilent_DisabledRuleSendsNothing(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})
	rules := AlertRules{Rules: map[string]AlertRule{RuleAgentSilent: {Enabled: false, NotifyRecovery: true}}}

	if got := evaluateAgentSilent(nil, rules, newAlertState()); len(got) != 0 || len(*captured) != 0 {
		t.Fatalf("a disabled rule must not notify, got %v", got)
	}
}

// 「復旧通知」を切にしても、次に止まったときは知らせる。
func TestAgentSilent_RecoveryNoticeOffStillNotifiesNextOutage(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	list := stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})
	rules := AlertRules{Rules: map[string]AlertRule{RuleAgentSilent: {Enabled: true, NotifyRecovery: false}}}
	state := newAlertState()

	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 {
		t.Fatalf("down = %v, want one notice", got)
	}
	(*list)[0].LastSeen = now
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("recovery notice is off, got %v", got)
	}
	if st := state.AgentSilent["alpha-vps"]; st == nil || st.Notified != "up" {
		t.Fatalf("state after silent recovery = %+v, want notified=up", st)
	}
	nowFn = fixedNow(now.Add(time.Hour))
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 1 {
		t.Fatalf("next outage = %v, want one notice", got)
	}
	if len(*captured) != 2 {
		t.Fatalf("sender calls = %d, want 2 (down, down)", len(*captured))
	}
}

// 設定から消えた Agent の状態は捨てる。材料を読めなかった回は、何も捨てない。
func TestAgentSilent_StateOfRemovedAgentIsDropped(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	list := stubAgentLiveness(t,
		AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold},
		AgentLiveness{AgentID: "beta-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold},
	)
	rules := silentRules()
	state := newAlertState()
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 2 {
		t.Fatalf("down = %v, want two notices", got)
	}

	// 材料を読めなかった回: 返ってきた分だけ評価し、ほかの状態は残す。
	orig := currentAgentLivenessSource()
	RegisterAgentLivenessSource(func(*config.AppConfig) ([]AgentLiveness, error) {
		return (*list)[:1], errors.New("history unavailable")
	})
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 || state.AgentSilent["beta-vps"] == nil {
		t.Fatalf("a failed read must keep the state of unread agents: got=%v state=%+v", got, state.AgentSilent)
	}
	RegisterAgentLivenessSource(orig)

	// beta を設定から消した。
	*list = (*list)[:1]
	if got := evaluateAgentSilent(nil, rules, state); len(got) != 0 {
		t.Fatalf("removing an agent must not notify, got %v", got)
	}
	if _, kept := state.AgentSilent["beta-vps"]; kept {
		t.Fatalf("state of a removed agent should be dropped: %+v", state.AgentSilent)
	}
	if state.AgentSilent["alpha-vps"] == nil {
		t.Fatal("state of the remaining agent should be kept")
	}
}

// agent_silent だけは、alert_rules.json に書いていなくても有効。ほかのルールの読み方は変えない。
func TestLoadAlertRules_AgentSilentIsOnUnlessSavedOff(t *testing.T) {
	dir := t.TempDir()

	missing, err := loadAlertRules(filepath.Join(dir, "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r := missing.Rules[RuleAgentSilent]; !r.Enabled || !r.NotifyRecovery {
		t.Fatalf("no rules file: agent_silent = %+v, want enabled with recovery notice", r)
	}
	// 書いていなくても動くルールは、ここに並べた物だけ（増えたら、画面の側の既定とあわせて意図して足す）。
	wantOn := map[string]bool{RuleAgentSilent: true, RulePeerMonitorDown: true, RuleAgentResourceHigh: true, "access_changed": true, "state_changed_unattended": true, "state_gap": true,
		"egress_new_peer": true, "egress_volume": true, "egress_scan": true, "egress_gap": true,
		"lan_sweep": true, "lan_knock": true, "lan_new_device": true, "lan_gap": true}
	if len(missing.Rules) != len(wantOn) {
		t.Fatalf("no rules file: only %v may be on by default, got %v", wantOn, missing.Rules)
	}
	for id, rule := range missing.Rules {
		if !wantOn[id] || !rule.Enabled {
			t.Fatalf("no rules file: only %v may be on by default, got %v", wantOn, missing.Rules)
		}
	}

	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	unsaved, err := loadAlertRules(write("unsaved.json", `{"rules":{"memory_high":{"enabled":false}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := unsaved.Rules[RuleAgentSilent]; !r.Enabled || !r.NotifyRecovery {
		t.Fatalf("rule not in file: agent_silent = %+v, want enabled", r)
	}
	if unsaved.Rules["memory_high"].Enabled {
		t.Fatal("other rules must keep what the file says")
	}
	if _, defined := unsaved.Rules["disk_high"]; defined {
		t.Fatal("other unsaved rules must stay undefined (off)")
	}

	off, err := loadAlertRules(write("off.json", `{"rules":{"agent_silent":{"enabled":false}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if off.Rules[RuleAgentSilent].Enabled {
		t.Fatal("agent_silent saved as off must stay off")
	}
}

// Run を通しても、止まった知らせは 1 回だけで、状態は state ファイルに残る。
func TestRun_AgentSilentFiresOnceAcrossRuns(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})

	dir := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", dir) // Run が読むほかのファイル（resource_log.csv など）の置き場
	cfg := &config.AppConfig{}
	cfg.Alerts.RulesFile = filepath.Join(dir, "alert_rules.json") // 無い（agent_silent だけが既定で動く）
	cfg.Alerts.StateFile = filepath.Join(dir, "alert_state.json")

	silentOnly := func(msgs []string) []string {
		var out []string
		for _, m := range msgs {
			if strings.Contains(m, "報告が止まっています") || strings.Contains(m, "報告が戻りました") {
				out = append(out, m)
			}
		}
		return out
	}

	fired, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := silentOnly(fired); len(got) != 1 {
		t.Fatalf("first Run = %v, want one agent_silent notice", fired)
	}
	fired, err = Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := silentOnly(fired); len(got) != 0 {
		t.Fatalf("second Run must not notify again, got %v", fired)
	}
	if st := ReadState(cfg.Alerts.StateFile); st.AgentSilent["alpha-vps"] == nil || st.AgentSilent["alpha-vps"].Notified != "down" || !st.Active[RuleAgentSilent] {
		t.Fatalf("saved state = %+v, want alpha-vps notified=down and the rule active", st.AgentSilent)
	}
	n := 0
	for _, c := range *captured {
		if strings.HasPrefix(c, RuleAgentSilent+"|") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("agent_silent sender calls = %d, want 1: %v", n, *captured)
	}
}
