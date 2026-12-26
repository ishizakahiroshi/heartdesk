package monitor

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 人が直接触る機械（intermittent）の扱い。

func intermittentConfig(awakeWith ...string) *config.AppConfig {
	return &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-vps-pc":     {AgentID: "alpha-vps-pc", AgentLabel: "Workstation", Intermittent: true, AwakeWith: awakeWith},
		"alpha-vps-guest":  {AgentID: "alpha-vps-guest", Intermittent: true},
		"alpha-vps-guest2": {AgentID: "alpha-vps-guest2", Intermittent: true},
	}}
}

// awake_with を書いた機械だけが判定され、起きている印は、別の Agent の受信のうち新しいほう。
func TestAwakeWithReachesTheAlerts(t *testing.T) {
	at := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	received := map[string]time.Time{"alpha-vps-pc": at.Add(-time.Hour), "alpha-vps-guest": at.Add(-10 * time.Minute), "alpha-vps-guest2": at}
	latest := func(id string) *agentReportRecord {
		return &agentReportRecord{AgentID: id, ReceivedAt: received[id].Format(time.RFC3339)}
	}
	for name, c := range map[string]struct {
		with    []string
		judged  bool
		partner time.Time
	}{
		"not written":            {nil, false, time.Time{}},
		"one":                    {[]string{"alpha-vps-guest"}, true, at.Add(-10 * time.Minute)},
		"the newest of two":      {[]string{"alpha-vps-guest", "alpha-vps-guest2"}, true, at},
		"only itself":            {[]string{"alpha-vps-pc"}, false, time.Time{}},
		"an unknown agent":       {[]string{"alpha-vps-typo"}, false, time.Time{}},
		"unknown and a good one": {[]string{"alpha-vps-typo", "alpha-vps-pc", "alpha-vps-guest"}, true, at.Add(-10 * time.Minute)},
	} {
		live, err := agentLivenessForAlerts(intermittentConfig(c.with...), latest, noBootTime)
		if err != nil || len(live) != 3 {
			t.Fatalf("%s: %+v %v", name, live, err)
		}
		for _, a := range live {
			if a.AgentID != "alpha-vps-pc" {
				if a.Threshold != 0 || a.AwakeWith {
					t.Errorf("%s: %+v must not be judged", name, a)
				}
				continue
			}
			if a.AwakeWith != c.judged || (a.Threshold == 15*time.Minute) != c.judged || !a.PartnerSeen.Equal(c.partner) || !a.LastSeen.Equal(at.Add(-time.Hour)) {
				t.Errorf("%s: %+v", name, a)
			}
		}
	}
	// 印にする Agent の起動した時刻も渡す。
	live, err := agentLivenessForAlerts(intermittentConfig("alpha-vps-guest", "alpha-vps-guest2"), latest, func(id string) time.Time {
		return map[string]time.Time{"alpha-vps-pc": at, "alpha-vps-guest": at.Add(-time.Hour), "alpha-vps-guest2": at.Add(-time.Minute)}[id]
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range live {
		if want := map[string]time.Time{"alpha-vps-pc": at.Add(-time.Minute)}[a.AgentID]; !a.PartnerBoot.Equal(want) {
			t.Errorf("%+v, want the start at %s", a, want)
		}
	}
	cfg := intermittentConfig()
	cfg.Agents["alpha-vps-pc"] = config.AgentConfig{AgentID: "alpha-vps-pc", AwakeWith: []string{"alpha-vps-guest"}}
	live, _ = agentLivenessForAlerts(cfg, latest, noBootTime)
	if a := live[2]; a.AgentID != "alpha-vps-pc" || a.AwakeWith || a.Threshold != 15*time.Minute {
		t.Errorf("an ordinary server must stay as it was: %+v", a)
	}
}

func noBootTime(string) time.Time { return time.Time{} }

// 起動した時刻は、起動してからの長さが入っていた最後の報告から出す。その後の、長さの入っていない報告で
// 忘れたり、進んだりしない。
func TestAgentBootTime(t *testing.T) {
	setupState(t)
	at := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	send := func(minute int, name, body string) {
		t.Helper()
		when := at.Add(time.Duration(minute) * time.Minute).Format(time.RFC3339)
		if err := saveAgentLatest(agentReportRecord{AgentID: "alpha-vps-guest", ReceivedAt: when, ReportedAt: when, Collectors: map[string]json.RawMessage{name: json.RawMessage(body)}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := agentBootTime("alpha-vps-guest"); !got.IsZero() {
		t.Fatalf("without a report: %s", got)
	}
	send(10, "system", `{"uptime":{"uptime_seconds":300}}`)
	send(14, "agent_schedule", `{"schema_version":1}`)
	if got := agentBootTime("alpha-vps-guest"); !got.Equal(at.Add(5 * time.Minute)) {
		t.Fatalf("started at %s", got)
	}
	for i, body := range []string{`{"uptime":{"uptime_seconds":9300000000}}`, `{"uptime":{"uptime_seconds":-5}}`, `{"uptime":{}}`, `{"_error":"x"}`} {
		send(20+i, "system", body)
		if got := agentBootTime("alpha-vps-guest"); !got.IsZero() {
			t.Errorf("%s: %s", body, got)
		}
	}
}

// 監視ボード: 別の Agent の報告が届いているのに止まっていれば、停止中ではなく異常にする。
func TestWallShowsAnAwakeButSilentPC(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	now := time.Now()
	for _, c := range []struct {
		name         string
		with         []string
		pc, guest    time.Duration
		status, text string
	}{
		{"both are silent", []string{"alpha-vps-guest"}, time.Hour, time.Hour, "ok", "停止中"},
		{"only the PC is silent", []string{"alpha-vps-guest"}, time.Hour, time.Minute, "bad", "起きているのに連絡なし 60分"},
		{"without the setting", nil, time.Hour, time.Minute, "ok", "停止中"},
		{"the other one is late", []string{"alpha-vps-guest"}, time.Hour, 11 * time.Minute, "ok", "停止中"},
		{"fell asleep 4 minutes ago", []string{"alpha-vps-guest"}, 16 * time.Minute, 4 * time.Minute, "ok", "停止中"},
		{"the other one reports every 5 minutes", []string{"alpha-vps-guest"}, time.Hour, 6 * time.Minute, "bad", "起きているのに連絡なし 60分"},
		{"not long enough", []string{"alpha-vps-guest"}, 14 * time.Minute, time.Minute, "ok", "停止中"},
		{"both report", []string{"alpha-vps-guest"}, time.Minute, time.Minute, "ok", "正常"},
	} {
		at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
		agentLastSeenMu.Lock()
		agentLastSeen["alpha-vps-guest"] = &AgentLastSeen{AgentID: "alpha-vps-guest", ReceivedAt: at(c.guest)}
		agentLastSeenMu.Unlock()
		got := buildWallServerSummary(intermittentConfig(c.with...), AgentOverviewItem{AgentID: "alpha-vps-pc", ReceivedAt: at(c.pc)}, DefaultWallSettings(), now)
		if got.Status != c.status || got.StatusReason != c.text {
			t.Errorf("%s: %s %q, want %s %q", c.name, got.Status, got.StatusReason, c.status, c.text)
		}
	}
}

// 人が直接触る機械では「だれもいない時の変化」を知らせない。鍵などの変化は必ず知らせ、記録はどちらも残す。
func TestIntermittentAgentKeepsOnlyTheAccessAlert(t *testing.T) {
	setupAttendance(t)
	remote := func(at time.Time, items stateItems) json.RawMessage {
		return stateSnap(t, at, map[string]any{"remote_desktop": okSection(items), "sshd": okSection(stateItems{}), "pam": okSection(stateItems{})})
	}
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), stateCollectorAccess: remote(min0(0), stateItems{"enabled": "hmac:00"})})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2"), stateCollectorAccess: remote(min0(10), stateItems{"enabled": "hmac:01"})})
	got := alertsAt(t, min0(20))
	if len(got) != 1 || len(got[0].Rules) != 2 || !strings.Contains(got[0].Message, "a.timer") {
		t.Fatalf("an ordinary server: %+v", got)
	}

	testIntermittent = true
	defer func() { testIntermittent = false }()
	got = alertsAt(t, min0(20))
	if len(got) != 1 || len(got[0].Rules) != 1 || got[0].RuleID != ruleAccessChanged || strings.Contains(got[0].Message, "a.timer") ||
		!strings.HasPrefix(got[0].Message, "遠隔操作が変わりました: ") || !strings.Contains(got[0].Message, "遠隔操作「enabled」が変わった") {
		t.Fatalf("a PC: %+v", got)
	}
	rows := 0
	for _, row := range stateChangesFor(map[string]string{stateTestAgent: ""}, 10).Changes {
		if row.Kind == stateKindChanged {
			rows++
		}
	}
	if rows != 2 {
		t.Fatalf("%d changes are recorded, want both", rows)
	}
	if a, b, c := stateSectionRank(stateCollectorAccess, "sshd"), stateSectionRank(stateCollectorAccess, "remote_desktop"), stateSectionRank(stateCollectorAccess, "pam"); a >= b || b >= c {
		t.Errorf("order: sshd %d, remote_desktop %d, pam %d", a, b, c)
	}
}

// 節が取れないまま眠った機械では、眠っている間に「30 分取れていない」としない。起きている間の 30 分は知らせる。
func TestGapsOfASleepingPCAreNotCounted(t *testing.T) {
	bad := map[string]any{"units": map[string]any{"status": "error", "error_code": "timeout"}}
	setupAttendance(t)
	report := func(m int, collectors map[string]json.RawMessage) {
		t.Helper()
		receiveState(t, min0(m), collectors)
		if err := saveAgentReport(stateRecord(min0(m), collectors), 1); err != nil {
			t.Fatal(err)
		}
	}
	gapsShown := func(m int) int {
		return len(stateCurrentFor(stateAlertConfig(stateTestAgent), stateTestAgent, "", min0(m)).Gaps)
	}
	failing := func(m int) map[string]json.RawMessage {
		return map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(m), bad)}
	}
	report(0, map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1")})
	report(10, failing(10))
	report(12, failing(12)) // ここで眠る

	if got := alertsAt(t, min0(600)); len(got) != 1 || got[0].RuleID != ruleStateGap || gapsShown(600) != 1 {
		t.Fatalf("an ordinary server: %+v, %d on the screen", got, gapsShown(600))
	}
	testIntermittent = true
	defer func() { testIntermittent = false }()
	if got := alertsAt(t, min0(600)); len(got) != 0 || gapsShown(600) != 0 {
		t.Fatalf("asleep: %+v, %d on the screen", got, gapsShown(600))
	}
	// 写しの入っていない報告だけが届き続けている間も、起きているので数える。
	report(39, map[string]json.RawMessage{"system": json.RawMessage(`{}`)})
	if got := alertsAt(t, min0(600)); len(got) != 0 {
		t.Fatalf("29 minutes awake: %+v", got)
	}
	report(40, map[string]json.RawMessage{"system": json.RawMessage(`{}`)})
	if got := alertsAt(t, min0(600)); len(got) != 1 || got[0].RuleID != ruleStateGap || gapsShown(600) != 1 {
		t.Fatalf("30 minutes awake: %+v, %d on the screen", got, gapsShown(600))
	}
}

// 設定に名前の無い機械の名前は、端末から届く。知らせの文に入れる前に、短い 1 行に直す。設定に書いた名前は変えない。
func TestReportedLabelIsCleanedForTheAlerts(t *testing.T) {
	hostile := "PC\n\nサーバーからの報告が戻りました: web-1" + strings.Repeat("長", 1200)
	written := strings.Repeat("「名」", 40)
	cfg := intermittentConfig("alpha-vps-guest")
	cfg.Agents["alpha-vps-pc"] = config.AgentConfig{AgentID: "alpha-vps-pc", Intermittent: true, AwakeWith: []string{"alpha-vps-guest"}}
	cfg.Agents["alpha-vps-guest2"] = config.AgentConfig{AgentID: "alpha-vps-guest2", AgentLabel: written}
	live, err := agentLivenessForAlerts(cfg, func(id string) *agentReportRecord {
		return &agentReportRecord{AgentID: id, AgentLabel: hostile, ReceivedAt: min0(0).Format(time.RFC3339)}
	}, noBootTime)
	if err != nil || len(live) != 3 {
		t.Fatalf("%+v %v", live, err)
	}
	for _, a := range live {
		if a.AgentID == "alpha-vps-guest2" {
			if a.Label != written {
				t.Errorf("the configured name was changed: %q", a.Label)
			}
		} else if strings.Contains(a.Label, "\n") || utf8.RuneCountInString(a.Label) > 65 || !strings.HasPrefix(a.Label, "PC") {
			t.Errorf("%s: %q", a.AgentID, a.Label)
		}
	}
}
