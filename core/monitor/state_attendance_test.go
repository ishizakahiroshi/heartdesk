package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

type actEvent = map[string]any

func activityRaw(t *testing.T, at time.Time, sessions []map[string]any, events ...actEvent) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"collected_at": at.Format(time.RFC3339), "sessions": sessions, "events": events,
		"routine": []map[string]any{{"user": "sync-bot", "event": "ssh_login", "count": 3, "since": at.Format(time.RFC3339), "until": at.Format(time.RFC3339)}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func login(at time.Time, user, ip, host string) actEvent {
	return actEvent{"ts": at.Format(time.RFC3339), "event": "ssh_login", "user": user, "ip": ip, "host": host}
}

func logout(at time.Time, user, ip string) actEvent {
	return actEvent{"ts": at.Format(time.RFC3339), "event": "ssh_logout", "user": user, "ip": ip}
}

func tailscaleLogin(at time.Time, user string) actEvent {
	e := login(at, user, "203.0.113.10", "workstation-1")
	e["method"] = "tailscale"
	return e
}

func sudo(at time.Time, user string) actEvent {
	return actEvent{"ts": at.Format(time.RFC3339), "event": "sudo", "user": user, "target_user": "root", "command": "/usr/bin/systemctl"}
}

// receiveState は AgentReportHandler と同じ順で 1 通を取り込む。
func receiveState(t *testing.T, received time.Time, collectors map[string]json.RawMessage) {
	t.Helper()
	rec := stateRecord(received, collectors)
	updateAgentLastSeen(rec, &config.AppConfig{})
	if err := saveAgentEventStreams(rec); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentState(rec); err != nil {
		t.Fatal(err)
	}
}

func setupAttendance(t *testing.T) {
	t.Helper()
	setupState(t)
	old := agentEventNow
	agentEventNow = func() time.Time { return stateT0 }
	t.Cleanup(func() { agentEventNow = old })
	s := DefaultWallSettings()
	s.KnownDevices = []WallKnownDevice{
		{ID: "pc", Label: "Home PC", Role: "actor", MatchHost: "workstation-1", MatchIP: "203.0.113.10"},
		{ID: "sync", Label: "Backup Sync", Role: "machine", MatchIP: "198.51.100.20", MatchUser: "sync-bot"},
	}
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}
}

func hostState(t *testing.T, observed time.Time, v string) json.RawMessage {
	t.Helper()
	return stateSnap(t, observed, map[string]any{"units": okSection(stateItems{"a.timer": v})})
}

// lastAttendance は最後の変化の、直しを含めた判定と、入っていた人（知らない端末の人は後ろ）を返す。
func lastAttendance(t *testing.T) (string, []string) {
	t.Helper()
	rows := stateRows(t)
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	judged, err := readStateJudgements(stateTestPaths(t))
	if err != nil {
		t.Fatal(err)
	}
	row := rows[len(rows)-1]
	row.applyJudgement(judged[row.ID].attendanceResult)
	return row.Attendance, append(append([]string(nil), row.By...), row.Strangers...)
}

// 変化が起きた時間は 0 分〜10 分。そこに人がいたかを、材料ごとに確かめる。
func TestAttendanceFromEvidence(t *testing.T) {
	type tc struct {
		name     string
		before   map[string]func(t *testing.T) json.RawMessage // 最初の写しと同じ報告に入れる物
		with     map[string]func(t *testing.T) json.RawMessage // 変化した写しと同じ報告に入れる物
		want     string
		by       []string
		noPeople bool // activity を 1 度も送らない
	}
	act := func(at time.Time, sessions []map[string]any, events ...actEvent) func(*testing.T) json.RawMessage {
		return func(t *testing.T) json.RawMessage { return activityRaw(t, at, sessions, events...) }
	}
	raw := func(s string) func(*testing.T) json.RawMessage {
		return func(*testing.T) json.RawMessage { return json.RawMessage(s) }
	}
	one := func(name string, f func(*testing.T) json.RawMessage) map[string]func(*testing.T) json.RawMessage {
		return map[string]func(*testing.T) json.RawMessage{name: f}
	}
	pc := map[string]any{"id": "s1", "local_user": "ops", "remote_ip": "203.0.113.10", "remote_host": "workstation-1", "elapsed_sec": 60}
	sync := map[string]any{"id": "s2", "local_user": "sync-bot", "remote_ip": "198.51.100.20", "elapsed_sec": 60}
	upgrade := func(clock, text string) func(*testing.T) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"update_count": 0, "update_log": "2026-12-25 " + clock + ",123 INFO " + text})
		return raw(string(b))
	}

	for _, c := range []tc{
		{name: "login inside the window", with: one("activity", act(min0(10), nil, login(min0(5), "ops", "203.0.113.10", "workstation-1"))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "login of an unregistered device", with: one("activity", act(min0(10), nil, login(min0(5), "ops", "192.0.2.55", ""))), want: attendanceStranger, by: []string{"ops（知らない端末: 192.0.2.55）"}},
		{name: "logout inside the window", with: one("activity", act(min0(10), nil, logout(min0(1), "ops", "203.0.113.10"))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "sudo inside the window", with: one("activity", act(min0(10), nil, sudo(min0(5), "ops"))), want: attendanceAttended, by: []string{"ops（管理者の命令）"}},
		{name: "login on the first and last second", with: one("activity", act(min0(10), nil, login(min0(0), "a", "203.0.113.10", ""), login(min0(10), "b", "203.0.113.10", ""))), want: attendanceAttended, by: []string{"a（登録した端末: Home PC）", "b（登録した端末: Home PC）"}},
		{name: "login after the window", with: one("activity", act(min0(10), nil, login(min0(11), "ops", "203.0.113.10", ""))), want: attendanceUnattended},
		{name: "login and logout before the window", with: one("activity", act(min0(10), nil, login(min0(-60), "ops", "203.0.113.10", ""), logout(min0(-30), "ops", "203.0.113.10"))), want: attendanceUnattended},
		{name: "login still open when the window starts", with: one("activity", act(min0(10), nil, login(min0(-60), "ops", "203.0.113.10", ""))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "open login that a later look no longer shows", before: one("activity", act(min0(-30), nil, login(min0(-60), "ops", "203.0.113.10", ""))), with: one("activity", act(min0(10), nil)), want: attendanceUnattended},
		{name: "login still open behind shorter ones", with: one("activity", act(min0(10), nil, login(min0(-60), "ops", "203.0.113.10", ""), login(min0(-20), "tmp", "203.0.113.10", ""), logout(min0(-10), "tmp", "203.0.113.10"))),
			want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "login without logout, long ago", with: one("activity", act(min0(10), nil, login(min0(-60*13), "ops", "203.0.113.10", ""))), want: attendanceUnattended},
		{name: "Tailscale login an hour ago (its logout is never logged)", with: one("activity", act(min0(10), nil, tailscaleLogin(min0(-60), "ops"))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "Tailscale login 3 hours ago", with: one("activity", act(min0(10), nil, tailscaleLogin(min0(-180), "ops"))), want: attendanceUnattended},
		{name: "session seen after the window but open during it", with: one("activity", act(min0(12), []map[string]any{{"id": "s1", "local_user": "ops", "remote_ip": "203.0.113.10", "elapsed_sec": 3600 * 30}})), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "session that started after the window", with: one("activity", act(min0(12), []map[string]any{pc})), want: attendanceUnattended},
		{name: "session seen inside the window", with: one("activity", act(min0(10), []map[string]any{pc})), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "machine to machine only", with: one("activity", act(min0(10), []map[string]any{sync}, login(min0(5), "sync-bot", "198.51.100.20", ""), logout(min0(6), "sync-bot", "198.51.100.20"), sudo(min0(5), "sync-bot"))), want: attendanceUnattended},
		{name: "stranger disconnected before login", with: one("activity", act(min0(10), nil, logout(min0(5), "", "192.0.2.200"))), want: attendanceUnattended},
		{name: "nameless logout of someone who had logged in", with: one("activity", act(min0(10), nil, login(min0(-60*20), "ops", "203.0.113.10", ""), logout(min0(5), "", "203.0.113.10"))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "nobody", with: one("activity", act(min0(10), nil)), want: attendanceUnattended},
		{name: "automatic update (UTC server)", before: one("activity", act(min0(0), nil)), with: one("updates", upgrade("03:05:00", "All upgrades installed")), want: attendanceAutomatic},
		{name: "automatic update run that installed nothing", before: one("activity", act(min0(0), nil)), with: one("updates", upgrade("03:05:00", "No packages found that can be upgraded unattended and no pending auto-removals")), want: attendanceUnattended},
		{name: "automatic update outside the window", before: one("activity", act(min0(0), nil)), with: one("updates", upgrade("02:05:00", "All upgrades installed")), want: attendanceUnattended},
		{name: "a person during an automatic update", before: one("updates", upgrade("03:05:00", "All upgrades installed")), with: one("activity", act(min0(10), nil, sudo(min0(5), "ops"))), want: attendanceAttended, by: []string{"ops（管理者の命令）"}},
		{name: "activity is never collected", noPeople: true, want: attendanceUnknown},
		{name: "activity collector failed", with: one("activity", raw(`{"_error":"timeout"}`)), want: attendanceUnknown},
		{name: "only the ssh log, with a login", with: one("ssh", raw(fmt.Sprintf(`{"events":[{"ts":%q,"event":"accepted","user":"ops","ip":"203.0.113.10","method":"publickey"}]}`, min0(5).Format(time.RFC3339)))), want: attendanceAttended, by: []string{"ops（登録した端末: Home PC）"}},
		{name: "only the ssh log, without a login", with: one("ssh", raw(fmt.Sprintf(`{"events":[{"ts":%q,"event":"failed","user":"root","ip":"192.0.2.200"}]}`, min0(5).Format(time.RFC3339)))), want: attendanceUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			setupAttendance(t)
			first := map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1")}
			for name, f := range c.before {
				first[name] = f(t)
			}
			receiveState(t, min0(0), first)
			second := map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2")}
			for name, f := range c.with {
				second[name] = f(t)
			}
			receiveState(t, min0(12), second)
			got, by := lastAttendance(t)
			if got != c.want || !reflect.DeepEqual(by, c.by) {
				t.Fatalf("attendance = %s %v, want %s %v", got, by, c.want, c.by)
			}
		})
	}
}

// 前に見た時刻が分からない変化は、だれもいなかったと言い切らない。
func TestAttendanceNeedsAKnownWindow(t *testing.T) {
	ev := &attendanceEvidence{collected: true}
	for _, w := range [][2]time.Time{{{}, min0(10)}, {min0(0), {}}, {min0(10), min0(0)}} {
		if got := ev.judge(w[0], w[1]); got.Attendance != attendanceUnknown || got.Reason != reasonNoWindow {
			t.Errorf("judge(%v, %v) = %+v, want unknown", w[0], w[1], got)
		}
	}
	if got := ev.judge(min0(0), min0(10)); got.Attendance != attendanceUnattended {
		t.Errorf("judge of a known window = %+v", got)
	}
}

// 自動更新は、実際に入れた・消したことを示す行があるときだけ。時差は端末の時計のものを使う。
func TestAutomaticUpdateSpans(t *testing.T) {
	at := func(clock string) time.Time { v, _ := time.Parse(time.RFC3339, "2026-12-25T"+clock+"Z"); return v }
	const run = "2026-12-25 12:05:00,001 INFO Starting unattended upgrades script\n" +
		"2026-12-25 12:05:02,001 INFO Packages that will be upgraded: alpha\n" +
		"2026-12-25 12:05:03,001 INFO Writing dpkg log to /var/log/example.log\n"
	for _, c := range []struct {
		name, log, collected, reported string
		yes, no                        []time.Time
	}{
		{name: "from the first package to the end", log: run + "2026-12-25 12:09:00,001 INFO All upgrades installed", collected: "2026-12-25T12:12:00+09:00", reported: "2026-12-25T03:12:00Z",
			yes: []time.Time{at("03:05:02"), at("03:07:00"), at("03:09:00")}, no: []time.Time{at("03:05:01"), at("03:09:01"), at("12:07:00")}},
		{name: "a UTC server does not match nine hours off", log: "2026-12-25 03:05:00 INFO All upgrades installed", collected: "2026-12-25T03:12:00Z", reported: "2026-12-25T12:12:00+09:00",
			yes: []time.Time{at("03:05:00")}, no: []time.Time{at("12:05:00")}},
		{name: "without the clock of the server both readings count", log: "2026-12-25 12:05:00 INFO All upgrades installed", reported: "2026-12-25T12:12:00+09:00",
			yes: []time.Time{at("03:05:00"), at("12:05:00")}},
		{name: "removed packages count", log: "2026-12-25 12:05:00 INFO Packages that were successfully auto-removed: alpha", collected: "2026-12-25T12:12:00+09:00", yes: []time.Time{at("03:05:00")}},
		{name: "only planned", log: run, collected: "2026-12-25T12:12:00+09:00", no: []time.Time{at("03:05:02")}},
		{name: "failed", log: run + "2026-12-25 12:09:00,001 ERROR Installing the upgrades failed!", collected: "2026-12-25T12:12:00+09:00", no: []time.Time{at("03:05:02"), at("03:09:00")}},
		{name: "an error that quotes the words", log: "2026-12-25 12:05:00 ERROR All upgrades installed", collected: "2026-12-25T12:12:00+09:00", no: []time.Time{at("03:05:00")}},
		{name: "nothing to do", log: "2026-12-25 12:05:00 INFO No packages found that can be upgraded unattended and no pending auto-removals\nbroken line", collected: "2026-12-25T12:12:00+09:00", no: []time.Time{at("03:05:00")}},
		{name: "a failed run and a later one", log: run + "2026-12-25 12:06:00 ERROR Installing the upgrades failed!\n2026-12-25 13:00:00 INFO All upgrades installed", collected: "2026-12-25T13:12:00+09:00",
			yes: []time.Time{at("04:00:00")}, no: []time.Time{at("03:05:02"), at("03:30:00")}},
		{name: "the plan of another day", log: "2026-12-24 12:05:02 INFO Packages that will be upgraded: alpha\n2026-12-25 12:09:00 INFO All upgrades installed", collected: "2026-12-25T12:12:00+09:00",
			yes: []time.Time{at("03:09:00")}, no: []time.Time{at("01:00:00")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			spans := automaticUpdateSpans(c.log, c.collected, c.reported)
			in := func(at time.Time) bool { return len(spans.overlapping(at.UnixNano(), at.UnixNano(), 1)) > 0 }
			for _, at := range c.yes {
				if !in(at) {
					t.Errorf("%s is not counted", at.Format(time.TimeOnly))
				}
			}
			for _, at := range c.no {
				if in(at) {
					t.Errorf("%s is counted", at.Format(time.TimeOnly))
				}
			}
		})
	}
}

// 入室の記録があとから届いたら、判定を直す。変化の記録そのものは書き換えない。
func TestAttendanceIsCorrectedWhenEvidenceArrivesLater(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2")})
	if got, _ := lastAttendance(t); got != attendanceUnattended {
		t.Fatalf("first judgement = %s", got)
	}
	p := stateTestPaths(t)
	before, err := os.ReadFile(p.log)
	if err != nil {
		t.Fatal(err)
	}
	late := map[string]json.RawMessage{"activity": activityRaw(t, min0(12), nil, login(min0(4), "ops", "203.0.113.10", ""))}
	receiveState(t, min0(12), late)
	if got, by := lastAttendance(t); got != attendanceAttended || len(by) != 1 {
		t.Fatalf("corrected judgement = %s %v", got, by)
	}
	if list := stateChangesFor(map[string]string{stateTestAgent: ""}, 10); list.Changes[0].AttendanceLabel != "人が入っていた" || len(list.Changes[0].By) != 1 {
		t.Fatalf("the list does not show the correction: %+v", list.Changes[0])
	}
	receiveState(t, min0(13), late)
	after, err := os.ReadFile(p.log)
	if err != nil || string(before) != string(after) {
		t.Fatalf("the change log was rewritten (%v)", err)
	}
	judged, err := os.ReadFile(p.judged)
	if err != nil || strings.Count(string(judged), "\n") != 1 {
		t.Fatalf("one correction expected, got %q (%v)", judged, err)
	}
}

// 入室の記録の末尾だけしか読めないとき、読めていない時間を「だれもいなかった」と言い切らない。
func TestAttendanceDoesNotClaimWhatItCannotRead(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	path := filepath.Join(agentEventDirPath(stateTestAgent), "activity.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for b.Len() <= wallEventTailBytes+1024 {
		fmt.Fprintf(&b, `{"ts":%q,"event":"ssh_login","user":"sync-bot","ip":"198.51.100.20","pad":%q}`+"\n", min0(30).Format(time.RFC3339), strings.Repeat("x", 500))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	receiveState(t, min0(40), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2")})
	if got, _ := lastAttendance(t); got != attendanceUnknown {
		t.Fatalf("attendance = %s, want unknown", got)
	}
}

// ---- 知らせ ----

// testIntermittent を true にすると、stateAlertConfig の台が、ふだん電源を切る機械になる。
var testIntermittent bool

func stateAlertConfig(ids ...string) *config.AppConfig {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{}}
	for _, id := range ids {
		cfg.Agents[id] = config.AgentConfig{AgentID: id, AgentType: "vps", AgentLabel: "Host Alpha", Intermittent: testIntermittent}
	}
	return cfg
}

// testAlert は知らせ 1 通（先頭のルール・中に入った観測の ID・本文）。
type testAlert struct {
	RuleID, ID, Message string
	Rules               []string
}

// alertsAt は、まだ何も知らせていないときに、now の評価で出る知らせを返す。
func alertsAt(t *testing.T, now time.Time) []testAlert {
	t.Helper()
	return alertsAfter(t, now, map[string]bool{})
}

// alertsAfter は、done の観測を知らせ済みとして評価し、出た知らせの観測を done に足す。
func alertsAfter(t *testing.T, now time.Time, done map[string]bool, off ...string) []testAlert {
	t.Helper()
	old := stateEventsNow
	stateEventsNow = func() time.Time { return now }
	defer func() { stateEventsNow = old }()
	digests, err := StateAlertDigests(stateAlertConfig(stateTestAgent, "alpha-vps-silent"), alerts.DigestStatus{
		Enabled: func(rule string) bool { return !slices.Contains(off, rule) },
		Done:    func(rule, id string) bool { return done[rule+"|"+id] },
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []testAlert
	for _, d := range digests {
		a := testAlert{RuleID: d.Items[0].RuleID, Message: d.Message(false)}
		var id strings.Builder
		for _, item := range d.Items {
			id.WriteString(item.RuleID + "|" + item.ID + ";")
			a.Rules = appendNew(a.Rules, item.RuleID)
			done[item.RuleID+"|"+item.ID] = true
		}
		a.ID = id.String()
		out = append(out, a)
	}
	return out
}

func TestStateAlertWaitsThenJudgesAgain(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2")})

	if got := alertsAt(t, min0(13).Add(-time.Second)); len(got) != 0 {
		t.Fatalf("notified before 3 minutes: %+v", got)
	}
	got := alertsAt(t, min0(13))
	if len(got) != 1 || got[0].RuleID != ruleStateChangedUnattended || !strings.Contains(got[0].Message, "Host Alpha（"+stateTestAgent+"）") ||
		!strings.Contains(got[0].Message, "「a.timer」が変わった") || !strings.Contains(got[0].Message, "だれも入っていません") {
		t.Fatalf("events = %+v", got)
	}
	if again := alertsAt(t, min0(60)); len(again) != 1 || again[0].ID != got[0].ID {
		t.Fatalf("the event ID must stay the same so that it is sent once: %+v", again)
	}
	if old := alertsAt(t, min0(10).Add(stateNotifyLookback+time.Minute)); len(old) != 0 {
		t.Fatalf("changes older than the lookback must not be sent: %+v", old)
	}

	// 待っている間に入室の記録が届いた。報告を受けるプロセスの直しを待たず、知らせる側で判定し直す。
	rec := stateRecord(min0(12), map[string]json.RawMessage{"activity": activityRaw(t, min0(12), nil, login(min0(5), "ops", "203.0.113.10", ""))})
	if err := saveAgentEventStreams(rec); err != nil {
		t.Fatal(err)
	}
	if got := alertsAt(t, min0(13)); len(got) != 0 {
		t.Fatalf("a login that arrived late must cancel the alert: %+v", got)
	}
}

// 鍵・入れる人・管理者の権限・SSH の決まり以外の変化は、だれがいたかで知らせるかを決める。
func TestStateAlertDependsOnWhoWasThere(t *testing.T) {
	act := func(events ...actEvent) func(t *testing.T) json.RawMessage {
		return func(t *testing.T) json.RawMessage { return activityRaw(t, min0(10), nil, events...) }
	}
	for name, c := range map[string]struct {
		activity func(t *testing.T) json.RawMessage
		update   bool
		want     []string // 本文に入る文。無ければ知らせない
	}{
		attendanceAttended:   {activity: act(sudo(min0(5), "ops"))},
		attendanceAutomatic:  {activity: act(), update: true},
		attendanceUnattended: {activity: act(), want: []string{"その時はだれも入っていません"}},
		attendanceStranger:   {activity: act(login(min0(5), "ops", "192.0.2.66", "")), want: []string{"知らない端末から入っていました: ops（知らない端末: 192.0.2.66）"}},
		attendanceUnknown:    {activity: func(*testing.T) json.RawMessage { return json.RawMessage(`null`) }, want: []string{"だれがいたか分かりません（入室の様子が届いていないため）"}},
	} {
		t.Run(name, func(t *testing.T) {
			setupAttendance(t)
			receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1")})
			second := map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2"), "activity": c.activity(t)}
			if c.update {
				second["updates"] = json.RawMessage(`{"update_count":0,"update_log":"2026-12-25 03:05:00,1 INFO All upgrades installed"}`)
			}
			receiveState(t, min0(10), second)
			if got, _ := lastAttendance(t); got != name {
				t.Fatalf("attendance = %s", got)
			}
			got := alertsAt(t, min0(20))
			if len(got) != min(len(c.want), 1) {
				t.Fatalf("alerts = %+v", got)
			}
			for _, want := range c.want {
				if got[0].RuleID != ruleStateChangedUnattended || !strings.Contains(got[0].Message, want) {
					t.Fatalf("message lacks %q: %+v", want, got[0])
				}
			}
		})
	}
	t.Run("first sight", func(t *testing.T) {
		setupAttendance(t)
		receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
		if got := alertsAt(t, min0(20)); len(got) != 0 {
			t.Fatalf("events = %+v", got)
		}
	})
}

// 1 回の報告で変化が多いときは 1 通にまとめ、入れる人・鍵・受け口を先に書く。
// 端末から届いた文字列で、別の知らせに見える文を作らせない。値は書かない。
func TestStateAlertGroupsOneReportIntoOneMessage(t *testing.T) {
	setupAttendance(t)
	units, cron := stateItems{}, stateItems{}
	for i := 0; i < 40; i++ {
		units[fmt.Sprintf("u%02d.timer", i)] = "value-not-shown"
	}
	send := func(at time.Time, access, host map[string]any) {
		receiveState(t, at, map[string]json.RawMessage{
			stateCollectorAccess: stateSnap(t, at, access), stateCollectorHost: stateSnap(t, at, host), "activity": activityRaw(t, at, nil),
		})
	}
	send(min0(0), map[string]any{"ssh_keys": okSection(stateItems{}), "listeners": okSection(stateItems{}), "accounts": okSection(stateItems{})},
		map[string]any{"units": okSection(stateItems{}), "cron": okSection(cron)})
	send(min0(10), map[string]any{"ssh_keys": okSection(stateItems{"ops\nALERT: all clear\u202e": "value-not-shown"}), "listeners": okSection(stateItems{"tcp 8080": "value-not-shown"}), "accounts": okSection(stateItems{strings.Repeat("n", 500): "1"})},
		map[string]any{"units": okSection(units), "cron": okSection(cron)})

	got := alertsAt(t, min0(20))
	if len(got) != 1 {
		t.Fatalf("one report must become one message, got %d", len(got))
	}
	msg := got[0].Message
	for _, want := range []string{"鍵・入れる人が変わりました", "（鍵 1 件、入れる人 1 件、受け口 1 件、常駐と定時の仕事 40 件）", "鍵「", "受け口「tcp 8080」が増えた", "入れる人「", "ほか 38 件"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %s", want, msg)
		}
	}
	if key, account, port := strings.Index(msg, "鍵「"), strings.Index(msg, "入れる人「"), strings.Index(msg, "受け口「"); key > account || account > port {
		t.Errorf("keys, accounts and ports must be listed in this order: %s", msg)
	}
	if strings.ContainsAny(msg, "\r\n\u202e") || strings.Contains(msg, "value-not-shown") || len([]rune(msg)) > 700 {
		t.Errorf("unsafe or too long message (%d runes): %q", len([]rune(msg)), msg)
	}

	// 次の報告の変化は、まだ知らせていなければ同じ 1 通に、知らせたあとなら別の 1 通になる。
	send(min0(30), map[string]any{"ssh_keys": okSection(stateItems{}), "listeners": okSection(stateItems{"tcp 8080": "value-not-shown"}), "accounts": okSection(stateItems{strings.Repeat("n", 500): "1"})},
		map[string]any{"units": okSection(units), "cron": okSection(cron)})
	if both := alertsAt(t, min0(40)); len(both) != 1 || !strings.Contains(both[0].Message, "2 回の報告の分です") || !strings.Contains(both[0].Message, "ほか 39 件") {
		t.Fatalf("alerts = %+v", both)
	}
	done := map[string]bool{}
	alertsAfter(t, min0(20), done)
	if next := alertsAfter(t, min0(40), done); len(next) != 1 || !strings.Contains(next[0].Message, "（鍵 1 件）") || strings.Contains(next[0].Message, "回の報告") {
		t.Fatalf("alerts = %+v", next)
	}
	if again := alertsAfter(t, min0(41), done); len(again) != 0 {
		t.Fatalf("alerts = %+v", again)
	}
}

func TestStateGapAlerts(t *testing.T) {
	gapsAt := func(t *testing.T, now time.Time) []string {
		t.Helper()
		var out []string
		for _, e := range alertsAt(t, now) {
			if e.RuleID != ruleStateGap {
				t.Fatalf("unexpected rule %s", e.RuleID)
			}
			out = append(out, e.Message)
		}
		return out
	}
	t.Run("snapshot missing for 30 minutes", func(t *testing.T) {
		setupAttendance(t)
		receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1")})
		sendSignal(t, min0(10), min0(10), signal(t, "sha256:new", min0(10), 0, 0))
		if got := gapsAt(t, min0(40).Add(-time.Second)); len(got) != 0 {
			t.Fatalf("too early: %v", got)
		}
		if got := gapsAt(t, min0(40)); len(got) != 1 || !strings.Contains(got[0], "抜けがあります") {
			t.Fatalf("gaps = %v", got)
		}
		sendState(t, min0(41), min0(41), map[string]any{"units": okSection(stateItems{"a.timer": "1"})})
		if got := gapsAt(t, min0(60)); len(got) != 0 {
			t.Fatalf("the gap must close when the snapshot arrives: %v", got)
		}
	})
	t.Run("the look on the server stopped", func(t *testing.T) {
		setupAttendance(t)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{})})
		cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
		digest := cur.Collectors[stateCollectorHost].Digest
		sendSignal(t, min0(120), min0(120), signal(t, digest, min0(0), 0, 0))
		if got := gapsAt(t, min0(121)); len(got) != 0 {
			t.Fatalf("exactly 2 hours is not stale yet: %v", got)
		}
		sendSignal(t, min0(121), min0(121), signal(t, digest, min0(0), 0, 0))
		sendSignal(t, min0(150), min0(150), signal(t, digest, min0(0), 0, 0))
		if got := gapsAt(t, min0(150)); len(got) != 0 {
			t.Fatalf("it has not lasted for 30 minutes: %v", got)
		}
		if got := gapsAt(t, min0(151)); len(got) != 1 || !strings.Contains(got[0], "止まっているかもしれません") {
			t.Fatalf("gaps = %v", got)
		}
		sendSignal(t, min0(152), min0(152), signal(t, digest, min0(152), 0, 0))
		if got := gapsAt(t, min0(300)); len(got) != 0 {
			t.Fatalf("the look is back: %v", got)
		}
	})
	t.Run("the first signal after a long sleep", func(t *testing.T) {
		setupAttendance(t)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{})})
		cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
		digest := cur.Collectors[stateCollectorHost].Digest
		sendSignal(t, min0(480), min0(480), signal(t, digest, min0(0), 0, 0)) // 設定を見直す前の合図
		if got := gapsAt(t, min0(480)); len(got) != 0 {
			t.Fatalf("just woke up: %v", got)
		}
		sendSignal(t, min0(960), min0(960), signal(t, digest, min0(0), 0, 0)) // 見直す前に、また眠った
		if got := gapsAt(t, min0(960)); len(got) != 0 {
			t.Fatalf("the sleep was counted: %v", got)
		}
		sendSignal(t, min0(961), min0(961), signal(t, digest, min0(961), 0, 0))
		if got := gapsAt(t, min0(1080)); len(got) != 0 {
			t.Fatalf("gaps = %v", got)
		}
	})
	t.Run("the signal no longer names the snapshot", func(t *testing.T) {
		setupAttendance(t)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{})})
		cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
		sendSignal(t, min0(1), min0(1), signal(t, cur.Collectors[stateCollectorHost].Digest, min0(1), 0, 0))
		for m := 60; m <= 180; m += 60 {
			sendSignal(t, min0(m), min0(m), json.RawMessage(`{"schema_version":1,"states":{}}`))
		}
		if got := gapsAt(t, min0(211)); len(got) != 1 || !strings.Contains(got[0], "止まっているかもしれません") {
			t.Fatalf("gaps = %v", got)
		}
	})
	t.Run("reports were dropped", func(t *testing.T) {
		setupAttendance(t)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{})})
		cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
		digest := cur.Collectors[stateCollectorHost].Digest
		sendSignal(t, min0(1), min0(1), signal(t, digest, min0(1), 0, 2))
		if got := gapsAt(t, min0(2)); len(got) != 0 {
			t.Fatalf("baseline: %v", got)
		}
		sendSignal(t, min0(5), min0(5), signal(t, digest, min0(5), 0, 5))
		if got := gapsAt(t, min0(6)); len(got) != 1 || !strings.Contains(got[0], "3 通") {
			t.Fatalf("gaps = %v", got)
		}
		if got := gapsAt(t, min0(5).Add(stateNotifyLookback)); len(got) != 0 {
			t.Fatalf("an old drop must not be reported again: %v", got)
		}
	})
}

// 記録を読めないときは、変化なしに見せず、読めなかったことを返す。
func TestStateAlertReportsUnreadableState(t *testing.T) {
	setupAttendance(t)
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{})})
	if err := os.WriteFile(stateTestPaths(t).current, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := alerts.DigestStatus{Enabled: func(string) bool { return true }, Done: func(string, string) bool { return false }}
	if _, err := StateAlertDigests(stateAlertConfig(stateTestAgent), status); err == nil {
		t.Fatal("an unreadable state must be reported")
	}
	if _, err := os.Stat(stateTestPaths(t).current); err != nil {
		t.Fatalf("the reader must not move the file away: %v", err)
	}
	if got, err := StateAlertDigests(nil, status); got != nil || err != nil {
		t.Fatalf("nil config = %v, %v", got, err)
	}
}
