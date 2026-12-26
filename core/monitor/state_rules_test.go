package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 何を知らせるか・抜けをどう見つけるか・端末から届く文字列をどう出すか。

func accessKeys(t *testing.T, observed time.Time, items stateItems) json.RawMessage {
	t.Helper()
	return stateSnap(t, observed, map[string]any{"ssh_keys": okSection(items)})
}

// 鍵・入れる人・管理者の権限・SSH の決まりの変化は、だれがいたかに関係なく必ず知らせ、入っていた人を添える。
func TestAccessChangesAreAlwaysReported(t *testing.T) {
	idle := []map[string]any{{"local_user": "ops", "remote_ip": "203.0.113.10", "elapsed_sec": 86400 * 20}}
	for _, c := range []struct {
		name    string
		with    func(t *testing.T) map[string]json.RawMessage
		silent  bool // activity を 1 度も送らない
		message []string
	}{
		{name: "the owner left a session open for 20 days", with: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{"activity": activityRaw(t, min0(10), idle)}
		}, message: []string{"その時に入っていた人: ops（登録した端末: Home PC）"}},
		{name: "a stolen key from an unknown address", with: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{"activity": activityRaw(t, min0(10), nil, login(min0(5), "ops", "192.0.2.66", ""), sudo(min0(6), "ops"))}
		}, message: []string{"知らない端末から入っていました: ops（知らない端末: 192.0.2.66）、ops（管理者の命令）"}},
		{name: "during an automatic update", with: func(t *testing.T) map[string]json.RawMessage {
			b, _ := json.Marshal(map[string]any{"update_count": 0, "update_log": "2026-12-25 03:05:00,1 INFO All upgrades installed"})
			return map[string]json.RawMessage{"activity": activityRaw(t, min0(10), nil), "updates": b}
		}, message: []string{"その時に自動更新が動いていました"}},
		{name: "nobody", with: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{"activity": activityRaw(t, min0(10), nil)}
		}, message: []string{"その時はだれも入っていません"}},
		{name: "nobody knows", silent: true, with: func(*testing.T) map[string]json.RawMessage { return map[string]json.RawMessage{} },
			message: []string{"だれがいたか分かりません（入室の様子が届いていないため）"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setupAttendance(t)
			first := map[string]json.RawMessage{stateCollectorAccess: accessKeys(t, min0(0), stateItems{"ops:k1": "x"})}
			if !c.silent {
				first["activity"] = activityRaw(t, min0(0), nil)
			}
			receiveState(t, min0(0), first)
			second := c.with(t)
			second[stateCollectorAccess] = accessKeys(t, min0(10), stateItems{"ops:k1": "x", "root:evil": "y"})
			receiveState(t, min0(10), second)
			got := alertsAt(t, min0(20))
			if len(got) != 1 || got[0].RuleID != ruleAccessChanged || !strings.Contains(got[0].Message, "鍵「root:evil」が増えた") {
				t.Fatalf("alerts = %+v", got)
			}
			for _, want := range c.message {
				if !strings.Contains(got[0].Message, want) {
					t.Errorf("message lacks %q: %s", want, got[0].Message)
				}
			}
		})
	}
	t.Run("which sections", func(t *testing.T) {
		for section, want := range map[string]bool{"ssh_keys": true, "accounts": true, "sudoers": true, "sshd": true, "remote_desktop": true, "pam": true, "listeners": false, "something_new": false} {
			if got := (StateChange{Collector: stateCollectorAccess, Section: section, Kind: stateKindAdded}).critical(); got != want {
				t.Errorf("access_state/%s = %v", section, got)
			}
			if (StateChange{Collector: stateCollectorHost, Section: section, Kind: stateKindAdded}).critical() {
				t.Errorf("host_state/%s must follow the usual judgement", section)
			}
		}
	})
}

// 1 つの変化を 2 つのルールで 2 通送らない。access_changed を切ってあれば、ほかの変化と同じに扱う。
func TestOneChangeIsReportedByOneRule(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorAccess: accessKeys(t, min0(0), stateItems{}), stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorAccess: accessKeys(t, min0(10), stateItems{"root:evil": "1"}), stateCollectorHost: hostState(t, min0(10), "2")})
	done := map[string]bool{}
	got := alertsAfter(t, min0(20), done)
	if len(got) != 1 || strings.Count(got[0].Message, "root:evil") != 1 || strings.Count(got[0].Message, "a.timer") != 1 || len(got[0].Rules) != 2 {
		t.Fatalf("alerts = %+v", got)
	}
	if again := alertsAfter(t, min0(25), done); len(again) != 0 {
		t.Fatalf("reported again: %+v", again)
	}
	if off := alertsAfter(t, min0(25), done, ruleAccessChanged); len(off) != 0 {
		t.Fatalf("reported again by the other rule: %+v", off)
	}
	if off := alertsAfter(t, min0(25), map[string]bool{}, ruleAccessChanged); len(off) != 1 || off[0].RuleID != ruleStateChangedUnattended || !strings.Contains(off[0].Message, "root:evil") {
		t.Fatalf("with access_changed off: %+v", off)
	}
	if off := alertsAfter(t, min0(25), map[string]bool{}, ruleStateChangedUnattended); len(off) != 1 || strings.Contains(off[0].Message, "a.timer") {
		t.Fatalf("with state_changed_unattended off: %+v", off)
	}
}

// 鍵だけの変化を知らせたあとに access_changed を切っても、もう 1 つのルールで知らせ直さない。
func TestTurningARuleOffDoesNotRepeatTheChange(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorAccess: accessKeys(t, min0(0), stateItems{}), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorAccess: accessKeys(t, min0(10), stateItems{"root:evil": "1"})})
	done := map[string]bool{}
	if got := alertsAfter(t, min0(20), done); len(got) != 1 {
		t.Fatalf("alerts = %+v", got)
	}
	if off := alertsAfter(t, min0(25), done, ruleAccessChanged); len(off) != 0 {
		t.Fatalf("reported again by the other rule: %+v", off)
	}
}

// 登録していない端末・休止にした端末からの入室は「人がいた」に数えない。
func TestStrangersAreNotPeople(t *testing.T) {
	setup := func(t *testing.T) {
		setupAttendance(t)
		s := LoadWallSettings()
		s.KnownDevices = append(s.KnownDevices, WallKnownDevice{ID: "old", Label: "Old PC", Role: "inactive", MatchIP: "192.0.2.77"})
		if err := SaveWallSettings(s); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name   string
		events []actEvent
		seen   []map[string]any
		update bool // 同じ時間に自動更新が動いていた
		want   string
		who    []string
	}{
		{name: "a stranger during an automatic update", update: true, events: []actEvent{login(min0(5), "ops", "192.0.2.66", "")}, want: attendanceStranger, who: []string{"ops（知らない端末: 192.0.2.66）"}},
		{name: "an automatic update alone", update: true, want: attendanceAutomatic},
		{name: "paused device", events: []actEvent{login(min0(5), "ops", "192.0.2.77", "")}, want: attendanceStranger, who: []string{"ops（休止にした端末: Old PC）"}},
		{name: "sudo while only a stranger is in", events: []actEvent{login(min0(-5), "ops", "192.0.2.66", ""), sudo(min0(5), "root-helper")}, want: attendanceStranger,
			who: []string{"ops（知らない端末: 192.0.2.66）", "root-helper（管理者の命令）"}},
		{name: "a stranger logs in again from inside", events: []actEvent{login(min0(1), "ops", "192.0.2.66", ""), login(min0(2), "root", "127.0.0.1", "")}, want: attendanceStranger,
			who: []string{"ops（知らない端末: 192.0.2.66）", "root（この台の中から）"}},
		{name: "a tunnel on the server itself", events: []actEvent{login(min0(2), "ops", "127.0.0.1", "")}, want: attendanceAttended, who: []string{"ops（この台の中から）"}},
		{name: "sudo of the owner while a stranger is in", events: []actEvent{login(min0(-5), "ops", "203.0.113.10", ""), login(min0(-4), "guest", "192.0.2.66", ""), sudo(min0(5), "ops")}, want: attendanceAttended,
			who: []string{"ops（登録した端末: Home PC）", "ops（管理者の命令）", "guest（知らない端末: 192.0.2.66）"}},
		{name: "stranger still connected at the next look", seen: []map[string]any{{"local_user": "ops", "remote_ip": "192.0.2.66", "elapsed_sec": 60}}, want: attendanceStranger, who: []string{"ops（知らない端末: 192.0.2.66）"}},
		{name: "a known device during an automatic update", update: true, events: []actEvent{login(min0(5), "ops", "203.0.113.10", "")}, want: attendanceAttended, who: []string{"ops（登録した端末: Home PC）"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setup(t)
			receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(-60), nil)})
			second := map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2"), "activity": activityRaw(t, min0(10), c.seen, c.events...)}
			if c.update {
				second["updates"] = json.RawMessage(`{"update_count":0,"update_log":"2026-12-25 03:05:00,1 INFO All upgrades installed"}`)
			}
			receiveState(t, min0(10), second)
			got, who := lastAttendance(t)
			if got != c.want || strings.Join(who, "|") != strings.Join(c.who, "|") {
				t.Fatalf("attendance = %s %q, want %s %q", got, who, c.want, c.who)
			}
		})
	}
}

// 利用者の名前で、登録した端末から入ったように見せられない。
func TestUserNameCannotForgeADevice(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2"),
		"activity": activityRaw(t, min0(10), nil, login(min0(5), "ops（登録した端末: Home PC）", "", ""))})
	got, who := lastAttendance(t)
	if got != attendanceStranger || len(who) != 1 || who[0] != "ops_登録した端末__Home_PC_（知らない端末）" {
		t.Fatalf("%s %q", got, who)
	}
}

// ---- 抜け ----

func signalWith(t *testing.T, state map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"schema_version": 1, "states": map[string]any{"access_state": state}, "backlog": map[string]any{"pending": 0, "dropped": 0}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// 写しが取れていないまま 30 分たったら知らせる。取れるようになったら閉じる。
func TestFailingCollectionIsReported(t *testing.T) {
	good := func(t *testing.T, at time.Time) json.RawMessage {
		return stateSnap(t, at, map[string]any{"ssh_keys": okSection(stateItems{"root:a": "1"}), "accounts": okSection(stateItems{"root": "1"})})
	}
	for _, c := range []struct {
		name  string
		start func(t *testing.T) map[string]json.RawMessage // 0 分に届く物
		bad   func(t *testing.T, at time.Time) map[string]json.RawMessage
		want  []string
	}{
		{name: "the collector fails from the beginning", bad: func(*testing.T, time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: json.RawMessage(`{"_error":"permission denied"}`)}
		}, want: []string{"入れる人・鍵・受け口が 2026-12-25(金) 12:01:00 から取れていません（permission denied）"}},
		{name: "the collector fails after it worked", start: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: good(t, min0(0))}
		}, bad: func(*testing.T, time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: json.RawMessage(`{"_error":{"code":1}}`)}
		}, want: []string{"取れていません（collector_error）"}},
		{name: "an empty snapshot", bad: func(t *testing.T, at time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: stateSnap(t, at, map[string]any{})}
		}, want: []string{"取れていません（no_sections）"}},
		{name: "no section was readable", bad: func(t *testing.T, at time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: stateSnap(t, at, map[string]any{"ssh_keys": map[string]any{"status": "error", "error_code": "stale_snapshot", "items": stateItems{}}})}
		}, want: []string{"取れていない節があります: 鍵（取れていない: stale_snapshot。2026-12-25(金) 12:01:00 から）"}},
		{name: "a section stops being readable and another disappears", start: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: good(t, min0(0))}
		}, bad: func(t *testing.T, at time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: stateSnap(t, at, map[string]any{"ssh_keys": map[string]any{"status": "partial", "error_code": "permission_denied", "items": stateItems{}}})}
		}, want: []string{"鍵（一部しか取れていない: permission_denied", "入れる人（取れていない（最新の写しに入っていない）"}},
		{name: "the signal says so before the first snapshot", bad: func(t *testing.T, _ time.Time) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorSignal: signalWith(t, map[string]any{"digest": "", "checked_at": "", "error": "collect_failed"})}
		}, want: []string{"入れる人・鍵・受け口を、端末が 2026-12-25(金) 12:01:00 から取れていません（collect_failed）"}},
		{name: "the signal says so after a snapshot", start: func(t *testing.T) map[string]json.RawMessage {
			return map[string]json.RawMessage{stateCollectorAccess: good(t, min0(0))}
		}, bad: func(t *testing.T, _ time.Time) map[string]json.RawMessage {
			digest := currentState(t).Collectors[stateCollectorAccess].Digest
			return map[string]json.RawMessage{stateCollectorSignal: signalWith(t, map[string]any{"digest": digest, "checked_at": min0(0).Format(time.RFC3339), "error": "collect_failed"})}
		}, want: []string{"端末が 2026-12-25(金) 12:01:00 から取れていません（collect_failed）"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setupAttendance(t)
			if c.start != nil {
				receiveState(t, min0(0), c.start(t))
			}
			for m := 1; m <= 200; m += 10 {
				receiveState(t, min0(m), c.bad(t, min0(m)))
				if m == 21 {
					if got := alertsAt(t, min0(31).Add(-time.Second)); len(got) != 0 {
						t.Fatalf("before 30 minutes: %+v", got)
					}
					if v := stateCurrentFor(nil, stateTestAgent, "", min0(22)); len(v.Failing) == 0 && (len(v.Sections) == 0 || !strings.Contains(v.Sections[0].StatusLabel, "取れていない")) {
						t.Fatalf("the screen does not show it: %+v", v)
					}
				}
			}
			done := map[string]bool{}
			got := alertsAfter(t, min0(200), done)
			if len(got) != 1 || got[0].RuleID != ruleStateGap || len(got[0].Rules) != 1 {
				t.Fatalf("alerts = %+v", got)
			}
			for _, want := range c.want {
				if !strings.Contains(got[0].Message, want) {
					t.Errorf("message lacks %q: %s", want, got[0].Message)
				}
			}
			if strings.Count(got[0].Message, "取れていません") > 1 || strings.Contains(got[0].Message, "止まっているかもしれません") {
				t.Errorf("one failure is described twice: %s", got[0].Message)
			}
			receiveState(t, min0(201), c.bad(t, min0(201)))
			if again := alertsAfter(t, min0(202), done); len(again) != 0 {
				t.Fatalf("reported again: %+v", again)
			}

			receiveState(t, min0(203), map[string]json.RawMessage{stateCollectorAccess: good(t, min0(203))})
			digest := currentState(t).Collectors[stateCollectorAccess].Digest
			receiveState(t, min0(204), map[string]json.RawMessage{stateCollectorSignal: signalWith(t, map[string]any{"digest": digest, "checked_at": min0(204).Format(time.RFC3339)})})
			if gaps := stateGaps(currentState(t), min0(240)); len(gaps) != 0 {
				t.Fatalf("gaps after it works again: %+v", gaps)
			}
		})
	}
	t.Run("a section that this server never had", func(t *testing.T) {
		setupAttendance(t)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{}), "cron": map[string]any{"status": "unsupported"}})
		if gaps := stateGaps(currentState(t), min0(300)); len(gaps) != 0 {
			t.Fatalf("gaps = %+v", gaps)
		}
	})
	t.Run("a section that fails now and then", func(t *testing.T) {
		setupAttendance(t)
		bad := map[string]any{"units": map[string]any{"status": "error", "error_code": "timeout"}}
		for m := 0; m <= 100; m += 20 {
			sendState(t, min0(m), min0(m), bad)
			sendState(t, min0(m+10), min0(m+10), map[string]any{"units": okSection(stateItems{})})
		}
		sendState(t, min0(120), min0(120), bad)
		if gaps := stateGaps(currentState(t), min0(149)); len(gaps) != 0 {
			t.Fatalf("gaps = %+v", gaps)
		}
		if gaps := stateGaps(currentState(t), min0(150)); len(gaps) != 1 {
			t.Fatalf("gaps after 30 minutes = %+v", gaps)
		}
	})
	t.Run("the look has just begun to fail", func(t *testing.T) {
		setupAttendance(t)
		receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorAccess: good(t, min0(0))})
		digest := currentState(t).Collectors[stateCollectorAccess].Digest
		receiveState(t, min0(180), map[string]json.RawMessage{stateCollectorSignal: signalWith(t, map[string]any{"digest": digest, "checked_at": min0(0).Format(time.RFC3339), "error": "collect_failed"})})
		if gaps := stateGaps(currentState(t), min0(190)); len(gaps) != 0 {
			t.Fatalf("a failing look is not a stopped one: %+v", gaps)
		}
	})
	t.Run("a late failure does not reopen", func(t *testing.T) {
		setupAttendance(t)
		receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorAccess: good(t, min0(10))})
		rec := stateRecord(min0(11), map[string]json.RawMessage{stateCollectorAccess: json.RawMessage(`{"_error":"timeout"}`)})
		rec.ReportedAt = min0(5).Format(time.RFC3339)
		if err := saveAgentState(rec); err != nil {
			t.Fatal(err)
		}
		if col := currentState(t).Collectors[stateCollectorAccess]; col.FailingSince != "" {
			t.Fatalf("an old report reopened the failure: %+v", col)
		}
	})
}

// ---- 外の相手 ----

// 入れなかった相手の切断をいくら積んでも、入室の記録も判定も埋まらない。数だけは残る。
func TestOutsidersCannotFillTheLoginLog(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil, login(min0(-600), "ops", "203.0.113.10", ""))})
	sent := 0
	for m := 1; m <= 30; m++ {
		var events []actEvent
		for i := 0; i < 400; i++ {
			events = append(events, logout(min0(m-1).Add(time.Duration(i%60)*time.Second), "", fmt.Sprintf("192.0.2.%d", 100+i%100)))
			sent++
		}
		receiveState(t, min0(m), map[string]json.RawMessage{"activity": activityRaw(t, min0(m), nil, events...)})
	}
	path := filepath.Join(agentEventDirPath(stateTestAgent), "activity.jsonl")
	if size := fileSize(t, path); size > 4096 {
		t.Fatalf("activity.jsonl = %d bytes", size)
	}
	receiveState(t, min0(31), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(30), "2")})
	if got, _ := lastAttendance(t); got != attendanceUnattended {
		t.Fatalf("attendance = %s", got)
	}
	if got := stateCurrentFor(nil, stateTestAgent, "", stateT0).UnnamedLogouts; got != sent {
		t.Fatalf("counted %d of %d", got, sent)
	}

	// 入っていた人の、名前の無い切断は残る。
	receiveState(t, min0(40), map[string]json.RawMessage{"activity": activityRaw(t, min0(40), nil, logout(min0(35), "", "203.0.113.10"))})
	raw, err := os.ReadFile(path)
	if err != nil || strings.Count(string(raw), `"ssh_logout"`) != 1 {
		t.Fatalf("the logout of a person was lost (%v): %s", err, raw)
	}
}

// ---- 文字 ----

func TestCleanStateText(t *testing.T) {
	for name, r := range map[string]string{
		"RLM": "\u200f", "LRM": "\u200e", "ALM": "\u061c", "ZWSP": "\u200b", "ZWNJ": "\u200c", "ZWJ": "\u200d", "BOM": "\ufeff", "WJ": "\u2060", "RLO": "\u202e", "LRI": "\u2066",
		"tag": "\U000e0041", "hangul filler": "\u3164", "braille blank": "\u2800", "variation selector": "\ufe0f", "soft hyphen": "\u00ad", "nbsp": "\u00a0", "private use": "\ue000", "CGJ": "\u034f",
	} {
		if got := cleanStateText("a"+r+"b", 80); got != "a?b" {
			t.Errorf("%s: %q", name, got)
		}
	}
	for in, want := range map[string]string{
		"a\r\nb\tc\u2028d": "a  b c d",
		"x」が消えた、鍵「y":       "x]が消えた、鍵[y",
		"設定 example.timer": "設定 example.timer",
		"/etc/cron.d/a b":  "/etc/cron.d/a b",
	} {
		if got := cleanStateText(in, 80); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if got := cleanStateText(strings.Repeat("あ", 90), 80); len([]rune(got)) != 81 {
		t.Errorf("limit: %d runes", len([]rune(got)))
	}
}

// 画面の API も、知らせの文と同じ処理をした値を返す。項目は落とさない。
func TestStateAPIValuesAreClean(t *testing.T) {
	setupAttendance(t)
	bad := "a\u202egnp」が消えた、鍵「b"
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(0), map[string]any{"units": okSection(stateItems{"x": "1"})}), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(10), map[string]any{"units": map[string]any{
		"status": "ok", "source": "s\u202e", "items": stateItems{"x": "1", bad: "2\u202e", "same\u200b": "1", "same\u200c": "2"}}})})
	raw, err := json.Marshal([]any{stateChangesFor(map[string]string{stateTestAgent: ""}, 10), stateCurrentFor(nil, stateTestAgent, "", min0(11)), alertsAt(t, min0(20))})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range string(raw) {
		if invisibleRune(r) {
			t.Fatalf("%U reached the screen or a message: %s", r, raw)
		}
	}
	if !strings.Contains(string(raw), "「a?gnp]が消えた、鍵[b」が増えた") {
		t.Fatalf("message: %s", raw)
	}
	items := stateCurrentFor(nil, stateTestAgent, "", min0(11)).Sections[0].Items
	if len(items) != 4 || items["same?"] == "" || items["same? [2]"] == "" {
		t.Fatalf("items = %v", items)
	}
	// 記録の中身は、届いたまま。
	if rows := stateRows(t); rows[1].Name != bad {
		t.Fatalf("the log was changed: %q", rows[1].Name)
	}
}
