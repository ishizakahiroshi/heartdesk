package attention

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReportVerdicts(t *testing.T) {
	const silent = 3 * time.Hour
	rental := func(m *Machine) { m.Kind = KindRental }
	primary := func(m *Machine) { m.Primary = true }
	pc := func(m *Machine) { m.Intermittent = true }
	facts := func(change func(*ReportFacts)) func(*Machine) { return func(m *Machine) { change(&m.Report) } }
	clockOff := func(d time.Duration) func(*Machine) {
		return facts(func(r *ReportFacts) { r.ClockOffAt, r.RefusedAt, r.RefusedReason = ago(d), ago(d), RefusedOld })
	}
	refused := func(d time.Duration, why Refusal) func(*Machine) {
		return facts(func(r *ReportFacts) { r.RefusedAt, r.RefusedReason = ago(d), why })
	}
	unsaved := facts(func(r *ReportFacts) { r.SaveFailedAt = ago(time.Minute) })
	noConfig := facts(func(r *ReportFacts) { r.ConfigUnreadable = true })
	revoked := facts(func(r *ReportFacts) { r.Revoked = true })

	tests := []struct {
		name   string
		since  time.Duration
		change []func(*Machine)
		state  State
		note   string // 下の段に入る言葉
		detail string // 説明に入る言葉
	}{
		{name: "arriving", since: 5 * time.Minute, state: OK, note: "13:55 に報告"},
		{name: "exactly on the line", since: testLine, state: OK, note: "13:45 に報告"},
		{name: "one second over the line", since: testLine + time.Second, state: Stopped, note: "最後は 13:44", detail: "最後の報告は 13:44 です。"},
		{name: "silent server is red", since: silent, state: Stopped, note: "最後は 11:00"},
		{name: "still red after 15 days", since: 15 * 24 * time.Hour, state: Stopped, note: "最後は 12月10日 14:00"},
		{name: "unknown type is treated as a server", since: silent, change: []func(*Machine){func(m *Machine) { m.Kind = "" }}, state: Stopped, note: "最後は 11:00"},
		{name: "unreadable time", change: []func(*Machine){facts(func(r *ReportFacts) { r.LastAt = time.Time{} })}, state: Stopped, note: "最後の時刻は分かりません"},
		{name: "silent rental", since: 15 * 24 * time.Hour, change: []func(*Machine){rental}, state: Act, note: "最後は 12月10日 14:00"},
		{name: "the monitor's own server", since: silent, change: []func(*Machine){primary}, state: Act, note: "最後は 11:00", detail: "サーバーは動いています"},
		{name: "never reported", change: []func(*Machine){never}, state: Act, note: noteNever, detail: "鍵を確かめます"},
		{name: "never reported PC", change: []func(*Machine){never, pc}, state: Act, note: noteNever},
		{name: "PC that is off", since: silent, change: []func(*Machine){pc}, state: Off, note: notePoweredOff},
		{name: "PC that is on", since: time.Minute, change: []func(*Machine){pc}, state: OK, note: "13:59 に報告"},
		{name: "unreadable time of a PC", change: []func(*Machine){pc, facts(func(r *ReportFacts) { r.LastAt = time.Time{} })}, state: Unknown, note: noteNoTime},
		{name: "unreadable time of a PC whose clock is off", change: []func(*Machine){pc, facts(func(r *ReportFacts) { r.LastAt = time.Time{} }), clockOff(time.Minute)}, state: Act, note: noteClockOff},
		{name: "clock is off", since: silent, change: []func(*Machine){clockOff(time.Minute)}, state: Act, note: noteClockOff, detail: "見張りの時計と合わない"},
		{name: "clock was off, then silence", since: silent, change: []func(*Machine){clockOff(testLine + time.Second)}, state: Stopped, note: "最後は 11:00"},
		{name: "clock was off before the last report", since: silent, change: []func(*Machine){clockOff(silent + time.Minute)}, state: Stopped, note: "最後は 11:00"},
		{name: "clock of a new server is off", change: []func(*Machine){never, clockOff(time.Minute)}, state: Act, note: noteClockOff},
		{name: "clock of a PC is off", since: silent, change: []func(*Machine){pc, clockOff(time.Minute)}, state: Act, note: noteClockOff},
		{name: "clock went off a moment ago", since: 5 * time.Minute, change: []func(*Machine){clockOff(time.Minute)}, state: OK, note: "13:55 に報告"},

		{name: "refused reports do not weaken red", since: silent, change: []func(*Machine){refused(time.Minute, RefusedKey)}, state: Stopped, note: "最後は 11:00", detail: "断っています（鍵が合わない）"},
		{name: "old signed report does not weaken red", since: silent, change: []func(*Machine){refused(time.Minute, RefusedOld)}, state: Stopped, note: "最後は 11:00", detail: "断っています（時刻が古い）"},
		{name: "unknown reason is not shown as it is", since: silent, change: []func(*Machine){refused(time.Minute, "<b>x")}, state: Stopped, note: "最後は 11:00", detail: "断っています。"},
		{name: "refusal long ago", since: silent, change: []func(*Machine){refused(time.Hour, RefusedKey)}, state: Stopped, note: "最後は 11:00", detail: "最後の報告は 11:00 です。"},
		{name: "refused reports do not switch a PC on", since: silent, change: []func(*Machine){pc, refused(time.Minute, RefusedAddress)}, state: Off, note: "許可していない接続元"},
		{name: "refused reports do not change a server that reports", since: time.Minute, change: []func(*Machine){refused(time.Second, RefusedKey)}, state: OK, note: "13:59 に報告"},

		{name: "tenant settings unreadable", since: silent, change: []func(*Machine){noConfig}, state: Act, note: noteConfig, detail: "見張り側の設定を読めない"},
		{name: "tenant settings unreadable, just now", since: time.Minute, change: []func(*Machine){noConfig}, state: Act, note: noteConfig},
		{name: "tenant settings unreadable, PC", since: silent, change: []func(*Machine){noConfig, pc}, state: Act, note: noteConfig},
		{name: "tenant settings unreadable, never reported", change: []func(*Machine){never, noConfig}, state: Act, note: noteConfig},

		{name: "revoked", since: silent, change: []func(*Machine){revoked}, state: Stopped, note: "最後は 11:00", detail: noteRevoked},
		{name: "revoked, a moment ago", since: time.Minute, change: []func(*Machine){revoked}, state: OK, note: "13:59 に報告"},
		{name: "revoked, clock is off", since: silent, change: []func(*Machine){revoked, clockOff(time.Minute)}, state: Stopped, note: "最後は 11:00", detail: noteRevoked},
		{name: "revoked, the last report was not saved", since: silent, change: []func(*Machine){revoked, unsaved}, state: Stopped, note: "最後は 11:00", detail: noteRevoked},
		{name: "revoked, the monitor's own server", since: silent, change: []func(*Machine){revoked, primary}, state: Act, note: "最後は 11:00", detail: noteRevoked},
		{name: "revoked, never reported", change: []func(*Machine){never, revoked}, state: Act, note: noteNever, detail: noteRevoked},
		{name: "revoked PC", since: silent, change: []func(*Machine){revoked, pc, clockOff(time.Minute)}, state: Off, note: noteRevoked},

		{name: "newest report was not saved", since: 5 * time.Minute, change: []func(*Machine){unsaved}, state: Unknown, note: noteNotSaved},
		{name: "reports are not saved any more", since: silent, change: []func(*Machine){unsaved}, state: Stopped, note: "最後は 11:00", detail: noteNotSaved},
		{name: "reports were not saved long ago", since: silent, change: []func(*Machine){facts(func(r *ReportFacts) { r.SaveFailedAt = ago(testLine + time.Second) })}, state: Stopped, note: "最後は 11:00", detail: "最後の報告は 11:00 です。"},
		{name: "reports of a PC were not saved long ago", since: silent, change: []func(*Machine){pc, facts(func(r *ReportFacts) { r.SaveFailedAt = ago(testLine + time.Second) })}, state: Off, note: notePoweredOff},
		{name: "reports of a PC are not saved", since: silent, change: []func(*Machine){pc, unsaved}, state: Stopped, note: "最後は 11:00", detail: noteNotSaved},

		{name: "not looked up", change: []func(*Machine){facts(func(r *ReportFacts) { *r = ReportFacts{} })}, state: Unknown, note: noteUnread},
		{name: "last report is far in the future", since: -time.Hour, state: Unknown, note: noteNoEvidence},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := server("alpha-vps-1", tt.since)
			m.Name = "web"
			for _, change := range tt.change {
				change(&m)
			}
			v := decideReport(m)
			if v.State != tt.state || !strings.Contains(v.Note, tt.note) {
				t.Fatalf("got %s %q, want %s %q", v.State, v.Note, tt.state, tt.note)
			}
			if !strings.Contains(v.Detail, tt.detail) {
				t.Errorf("detail = %q, want %q in it", v.Detail, tt.detail)
			}
			if failing := m.notSaved(testNow); strings.Contains(v.Detail, noteNotSaved) != (failing && v.State == Stopped) {
				t.Errorf("detail = %q, reports are not saved: %v", v.Detail, failing)
			}
			// 1 度も届いていない台は知らせが鳴らない。設定を読めない件は、いつからかが分からず、報告が止まった知らせとは別。
			if silent := v.State == Stopped || v.State == Act && v.Note != noteConfig && m.Report.Seen != SeenNever; silent != slices.Contains(v.AlertRules, ruleAgentSilent) {
				t.Errorf("alert rules = %v", v.AlertRules)
			}
			if v.Note == noteConfig && !v.Since.IsZero() {
				t.Errorf("since = %v, but nobody knows since when the settings are unreadable", v.Since)
			}
			switch v.State {
			case Act, Stopped:
				// 報告が止まった件は、時間が経っても急ぎを下げない。
				if v.Urgency != Today || !strings.HasPrefix(v.Title, "web") || v.KindTitle == "" || v.Detail == "" {
					t.Errorf("item = %+v", v)
				}
				if strings.Contains(v.Title+v.Detail, "<b>") {
					t.Errorf("raw reason is shown: %+v", v)
				}
			case Unknown:
				if tt.note == noteNotSaved && (v.LastText != "正常" || !v.LastAt.Equal(m.Report.LastAt)) {
					t.Errorf("last seen = %q at %v", v.LastText, v.LastAt)
				}
			}
		})
	}
}

// 見張りが起動した直後は、止まる直前まで届いていた台だけを「分からない」にする。
func TestReportAfterTheMonitorRestarted(t *testing.T) {
	const hour = time.Hour
	tests := []struct {
		name         string
		since        time.Duration // 最後の報告
		started      time.Duration // 見張りの起動
		alive        time.Duration // 前の回が動いていた最後の時刻。0 は分からない
		change       func(*Machine)
		want         State
		wantLastText string
	}{
		{name: "was reporting until a long stop", since: 2 * hour, started: 5 * time.Minute, alive: 2*hour - 3*time.Minute, want: Unknown, wantLastText: "正常"},
		{name: "3 hours silent, monitor replaced", since: 3 * hour, started: time.Minute, alive: 2 * time.Minute, want: Stopped},
		{name: "3 hours silent, no mark of the last run", since: 3 * hour, started: time.Minute, want: Stopped},
		{name: "3 hours silent rental, monitor replaced", since: 3 * hour, started: time.Minute, alive: 2 * time.Minute, change: func(m *Machine) { m.Kind = KindRental }, want: Act},
		{name: "silent just before a long stop", since: 2*hour + 16*time.Minute, started: 5 * time.Minute, alive: 2 * hour, want: Stopped},
		{name: "short stop, over the line now", since: 17 * time.Minute, started: 5 * time.Minute, alive: 6 * time.Minute, want: Unknown, wantLastText: "正常"},
		{name: "short stop, no mark", since: 17 * time.Minute, started: 5 * time.Minute, want: Unknown, wantLastText: "正常"},
		{name: "still within the line", since: 9 * time.Minute, started: 5 * time.Minute, alive: 6 * time.Minute, want: OK},
		{name: "the line has passed since the start", since: 2 * hour, started: testLine + time.Second, alive: 2 * hour, want: Stopped},
		{name: "mark from the future", since: 3 * hour, started: time.Minute, alive: -hour, want: Stopped},
		{name: "never reported", started: time.Minute, change: never, want: Act},
		{name: "revoked", since: 2 * hour, started: 5 * time.Minute, alive: 2*hour - 3*time.Minute, change: func(m *Machine) { m.Report.Revoked = true }, want: Stopped},
		{name: "PC that was on", since: 2 * hour, started: 5 * time.Minute, alive: 2 * hour, change: func(m *Machine) { m.Intermittent = true }, want: Unknown, wantLastText: "正常"},
		{name: "PC that was off", since: 9 * hour, started: 5 * time.Minute, alive: 2 * hour, change: func(m *Machine) { m.Intermittent = true }, want: Off},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := server("alpha-vps-1", tt.since)
			if tt.change != nil {
				tt.change(&m)
			}
			w := Watcher{StartedAt: ago(tt.started)}
			if tt.alive != 0 {
				w.AliveUntil = ago(tt.alive)
			}
			v := decideAt(testNow, w, m)
			if v.State != tt.want || v.LastText != tt.wantLastText {
				t.Fatalf("got %s (last %q), want %s (last %q): %s", v.State, v.LastText, tt.want, tt.wantLastText, v.Note)
			}
		})
	}
	// 起動したあとに届いて、また黙った台は、起動の直後でも黙っている。
	m := with(server("alpha-vps-1", 10*time.Minute), func(m *Machine) { m.Report.Line = 5 * time.Minute })
	if v := decideAt(testNow, Watcher{StartedAt: ago(11 * time.Minute)}, m); v.State != Stopped {
		t.Errorf("reported after the start and went silent = %s", v.State)
	}
}
