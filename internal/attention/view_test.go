package attention

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

var everyone = Viewer{All: true, Watcher: true, Unlisted: true, CanOpen: func(string) bool { return true }}

func viewOf(v Viewer, w Watcher, machines ...Machine) View {
	return Examine(Input{Now: testNow, Watcher: watching(w, testNow), Machines: machines}).For(v)
}

// watching は、w に、at の時点で定時の仕事も知らせも正常な記録を足す（もう書いてあれば、そのまま）。
func watching(w Watcher, at time.Time) Watcher {
	if w.Jobs.State == JobsUnread {
		w.Jobs = fineJobs(at)
	}
	if !w.Notify.Read {
		w.Notify = Notify{Read: true, EvaluatedAt: at.Add(-2 * time.Minute), DeliveredAt: at.Add(-50 * time.Hour)}
	}
	return w
}

func toJSON(t *testing.T, view View) string {
	t.Helper()
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// fixed は、決まった答えを返す項目。まだ作っていない項目と見出しの組み合わせを見るのに使う。
func fixed(name string, answers map[string]Verdict) check {
	return check{name, func(_ scene, m *Machine) Verdict {
		if v, ok := answers[m.ID]; ok {
			return v
		}
		return Verdict{State: OK, MeasuredAt: testNow}
	}}
}

// 見出しの 8 種類と、「すべて正常」と言ってよいか。
func TestHeadlines(t *testing.T) {
	ok := func(id string) Machine { return server(id, time.Minute) }
	silent := func(id string) Machine { return server(id, 3*time.Hour) }
	pcOff := func(id string) Machine { return with(silent(id), func(m *Machine) { m.Intermittent = true }) }
	rental := func(id string) Machine { return with(silent(id), func(m *Machine) { m.Kind = KindRental }) }
	fresh := func(id string) Machine { return with(ok(id), never) }
	unsaved := func(id string) Machine {
		return with(server(id, 5*time.Minute), func(m *Machine) { m.Report.SaveFailedAt = ago(time.Minute) })
	}
	stop := Verdict{State: Stopped}
	hidden := Viewer{All: true, Watcher: true, Hidden: map[string]bool{CheckReport: true}}
	notify := func(s State) func(scene) WatchState { return func(scene) WatchState { return WatchState{State: s} } }

	tests := []struct {
		name     string
		machines []Machine
		viewer   *Viewer
		checks   []check // report に足す項目
		notify   func(scene) WatchState
		kind     string
		text     string
		allClear bool
	}{
		{name: "no machines", kind: KindNoMachines, text: "見られるサーバーがありません"},
		{name: "every PC is off", machines: []Machine{pcOff("a-1"), pcOff("a-2")}, kind: KindAllOff, text: "動いているサーバーはありません"},
		{name: "a PC is off, one never reported", machines: []Machine{pcOff("a-1"), with(pcOff("a-2"), never)}, kind: KindAct, text: "いま手を打つことは 1 件です"},
		{name: "all servers silent", machines: []Machine{silent("a-1"), silent("a-2"), pcOff("a-3")}, kind: KindStale, text: "いまの状態は分かりません"},
		{name: "one was silent long before, the last one stops now", machines: []Machine{server("a-1", 15*24*time.Hour), server("a-2", 20*time.Minute), pcOff("a-3")}, kind: KindStopped, text: "いま 2 台から、報告が止まっています"},
		{name: "the time of a PC cannot be read", machines: []Machine{ok("a-1"), with(pcOff("a-2"), func(m *Machine) { m.Report.LastAt = time.Time{} })}, kind: KindQuietUnknown, text: "手を打つことはありません。分からない所が 1 台あります"},
		{name: "reports stopped", machines: []Machine{ok("a-1"), silent("a-2"), silent("a-3"), rental("a-4")}, kind: KindStopped, text: "いま 2 台から、報告が止まっています"},
		{name: "services stopped", machines: []Machine{ok("a-1"), ok("a-2")}, checks: []check{fixed(CheckServices, map[string]Verdict{"a-1": stop})}, kind: KindStopped, text: "いま 1 台で、サービスが止まっています"},
		{name: "both stopped", machines: []Machine{ok("a-1"), silent("a-2"), silent("a-3")}, checks: []check{fixed(CheckServices, map[string]Verdict{"a-1": stop})}, kind: KindStopped, text: "いま 1 台でサービスが止まり、2 台から報告が止まっています"},
		{name: "things to do", machines: []Machine{ok("a-1"), rental("a-2"), fresh("a-3")}, notify: notify(Stopped), kind: KindAct, text: "いま手を打つことは 2 件です"},
		{name: "alerts are down", machines: []Machine{ok("a-1")}, notify: notify(Stopped), kind: KindNotifyDown, text: "知らせが止まっています"},
		{name: "alerts are down, not shown to this user", machines: []Machine{ok("a-1")}, viewer: &Viewer{All: true}, notify: notify(Stopped), kind: KindQuiet, text: "手を打つことはありません", allClear: true},
		{name: "alerts unknown", machines: []Machine{ok("a-1")}, notify: notify(Unknown), kind: KindQuiet, text: "手を打つことはありません"},
		{name: "one place unknown", machines: []Machine{ok("a-1"), unsaved("a-2")}, kind: KindQuietUnknown, text: "手を打つことはありません。分からない所が 1 台あります"},
		{name: "quiet", machines: []Machine{ok("a-1"), pcOff("a-2")}, kind: KindQuiet, text: "手を打つことはありません", allClear: true},
		{name: "quiet, alerts fine", machines: []Machine{ok("a-1")}, notify: notify(OK), kind: KindQuiet, text: "手を打つことはありません", allClear: true},
		{name: "quiet, alerts are switched off on purpose", machines: []Machine{ok("a-1")}, notify: notify(Off), kind: KindQuiet, text: "手を打つことはありません", allClear: true},
		{name: "report is hidden, server is silent", machines: []Machine{ok("a-1"), silent("a-2")}, viewer: &hidden, kind: KindQuietUnknown, text: "見えている範囲では、手を打つことはありません。分からない所が 1 台あります"},
		{name: "report is hidden, nothing else wrong", machines: []Machine{ok("a-1")}, viewer: &hidden, kind: KindQuiet, text: "見えている範囲では、手を打つことはありません"},
		{name: "report is hidden, something else unknown", machines: []Machine{ok("a-1")}, viewer: &hidden, checks: []check{fixed(CheckUpdates, map[string]Verdict{"a-1": {}})}, kind: KindQuietUnknown, text: "見えている範囲では、手を打つことはありません。分からない所が 1 台あります"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viewer := everyone
			if tt.viewer != nil {
				viewer = *tt.viewer
			}
			tb := table{checks: append(slices.Clone(built.checks), tt.checks...), notify: tt.notify}
			view := examine(Input{Now: testNow, Watcher: watching(Watcher{}, testNow), Machines: tt.machines}, tb).For(viewer)
			if want := (Headline{tt.kind, tt.text, tt.allClear}); view.Headline != want {
				t.Fatalf("headline = %+v, want %+v", view.Headline, want)
			}
			if (view.Watch.Notify != nil) != (tt.notify != nil && viewer.Watcher) {
				t.Errorf("notify = %+v", view.Watch.Notify)
			}
		})
	}
}

// 「いまの状態は分かりません」にする場面と、しない場面。
func TestStaleness(t *testing.T) {
	ok := func(id string) Machine { return server(id, time.Minute) }
	at := func(id string, since time.Duration) Machine { return server(id, since) }
	pc := func(m Machine) Machine { m.Intermittent = true; return m }
	unsaved := func(m Machine) Machine { m.Report.SaveFailedAt = ago(time.Minute); return m }
	clockOff := func(m Machine) Machine { m.Report.ClockOffAt = ago(time.Minute); return m }
	broken := func(m Machine) Machine { m.Report.ConfigUnreadable = true; return m }
	unlisted := func(m Machine) Machine { m.Unlisted = true; return m }
	started := func(d, alive time.Duration) Watcher { return Watcher{StartedAt: ago(d), AliveUntil: ago(alive)} }
	const h = time.Hour

	tests := []struct {
		name     string
		w        Watcher
		machines []Machine
		want     staleness
	}{
		{name: "one server only", machines: []Machine{at("a", 3*h)}, want: notStale},
		{name: "two servers silent", machines: []Machine{at("a", 3*h), at("b", 3*h)}, want: staleSilent},
		{name: "one of two silent", machines: []Machine{at("a", 3*h), ok("b")}, want: notStale},
		{name: "one silent for days, the other for 20 minutes", machines: []Machine{at("a", 15*24*h), at("b", 20*time.Minute)}, want: notStale},
		{name: "the same, and a PC went off an hour ago", machines: []Machine{at("a", 15*24*h), at("b", 20*time.Minute), pc(at("c", h))}, want: notStale},
		{name: "one silent for days, two went silent together", machines: []Machine{at("a", 15*24*h), at("b", 20*time.Minute), at("c", 24*time.Minute)}, want: staleSilent},
		{name: "one went silent while the other still reported", machines: []Machine{at("a", 40*time.Minute), at("b", 24*time.Minute)}, want: notStale},
		{name: "the second stopped within the line of the first", machines: []Machine{at("a", 40*time.Minute), at("b", 25*time.Minute)}, want: staleSilent},
		{name: "two went silent, then a PC reported and went off", machines: []Machine{at("a", 3*h), at("b", 3*h), pc(at("c", 2*h))}, want: notStale},
		{name: "two went silent, then an unlisted one reported", machines: []Machine{at("a", 3*h), at("b", 3*h), unlisted(at("c", 2*h))}, want: notStale},
		{name: "two went silent, then a report with a wrong clock came", machines: []Machine{at("a", 3*h), at("b", 3*h), with(pc(at("c", 5*h)), func(m *Machine) { m.Report.ClockOffAt = ago(2 * h) })}, want: notStale},
		{name: "two went silent after reports could not be saved", machines: []Machine{
			with(at("a", 3*h), func(m *Machine) { m.Report.SaveFailedAt = ago(h) }), with(at("b", 3*h), func(m *Machine) { m.Report.SaveFailedAt = ago(h) }),
		}, want: staleSilent},
		{name: "one silent, one revoked", machines: []Machine{at("a", 3*h), with(at("b", 3*h), func(m *Machine) { m.Report.Revoked = true })}, want: notStale},
		{name: "refused reports are not evidence", machines: []Machine{with(at("a", 3*h), func(m *Machine) { m.Report.RefusedAt = ago(2 * h) }), at("b", 3*h)}, want: staleSilent},
		{name: "server and PC, both silent", machines: []Machine{at("a", 3*h), pc(at("b", 5*h))}, want: notStale},
		{name: "two servers silent, a PC reports", machines: []Machine{at("a", 3*h), at("b", 3*h), pc(ok("c"))}, want: notStale},
		{name: "two servers silent, an unlisted one reports", machines: []Machine{at("a", 3*h), at("b", 3*h), unlisted(ok("c"))}, want: notStale},
		{name: "an unlisted one is not counted", machines: []Machine{at("a", 3*h), unlisted(at("b", 3*h))}, want: notStale},
		{name: "one that never reported is not counted", machines: []Machine{at("a", 3*h), with(ok("b"), never)}, want: notStale},
		{name: "one whose settings are unreadable is not counted", machines: []Machine{at("a", 3*h), broken(at("b", 3*h))}, want: notStale},
		{name: "two silent, reports with a wrong clock arrive", machines: []Machine{at("a", 3*h), clockOff(at("b", 3*h))}, want: notStale},

		{name: "nothing can be saved", machines: []Machine{unsaved(at("a", 20*time.Minute)), unsaved(at("b", 5*time.Minute))}, want: staleNotSaved},
		{name: "nothing can be saved, one server", machines: []Machine{unsaved(at("a", 5*time.Minute))}, want: staleNotSaved},
		{name: "others are saved", machines: []Machine{unsaved(at("a", 20*time.Minute)), ok("b")}, want: notStale},

		{name: "just started, nothing yet", w: started(time.Minute, 2*time.Minute), machines: []Machine{at("a", 3*time.Minute), at("b", 4*time.Minute)}, want: staleStarting},
		{name: "just started after a long stop, one server", w: started(time.Minute, 2*h), machines: []Machine{at("a", 2*h)}, want: staleStarting},
		{name: "just started, one arrived", w: started(5*time.Minute, 2*h), machines: []Machine{at("a", 2*h), at("b", 4*time.Minute)}, want: notStale},
		{name: "just started, a PC arrived", w: started(5*time.Minute, 2*h), machines: []Machine{at("a", 2*h), pc(at("b", 4*time.Minute))}, want: notStale},
		{name: "just started, one arrived but was not saved", w: started(5*time.Minute, 6*time.Minute), machines: []Machine{at("a", 17*time.Minute), at("b", 9*time.Minute), unsaved(at("c", 9*time.Minute))}, want: notStale},
		{name: "just started, one arrived with a wrong clock", w: started(5*time.Minute, 6*time.Minute), machines: []Machine{at("a", 17*time.Minute), clockOff(at("b", 17*time.Minute))}, want: notStale},
		{name: "just started, the only server was silent before", w: started(time.Minute, 2*time.Minute), machines: []Machine{at("a", 3*h)}, want: notStale},
		{name: "just started, only a PC was on", w: started(time.Minute, 2*time.Minute), machines: []Machine{pc(at("a", 3*time.Minute))}, want: notStale},
		{name: "started, the line has passed", w: started(16*time.Minute, 2*h), machines: []Machine{at("a", 2*h)}, want: notStale},
		{name: "started, the line has passed, two servers", w: started(16*time.Minute, 2*h), machines: []Machine{at("a", 2*h), at("b", 2*h)}, want: staleSilent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (Input{Now: testNow, Watcher: tt.w, Machines: tt.machines}).staleness(); got != tt.want {
				t.Fatalf("staleness = %d, want %d", got, tt.want)
			}
		})
	}
}

// 見張り全体が分からないときは、その人の最後の報告の時点の件と台を出し、マスは対象外のほか全部「分からない」にする。
func TestStaleViewShowsTheLastKnownState(t *testing.T) {
	a, b := server("alpha-vps-a", 40*time.Minute), server("alpha-vps-b", 42*time.Minute)
	dead := server("alpha-vps-dead", 5*time.Hour)
	off := with(server("alpha-pc", 9*time.Hour), func(m *Machine) { m.Intermittent = true })
	view := viewOf(everyone, Watcher{}, a, b, dead, off)
	if view.Headline.Kind != KindStale || view.Watch.Receive.State != Stopped || view.OKText != "" || view.Counts != (Counts{Machines: 4, Items: 1, Stopped: 1, Unknown: 3}) {
		t.Fatalf("view = %+v", view)
	}
	if view.AsOf != "2026-12-25T13:20:00+09:00" || view.CheckedAt != view.AsOf || !view.CheckedLate {
		t.Errorf("as_of = %s, checked_at = %s late=%v", view.AsOf, view.CheckedAt, view.CheckedLate)
	}
	if len(view.Items) != 1 || view.Items[0].Machines[0].ID != dead.ID {
		t.Fatalf("items = %+v", view.Items)
	}
	if got := view.Machines[0]; got.ID != dead.ID || got.Cells[0].State != Unknown || got.Cells[0].LastText != "報告なし" || got.Cells[0].ItemKey != view.Items[0].Key {
		t.Errorf("first row = %+v", got)
	}
	for _, row := range view.Machines[1:] {
		cell := row.Cells[0]
		if row.ID == off.ID {
			if cell.State != Off {
				t.Errorf("PC = %+v", cell)
			}
			continue
		}
		if cell.State != Unknown || cell.LastText != "正常" || cell.LastAt != row.LastReport {
			t.Errorf("%s = %+v", row.ID, cell)
		}
	}

	// 時刻の日付は、いまと比べて省く。最後の報告の日と比べると、3 日前に止まった台が今朝止まったように見える。
	const day = 24 * time.Hour
	view = viewOf(everyone, Watcher{}, server("alpha-vps-a", 3*day), server("alpha-vps-b", 3*day+time.Minute), server("alpha-vps-dead", 3*day+4*time.Hour))
	if view.Headline.Kind != KindStale || len(view.Items) != 1 || view.Items[0].Detail != "最後の報告は 12月22日 10:00 です。" {
		t.Errorf("silent for days = %+v", view)
	}

	// 起動の直後は、前の回が止まった時点で見る。前から黙っていた台の件は、その台しか見えない人にも残る。
	w := Watcher{StartedAt: ago(time.Minute), AliveUntil: ago(2 * time.Minute)}
	other := with(dead, func(m *Machine) { m.ID, m.Company.ID = "beta-vps-dead", "beta" })
	view = viewOf(Viewer{Company: "beta"}, w, server("alpha-vps-a", 3*time.Minute), other)
	if view.Headline.Kind != KindStale || len(view.Items) != 1 || view.Items[0].State != Stopped {
		t.Errorf("just started = %+v", view)
	}
	// 前からの赤は、1 台でも届き始めたら、そのまま赤。
	view = viewOf(everyone, w, server("alpha-vps-a", 30*time.Second), dead)
	if view.Headline.Kind != KindStopped || view.Counts.Stopped != 1 {
		t.Errorf("after the first report = %+v", view.Headline)
	}
}

// 個人の構成（サーバー 1 台と、電源を切る PC 1 台）。止まった順番が変わっても、サーバーの件が出る。
func TestOneServerAndOnePC(t *testing.T) {
	pc := func(since time.Duration) Machine {
		return with(server("alpha-pc", since), func(m *Machine) { m.Intermittent = true })
	}
	if view := viewOf(everyone, Watcher{}, server("alpha-vps-1", time.Minute), pc(9*time.Hour)); view.Headline != (Headline{KindQuiet, "手を打つことはありません", true}) {
		t.Errorf("server fine, PC off = %+v", view.Headline)
	}
	for name, since := range map[string][2]time.Duration{"the server first": {5 * time.Hour, 2 * time.Hour}, "the PC first": {2 * time.Hour, 5 * time.Hour}} {
		view := viewOf(everyone, Watcher{}, server("alpha-vps-1", since[0]), pc(since[1]))
		if view.Headline.Text != "いま 1 台から、報告が止まっています" || len(view.Items) != 1 || view.Items[0].Machines[0].ID != "alpha-vps-1" {
			t.Errorf("%s: %+v", name, view)
		}
	}
}

// 返す形。件・マス・台・時刻が、つながっている。
func TestViewShape(t *testing.T) {
	stopped := with(server("alpha-vps-b", 3*time.Hour), func(m *Machine) { m.Name = "web"; m.Company.Name = "Alpha" })
	rental := with(server("alpha-rental-c", 15*24*time.Hour), func(m *Machine) { m.Kind = KindRental })
	main := with(server("alpha-vps-main", 2*time.Minute), func(m *Machine) { m.Primary = true })
	viewer := everyone
	viewer.CanOpen = func(id string) bool { return id == stopped.ID }
	view := viewOf(viewer, Watcher{}, rental, server("alpha-vps-a", 4*time.Minute), main, stopped,
		with(server("alpha-vps-gone", 3*time.Hour), func(m *Machine) { m.Unlisted = true }))

	if view.GeneratedAt != "2026-12-25T14:00:00+09:00" || view.ValidSec != 180 || view.AsOf != "" {
		t.Errorf("times = %s %d %s", view.GeneratedAt, view.ValidSec, view.AsOf)
	}
	// いちばん新しい台ではなく、線の内の台のうち、いちばん古い報告。
	if view.CheckedAt != "2026-12-25T13:56:00+09:00" || view.CheckedLate {
		t.Errorf("checked_at = %s late=%v", view.CheckedAt, view.CheckedLate)
	}
	if view.Counts != (Counts{Machines: 4, Items: 2, Stopped: 1, Unknown: 1}) || *view.Scope.Unlisted != 1 {
		t.Errorf("counts = %+v unlisted = %d", view.Counts, *view.Scope.Unlisted)
	}
	var order []string
	for i, row := range view.Machines {
		order = append(order, row.ID)
		if row.Order != i+1 || len(row.Cells) != len(built.checks) {
			t.Errorf("row = %+v", row)
		}
	}
	if got := strings.Join(order, " "); got != "alpha-vps-b alpha-rental-c alpha-vps-main alpha-vps-a" {
		t.Errorf("order = %s", got)
	}
	item := view.Items[0]
	if item.Key != "report:alpha-vps-b" || item.When != "止まっている" || item.State != Stopped || item.Urgency != Today ||
		item.Title != "webから、報告が止まっています" || item.Since != "2026-12-25T11:00:00+09:00" || item.MeasuredAt != item.Since ||
		!slices.Equal(item.Checks, []string{"report"}) || !slices.Equal(item.Companies, []Company{{"alpha", "Alpha"}}) ||
		!slices.Equal(item.Machines, []MachineRef{{"alpha-vps-b", "web"}}) || !slices.Equal(item.AlertRules, []string{"agent_silent"}) ||
		!slices.Equal(item.Actions, []Action{{"サーバーのページを見る", "?view=server_detail&agent=alpha-vps-b"}}) {
		t.Errorf("item = %+v", item)
	}
	if view.Machines[0].Cells[0].ItemKey != item.Key || view.Machines[2].Cells[0].ItemKey != "" {
		t.Errorf("cells = %+v", view.Machines)
	}
	if next := view.Items[1]; next.When != "今日中に" || next.State != Act || next.Actions[0].Href != "?view=agents_overview" {
		t.Errorf("second item = %+v", next)
	}
	// 正常でない台のある項目は、正常の文に入れない。
	if view.OKText != "定時の仕事は正常です" || view.Unknown[0].Check != CheckServices || view.Unknown[0].Machine.ID != "alpha-vps-b" {
		t.Errorf("ok_text = %q", view.OKText)
	}
	if fine := viewOf(everyone, Watcher{}, main); fine.OKText != "報告・サービス・メモリ・ディスク・空きの見込み・動きの重さ・セキュリティ更新・再起動待ち・証明書・バックアップ・定時の仕事は正常です" {
		t.Errorf("ok_text = %q", fine.OKText)
	}
	text := toJSON(t, view)
	for _, want := range []string{`"state":"stopped"`, `"urgency":"today"`, `"state":"ok"`, `"state":"unknown"`} {
		if !strings.Contains(text, want) {
			t.Errorf("%s is missing in %s", want, text)
		}
	}
	if empty := toJSON(t, viewOf(Viewer{}, Watcher{}, main)); !strings.Contains(empty, `"items":[],"unknown":[]`) || !strings.Contains(empty, `"machines":[]`) || strings.Contains(empty, "unlisted") {
		t.Errorf("empty view = %s", empty)
	}
}

// 急ぐ順。期限の早い件が先で、同じなら台の並び。
func TestItemsAreSortedByUrgency(t *testing.T) {
	day := 24 * time.Hour
	answers := map[string]Verdict{
		"m-1": {State: Act, Urgency: Later, Title: "later"},
		"m-2": {State: Act, Urgency: Soon, Title: "soon, no date"},
		"m-3": {State: Act, Urgency: Soon, Title: "soon, in 6 days", Due: testNow.Add(6 * day)},
		"m-4": {State: Act, Urgency: Soon, Title: "soon, in 2 days", Due: testNow.Add(2 * day)},
		"m-5": {State: Act, Title: "forgot the urgency"},
		"m-6": {State: Stopped, Urgency: Later, Title: "stopped"},
		"m-7": {},
	}
	var machines []Machine
	for i := 8; i >= 1; i-- {
		machines = append(machines, server(fmt.Sprintf("m-%d", i), time.Minute))
	}
	view := examine(Input{Now: testNow, Machines: machines}, table{checks: []check{fixed(CheckCert, answers)}}).For(everyone)
	var titles, rows []string
	for _, item := range view.Items {
		titles = append(titles, item.Title)
	}
	for _, row := range view.Machines {
		rows = append(rows, row.ID)
	}
	if got := strings.Join(titles, " / "); got != "stopped / forgot the urgency / soon, in 2 days / soon, in 6 days / soon, no date / later" {
		t.Errorf("items = %s", got)
	}
	if got := strings.Join(rows, " "); got != "m-6 m-5 m-2 m-3 m-4 m-1 m-7 m-8" {
		t.Errorf("rows = %s", got)
	}
}

// 会社で絞った返事には、ほかの会社の物が何も出ない。ほかの会社の値を変えても、返事は 1 バイトも変わらない。
func TestTenantViewHasNothingOfOtherCompanies(t *testing.T) {
	own := []Machine{
		server("alpha-vps-1", 2*time.Minute), server("alpha-vps-2", 3*time.Hour),
		with(server("alpha-rental-3", 15*24*time.Hour), func(m *Machine) { m.Kind = KindRental }),
	}
	beta := func(m Machine) Machine {
		m.Company = Company{ID: "beta", Name: "Beta Works"}
		m.Name = "beta-name-" + m.ID
		return m
	}
	others := map[string][]Machine{
		"none":                {},
		"fine":                {beta(server("beta-vps-1", time.Second))},
		"silent":              {beta(server("beta-vps-1", 7*time.Hour)), beta(server("beta-vps-9", 91*time.Minute))},
		"never reported":      {beta(with(server("beta-vps-1", 0), never))},
		"not in the settings": {beta(with(server("beta-vps-1", time.Minute), func(m *Machine) { m.Unlisted = true })), beta(with(server("beta-vps-2", time.Hour), func(m *Machine) { m.Unlisted = true }))},
		"settings unreadable": {beta(with(server("beta-vps-1", time.Hour), func(m *Machine) { m.Report.ConfigUnreadable = true }))},
		"reports not saved":   {beta(with(server("beta-vps-1", 5*time.Minute), func(m *Machine) { m.Report.SaveFailedAt = testNow }))},
		"clock is off":        {beta(with(server("beta-vps-1", time.Hour), func(m *Machine) { m.Report.ClockOffAt = testNow }))},
		"every check is bad": {beta(with(server("beta-vps-1", time.Minute), func(m *Machine) {
			m.Latest["system"] = sampleAt(`{"cpu":{"usage_percent":99},"memory":{"usage_percent":99},"disk":[{"mount_point":"/beta","usage_percent":99,"total_kb":1000}]}`, ago(time.Minute))
			m.Latest["services"] = sampleAt(`{"services":{"beta-app":{"status":"failed"}},"order":["beta-app"]}`, ago(time.Minute))
			m.Tracks = map[TrackKey]Track{{CheckLoad, MetricCPU}: {Since: ago(5 * time.Hour), Held: true}, {CheckServices, "beta-app"}: {Since: ago(5 * time.Hour), Count: 2}}
			for name, raw := range badDaily {
				m.Latest[name] = sampleAt(raw, ago(time.Minute))
			}
		}))},
		"values are missing": {beta(with(server("beta-vps-1", time.Minute), func(m *Machine) {
			m.Latest, m.MissingSince = nil, map[string]time.Time{CheckServices: ago(50 * time.Hour), CheckDisk: ago(50 * time.Hour)}
		}))},
		"alpha in the name": {beta(server("alpha_2-vps-1", time.Hour))},
		"no company":        {with(server("web", time.Hour), func(m *Machine) { m.Company = Company{Name: "beta"} })},
	}
	alpha := Viewer{Company: "alpha"}
	want := toJSON(t, viewOf(alpha, Watcher{}, own...))
	for name, other := range others {
		t.Run(name, func(t *testing.T) {
			got := toJSON(t, viewOf(alpha, Watcher{}, append(slices.Clone(other), own...)...))
			if got != want {
				t.Errorf("the answer changed:\n got %s\nwant %s", got, want)
			}
			if strings.Contains(strings.ToLower(got), "beta") {
				t.Errorf("another company is shown: %s", got)
			}
			// 全部を見る人には出る。
			if all := viewOf(everyone, Watcher{}, append(slices.Clone(other), own...)...); len(all.Machines)+*all.Scope.Unlisted != len(own)+len(other) {
				t.Errorf("staff sees %d machines and %d unlisted", len(all.Machines), *all.Scope.Unlisted)
			}
		})
	}

	// 全体が分からないときに伝わるのは、分からないことだけ。時刻と台数は自分の台の物。
	mine := server("alpha-vps-1", 3*time.Hour)
	refused := func(m Machine) Machine {
		m.Report.RefusedAt, m.Report.RefusedReason = ago(time.Minute), RefusedLicense
		return m
	}
	stale := toJSON(t, viewOf(alpha, Watcher{}, mine, beta(server("beta-vps-1", 3*time.Hour))))
	for name, other := range map[string][]Machine{
		"other times":           {beta(server("beta-vps-1", 21*time.Minute)), beta(server("beta-vps-2", 25*time.Minute)), beta(server("beta-vps-3", 9*time.Hour))},
		"their reports refused": {beta(refused(server("beta-vps-1", 3*time.Hour)))},
	} {
		if again := toJSON(t, viewOf(alpha, Watcher{}, append(other, mine)...)); stale != again {
			t.Errorf("stale view, %s:\n%s\n%s", name, stale, again)
		}
	}
	if !strings.Contains(stale, `"as_of":"2026-12-25T11:00:00+09:00"`) || !strings.Contains(stale, receiveSilent) || strings.Contains(stale, "beta") {
		t.Errorf("stale view: %s", stale)
	}
	// ほかの会社の台が、自分の台の黙ったあとに報告していれば、受ける側は動いていた。自分の台の赤を出す。
	if view := viewOf(alpha, Watcher{}, mine, beta(server("beta-vps-1", 2*time.Hour))); view.Headline.Kind != KindStopped || len(view.Items) != 1 {
		t.Errorf("only this server stopped = %+v", view.Headline)
	}
}

// 自分の会社の台を固定して、ほかの会社の台だけを乱数で変える。返事が変わってよいのは、受ける側が分からないかと、その理由だけ。
func TestTenantViewChangesOnlyWithTheStaleReason(t *testing.T) {
	rng := rand.New(rand.NewSource(20261226))
	ages := []time.Duration{time.Minute, 9 * time.Minute, 17 * time.Minute, 26 * time.Minute, 3 * time.Hour, 3*time.Hour + 10*time.Minute, 20 * 24 * time.Hour, -time.Hour}
	some := func(odds int) time.Time {
		if rng.Intn(odds) > 0 {
			return time.Time{}
		}
		return ago(ages[rng.Intn(len(ages))])
	}
	random := func(id, company string) Machine {
		m := server(id, ages[rng.Intn(len(ages))])
		m.Company = Company{ID: company}
		m.Kind, m.Intermittent, m.Primary = []string{"vps", KindRental}[rng.Intn(2)], rng.Intn(3) == 0, rng.Intn(5) == 0
		m.Unlisted, m.Extra, m.Report.ConfigUnreadable = rng.Intn(8) == 0, rng.Intn(5) == 0, rng.Intn(8) == 0
		m.Report.ClockOffAt, m.Report.SaveFailedAt, m.Report.RefusedAt, m.Report.RefusedReason = some(6), some(6), some(4), RefusedLicense
		if rng.Intn(8) == 0 {
			never(&m)
		}
		randomValues(rng, &m)
		return m
	}
	compared, reasons := 0, map[staleness]bool{}
	for range 400 {
		w := Watcher{}
		if rng.Intn(2) == 0 {
			w = Watcher{StartedAt: ago(5 * time.Minute), AliveUntil: ago(6 * time.Minute)}
		}
		var own []Machine
		for i := range 1 + rng.Intn(3) {
			own = append(own, random(fmt.Sprintf("alpha-vps-%d", i), "alpha"))
		}
		viewer := Viewer{Company: "alpha", Hidden: map[string]bool{CheckReport: rng.Intn(6) == 0}}
		answers := map[staleness]string{}
		for range 12 {
			machines := slices.Clone(own)
			for i := range rng.Intn(4) {
				machines = append(machines, random(fmt.Sprintf("beta-vps-%d", i), []string{"beta", ""}[rng.Intn(2)]))
			}
			report := Examine(Input{Now: testNow, Watcher: watching(w, testNow), Machines: machines})
			got := toJSON(t, report.For(viewer))
			want, known := answers[report.stale]
			if known && got != want {
				t.Fatalf("the answer changed with the servers of another company:\n got %s\nwant %s", got, want)
			}
			if known {
				compared++
			}
			answers[report.stale], reasons[report.stale] = got, true
		}
	}
	if compared < 2000 || len(reasons) != 4 {
		t.Fatalf("compared %d answers for %d reasons; the test proves nothing", compared, len(reasons))
	}
}

// 会社の分からない人・台は、だれとも一致させない。
func TestCompanyMustMatchExactly(t *testing.T) {
	machines := []Machine{
		server("alpha-vps-1", time.Minute),
		with(server("web", time.Minute), func(m *Machine) { m.Company = Company{} }),
	}
	for _, company := range []string{"", "ALPHA", "alph", "alpha-vps", " alpha", "beta"} {
		if view := viewOf(Viewer{Company: company}, Watcher{}, machines...); len(view.Machines) != 0 || view.Headline.Kind != KindNoMachines {
			t.Errorf("company %q sees %+v", company, view.Machines)
		}
	}
	if view := viewOf(Viewer{Company: "alpha"}, Watcher{}, machines...); len(view.Machines) != 1 {
		t.Errorf("alpha sees %+v", view.Machines)
	}
	if view := viewOf(everyone, Watcher{}, machines...); len(view.Machines) != 2 {
		t.Errorf("staff sees %+v", view.Machines)
	}
}

// 隠した項目は、件もマスも数えず、数だけを返す。
func TestHiddenCheckLeavesOnlyACount(t *testing.T) {
	viewer := everyone
	viewer.Hidden = map[string]bool{}
	jobs := fineJobs(testNow)
	fails(&jobs.Jobs[2], 1, 9*time.Hour)
	watcher := Watcher{Jobs: jobs}
	// どの項目も件になる台。
	bad := func(m Machine) Machine {
		m.Latest["system"] = sampleAt(`{"cpu":{"usage_percent":95},"memory":{"usage_percent":98},"disk":[{"mount_point":"/","usage_percent":99,"total_kb":1000},{"mount_point":"/data","usage_percent":50,"total_kb":1000}]}`, m.Report.LastAt)
		m.Latest["services"] = sampleAt(`{"services":{"nginx":{"status":"failed"}},"order":["nginx"]}`, m.Report.LastAt)
		m.Tracks = map[TrackKey]Track{{CheckLoad, MetricCPU}: {Since: ago(5 * time.Hour), Held: true}, {CheckServices, "nginx"}: {Since: ago(5 * time.Hour), Count: 2}}
		m.Uses = map[string][]DayUse{"/data": growing(m.Report.LastAt, 10, 50)} // / とは別の場所（同じ場所なら、1 件にまとまる）
		for name, raw := range badDaily {
			m.Latest[name] = sampleAt(raw, m.Report.LastAt)
		}
		m.Primary = true
		return m
	}
	machines := []Machine{bad(server("alpha-vps-1", time.Minute)), server("alpha-vps-2", 3*time.Hour)}
	if view := viewOf(viewer, watcher, machines...); len(view.Items) != len(built.checks) || view.Scope.HiddenChecks != 0 {
		t.Fatalf("fixture: %d checks, items = %+v", len(built.checks), view.Items)
	}
	for i, c := range built.checks {
		viewer.Hidden[c.name] = true
		view := viewOf(viewer, watcher, machines...)
		if view.Scope.HiddenChecks != i+1 || len(view.Items) != len(built.checks)-i-1 || view.OKText != "" || view.Headline.AllClear {
			t.Errorf("%s: view = %+v", c.name, view)
		}
		for _, row := range view.Machines {
			if len(row.Cells) != len(built.checks)-i-1 {
				t.Errorf("%s: cells = %+v", c.name, row.Cells)
			}
		}
		text := toJSON(t, view)
		for _, hidden := range built.checks[:i+1] {
			if strings.Contains(text, `"`+hidden.name+`"`) || strings.Contains(text, checkLabels[hidden.name]+`"`) || strings.Contains(text, "報告が止まって") {
				t.Errorf("the hidden check %s is named: %s", hidden.name, text)
			}
		}
	}
}

// 報告の項目を隠した人への返事に、報告の答えは出ない。台が黙ると、ほかの項目が「分からない」になり、最後の報告の時刻と
// その印が変わるだけで、黙った理由（断った・時計のずれ）は分からない。時刻は、古い行をいまの物と読み違えないように返す。
func TestHiddenReportShowsOnlyTheTime(t *testing.T) {
	viewer := Viewer{Company: "alpha", Hidden: map[string]bool{CheckReport: true}}
	facts := map[string]func(*ReportFacts){
		"reports":    func(r *ReportFacts) {},
		"silent":     func(r *ReportFacts) { r.LastAt = ago(3 * time.Hour) },
		"refused":    func(r *ReportFacts) { r.RefusedAt, r.RefusedReason = testNow, RefusedKey },
		"not saved":  func(r *ReportFacts) { r.SaveFailedAt = testNow },
		"wrong time": func(r *ReportFacts) { r.LastAt, r.ClockOffAt = ago(3*time.Hour), testNow },
		"no config":  func(r *ReportFacts) { r.ConfigUnreadable = true },
	}
	other := with(server("beta-vps-1", time.Second), func(m *Machine) { m.Company.ID = "beta" })
	answers := map[bool]string{} // 報告が線の内にあるか → 返事
	for name, change := range facts {
		m := server("alpha-vps-1", time.Minute)
		change(&m.Report)
		view := viewOf(viewer, Watcher{}, m, other)
		if view.CheckedAt != stamp(testNow, m.Report.LastAt) || view.CheckedLate != (m.Report.LastAt != ago(time.Minute)) || view.Machines[0].LastReport != view.CheckedAt {
			t.Errorf("%s: checked_at = %s late=%v, last_report = %s", name, view.CheckedAt, view.CheckedLate, view.Machines[0].LastReport)
		}
		within, text := m.Report.Within(testNow), "見えている範囲では、手を打つことはありません"
		if !within {
			text += "。分からない所が 1 台あります"
		}
		if view.Watch.Receive != (WatchState{Unknown, receiveHidden}) || view.Headline.Text != text {
			t.Errorf("%s: %+v %+v", name, view.Watch, view.Headline)
		}
		view.CheckedAt, view.CheckedLate, view.Machines[0].LastReport = "", false, ""
		got := toJSON(t, view)
		if want := answers[within]; want != "" && got != want {
			t.Errorf("%s: the answer differs\n got %s\nwant %s", name, got, want)
		}
		answers[within] = got
		if strings.Contains(got, "報告が止まって") || strings.Contains(got, "断って") || strings.Contains(got, "時計") {
			t.Errorf("%s: the hidden answer is told: %s", name, got)
		}
	}
	// 電源の切れた PC の名前で届いた報告を断っていることも、報告のマスにだけ書く。
	pc := with(server("alpha-pc", 9*time.Hour), func(m *Machine) {
		m.Intermittent, m.Report.RefusedAt, m.Report.RefusedReason = true, testNow, RefusedKey
	})
	if text := toJSON(t, viewOf(viewer, Watcher{}, server("alpha-vps-1", time.Minute), pc)); strings.Contains(text, "断って") {
		t.Errorf("a PC that is off: %s", text)
	}
	if text := toJSON(t, viewOf(everyone, Watcher{}, server("alpha-vps-1", time.Minute), pc)); strings.Count(text, "断って") != 1 {
		t.Errorf("a PC that is off, reports are shown: %s", text)
	}
	// 全体が分からないときも、断った理由は出さない。
	refused := with(server("alpha-vps-1", 3*time.Hour), func(m *Machine) { m.Report.RefusedAt, m.Report.RefusedReason = testNow, RefusedKey })
	if view := viewOf(viewer, Watcher{}, refused, server("alpha-vps-2", 3*time.Hour)); view.Headline.Kind != KindStale || view.Watch.Receive.Text != receiveSilent {
		t.Errorf("stale = %+v", view.Watch)
	}
}

// 報告を受ける側の文。
func TestReceiveText(t *testing.T) {
	refused := func(m Machine, why Refusal) Machine {
		m.Report.RefusedAt, m.Report.RefusedReason = ago(time.Minute), why
		return m
	}
	ok, silent := server("a", time.Minute), func(id string) Machine { return server(id, 3*time.Hour) }
	unsaved := with(server("c", 5*time.Minute), func(m *Machine) { m.Report.SaveFailedAt = ago(time.Minute) })
	started := Watcher{StartedAt: ago(6 * time.Minute), AliveUntil: ago(7 * time.Minute)}
	for _, tt := range []struct {
		name     string
		w        Watcher
		machines []Machine
		state    State
		text     string
	}{
		{name: "fine", machines: []Machine{ok}, state: OK, text: "報告を受け取っています"},
		{name: "some are not saved", machines: []Machine{ok, unsaved}, state: Stopped, text: "一部の報告を保存できていません"},
		{name: "one server only, silent", machines: []Machine{silent("a")}, state: Unknown, text: "報告を受け取れているか分かりません"},
		{name: "nothing arrives", machines: []Machine{silent("a"), silent("b")}, state: Stopped, text: "どのサーバーからも、報告が届いていません"},
		{name: "every report is refused", machines: []Machine{refused(silent("a"), RefusedLicense), refused(silent("b"), RefusedLicense)}, state: Stopped, text: "サーバーの名前で届いた報告を断っています（ライセンスが合わない）"},
		{name: "refused for two reasons", machines: []Machine{refused(silent("b"), RefusedLicense), refused(silent("a"), RefusedKey)}, state: Stopped, text: "サーバーの名前で届いた報告を断っています（ライセンスが合わない・鍵が合わない）"},
		{name: "unknown reason", machines: []Machine{refused(silent("a"), "<b>x"), silent("b")}, state: Stopped, text: "サーバーの名前で届いた報告を断っています"},
		{name: "refused long ago", machines: []Machine{with(silent("a"), func(m *Machine) { m.Report.RefusedAt = ago(time.Hour) }), silent("b")}, state: Stopped, text: "どのサーバーからも、報告が届いていません"},
		{name: "refused right after a start", w: started, machines: []Machine{refused(server("a", 8*time.Minute), RefusedKey)}, state: Stopped, text: "サーバーの名前で届いた報告を断っています（鍵が合わない）"},
		{name: "right after a start", w: started, machines: []Machine{server("a", 8*time.Minute)}, state: Stopped, text: "見張りが起動した直後で、まだ報告が届いていません"},
		{name: "nothing can be saved, and one is refused", machines: []Machine{unsaved, refused(silent("a"), RefusedKey)}, state: Stopped, text: "届いた報告を保存できていません"},
		{name: "the last report is from the future", machines: []Machine{server("a", -time.Hour)}, state: Unknown, text: "報告を受け取れているか分かりません"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			view := viewOf(everyone, tt.w, tt.machines...)
			if view.Watch.Receive != (WatchState{tt.state, tt.text}) {
				t.Errorf("receive = %+v", view.Watch.Receive)
			}
			// 断った報告は、鍵が合っているとは限らない。文のほかは、断っていないときと同じ。
			for i := range tt.machines {
				tt.machines[i].Report.RefusedAt = time.Time{}
			}
			if plain := viewOf(everyone, tt.w, tt.machines...); plain.Headline != view.Headline || plain.Watch.Receive.State != view.Watch.Receive.State || len(plain.Items) != len(view.Items) {
				t.Errorf("a refused report changed the answer: %+v, without it %+v", view, plain)
			}
		})
	}
}

// 見張りの時計が進んでいた間に受けた報告の時刻は、確かめた時刻に出さない。
func TestCheckedAtIsNeverInTheFuture(t *testing.T) {
	future, near := server("a", -time.Hour), server("b", -4*time.Minute)
	if view := viewOf(everyone, Watcher{}, future); view.CheckedAt != "" || !view.CheckedLate || view.Headline.AllClear {
		t.Errorf("only from the future: checked_at = %q late=%v %+v", view.CheckedAt, view.CheckedLate, view.Headline)
	}
	if view := viewOf(everyone, Watcher{}, future, server("c", time.Hour)); view.CheckedAt != "2026-12-25T13:00:00+09:00" || !view.CheckedLate {
		t.Errorf("one from the future, one silent: checked_at = %q late=%v", view.CheckedAt, view.CheckedLate)
	}
	// 5 分までの進みは、時計のずれとして許す。
	if view := viewOf(everyone, Watcher{}, near); view.CheckedAt != "2026-12-25T14:04:00+09:00" || view.CheckedLate || view.Watch.Receive.State != OK {
		t.Errorf("4 minutes ahead: checked_at = %q late=%v %+v", view.CheckedAt, view.CheckedLate, view.Watch)
	}
}

// 見張り自身の設定に無い台（Extra）は、会社で分けない構成では、見せる人にだけ出す。会社で分ける構成では、その会社の人にも出す。
func TestExtraServers(t *testing.T) {
	own, extra := server("alpha-vps-1", time.Minute), with(server("beta-vps-1", 3*time.Hour), func(m *Machine) { m.Company.ID, m.Extra = "beta", true })
	for name, tt := range map[string]struct {
		viewer Viewer
		want   int
		kind   string
	}{
		"everybody sees the own ones": {Viewer{All: true, Company: "beta"}, 1, KindQuiet},
		"staff":                       {Viewer{All: true, Extra: true}, 2, KindStopped},
		"its company":                 {Viewer{Company: "beta"}, 1, KindStopped},
		"another company":             {Viewer{Company: "alpha", Extra: true}, 1, KindQuiet},
	} {
		if view := viewOf(tt.viewer, Watcher{}, own, extra); len(view.Machines) != tt.want || view.Headline.Kind != tt.kind {
			t.Errorf("%s: %+v", name, view)
		}
	}
}

// randomValues は、乱数で作った 1 台の値と、材料から見て「正常と言ってよい」か。正常と言ってよいのは、どの項目も、
// 古くない値が届いていて、線を下回っているか、線を超えたばかりのときだけ。
func randomValues(rng *rand.Rand, m *Machine) (fine map[string]bool) {
	at := m.Report.LastAt
	pick := func(odds int) bool { return rng.Intn(odds) == 0 }
	fine = map[string]bool{CheckServices: true, CheckMemory: true, CheckDisk: true, CheckLoad: true}
	m.Latest, m.Levels = map[string]Sample{}, testLevels()
	m.Tracks, m.Usable, m.MissingSince = map[TrackKey]Track{}, map[string]Sample{}, map[string]time.Time{}

	// 資源の値。3 台に 2 台は、ふつうの値。
	measured := at
	if pick(8) {
		measured = at.Add(-[]time.Duration{29 * time.Minute, 31 * time.Minute, 40 * time.Hour, -time.Hour}[rng.Intn(4)])
	}
	stale := testNow.Sub(measured) > 30*time.Minute || measured.After(testNow.Add(futureMargin))
	parts := map[string]string{}
	usage := func(check, section, form string, line float64, key TrackKey) {
		value := float64(rng.Intn(40))
		if pick(6) {
			value = line + float64(rng.Intn(20)) - 5
		}
		switch {
		case pick(20): // 欄が無い
			fine[check] = false
		case pick(20): // 値の無い欄
			parts[section] = fmt.Sprintf(form, "null")
			fine[check] = false
		default:
			parts[section] = fmt.Sprintf(form, fmt.Sprint(value+1))
			if value+1 >= line {
				track := Track{Since: measured.Add(-time.Duration(rng.Intn(30)) * time.Minute), Count: 1}
				track.Held = pick(4)
				m.Tracks[key] = track
				fine[check] = fine[check] && !track.Held && measured.Sub(track.Since) < 15*time.Minute && (check == CheckLoad || value+1 < 97)
			}
		}
	}
	usage(CheckMemory, "memory", `{"usage_percent":%s}`, 90, TrackKey{Check: CheckMemory})
	usage(CheckDisk, "disk", `[{"mount_point":"/","total_kb":1000,"usage_percent":%s},{"mount_point":"/x","total_kb":1000,"usage_percent":1}]`, 92, TrackKey{Check: CheckDisk})
	usage(CheckLoad, "cpu", `{"usage_percent":%s}`, 85, TrackKey{CheckLoad, MetricCPU})
	var body []string
	for name, value := range parts {
		body = append(body, fmt.Sprintf("%q:%s", name, value))
	}
	raw := "{" + strings.Join(body, ",") + "}"
	if pick(12) {
		raw = []string{"null", `{"_error":"timeout"}`, "{", ""}[rng.Intn(4)]
		stale = true
	}
	if raw != "" {
		m.Latest["system"] = sampleAt(raw, measured)
	}
	for _, check := range []string{CheckMemory, CheckDisk, CheckLoad} {
		fine[check] = fine[check] && !stale
	}

	// サービス。
	measured, stale = at, false
	limit := 30 * time.Minute
	if pick(4) {
		m.Latest["agent_schedule"] = sampleAt("{}", at.Add(-time.Duration(rng.Intn(3))*20*time.Minute))
		if at.Sub(m.Latest["agent_schedule"].MeasuredAt) <= 30*time.Minute {
			limit = 36 * time.Hour
		}
	}
	if pick(6) {
		measured = at.Add(-[]time.Duration{29 * time.Minute, 20 * time.Hour, 40 * time.Hour}[rng.Intn(3)])
	}
	status := func() string {
		if !pick(12) {
			return "active"
		}
		return []string{"failed", "inactive", "unknown", "", "activating"}[rng.Intn(5)]
	}
	first, second := status(), status()
	raw = fmt.Sprintf(`{"services":{"nginx":{"status":%q},"app":{"status":%q}},"order":["nginx","app"]}`, first, second)
	fine[CheckServices] = first == "active" && second == "active"
	if pick(12) {
		raw = []string{"null", `{"_error":"timeout"}`, `{"services":{},"order":[]}`, "{}", ""}[rng.Intn(5)]
		fine[CheckServices] = false
	}
	if raw != "" {
		m.Latest["services"] = sampleAt(raw, measured)
	}
	fine[CheckServices] = fine[CheckServices] && testNow.Sub(measured) <= limit
	if pick(10) { // 前に止まったサービスの記録。いまの値が「動いている」と言うまで残る
		m.Tracks[TrackKey{CheckServices, "nginx"}] = Track{Since: ago(3 * time.Hour), Count: 2, MeasuredAt: at.Add(-3 * time.Hour)}
		fine[CheckServices] = fine[CheckServices] && first == "active"
	}
	randomDaily(rng, m, fine)
	randomUses(rng, m, fine)
	return fine
}

// 乱数で作った台と値で、「すべて正常」と言うなら、材料のほうから見ても全部が正常か対象外。
func TestAllClearMeansEverythingIsFine(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	durations := []time.Duration{0, time.Second, 4 * time.Minute, testLine, testLine + time.Second, time.Hour, 3 * time.Hour, 20 * 24 * time.Hour, -3 * time.Minute, -time.Hour}
	when := func() time.Time {
		if rng.Intn(4) > 0 {
			return time.Time{}
		}
		return ago(durations[rng.Intn(len(durations))])
	}
	pick := func(odds int) bool { return rng.Intn(odds) == 0 }
	verdict := func() Verdict {
		if !pick(6) {
			return Verdict{State: OK, MeasuredAt: testNow}
		}
		return Verdict{State: State(rng.Intn(7)), Urgency: Urgency(rng.Intn(5)), Note: []string{"", "x"}[rng.Intn(2)], MeasuredAt: when()}
	}
	clear, alerted := 0, map[string]int{}
	const rounds = 16000
	for round := 0; round < rounds; round++ {
		in := Input{Now: testNow}
		if pick(3) {
			in.Watcher = Watcher{StartedAt: when(), AliveUntil: when()}
		}
		in.Watcher = watching(in.Watcher, testNow)
		jobsFine := !pick(10)
		if !jobsFine {
			in.Watcher.Jobs = []Jobs{{}, {State: JobsMissing}, fineJobs(ago(20 * time.Hour))}[rng.Intn(3)]
			if pick(2) {
				in.Watcher.Jobs = fineJobs(testNow)
				fails(&in.Watcher.Jobs.Jobs[2], 1, time.Hour)
			}
		}
		answers, facts, fine := map[string]Verdict{}, map[string]Machine{}, map[string]map[string]bool{}
		for i := 0; i < rng.Intn(5); i++ {
			m := Machine{
				ID: fmt.Sprintf("m-%d", i), Company: Company{ID: []string{"alpha", "beta", ""}[rng.Intn(3)]},
				Kind: []string{"vps", "rental", ""}[rng.Intn(3)], Primary: pick(4), Intermittent: pick(3), Unlisted: pick(12), Extra: pick(6),
				Report: ReportFacts{Seen: SeenYes, LastAt: ago(time.Duration(rng.Intn(14)) * time.Minute), Line: testLine},
			}
			if pick(3) {
				m.Report = ReportFacts{
					Seen: Seen(rng.Intn(4)), LastAt: ago(durations[rng.Intn(len(durations))]), Line: []time.Duration{testLine, testLine, 0}[rng.Intn(3)],
					ConfigUnreadable: pick(8), Revoked: pick(8), ClockOffAt: when(), SaveFailedAt: when(), RefusedAt: when(), RefusedReason: RefusedKey,
				}
				if pick(8) {
					m.Report.LastAt = time.Time{}
				}
			}
			if pick(6) {
				m.NotMeasured = map[string]string{CheckReport: "x", otherCheck: "x", CheckDiskFull: "x", CheckLoad: "x", CheckServices: "x", CheckUpdates: "x", CheckCert: "x"}
			}
			fine[m.ID] = randomValues(rng, &m)
			in.Machines = append(in.Machines, m)
			answers[m.ID], facts[m.ID] = verdict(), m
		}
		viewer := Viewer{All: pick(2), Extra: pick(2), Company: "alpha", Watcher: pick(2), Hidden: map[string]bool{}}
		for _, name := range []string{CheckReport, CheckServices, CheckMemory, CheckUpdates, CheckBackup} {
			viewer.Hidden[name] = pick(12)
		}
		notifyState := State(rng.Intn(3))
		tb := table{checks: append(slices.Clone(built.checks), fixed(otherCheck, answers))}
		if pick(2) {
			tb.notify = func(scene) WatchState { return WatchState{State: notifyState} }
		}
		view := examine(in, tb).For(viewer)

		// 返事の中の食い違いは、いつでも無い。
		for _, item := range view.Items {
			if item.State != Act && item.State != Stopped || item.Urgency == NoUrgency || item.Title == "" && item.Checks[0] != otherCheck {
				t.Fatalf("round %d: item = %+v", round, item)
			}
			alerted[strings.Split(item.Key, ":")[0]]++
			for _, name := range item.Checks {
				if viewer.Hidden[name] {
					t.Fatalf("round %d: a hidden check has an item: %+v", round, item)
				}
			}
		}
		for _, row := range view.Machines {
			for _, cell := range row.Cells {
				// 正常と書いたマスは、「すべて正常」でない返事の中でも、材料から見て正常。
				if known, judged := fine[row.ID][cell.Check]; judged && cell.State == OK && !known {
					t.Fatalf("round %d: %s of %s is not normal: %+v\n%+v", round, cell.Check, row.ID, cell, facts[row.ID])
				}
			}
		}
		if !view.Headline.AllClear {
			continue
		}
		clear++
		if view.Headline.Kind != KindQuiet || len(view.Items) != 0 || len(view.Unknown) != 0 || view.Scope.HiddenChecks != 0 ||
			view.Watch.Receive.State != OK || (view.Watch.Notify != nil && view.Watch.Notify.State != OK && view.Watch.Notify.State != Off) || len(view.Machines) == 0 {
			t.Fatalf("round %d: %+v", round, view)
		}
		for name, hidden := range viewer.Hidden {
			if hidden {
				t.Fatalf("round %d: %s is hidden", round, name)
			}
		}
		if viewer.Watcher && tb.notify != nil && notifyState != OK && notifyState != Off {
			t.Fatalf("round %d: the alerts are down", round)
		}
		for _, row := range view.Machines {
			for _, cell := range row.Cells {
				if cell.State != OK && cell.State != Off {
					t.Fatalf("round %d: %s %+v", round, row.ID, cell)
				}
			}
		}
		// 仕事の記録が正常でないのに「すべて正常」と言うのは、本体の台を見られない人か、本体の台で仕事を見ない設定か、設定に無い
		// 本体の台が黙っているときだけ。
		if !jobsFine {
			main := false
			for _, m := range facts {
				main = main || m.Primary
			}
			for _, row := range view.Machines {
				if m := facts[row.ID]; m.Primary && m.NotMeasured[CheckJobs] == "" {
					t.Fatalf("round %d: the jobs are not fine: %+v", round, in.Watcher.Jobs)
				}
			}
			if !main && viewer.Watcher {
				t.Fatalf("round %d: the jobs of the monitor are not fine: %+v", round, in.Watcher.Jobs)
			}
		}
		// 判定を通さず、材料から見る。
		for id, m := range facts {
			if !viewer.All && m.Company.ID != "alpha" || viewer.All && !viewer.Extra && m.Extra {
				continue
			}
			r, answer := m.Report, answers[id]
			age := testNow.Sub(r.LastAt)
			recent := r.Seen == SeenYes && r.Line > 0 && age <= r.Line && age >= -futureMargin
			if m.Unlisted {
				if r.Seen == SeenYes && age <= r.Line {
					t.Fatalf("round %d: an unlisted server reports: %+v", round, m)
				}
				continue
			}
			if r.ConfigUnreadable || (!recent && !(m.Intermittent && r.Seen == SeenYes && !r.LastAt.IsZero())) {
				t.Fatalf("round %d: this server is not fine: %+v", round, m)
			}
			if !recent || m.Kind == KindRental {
				continue
			}
			if _, skipped := m.NotMeasured[otherCheck]; !skipped && (answer.State != OK && answer.State != Off || answer.State == OK && answer.MeasuredAt.IsZero()) {
				t.Fatalf("round %d: the other check is not fine: %+v %+v", round, m, answer)
			}
			for check, ok := range fine[id] {
				if _, skipped := m.NotMeasured[check]; !ok && !skipped {
					t.Fatalf("round %d: %s of %s is not fine: %+v", round, check, id, m)
				}
			}
		}
	}
	for _, kind := range []string{CheckReport, CheckServices, CheckMemory, CheckDisk, CheckDiskFull, CheckLoad, CheckUpdates, CheckReboot, CheckCert, CheckBackup, CheckJobs, "missing"} {
		if alerted[kind] < 50 && kind != "missing" {
			t.Errorf("%s has %d items; the test proves too little", kind, alerted[kind])
		}
	}
	if clear < 700 {
		t.Fatalf("all_clear only %d times; the test proves nothing", clear)
	}
	t.Logf("all_clear in %d of %d rounds, items %v", clear, rounds, alerted)
}

func TestClockText(t *testing.T) {
	for want, at := range map[string]time.Time{
		"0:05":             time.Date(2026, 12, 25, 0, 5, 9, 0, testZone),
		"12月24日 23:59":     time.Date(2026, 12, 24, 14, 59, 0, 0, time.UTC), // 時差の違う時刻も、now の時差で書く
		"2025年12月25日 9:00": time.Date(2025, 12, 25, 9, 0, 0, 0, testZone),
	} {
		if got := clock(testNow, at); got != want {
			t.Errorf("clock = %q, want %q", got, want)
		}
	}
}
