package attention

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// bench は、1 台の報告を順に流して、記録と判定をつないで見る。時刻は testNow から進める。
type bench struct {
	t       *testing.T
	history History
	machine Machine
	now     time.Time
	saves   int    // 保存する物が変わった回数
	file    []byte // 最後に保存した記録
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, now: testNow, machine: Machine{
		ID: "alpha-vps-1", Name: "web", Kind: "vps", Company: Company{ID: "alpha"}, Levels: testLevels(), Latest: map[string]Sample{},
		Report: ReportFacts{Seen: SeenYes, Line: testLine}, NotMeasured: map[string]string{},
	}}
	b.history.Uses = flatWeek(testNow.AddDate(0, 0, -1))
	for _, check := range append([]string{CheckDiskFull}, dailyLate...) {
		b.machine.NotMeasured[check] = "この試験では見ない" // 見る試験は newDailyBench
	}
	return b
}

// report は、いま測って、すぐ届いた報告を入れる。
func (b *bench) report(values map[string]string) { b.t.Helper(); b.deliver(values, b.now, b.now) }

// deliver は、reported と端末が書いた報告を、受け取り手の時計で received に入れる。
func (b *bench) deliver(values map[string]string, reported, received time.Time) {
	b.t.Helper()
	measured := reported
	if measured.After(received) {
		measured = received
	}
	raws, late := map[string]json.RawMessage{}, map[string]bool{}
	for name, raw := range values {
		raws[name] = json.RawMessage(raw)
		if late[name] = measured.Before(b.machine.Latest[name].MeasuredAt); !late[name] {
			b.machine.Latest[name] = Sample{Raw: raws[name], MeasuredAt: measured, ReceivedAt: received, ReportedAt: reported}
		}
	}
	b.machine.Report.LastAt = received
	a := NewArrival(raws, Sample{ReceivedAt: received, MeasuredAt: measured, ReportedAt: reported}, b.machine.SecurityPackages)
	a.Levels, a.Line = b.machine.Levels, b.machine.Report.Line
	if b.history.Observe(a, func(name string) bool { return late[name] }) {
		b.saves++
		file, err := json.Marshal(b.history)
		if err != nil {
			b.t.Fatal(err)
		}
		b.file = file
	}
}

func (b *bench) pass(d time.Duration) *bench { b.now = b.now.Add(d); return b }

// restart は、見張りの起動し直し。記録は最後に保存した所まで戻り、最後の値は残る。
func (b *bench) restart() {
	b.t.Helper()
	b.history = History{}
	if err := json.Unmarshal(b.file, &b.history); err != nil {
		b.t.Fatal(err)
	}
	b.history.Tidy()
	b.history.Seed(b.machine.Latest, b.machine.Report.LastAt)
}

func (b *bench) view() View {
	m := b.machine
	b.history.Fill(&m)
	return Examine(Input{Now: b.now, Watcher: watching(Watcher{}, b.now), Machines: []Machine{m}}).For(everyone)
}

// expect は、項目のマスの状態と、下の段に入る言葉を確かめる。
func (b *bench) expect(name, check string, state State, note string) Cell {
	b.t.Helper()
	view := b.view()
	for _, cell := range view.Machines[0].Cells {
		if cell.Check != check {
			continue
		}
		if cell.State != state || !strings.Contains(cell.Note, note) {
			b.t.Errorf("%s: %s = %s %q, want %s %q", name, check, cell.State, cell.Note, state, note)
		}
		if state == Act || state == Stopped || state == Unknown {
			if view.Headline.AllClear {
				b.t.Errorf("%s: all clear with %+v", name, cell)
			}
		}
		return cell
	}
	b.t.Fatalf("%s: no cell for %s", name, check)
	return Cell{}
}

func (b *bench) item(check string) (Item, bool) {
	for _, item := range b.view().Items {
		if item.Key == check || strings.HasPrefix(item.Key, check+":") {
			return item, true
		}
	}
	return Item{}, false
}

func services(states map[string]string) string {
	entries, order := map[string]map[string]string{}, []string{}
	for name, status := range states {
		entries[name] = map[string]string{"status": status}
		order = append(order, name)
	}
	raw, _ := json.Marshal(map[string]any{"services": entries, "order": order})
	return string(raw)
}

func memoryIs(percent float64) map[string]string {
	return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":%v},"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":1}]}`, percent)}
}

const failed = `{"_error":"timeout"}`

// 保存するのは、変わったときだけ。値が少し動いただけでは書かない。
func TestHistoryIsSavedOnlyWhenSomethingChanges(t *testing.T) {
	b := newBench(t)
	ok := map[string]string{"services": services(map[string]string{"nginx": "active"})}
	report := func(memory float64) {
		values := memoryIs(memory)
		maps.Copy(values, ok)
		b.report(values)
	}
	step := func(name string, want int, change func()) {
		t.Helper()
		before := b.saves
		change()
		if got := b.saves - before; got != want {
			t.Errorf("%s: saved %d times, want %d", name, got, want)
		}
		b.pass(5 * time.Minute)
	}
	step("the first report", 1, func() { report(41) })
	step("nothing happens", 0, func() {
		for i := range 20 {
			report(41 + float64(i))
			b.pass(5 * time.Minute)
		}
	})
	step("over the line", 1, func() { report(91) })
	step("still over", 1, func() { report(92) }) // 2 回目
	step("still over, one more", 0, func() { report(93) })
	step("long enough", 1, func() { report(94) })
	step("for hours", 0, func() {
		for i := range 40 {
			report(91 + float64(i%5))
			b.pass(5 * time.Minute)
		}
	})
	step("unreadable", 1, func() { b.report(map[string]string{"system": failed}) })
	step("still unreadable", 0, func() { b.report(map[string]string{"system": failed}) })
	step("back to normal", 1, func() { report(40) })
}

// 起動し直したあと、記録に入る前に値が失敗しても、古い時刻から数えない。
func TestHistoryAfterARestart(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(41))
	for range 60 * 12 { // 60 時間、正常な報告が続く。記録は 1 度も保存し直さない
		b.pass(5 * time.Minute).report(memoryIs(41))
	}
	b.restart()
	b.pass(5 * time.Minute).report(map[string]string{"system": failed})
	b.pass(40 * time.Minute).report(map[string]string{"system": failed})
	if item, ok := b.item("missing"); ok && strings.Contains(item.Title, "メモリ") {
		t.Errorf("a value that failed 40 minutes ago is missing for 36 hours: %+v", item)
	}

	// 止まったサービスを最後に見た時刻も、保存した時刻ではなく、最後の値の時刻。
	b = newBench(t)
	for range 30 {
		b.report(map[string]string{"services": services(map[string]string{"nginx": "failed"})})
		b.pass(5 * time.Minute)
	}
	b.restart()
	b.report(map[string]string{"services": failed})
	b.expect("failing after a restart", CheckServices, Stopped, "nginx（16:25 の値）")

	// 線を超えている値も、保存したあとの新しい値が残る。
	b = newBench(t)
	for i := range 8 {
		b.report(memoryIs(91 + float64(i)/2))
		b.pass(5 * time.Minute)
	}
	b.restart()
	b.report(map[string]string{"system": failed})
	if cell := b.expect("failing after a restart", CheckMemory, Act, "94.5%"); !strings.Contains(cell.Note, "の値") {
		t.Errorf("the time of the value is not shown: %+v", cell)
	}
}

// 使えない記録は捨てる。
func TestHistoryTidy(t *testing.T) {
	var h History
	if err := json.Unmarshal([]byte(`{"checks":{"memory":{"usable_at":"2026-12-25T09:00:00+09:00"},"no such check":{}},
		"tracks":{"services|nginx":{"since":"2026-12-25T09:00:00+09:00","measured_at":"2026-12-25T09:00:00+09:00","count":2},
		"services|no start":{"measured_at":"2026-12-25T09:00:00+09:00"},"nonsense|x":{"since":"2026-12-25T09:00:00+09:00"},"no separator":{"since":"2026-12-25T09:00:00+09:00"}}}`), &h); err != nil {
		t.Fatal(err)
	}
	h.Tidy()
	if len(h.Checks) != 1 || len(h.Tracks) != 1 || !h.known("services|nginx") {
		t.Errorf("history = %+v", h)
	}
	empty := History{}
	empty.Tidy()
	empty.Seed(nil, time.Time{})
	m := Machine{}
	empty.Fill(&m)
	if m.Tracks == nil || m.Usable == nil || m.MissingSince == nil {
		t.Errorf("machine = %+v", m)
	}
}

// 相手の数と名前の長さに上限がある。上限を超えても、止まったサービスがあることは消えない。
func TestHistoryIsBounded(t *testing.T) {
	b := newBench(t)
	states := map[string]string{}
	for i := range 500 {
		states[fmt.Sprintf("%s-%d", strings.Repeat("長い名前", 100), i)] = "failed"
	}
	places := strings.Builder{}
	for i := range 500 {
		fmt.Fprintf(&places, `{"mount_point":"/%s-%d","total_kb":1000,"usage_percent":95},`, strings.Repeat("x", 300), i)
	}
	values := map[string]string{"services": services(states), "system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[` + strings.TrimSuffix(places.String(), ",") + "]}"}
	for range 5 {
		b.report(values)
		b.pass(5 * time.Minute)
	}
	raw, err := json.Marshal(b.history)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 100<<10 || len(b.history.subjects(CheckServices)) != maxTracks || len(b.history.subjects(CheckDisk)) != maxTracks {
		t.Errorf("%d bytes, %d services, %d places", len(raw), len(b.history.subjects(CheckServices)), len(b.history.subjects(CheckDisk)))
	}
	b.expect("too many stopped services", CheckServices, Stopped, "ほか")
	if item, ok := b.item(CheckServices); !ok || len(item.Title) > 1000 || len(item.Detail) > 2000 {
		t.Errorf("item = %d %d", len(item.Title), len(item.Detail))
	}
	b.expect("too many full disks", CheckDisk, Act, "95%")

	// 長い名前どうしは、頭が同じでも混ざらない。
	long := strings.Repeat("a", 200)
	b = newBench(t)
	for range 2 {
		b.report(map[string]string{"services": services(map[string]string{long + "1": "failed", long + "2": "active"})})
		b.pass(5 * time.Minute)
	}
	b.expect("a long name", CheckServices, Stopped, "aaa…")
	b.report(map[string]string{"services": services(map[string]string{long + "1": "active", long + "2": "active"})})
	b.expect("a long name, repaired", CheckServices, OK, "2 つとも動いています")
}

// 守りの更新が残っている状態の始まり。読めなかった回では、始めも終わりもしない。
func TestHistoryRemembersPendingUpdates(t *testing.T) {
	updates := func(lines ...string) string {
		raw, _ := json.Marshal(map[string]any{"update_count": len(lines), "update_list": lines, "update_list_status": "ok", "update_list_last": "2026-12-25 04:00:00"})
		return string(raw)
	}
	const ordinary, security = "vim/noble 2.0 amd64 [upgradable from: 1.9]", "curl/noble-security 1.2 amd64 [upgradable from: 1.1]"
	var h History
	since := func() (time.Time, bool) { t, ok := h.Tracks[CheckUpdates+"|"]; return t.Since, ok }
	at := testNow
	see := func(raw string, patterns ...string) {
		a := NewArrival(map[string]json.RawMessage{"updates": json.RawMessage(raw)}, Sample{ReceivedAt: at, MeasuredAt: at, ReportedAt: at}, patterns)
		h.Observe(a, nil)
		at = at.Add(time.Hour)
	}
	see(updates(ordinary))
	if _, ok := since(); ok {
		t.Error("an ordinary update counts")
	}
	// 数える部品の名前を足した。前の一覧にもう残っていたので、始まりは見ていない。
	see(updates(ordinary), "v*")
	if start, ok := since(); !ok || !start.Equal(testNow) {
		t.Errorf("a named package: %v %v", start, ok)
	}
	for _, raw := range []string{updates(security), failed, `{"update_count":3,"update_list":null}`, `{"update_count":0,"update_list":[],"update_list_status":"error"}`, "null", updates(security, ordinary)} {
		see(raw, "v*")
		if start, ok := since(); !ok || !start.Equal(testNow) {
			t.Errorf("%s: %v %v", raw, start, ok)
		}
	}
	if !h.Tracks[CheckUpdates+"|"].AtLeast {
		t.Error("pending before the package was named: the start was not seen")
	}
	see(updates())
	if _, ok := since(); ok {
		t.Error("everything is installed")
	}
	see(updates(security))
	if h.Tracks[CheckUpdates+"|"].AtLeast {
		t.Error("the list before had nothing pending, so the start was seen")
	}
	h = History{}
	if see(updates(security)); !h.Tracks[CheckUpdates+"|"].AtLeast {
		t.Error("pending in the first list: the start was not seen")
	}
}
