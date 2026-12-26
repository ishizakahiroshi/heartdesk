package attention

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// 値が 36 時間届かない項目は、台ごとに 1 件。マスは「分からない」のまま。
func TestMissingValuesBecomeOneItem(t *testing.T) {
	up := services(map[string]string{"nginx": "active"})
	b := newBench(t)
	values := memoryIs(41)
	values["services"] = up
	b.report(values)
	hours := func(n int, values map[string]string) {
		for range n {
			b.pass(time.Hour).report(values)
		}
	}
	broken := memoryIs(41)
	broken["services"] = failed
	hours(35, broken)
	b.expect("35 hours", CheckServices, Unknown, noteMissing)
	if item, ok := b.item("missing"); ok {
		t.Errorf("after 35 hours: %+v", item)
	}
	if view := b.view(); view.Headline.Kind != KindQuietUnknown {
		t.Errorf("headline = %+v", view.Headline)
	}
	hours(1, broken)
	cell := b.expect("36 hours", CheckServices, Unknown, noteMissing)
	item, ok := b.item("missing")
	if !ok || item.Key != "missing:alpha-vps-1" || cell.ItemKey != item.Key || !slices.Equal(item.Checks, []string{CheckServices}) || item.State != Act || item.Urgency != Soon ||
		item.Title != "webの、サービスの情報が届いていません" || item.Since != "2026-12-25T14:00:00+09:00" || item.SinceAtLeast || item.MeasuredAt != item.Since || len(item.AlertRules) != 0 ||
		item.Detail != "サーバーは報告していますが、この値だけが読めません。最後に届いたのは 12月25日 14:00 です。" {
		t.Errorf("item = %+v", item)
	}
	if view := b.view(); view.Headline.Text != "いま手を打つことは 1 件です" || len(view.Unknown) != 1 || view.Machines[0].Cells[2].ItemKey != "" {
		t.Errorf("view = %+v", view)
	}

	// ほかの項目も届かなくなったら、同じ 1 件に並べる。
	hours(36, map[string]string{"services": failed, "system": "null"})
	item, _ = b.item("missing")
	if len(b.view().Items) != 1 || !slices.Equal(item.Checks, []string{CheckServices, CheckMemory, CheckDisk, CheckLoad}) || item.Title != "webの、サービス・メモリ・ディスク・動きの重さの情報が届いていません" {
		t.Errorf("items = %+v", b.view().Items)
	}

	// 隠した項目は、文にも数にも出ない。隠した物だけなら、件を出さない。
	m := b.machine
	b.history.Fill(&m)
	see := func(hidden ...string) View {
		viewer := Viewer{Company: "alpha", Hidden: map[string]bool{}}
		for _, name := range hidden {
			viewer.Hidden[name] = true
		}
		return Examine(Input{Now: b.now, Watcher: watching(Watcher{}, b.now), Machines: []Machine{m}}).For(viewer)
	}
	view := see(CheckServices, CheckDisk)
	if len(view.Items) != 1 || !slices.Equal(view.Items[0].Checks, []string{CheckMemory, CheckLoad}) || strings.Contains(toJSON(t, view), "サービス") || strings.Contains(toJSON(t, view), "ディスク") {
		t.Errorf("two are hidden: %s", toJSON(t, view))
	}
	if view = see(CheckServices, CheckMemory, CheckDisk, CheckLoad); len(view.Items) != 0 || view.Headline.Kind != KindQuiet || view.Headline.AllClear || strings.Contains(toJSON(t, view), "missing") {
		t.Errorf("all are hidden: %s", toJSON(t, view))
	}

	// 台ごと黙ったら、報告の 1 件だけ。
	b.pass(40 * time.Hour)
	if view = b.view(); len(view.Items) != 1 || view.Items[0].Checks[0] != CheckReport {
		t.Errorf("a silent server: %+v", view.Items)
	}
	// 何日も黙っていた台が戻った。値は、2 通目からそろう。
	b = newBench(t)
	b.report(values)
	b.pass(80 * time.Hour).report(map[string]string{"agent_schedule": "{}"})
	b.expect("the first report", CheckMemory, Unknown, noteMissing)
	if item, ok := b.item("missing"); ok {
		t.Errorf("back a moment ago: %+v", item)
	}
	b.pass(29 * time.Minute).report(map[string]string{"agent_schedule": "{}"})
	if item, ok := b.item("missing"); ok {
		t.Errorf("back for 29 minutes: %+v", item)
	}
	b.pass(time.Minute).report(map[string]string{"agent_schedule": "{}"})
	if item, _ := b.item("missing"); !slices.Contains(item.Checks, CheckMemory) || item.Since != "2026-12-25T14:00:00+09:00" {
		t.Errorf("back for 30 minutes, still no values: %+v", item)
	}
	b.report(values)
	if view = b.view(); !view.Headline.AllClear {
		t.Errorf("the values are back: %+v", view)
	}
}

// 1 度も届いていない項目は、最初に気づいた時刻から数える。
func TestValuesThatNeverArrived(t *testing.T) {
	b := newBench(t)
	empty := memoryIs(41)
	empty["services"] = "null" // 見る名前が、端末の設定に無い
	b.report(empty)
	for range 36 {
		if item, ok := b.item("missing"); ok {
			t.Fatalf("too early: %+v", item)
		}
		b.pass(time.Hour).report(empty)
	}
	item, ok := b.item("missing")
	if !ok || !item.SinceAtLeast || item.MeasuredAt != "" || item.Since != "2026-12-25T14:00:00+09:00" || !strings.Contains(item.Detail, "not_measured") {
		t.Errorf("item = %+v", item)
	}
	// 測らないと書けば、件もマスも対象外になる。
	b.machine.NotMeasured[CheckServices] = "見る物が無い"
	b.pass(time.Hour).report(empty)
	b.expect("not measured", CheckServices, Off, "見る物が無い")
	if view := b.view(); !view.Headline.AllClear {
		t.Errorf("view = %+v", view)
	}
}

// 確かめ中・もう悪いと分かった物は入れない。起動の直後に、まだ報告の届いていない台も入れない。
func TestWhatIsNotMissing(t *testing.T) {
	m := server("web", 5*time.Minute)
	m.MissingSince = map[string]time.Time{CheckServices: ago(50 * time.Hour), CheckMemory: ago(50 * time.Hour)}
	m.Latest = map[string]Sample{"services": sampleAt(services(map[string]string{"nginx": "failed"}), ago(5*time.Minute)), "system": sampleAt(failed, ago(5*time.Minute))}
	m.Tracks = map[TrackKey]Track{{Check: CheckMemory}: {Since: ago(60 * time.Hour), Value: 95, MeasuredAt: ago(50 * time.Hour), Held: true}}
	view := viewOf(everyone, Watcher{}, m)
	for _, item := range view.Items {
		if strings.HasPrefix(item.Key, "missing") {
			t.Errorf("item = %+v", item)
		}
	}
	if len(view.Items) != 1 || view.Items[0].Checks[0] != CheckMemory {
		t.Errorf("items = %+v", view.Items)
	}

	m = server("web", 5*time.Minute)
	m.Latest, m.MissingSince = nil, map[string]time.Time{CheckMemory: ago(50 * time.Hour)}
	if n := len(viewOf(everyone, Watcher{}, m).Items); n != 1 {
		t.Fatalf("fixture: %d items", n)
	}
	m.Report.LastAt = ago(40 * time.Hour)
	other := server("other", time.Minute)
	if items := viewOf(everyone, Watcher{StartedAt: ago(4 * time.Minute), AliveUntil: ago(40 * time.Hour)}, m, other).Items; len(items) != 0 {
		t.Errorf("just started: %+v", items)
	}
}

// 最後に届いた時刻が項目で違えば、項目ごとに書く。1 度も届いていない項目があれば、測らないと書く案内を添える。
func TestMissingTextOfEachCheck(t *testing.T) {
	b := newBench(t)
	values := memoryIs(41)
	values["services"] = services(map[string]string{"nginx": "active"})
	b.report(values)
	b.pass(24 * time.Hour).report(memoryIs(41))
	for range 36 {
		b.pass(time.Hour).report(map[string]string{"system": failed, "services": failed})
	}
	const head = "サーバーは報告していますが、この値だけが読めません。"
	if item, _ := b.item("missing"); item.Detail != head+"サービスが最後に届いたのは 12月25日 14:00 です。メモリ・ディスク・動きの重さが最後に届いたのは 12月26日 14:00 です。" || item.Since != "2026-12-25T14:00:00+09:00" {
		t.Errorf("item = %+v", item)
	}

	b = newBench(t)
	values["services"] = "null"
	b.report(values)
	for range 36 {
		b.pass(time.Hour).report(map[string]string{"system": failed, "services": "null"})
	}
	if item, _ := b.item("missing"); item.Detail != head+"メモリ・ディスク・動きの重さが最後に届いたのは 12月25日 14:00 です。サービスは、1 度も届いていません。わざと測っていなければ、設定の not_measured に理由を書きます。" {
		t.Errorf("item = %+v", item)
	}
}

// 長く黙っていた台の 1 通目の値は届いたが、記録はまだ進んでいない間に返事を作っても、件を点けない。
func TestMissingWaitsForTheRecord(t *testing.T) {
	m := server("web", time.Minute)
	delete(m.Latest, "services")
	m.Usable = map[string]Sample{CheckServices: {MeasuredAt: ago(40 * time.Hour)}}
	if items := viewOf(everyone, Watcher{}, m).Items; len(items) != 0 {
		t.Errorf("not noticed yet: %+v", items)
	}
	m.MissingSince = map[string]time.Time{CheckServices: ago(missingNotice)}
	if items := viewOf(everyone, Watcher{}, m).Items; len(items) != 1 {
		t.Errorf("noticed: %+v", items)
	}
}

// 変わったときだけ送る台のサービスは、36 時間までは届いていないと数えず、そのあとの始まりは見ていたことにする。
func TestMissingOfAServerThatSendsOnlyChanges(t *testing.T) {
	mark := map[string]string{"agent_schedule": "{}"}
	b := newBench(t)
	first := map[string]string{"agent_schedule": "{}", "services": services(map[string]string{"nginx": "active"})}
	b.report(first)
	b.pass(31 * time.Minute).report(mark)
	if c := b.history.Checks[CheckServices]; !c.MissingSince.IsZero() {
		t.Errorf("31 minutes: %+v", c)
	}
	for range 35 {
		b.pass(time.Hour).report(mark)
	}
	if c := b.history.Checks[CheckServices]; !c.MissingSince.IsZero() {
		t.Errorf("35.5 hours: %+v", c)
	}
	first["services"] = services(map[string]string{"nginx": "failed"})
	b.pass(time.Minute).report(first)
	b.pass(5 * time.Minute).report(first)
	if item, _ := b.item(CheckServices); item.Since == "" || item.SinceAtLeast {
		t.Errorf("the start was seen: %+v", item)
	}
}

// 「届いていません」の件がある台は、何も無い台より上に並べる。
func TestAServerWithMissingValuesComesFirst(t *testing.T) {
	quiet, missing := server("a", time.Minute), server("b", time.Minute)
	delete(quiet.Latest, "services") // 分からないだけで、まだ件ではない
	quiet.Usable = map[string]Sample{CheckServices: {MeasuredAt: ago(time.Hour)}}
	delete(missing.Latest, "services")
	missing.MissingSince = map[string]time.Time{CheckServices: ago(40 * time.Hour)}
	if view := viewOf(everyone, Watcher{}, quiet, missing); len(view.Items) != 1 || view.Machines[0].ID != "b" {
		t.Errorf("view = %+v", view.Machines)
	}
}
