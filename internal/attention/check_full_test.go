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

const oneDay = 24 * time.Hour

// growing は、at までの 7 日、1 日に step ずつ増えて、最後の空きが left の記録（KB）。
func growing(at time.Time, step, left int64) []DayUse {
	return daysOf(at, left, 0, step, step, step, step, step, step, step)
}

// daysOf は、at までの記録。steps は、前の日からの増え方（古い順。最初の日の分は見ない）。
func daysOf(at time.Time, left int64, steps ...int64) []DayUse {
	days := make([]DayUse, len(steps))
	used := int64(1 << 20)
	for i, step := range steps {
		used += step
		days[i] = DayUse{MeasuredAt: at.Add(-time.Duration(len(steps)-1-i) * oneDay).UTC(), UsedKB: used}
	}
	for i := range days {
		days[i].AvailKB = left + used - days[i].UsedKB
	}
	return days
}

func judgeFull(uses map[string][]DayUse, places ...string) Verdict {
	m := server("web", 0)
	m.Uses = uses
	var parts []string
	for _, place := range places {
		parts = append(parts, fmt.Sprintf(`{"mount_point":%q,"total_kb":1000,"usage_percent":50,"used_kb":500,"available_kb":500}`, place))
	}
	m.Latest["system"] = sampleAt(`{"disk":[`+strings.Join(parts, ",")+`]}`, testNow)
	return check{CheckDiskFull, judgeDiskFull}.decide(scene{at: testNow, now: testNow}, &m)
}

func TestDiskFull(t *testing.T) {
	const growingNote, flatNote = "日もちます（/）", "空きが無くなる増え方ではありません"
	days := func(left int64, steps ...int64) []DayUse { return daysOf(testNow, left, steps...) }
	old := func(ago time.Duration) []DayUse { return growing(testNow.Add(-ago), 10, 100) }
	for _, tt := range []struct {
		name    string
		days    []DayUse
		state   State
		urgency Urgency
		note    string
	}{
		{"half a day left", growing(testNow, 10, 5), Act, Today, "あと 1 日以内に"},
		{"one day left", growing(testNow, 10, 10), Act, Today, "あと 1 日以内に"},
		{"seven days left", growing(testNow, 10, 70), Act, Soon, "あと約 7 日で"},
		{"eight days left", growing(testNow, 10, 80), Act, Later, "あと約 8 日で"},
		{"thirty days left", growing(testNow, 10, 300), Act, Later, "あと約 30 日で"},
		{"thirty-one days left", growing(testNow, 10, 310), OK, NoUrgency, "約 31 " + growingNote},
		{"more than a year left", growing(testNow, 10, 3660), OK, NoUrgency, flatNote},
		{"nothing grows", growing(testNow, 0, 5), OK, NoUrgency, flatNote},
		{"it shrinks", growing(testNow, -10, 5), OK, NoUrgency, flatNote},
		{"no space left", growing(testNow, 0, 0), Act, Today, "空きがありません（/）"},
		{"no space left on the first day", days(0, 0), Act, Today, "空きがありません（/）"},
		{"one big day, then flat", days(50, 0, 0, 0, 5000, 0, 0, 0, 0), OK, NoUrgency, flatNote},
		{"one big day today", days(50, 0, 0, 0, 0, 0, 0, 0, 5000), OK, NoUrgency, flatNote},
		{"one big day and a little every day", days(50, 0, 1, 1, 5000, 1, 1, 1, 1), OK, NoUrgency, "約 50 " + growingNote},
		{"two big days and a little every day", days(50, 0, 1, 1, 5000, 5000, 1, 1, 1), OK, NoUrgency, "約 50 " + growingNote},
		{"grows on three days", days(50, 0, 0, 10, 0, 10, 0, 10, 0), OK, NoUrgency, flatNote},
		{"grows on working days", days(50, 0, 10, 10, 0, 0, 10, 10, 10), Act, Later, "あと約 8 日で"},
		{"cleaned up today", days(50, 0, 10, 10, 10, 10, 10, 10, -60), OK, NoUrgency, flatNote},
		{"cleaned up once, and it goes on", days(50, 0, 30, 30, -20, 30, 30, 30, 30), Act, Soon, "あと約 2 日で"},
		{"four days are too few", days(50, 0, 10, 10, 10, 10), Unknown, NoUrgency, noteFewDays},
		{"a week between two reports", []DayUse{{testNow.Add(-7 * oneDay), 100, 100}, {testNow, 150, 50}}, Unknown, NoUrgency, noteFewDays},
		{"a week between two reports, it grows slowly", []DayUse{{testNow.Add(-7 * oneDay), 100, 100}, {testNow, 110, 90}}, OK, NoUrgency, flatNote},
		{"a week between two reports, nothing grows", []DayUse{{testNow.Add(-7 * oneDay), 150, 50}, {testNow, 150, 50}}, OK, NoUrgency, flatNote},
		{"five days are enough", days(50, 0, 10, 10, 10, 10, 10), Act, Soon, "あと約 5 日で"},
		{"measured 35 hours ago", old(35 * time.Hour), Act, Later, "あと約 9 日で"},
		{"measured 5 days ago, still bad", old(5 * oneDay), Act, Soon, "あと約 5 日で無くなりそうです（/）（12月20日"},
		{"should be full by now", old(11 * oneDay), Act, Today, "もう無いかもしれません（/）（12月14日"},
		{"flat, but measured 37 hours ago", growing(testNow.Add(-37*time.Hour), 0, 50), Unknown, NoUrgency, noteMissing},
		{"never measured", nil, Unknown, NoUrgency, noteMissing},
	} {
		v := judgeFull(map[string][]DayUse{"/": tt.days}, "/")
		if v.State != tt.state || v.Urgency != tt.urgency || !strings.Contains(v.Note, tt.note) {
			t.Errorf("%s: %s %d %q", tt.name, v.State, v.Urgency, v.Note)
		}
		if v.State == Act && (v.Title == "" || v.Place != "/" || v.Due.IsZero()) {
			t.Errorf("%s: %+v", tt.name, v)
		}
		if v.State == Unknown && v.Missing != (tt.note == noteMissing) {
			t.Errorf("%s: missing = %v", tt.name, v.Missing) // 日数が足りないだけでは、「届いていません」の件にしない
		}
	}

	gb := int64(1 << 20)
	v := judgeFull(map[string][]DayUse{"/data": growing(testNow, gb*3/2, 18*gb)}, "/data")
	if v.Title != "webのディスク（/data）の空きが、あと約 12 日で無くなりそうです" || v.Detail != "この 7 日は、1 日に約 1.5 GB ずつ増えています。空きは 18 GB です。" || !v.Due.Equal(testNow.Add(12*oneDay)) {
		t.Errorf("v = %+v", v)
	}
}

func TestDiskFullOfManyPlaces(t *testing.T) {
	flat, short, soon, late := growing(testNow, 0, 50), growing(testNow, 0, 50)[5:], growing(testNow, 10, 50), growing(testNow, 10, 200)
	for _, tt := range []struct {
		name   string
		uses   map[string][]DayUse
		places []string
		state  State
		note   string
	}{
		{"the first one to be full", map[string][]DayUse{"/a": late, "/b": soon, "/c": flat}, []string{"/a", "/b", "/c"}, Act, "（/b）"},
		{"a new place", map[string][]DayUse{"/a": flat, "/b": short}, []string{"/a", "/b"}, Unknown, noteFewDays},
		{"a new place next to a bad one", map[string][]DayUse{"/a": soon, "/b": short}, []string{"/a", "/b"}, Act, "（/a）"},
		{"a place without a record", map[string][]DayUse{"/a": flat}, []string{"/a", "/b"}, Unknown, noteMissing},
		{"a drive that was pulled out", map[string][]DayUse{"/a": flat, "/b": soon}, []string{"/a"}, OK, ""},
		{"no list of places in the last report", map[string][]DayUse{"/a": flat, "/b": soon}, nil, Act, "（/b）"},
	} {
		if v := judgeFull(tt.uses, tt.places...); v.State != tt.state || !strings.Contains(v.Note, tt.note) {
			t.Errorf("%s: %s %q", tt.name, v.State, v.Note)
		}
	}
}

// 使用率の件は、いっぱいになりうる日で急ぎを決める。同じ場所の見込みも悪ければ、1 件にまとめる。
func TestDiskItemWithTheForecast(t *testing.T) {
	disk := func(percents ...int) Sample {
		var parts []string
		for i, p := range percents {
			parts = append(parts, fmt.Sprintf(`{"mount_point":"/%d","total_kb":1000,"usage_percent":%d}`, i, p))
		}
		return sampleAt(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[`+strings.Join(parts, ",")+`]}`, testNow)
	}
	held := map[TrackKey]Track{{Check: CheckDisk}: {Since: ago(time.Hour), Held: true, MeasuredAt: testNow}}
	flat := growing(testNow, 0, 50)
	for _, tt := range []struct {
		name    string
		disk    Sample
		uses    map[string][]DayUse
		urgency Urgency
		checks  []string // 最初の件の項目
		items   int
	}{
		{"it does not grow", disk(93), map[string][]DayUse{"/0": flat}, Later, []string{CheckDisk}, 1},
		{"97% is dealt with today", disk(97), map[string][]DayUse{"/0": flat}, Today, []string{CheckDisk}, 1},
		{"too few days", disk(93), map[string][]DayUse{"/0": flat[5:]}, Today, []string{CheckDisk}, 1},
		{"no record", disk(93), nil, Today, []string{CheckDisk}, 1},
		{"an old record", disk(93), map[string][]DayUse{"/0": growing(testNow.Add(-40*time.Hour), 0, 50)}, Today, []string{CheckDisk}, 1},
		{"a jump today", disk(93), map[string][]DayUse{"/0": daysOf(testNow, 70, 0, 0, 0, 0, 0, 0, 0, 100)}, Today, []string{CheckDisk}, 1},
		{"a jump yesterday", disk(93), map[string][]DayUse{"/0": daysOf(testNow, 70, 0, 0, 0, 0, 0, 0, 100, 0)}, Soon, []string{CheckDisk}, 1},
		{"it grows, the same place", disk(93), map[string][]DayUse{"/0": growing(testNow, 10, 50)}, Soon, []string{CheckDisk, CheckDiskFull}, 1},
		{"it grows, another place", disk(93, 60), map[string][]DayUse{"/0": flat, "/1": growing(testNow, 10, 200)}, Later, nil, 2},
		{"another place over the line grows", disk(95, 93), map[string][]DayUse{"/0": flat, "/1": daysOf(testNow, 70, 0, 0, 0, 0, 0, 0, 0, 100)}, Today, []string{CheckDisk}, 1},
	} {
		m := server("web", 0)
		m.Latest["system"], m.Uses, m.Tracks = tt.disk, tt.uses, held
		view := viewOf(everyone, Watcher{}, m)
		if len(view.Items) != tt.items || view.Items[0].Urgency != tt.urgency || tt.checks != nil && !slices.Equal(view.Items[0].Checks, tt.checks) {
			t.Errorf("%s: items = %+v", tt.name, view.Items)
			continue
		}
		if len(tt.checks) != 2 {
			continue
		}
		item := view.Items[0]
		if a, b := cellIn(view, "web", CheckDisk), cellIn(view, "web", CheckDiskFull); a.ItemKey != item.Key || b.ItemKey != item.Key || item.Key != "disk:web" {
			t.Errorf("%s: cells = %+v %+v", tt.name, a, b)
		}
		if item.Title != "webのディスク（/0）の空きが、あと約 5 日で無くなりそうです" || !strings.Contains(item.Detail, "ずつ増えています。空きは 50 KB です。いまは 93% まで使われています。") ||
			!strings.HasSuffix(item.Detail, "線の 92% を超えています。") || item.Due == "" || item.When != "数日のうちに" || !slices.Equal(item.AlertRules, []string{"disk_high"}) {
			t.Errorf("%s: item = %+v", tt.name, item)
		}
		// 片方を隠した人には、もう片方だけの件にする。
		for hidden, left := range map[string]string{CheckDisk: CheckDiskFull, CheckDiskFull: CheckDisk} {
			viewer := everyone
			viewer.Hidden = map[string]bool{hidden: true}
			got := viewOf(viewer, Watcher{}, m).Items
			if len(got) != 1 || !slices.Equal(got[0].Checks, []string{left}) || hidden == CheckDisk && strings.Contains(got[0].Detail, "93%") || hidden == CheckDiskFull && strings.Contains(got[0].Title, "日で") {
				t.Errorf("%s is hidden: %+v", hidden, got)
			}
		}
	}
}

func useIs(used, avail int64) map[string]string {
	return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":%d,"usage_percent":%d,"used_kb":%d,"available_kb":%d}]}`, used+avail, 100*used/(used+avail), used, avail)}
}

// 報告を流して、判定までつなぐ。5 分ごとの報告で、保存するのは 1 日 1 回だけ。
func TestDiskFullFromReports(t *testing.T) {
	b := newBench(t)
	b.history.Uses = nil
	b.machine.Report.Line = 2 * time.Hour // 1 時間ごとに流す
	delete(b.machine.NotMeasured, CheckDiskFull)
	used := int64(100_000)
	b.report(useIs(used, 200_000-used))
	saves := b.saves
	for i := 1; i <= 7*24; i++ {
		used += 100
		b.pass(time.Hour).report(useIs(used, 200_000-used))
		if i == 4*24 {
			b.expect("four days", CheckDiskFull, Unknown, noteFewDays)
		}
	}
	if got := b.saves - saves; got != 7 {
		t.Errorf("%d saves in 7 days", got)
	}
	b.expect("seven days", CheckDiskFull, OK, "約 35 日もちます")
	for range 6 * 24 {
		used += 100
		b.pass(time.Hour).report(useIs(used, 200_000-used))
	}
	want := fmt.Sprintf("あと約 %d 日で", (200_000-used+1200)/2400)
	b.expect("thirteen days", CheckDiskFull, Act, want)
	if n := len(b.history.Uses["/"]); n > 10 {
		t.Errorf("%d days are kept", n)
	}
	b.restart()
	b.expect("restarted", CheckDiskFull, Act, want)
	if last := b.history.Uses["/"]; !last[len(last)-1].MeasuredAt.Equal(b.now) {
		t.Errorf("the last value after a restart = %+v", last[len(last)-1])
	}

	// 遅れて届いた報告は、測った日に入り、最後の点にならない。
	b.deliver(useIs(1, 199_999), b.now.Add(-30*time.Hour), b.now.Add(time.Minute))
	b.expect("a late report", CheckDiskFull, Act, want)
	// 読めない・欄の無い報告が続いても、件は残る。ずっと後の直った値で消える。
	for _, raw := range []string{failed, "null", "{}", `{"disk":[]}`, `{"disk":[{"mount_point":"/","total_kb":10,"usage_percent":3}]}`, `{"disk":[{"mount_point":"/","total_kb":10,"used_kb":0,"available_kb":0}]}`} {
		b.pass(time.Hour).report(map[string]string{"system": raw})
		b.expect(raw, CheckDiskFull, Act, "無くなりそうです")
	}
	b.pass(time.Hour).report(useIs(50_000, 900_000))
	b.expect("cleaned up", CheckDiskFull, OK, "空きが無くなる増え方ではありません")
}

// 量の欄を送らない端末は、36 時間で「届いていません」の件になる（ずっと「分からない」のままにしない）。
func TestDiskFullWithoutTheAmounts(t *testing.T) {
	b := newBench(t)
	b.history.Uses = nil
	delete(b.machine.NotMeasured, CheckDiskFull)
	for range 37 {
		b.report(diskAndMemory)
		b.pass(time.Hour)
	}
	b.report(diskAndMemory)
	b.expect("no amounts", CheckDiskFull, Unknown, noteMissing)
	if item, ok := b.item("missing"); !ok || !slices.Contains(item.Checks, CheckDiskFull) {
		t.Errorf("item = %+v", item)
	}
}

var diskAndMemory = map[string]string{"system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":1}]}`}

func TestUsesAreLimited(t *testing.T) {
	var h History
	drives := func(from, n int) []byte {
		var parts []string
		for i := range n {
			parts = append(parts, fmt.Sprintf(`{"mount_point":"/%s%d","total_kb":1000,"used_kb":1,"available_kb":1,"usage_percent":1}`, strings.Repeat("x", 300), from+i))
		}
		return []byte(`{"disk":[` + strings.Join(parts, ",") + `]}`)
	}
	for i := range 40 {
		h.AddUses(drives(i*50, 100), testNow.Add(time.Duration(i)*oneDay), testNow.Add(time.Duration(i)*oneDay))
	}
	raw, err := json.Marshal(h.Uses)
	if err != nil || len(h.Uses) != maxTracks || len(raw) > 100<<10 {
		t.Errorf("%d places, %d bytes, %v", len(h.Uses), len(raw), err)
	}

	// 見張りの時計が進んでいた間の点は、直ったあとに捨てる。
	h = History{}
	h.AddUses([]byte(useIs(1, 9)["system"]), testNow.AddDate(1, 0, 0), testNow.AddDate(1, 0, 0))
	h.AddUses([]byte(useIs(2, 8)["system"]), testNow, testNow)
	if got := h.Uses["/"]; len(got) != 1 || got[0].UsedKB != 2 {
		t.Errorf("uses = %+v", got)
	}
	// ファイルから読んだ、使えない点。
	h.Uses = map[string][]DayUse{"/": {{MeasuredAt: testNow, UsedKB: 3, AvailKB: 1}, {}, {MeasuredAt: testNow.Add(-oneDay), UsedKB: -1}, {MeasuredAt: testNow.Add(-oneDay), UsedKB: 1}}, "/b": {}, "/c": nil}
	h.Tidy()
	if len(h.Uses) != 1 || len(h.Uses["/"]) != 2 || h.Uses["/"][1].UsedKB != 3 {
		t.Errorf("uses = %+v", h.Uses)
	}
}

// 抜いたドライブの点は、1 日より長く戻らなければ捨てる。読めない報告では捨てない。
func TestUsesOfADriveThatWasPulledOut(t *testing.T) {
	b := newBench(t)
	two := map[string]string{"system": `{"disk":[{"mount_point":"/","total_kb":10,"usage_percent":50,"used_kb":5,"available_kb":5},{"mount_point":"/usb","total_kb":10,"usage_percent":50,"used_kb":5,"available_kb":5}]}`}
	b.report(two)
	for range 30 {
		b.pass(time.Hour).report(map[string]string{"system": failed})
	}
	if len(b.history.Uses["/usb"]) == 0 {
		t.Fatal("forgotten while nothing could be read")
	}
	b.report(two)
	b.pass(23 * time.Hour).report(useIs(5, 5))
	if len(b.history.Uses["/usb"]) == 0 {
		t.Fatal("forgotten after 23 hours")
	}
	b.pass(2 * time.Hour).report(useIs(5, 5))
	if len(b.history.Uses["/usb"]) != 0 {
		t.Fatal("kept after 25 hours")
	}
}

func TestSizeText(t *testing.T) {
	for want, kb := range map[string]float64{"0 KB": 0, "999 KB": 999, "1 MB": 1000, "1.5 GB": 1.5 * (1 << 20), "14 GB": 14.2 * (1 << 20), "2.3 TB": 2.3 * (1 << 30), "5000 TB": 5000 * (1 << 30)} {
		if got := sizeText(kb); got != want {
			t.Errorf("sizeText(%v) = %q, want %q", kb, got, want)
		}
	}
}

// randomUses は、乱数で作ったディスクの量。正常と言ってよいのは、いまの報告の一覧にある場所の全部に、36 時間より新しい量があり、
// 5 日より長く見ていて、続いて増えていないとき。
func randomUses(rng *rand.Rand, m *Machine, fine map[string]bool) {
	pick := func(odds int) bool { return rng.Intn(odds) == 0 }
	ok := true
	m.Uses = map[string][]DayUse{}
	disk := readSystem(m.Latest["system"].Raw).disk
	names := disk.names()
	if !disk.listed() {
		names = []string{"/"}
	}
	for _, name := range names {
		at, steps, left := m.Report.LastAt, make([]int64, 8), int64(1000)
		if pick(10) {
			at = at.Add(-time.Duration([]int{20, 40, 200}[rng.Intn(3)]) * time.Hour)
		}
		if pick(10) {
			steps = steps[:1+rng.Intn(6)]
		}
		if pick(10) {
			for i := range steps {
				steps[i] = int64(1 + rng.Intn(100))
			}
		}
		if pick(30) {
			left = 0
		}
		if pick(30) {
			ok = false
			continue
		}
		m.Uses[name] = daysOf(at, left, steps...)
		total := int64(0)
		for _, s := range steps[1:] {
			total += s
		}
		quiet := total == 0 || float64(left)/(float64(total)/float64(len(steps)-1)) > 30
		ok = ok && left > 0 && testNow.Sub(at) <= 36*time.Hour && len(steps) >= 6 && !at.After(testNow.Add(futureMargin)) && (quiet || total > 0 && slices.Max(steps[1:]) > 0 && !allGrow(steps[1:], left))
	}
	fine[CheckDiskFull] = ok
}

// allGrow は、いちばん小さい増え方でも 30 日以内にいっぱいになるか。そうなら、どう数えても正常ではない。
func allGrow(steps []int64, left int64) bool { return slices.Min(steps)*30 >= left }

// 使い方の決まった場所に、時刻のずれた報告を何週間も流す。件は、出るべき物だけが出て、点いたり消えたりしない。
func TestDiskFullDoesNotFlicker(t *testing.T) {
	const gb = 1 << 20
	day := func(at time.Time) float64 { return at.Sub(testNow).Hours() / 24 }
	for _, tt := range []struct {
		name        string
		total       float64                                    // GB
		used        func(at time.Time, rng *rand.Rand) float64 // GB
		every       time.Duration
		days        int
		most, least int // 件が点いた回数
		end         State
	}{
		{"cleaned up every Sunday", 100, func(at time.Time, _ *rand.Rand) float64 {
			sunday := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
			week := at.Sub(sunday).Hours() / 24 / 7
			return 40 + 35*(week-float64(int(week)))
		}, time.Hour, 60, 0, 0, OK},
		{"cleaned up every Sunday night", 100, func(at time.Time, _ *rand.Rand) float64 {
			sunday := time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC)
			week := at.Sub(sunday).Hours() / 24 / 7
			return 40 + 35*(week-float64(int(week)))
		}, 20 * time.Minute, 40, 0, 0, OK},
		{"grows every second day", 300, func(at time.Time, _ *rand.Rand) float64 { return 100 + 10*float64(int(day(at)/2)) }, time.Hour, 30, 1, 1, Act},
		{"two drives in turn", 1000, func(at time.Time, _ *rand.Rand) float64 { return 500 + 300*float64(int(day(at))%2) }, time.Hour, 40, 0, 0, OK},
		{"half a GB of noise", 100, func(at time.Time, rng *rand.Rand) float64 { return 40 + day(at) + rng.Float64() - 0.5 }, 20 * time.Minute, 50, 1, 1, Act},
		{"two GB of noise", 100, func(at time.Time, rng *rand.Rand) float64 { return 40 + day(at) + 4*rng.Float64() - 2 }, time.Hour, 50, 1, 1, Act},
		{"grows and shrinks every night", 100, func(at time.Time, _ *rand.Rand) float64 { return 40 + day(at) + 3*float64(at.Hour())/24 }, time.Hour, 50, 1, 1, Act},
		{"a backup of 20 GB every night", 100, func(at time.Time, _ *rand.Rand) float64 {
			used := 25 + day(at)
			if at.Hour() < 2 {
				used += 20
			}
			return used
		}, time.Hour, 50, 1, 1, Act},
		{"two GB of noise, every 5 minutes", 100, func(at time.Time, rng *rand.Rand) float64 { return 45 + day(at) + 4*rng.Float64() - 2 }, fiveMinutes, 35, 1, 1, Act},
		{"noise only", 100, func(_ time.Time, rng *rand.Rand) float64 { return 85 + 4*rng.Float64() }, time.Hour, 60, 0, 0, OK},
		{"one report a week", 100, func(time.Time, *rand.Rand) float64 { return 50 }, 7*oneDay + 90*time.Minute, 100, 0, 0, Unknown}, // 最後の点が 36 時間より古い
		{"a big file on a PC that is on twice a week", 500, func(at time.Time, _ *rand.Rand) float64 {
			used := 300 + 0.02*day(at)
			if day(at) > 30 {
				used += 50
			}
			return used
		}, 84 * time.Hour, 60, 0, 0, OK},
	} {
		b := newBench(t)
		b.history.Uses = nil
		b.machine.Report.Line = max(3*time.Hour, 2*tt.every)
		delete(b.machine.NotMeasured, CheckDiskFull)
		rng := rand.New(rand.NewSource(1))
		times, was := 0, false
		for b.now.Sub(testNow) < time.Duration(tt.days)*oneDay {
			b.pass(tt.every)
			used := int64(tt.used(b.now.UTC(), rng) * gb)
			b.report(useIs(used, int64(tt.total*gb)-used))
			if rng.Intn(400) == 0 {
				b.restart()
			}
			m := b.machine
			b.history.Fill(&m)
			on := judgeDiskFull(scene{at: b.now, now: b.now}, &m).State == Act
			if on && !was {
				times++
			}
			was = on
		}
		if times < tt.least || times > tt.most {
			t.Errorf("%s: %d times, want %d to %d", tt.name, times, tt.least, tt.most)
		}
		if tt.end == Unknown {
			b.pass(40 * time.Hour)
			b.machine.Report.Line = 7 * oneDay
		}
		b.expect(tt.name, CheckDiskFull, tt.end, "")
	}
}

// 件にした場所を片付けたら、空きが十分に増えたときはすぐ消え、少しだけのときは、増え方が収まってから消える。
func TestDiskFullAfterACleanUp(t *testing.T) {
	for _, tt := range []struct {
		name    string
		removed int64
		hours   int // 消えるまで
	}{{"a lot", 1800, 1}, {"enough", 900, 24}, {"a little", 100, 72}} {
		b := newBench(t)
		b.machine.Report.Line = 3 * time.Hour
		delete(b.machine.NotMeasured, CheckDiskFull)
		b.history.Uses = map[string][]DayUse{"/": growing(testNow.Add(-time.Hour), 20, 100)}
		last := b.history.Uses["/"][7]
		b.report(useIs(last.UsedKB, 100))
		b.expect(tt.name, CheckDiskFull, Act, "あと約 5 日で")
		for i := 1; i <= 100; i++ {
			b.pass(time.Hour).report(useIs(last.UsedKB-tt.removed, 100+tt.removed))
			if i%7 == 0 {
				b.restart()
			}
			want := Act
			if i >= tt.hours {
				want = OK
			}
			if cell := b.expect(fmt.Sprintf("%s, %d hours later", tt.name, i), CheckDiskFull, want, ""); cell.State != want {
				break
			}
		}
	}
}

// 抜いたドライブの件は、そのあと収集が失敗しても戻らない。読めていない場所があったなら、正常とも言わない。
func TestDiskFullWhenTheListFails(t *testing.T) {
	place := func(name string, used, avail int) string {
		return fmt.Sprintf(`{"mount_point":%q,"total_kb":1000,"usage_percent":1,"used_kb":%d,"available_kb":%d}`, name, used, avail)
	}
	list := func(parts ...string) map[string]string {
		return map[string]string{"system": `{"disk":[` + strings.Join(parts, ",") + `]}`}
	}
	b := newBench(t)
	delete(b.machine.NotMeasured, CheckDiskFull)
	last := testNow.Add(-time.Hour)
	b.history.Uses = map[string][]DayUse{"/": growing(last, 0, 500), "/usb": growing(last, 10, 50)}
	b.report(list(place("/", 1<<20, 500), place("/usb", 1<<20+70, 50)))
	b.expect("both", CheckDiskFull, Act, "（/usb）")
	b.pass(fiveMinutes).report(map[string]string{"system": failed})
	b.expect("failed while it was there", CheckDiskFull, Act, "（/usb）")
	b.pass(fiveMinutes).report(list(place("/", 1<<20, 500)))
	b.expect("pulled out", CheckDiskFull, OK, "")
	b.pass(fiveMinutes).report(map[string]string{"system": failed})
	b.expect("failed after that", CheckDiskFull, OK, "")
	b.pass(fiveMinutes).report(list(place("/", 1<<20, 500), `{"mount_point":"/data","total_kb":1000,"usage_percent":1}`))
	b.expect("a place without the amounts", CheckDiskFull, Unknown, noteMissing)
	b.pass(fiveMinutes).report(map[string]string{"system": failed})
	b.expect("failed after that too", CheckDiskFull, Unknown, noteMissing)
}

// 使用率の件の急ぎ。もう 1 日同じだけ増えたらいっぱいになる場所・読めなくなった場所・見込みを隠した人。
func TestUrgencyOfAFullDisk(t *testing.T) {
	flat := growing(testNow, 0, 50)
	see := func(viewer Viewer, disk string, uses map[string][]DayUse, places ...string) Urgency {
		t.Helper()
		m := server("web", 0)
		m.Latest["system"] = sampleAt(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[`+disk+`]}`, testNow)
		m.Uses, m.Tracks = uses, map[TrackKey]Track{{Check: CheckDisk}: {Since: ago(time.Hour), Held: true, MeasuredAt: testNow}}
		for _, place := range places {
			m.Tracks[placeKey(place)] = Track{Since: ago(time.Hour), Held: true, MeasuredAt: testNow, Value: 93}
		}
		for _, item := range viewOf(viewer, Watcher{}, m).Items {
			if item.Checks[0] == CheckDisk {
				return item.Urgency
			}
		}
		t.Fatal("no item")
		return NoUrgency
	}
	const a, b, unreadB = `{"mount_point":"/a","total_kb":1000,"usage_percent":95}`, `,{"mount_point":"/b","total_kb":1000,"usage_percent":93}`, `,{"mount_point":"/b","total_kb":1000}`
	if got := see(everyone, a, map[string][]DayUse{"/a": flat}, "/a"); got != Later {
		t.Errorf("flat = %d", got)
	}
	hidden := everyone
	hidden.Hidden = map[string]bool{CheckDiskFull: true}
	if got := see(hidden, a, map[string][]DayUse{"/a": flat}, "/a"); got != Today {
		t.Errorf("the forecast is hidden = %d", got)
	}
	// 前の日の点から 1 日半かけて 60 増え、残りは 50。1 日の速さに直すと 1 日より長くもつように見える。
	jump := []DayUse{}
	for i := 7; i >= 2; i-- {
		jump = append(jump, DayUse{MeasuredAt: testNow.Add(-time.Duration(i) * oneDay), UsedKB: 1000, AvailKB: 110})
	}
	jump = append(jump[:5], DayUse{MeasuredAt: testNow.Add(-36 * time.Hour), UsedKB: 1000, AvailKB: 110}, DayUse{MeasuredAt: testNow, UsedKB: 1060, AvailKB: 50})
	if got := see(everyone, a, map[string][]DayUse{"/a": jump}, "/a"); got != Today {
		t.Errorf("a jump = %d", got)
	}
	uses := map[string][]DayUse{"/a": flat, "/b": growing(testNow, 10, 400)}
	uses["/b"][7].AvailKB = 60
	if readable, not := see(everyone, a+b, uses, "/a", "/b"), see(everyone, a+unreadB, uses, "/a", "/b"); readable != Soon || not != Soon {
		t.Errorf("another place grows = %d, unreadable = %d", readable, not)
	}
}

// 最後の値の控えが、記録より古いまま起動しても、記録の新しい点を捨てない。
func TestSeedKeepsNewerUses(t *testing.T) {
	h := History{Uses: map[string][]DayUse{"/": growing(testNow, 10, 100)}}
	old := testNow.Add(-3 * oneDay)
	h.Seed(map[string]Sample{"system": sampleAt(fineSystem, old)}, old)
	if days := h.Uses["/"]; len(days) != 8 || !days[7].MeasuredAt.Equal(testNow) {
		t.Errorf("uses = %+v", days)
	}
}

// 週に 1 日だけ使う PC。増えていて 30 日以内に無くなる速さなら「分からない」、増えていなければ正常のまま。
func TestDiskFullOnAPCThatIsOnOnceAWeek(t *testing.T) {
	const gb = 1 << 20
	for _, tt := range []struct {
		name   string
		perDay int64 // GB
		want   State
	}{{"it grows", 2, Unknown}, {"nothing grows", 0, OK}} {
		b := newBench(t)
		b.history.Uses = nil
		b.machine.Report.Line = 2 * time.Hour
		delete(b.machine.NotMeasured, CheckDiskFull)
		for week := range int64(8) {
			for hour := range 9 {
				b.now = testNow.Add(time.Duration(week)*7*oneDay + time.Duration(hour)*time.Hour)
				used := (180 + tt.perDay*7*week) * gb
				b.report(useIs(used, 300*gb-used))
				if left := 300*gb - used; week > 0 && (tt.perDay == 0 || left <= 30*tt.perDay*gb) {
					b.expect(fmt.Sprintf("%s, week %d", tt.name, week), CheckDiskFull, tt.want, "")
				}
			}
		}
	}
}
