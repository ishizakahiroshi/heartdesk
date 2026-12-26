package attention

import (
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// otherCheck は、作った項目のほかに、乱数で決めた答えを返す項目。
const otherCheck = "other"

const fiveMinutes = 5 * time.Minute

func TestMemory(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(41.26))
	b.expect("normal", CheckMemory, OK, "41.3%")
	b.pass(fiveMinutes).report(memoryIs(93))
	if cell := b.expect("just over the line", CheckMemory, OK, "93%（1 分以内から）"); cell.Text != "正常" {
		t.Errorf("cell = %+v", cell)
	}
	b.pass(3 * time.Minute)
	b.expect("3 minutes later", CheckMemory, OK, "93%（3 分前から）")
	b.pass(2 * time.Minute).report(memoryIs(94))
	b.pass(fiveMinutes).report(memoryIs(93))
	// 報告と報告の間に時間が過ぎただけでは、件にしない（知らせも、報告が届くまで鳴らない）。
	b.pass(6 * time.Minute)
	b.expect("16 minutes, no new report", CheckMemory, OK, "93%（16 分前から）")
	b.report(memoryIs(93.5))
	b.expect("16 minutes, a new report", CheckMemory, Act, "93.5%")
	item, _ := b.item(CheckMemory)
	if item.Title != "webのメモリが、93.5% まで使われています" || item.Detail != "14:05 から、線の 90% を超えています。" || item.Urgency != Soon || item.When != "数日のうちに" ||
		item.Since != "2026-12-25T14:05:00+09:00" || item.SinceAtLeast || !slices.Equal(item.AlertRules, []string{"memory_high"}) {
		t.Errorf("item = %+v", item)
	}

	// 件にしたあとは、読めなくなっても・古くなっても・起動し直しても、戻った値が届くまで残る。
	b.pass(fiveMinutes).report(map[string]string{"system": failed})
	b.restart()
	b.expect("failing", CheckMemory, Act, "93.5%（14:21 の値）")
	b.pass(50 * time.Hour).report(map[string]string{"system": `{"cpu":{"usage_percent":1}}`})
	b.expect("no memory in the report for two days", CheckMemory, Act, "93.5%（12月25日 14:21 の値）")
	if item, _ := b.item(CheckMemory); !strings.HasSuffix(item.Detail, "最後に見たのは 12月25日 14:21 です。") {
		t.Errorf("item = %+v", item)
	}
	b.deliver(memoryIs(10), b.now.Add(-time.Hour), b.now.Add(time.Second)) // いま持っている値より古い
	b.expect("an old low value arrives", CheckMemory, Act, "93.5%")
	b.pass(fiveMinutes).report(memoryIs(89.9))
	b.expect("below the line", CheckMemory, OK, "89.9%")

	for _, tt := range []struct {
		name, raw string
	}{
		{"missing", ""}, {"failed", failed}, {"null", "null"}, {"no section", `{"cpu":{"usage_percent":1}}`}, {"no value", `{"memory":{"total_kb":10}}`}, {"not a number", `{"memory":{"usage_percent":"41"}}`},
		{"zero of an unreadable total", `{"memory":{"usage_percent":0,"total_kb":0}}`},
	} {
		m := server("web", time.Minute)
		delete(m.Latest, "system")
		if tt.raw != "" {
			m.Latest["system"] = sampleAt(tt.raw, ago(time.Minute))
		}
		if v := (check{CheckMemory, judgeMemory}).decide(scene{at: testNow, now: testNow}, &m); v.State != Unknown || !v.Missing || v.Note != noteMissing {
			t.Errorf("%s = %+v", tt.name, v)
		}
	}
}

// 97% 以上は待たない。件にしたら、97% を少し下回っただけでは消さない（境目で点いたり消えたりしない）。
func TestFullMemoryAndDiskDoNotWait(t *testing.T) {
	b := newBench(t)
	both := func(percent float64) map[string]string {
		return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":99},"memory":{"usage_percent":%v},"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":%v}]}`, percent, percent)}
	}
	b.report(both(96.9))
	b.expect("96.9%", CheckMemory, OK, "96.9%（")
	b.expect("96.9%", CheckDisk, OK, "96.9%（")
	b.pass(fiveMinutes).report(both(97))
	b.expect("97%", CheckMemory, Act, "97%")
	b.expect("97%", CheckDisk, Act, "97%")
	b.expect("CPU waits", CheckLoad, OK, "CPU 99%（少なくとも 5 分前から）")
	for _, check := range []string{CheckMemory, CheckDisk} {
		if item, _ := b.item(check); item.Urgency != Today {
			t.Errorf("item = %+v", item)
		}
	}
	b.pass(time.Minute).report(both(96.5))
	b.expect("back to 96.5%", CheckMemory, Act, "96.5%")
	if item, _ := b.item(CheckMemory); item.Urgency != Soon {
		t.Errorf("item = %+v", item)
	}
	// 値の控えのほうが記録より古い（控えを保存できていなかった）なら、低い値でも記録を信じる。
	m := server("web", time.Minute)
	m.Tracks = map[TrackKey]Track{{Check: CheckMemory}: {Since: ago(time.Hour), Value: 95, MeasuredAt: ago(30 * time.Second), Held: true}}
	if v := (check{CheckMemory, judgeMemory}).decide(scene{at: testNow, now: testNow}, &m); v.State != Act || !strings.HasPrefix(v.Note, "95%") {
		t.Errorf("a record that is newer than the value = %+v", v)
	}
	// 線を 97% より上に決めてあれば、その線で見る。
	b = newBench(t)
	b.machine.Levels[MetricMemory] = Level{RuleID: "memory_high", Threshold: 99, Sustain: 15 * time.Minute}
	b.report(both(98))
	b.expect("98% with the line at 99%", CheckMemory, OK, "98%")
	b.pass(time.Minute).report(both(99))
	b.expect("99%", CheckMemory, Act, "99%")
	if item, _ := b.item(CheckMemory); len(item.AlertRules) != 0 {
		t.Errorf("an alert that is off is named: %+v", item)
	}
}

// 戻る線があれば、件にしたあとは、それを下回るまで残す。件にする前は、線だけで見る。
func TestRecoveryLine(t *testing.T) {
	b := newBench(t)
	b.machine.Levels[MetricDisk] = Level{RuleID: "disk_high", On: true, Threshold: 70, Recovery: 65, Sustain: fiveMinutes}
	disk := func(percent float64) map[string]string {
		return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":%v}]}`, percent)}
	}
	step := func(name string, percent float64, state State, note string) {
		t.Helper()
		b.pass(fiveMinutes).report(disk(percent))
		b.expect(name, CheckDisk, state, note)
	}
	step("over", 71, OK, "71%（")
	step("between the lines, not an item yet", 68, OK, "68%")
	step("over again", 72, OK, "72%（1 分以内から）")
	step("over for 5 minutes", 71, Act, "71%")
	step("between the lines", 66, Act, "66%")
	if item, _ := b.item(CheckDisk); item.Detail != "14:15 から、線の 70% を超え、まだ 65% を下回っていません。" || item.Title != "webのディスク（/）が、66% まで使われています" || item.Urgency != Later { // 増えていない
		t.Errorf("item = %+v", item)
	}
	b.restart()
	step("on the recovery line, restarted", 65, Act, "65%")
	step("below the recovery line", 64, OK, "64%")
	step("between the lines again", 68, OK, "68%")
}

// 測れなかった間の扱いは、知らせの判定と同じ。短い失敗では数え直さず、1 時間より長ければ数え直す。
func TestUnreadableWhileOverTheLine(t *testing.T) {
	bad := map[string]string{"system": failed}
	b := newBench(t)
	b.report(memoryIs(41))
	for i := range 3 { // 5 分おきに、読めたり読めなかったり
		b.pass(fiveMinutes).report(memoryIs(93))
		if i < 2 {
			b.expect("over", CheckMemory, OK, "93%")
			b.pass(fiveMinutes).report(bad)
			b.expect("unreadable for a moment", CheckMemory, Unknown, noteMissing)
		}
	}
	b.expect("20 minutes with failures", CheckMemory, Act, "93%")

	b = newBench(t)
	b.report(memoryIs(41))
	b.pass(fiveMinutes).report(memoryIs(93))
	for range 12 {
		b.pass(fiveMinutes).report(bad)
	}
	b.pass(fiveMinutes).report(memoryIs(93))
	b.expect("unreadable for an hour", CheckMemory, OK, "93%（1 分以内から）")
	b.pass(15 * time.Minute).report(memoryIs(93))
	b.expect("then 15 minutes", CheckMemory, Act, "93%")
	if item, _ := b.item(CheckMemory); !item.SinceAtLeast || item.Since != "2026-12-25T15:10:00+09:00" {
		t.Errorf("item = %+v", item)
	}

	// 測れない日が続いたあとの 1 回目で、何日も前からとは言わない。待つ秒数が 1 時間より長ければ、その長さまで待つ。
	b = newBench(t)
	b.machine.Levels[MetricMemory] = Level{Threshold: 90, Sustain: 3 * time.Hour}
	b.report(memoryIs(93))
	b.pass(fiveMinutes).report(bad)
	b.pass(170 * time.Minute).report(memoryIs(93))
	b.expect("unreadable for less than the wait", CheckMemory, OK, "93%（少なくとも 2 時間 55 分前から）")
	b.pass(fiveMinutes).report(bad)
	b.pass(72 * time.Hour).report(memoryIs(93))
	b.expect("after three days", CheckMemory, OK, "93%（1 分以内から）")
}

// 線を変えた直後・記録の無いときは、「少なくとも」と書く。
func TestLineChange(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(85))
	for range 5 {
		b.pass(fiveMinutes).report(memoryIs(85))
	}
	b.machine.Levels[MetricMemory] = Level{Threshold: 80, Sustain: 15 * time.Minute}
	b.pass(2 * time.Minute)
	b.expect("before the next report", CheckMemory, OK, "85%（少なくとも 2 分前から）")
	for range 4 {
		b.pass(fiveMinutes).report(memoryIs(85))
	}
	b.expect("lower line", CheckMemory, Act, "85%")
	if item, _ := b.item(CheckMemory); !item.SinceAtLeast || item.Since != "2026-12-25T14:32:00+09:00" || item.Detail != "少なくとも 14:32 から、線の 80% を超えています。" {
		t.Errorf("item = %+v", item)
	}
	b.machine.Levels[MetricMemory] = Level{Threshold: 90, Sustain: 15 * time.Minute}
	b.expect("higher line", CheckMemory, OK, "85%")
	b.pass(fiveMinutes).report(memoryIs(91))
	b.expect("over the higher line, still the same item", CheckMemory, Act, "91%")
	b.machine.Levels = nil
	b.expect("no line", CheckMemory, Unknown, noteNoLine)
	b.expect("no line", CheckDisk, Unknown, noteNoLine)
	b.expect("no line", CheckLoad, Unknown, noteNoLine)
}

func TestValuesGrowOld(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(41))
	other := map[string]string{"services": services(map[string]string{"nginx": "active"})}
	b.pass(30 * time.Minute).report(other)
	for _, check := range []string{CheckMemory, CheckDisk, CheckLoad} {
		b.expect("30 minutes", check, OK, "%")
	}
	b.pass(time.Second).report(other)
	for _, check := range []string{CheckMemory, CheckDisk, CheckLoad} {
		if cell := b.expect("more than 30 minutes", check, Unknown, noteMissing); cell.LastText != "正常" || cell.LastAt != "2026-12-25T14:00:00+09:00" {
			t.Errorf("%s = %+v", check, cell)
		}
	}
}

// ディスクは、いちばん埋まった場所で見る。読めない場所があれば、正常とは言わない。
func TestDisk(t *testing.T) {
	disk := func(places string) map[string]string {
		return map[string]string{"system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[` + places + "]}"}
	}
	place := func(name string, percent any) string {
		return fmt.Sprintf(`{"mount_point":%q,"total_kb":1000,"usage_percent":%v}`, name, percent)
	}
	b := newBench(t)
	step := func(name string, state State, note string, places ...string) {
		t.Helper()
		b.pass(fiveMinutes).report(disk(strings.Join(places, ",")))
		b.expect(name, CheckDisk, state, note)
	}
	step("normal", OK, "50%", place("/", 40), place("/data", 50))
	step("one place has no value", Unknown, noteMissing, place("/", 40), `{"mount_point":"/data","total_kb":1000}`)
	step("one place has no size", Unknown, noteMissing, place("/", 40), `{"mount_point":"/data","usage_percent":3}`)
	step("no size at all is not a place", OK, "40%", place("/", 40), `{"mount_point":"/proc","total_kb":0,"usage_percent":0}`)
	step("no place", Unknown, noteMissing)

	step("over", OK, "93%（", place("/", 40), place("/data", 93))
	step("5 minutes", OK, "93%（", place("/", 40), place("/data", 93))
	step("10 minutes, another place is unreadable", Unknown, noteMissing, `{"mount_point":"/","total_kb":1000}`, place("/data", 93))
	step("15 minutes", Act, "94%", place("/", 40), place("/data", 94))
	item, _ := b.item(CheckDisk)
	if item.Title != "webのディスク（/data）が、94% まで使われています" || item.Since != "2026-12-25T14:30:00+09:00" || !slices.Equal(item.AlertRules, []string{"disk_high"}) || item.Urgency != Today {
		t.Errorf("item = %+v", item)
	}
	step("the full place is unreadable", Act, "94%", place("/", 40), `{"mount_point":"/data","total_kb":1000}`)
	if item, _ = b.item(CheckDisk); !strings.Contains(item.Title, "/data") || !strings.Contains(item.Detail, "最後に見たのは") {
		t.Errorf("item = %+v", item)
	}
	step("the whole list is missing", Act, "94%（")
	// 別の場所が線を超えて、前の場所が下がった。いつからかは、その場所の物を書く。
	step("another place", Act, "96%", place("/", 96), place("/data", 40))
	if item, _ = b.item(CheckDisk); !strings.Contains(item.Title, "（/）") || item.Since != "2026-12-25T15:00:00+09:00" {
		t.Errorf("item = %+v", item)
	}
	step("the full place is removed", OK, "40%", place("/data", 40))
	// 外したドライブは、覚えているが、いまの答えには出さない。戻ったら続きから数え、1 日たったら忘れる。
	step("removed, and the list is unreadable", Unknown, noteMissing)
	step("it is back", Act, "96%", place("/", 96), place("/data", 40))
	if item, _ = b.item(CheckDisk); item.Since != "2026-12-25T15:00:00+09:00" {
		t.Errorf("item = %+v", item)
	}
	step("removed again", OK, "40%", place("/data", 40))
	b.pass(25 * time.Hour)
	step("a day later", OK, "40%", place("/data", 40))
	for name := range b.history.Tracks {
		if strings.HasPrefix(name, CheckDisk) {
			t.Errorf("still remembered: %s", name)
		}
	}
	step("back after a day", OK, "96%（", place("/", 96), place("/data", 40))
	for i := range maxGone + 10 {
		step("another name every time", OK, "40%", place("/", 40), place("/data", 40))
		step("another name every time", OK, "93%（", place("/", 40), place(fmt.Sprintf("/usb%d", i), 93))
	}
	step("the last one is removed", OK, "40%", place("/", 40))
	if n := len(b.history.subjects(CheckDisk)); n > maxGone {
		t.Errorf("%d removed drives are remembered", n)
	}
	step("a Windows drive", OK, "50%", place("C:", 50))
}

func TestLoad(t *testing.T) {
	system := func(cpu, swap, load5, temp float64) map[string]string {
		return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":%v},"swap":{"total_kb":10,"usage_percent":%v},"load":{"load5":%v},"host":{"cpu_cores":4},"thermal":{"cpu_package_temp_c":%v}}`, cpu, swap, load5, temp)}
	}
	b := newBench(t)
	run := func(name string, values map[string]string, state State, note string) {
		t.Helper()
		for range 4 {
			b.pass(fiveMinutes).report(values)
		}
		b.expect(name, CheckLoad, state, note)
	}
	run("normal: the one nearest to its line", system(10, 30, 1, 40), OK, "スワップ 30%")
	run("everything is over", system(90, 60, 9, 91), Act, "CPU 90%・スワップ 60%・負荷 2.25 倍・温度 91°C")
	item, _ := b.item(CheckLoad)
	if item.Title != "webのCPU・スワップ・負荷・温度が高いままです" || item.Urgency != Today || !slices.Equal(item.AlertRules, []string{"cpu_high", "swap_high", "load_high", "temp_high"}) ||
		!strings.HasPrefix(item.Detail, "CPUは 90% です。14:25 から、線の 85% を超えています。スワップは 60% です。") {
		t.Errorf("item = %+v", item)
	}
	if n := len(b.view().Items); n != 1 {
		t.Errorf("%d items for one server", n)
	}
	run("only swap", system(10, 60, 1, 40), Act, "スワップ 60%")
	if item, _ = b.item(CheckLoad); item.Urgency != Soon || item.Title != "webのスワップが高いままです" {
		t.Errorf("item = %+v", item)
	}
	run("normal again", system(10, 10, 1, 40), OK, "温度 40°C")

	// 切った知らせの指標は見ない。
	off := func(names ...string) {
		for _, name := range names {
			l := b.machine.Levels[name]
			l.On = false
			b.machine.Levels[name] = l
		}
	}
	off(MetricCPU)
	run("the CPU alert is off", system(99, 10, 1, 40), OK, "温度 40°C")
	off(MetricSwap, MetricTemp)
	run("only the load alert is on", system(99, 99, 1, 99), OK, "負荷 0.25 倍")
	run("and its value is missing", map[string]string{"system": `{"cpu":{"usage_percent":1},"swap":{"total_kb":10,"usage_percent":1}}`}, Unknown, noteMissing)
	off(MetricLoad)
	run("every alert is off", system(99, 99, 99, 99), Off, noteLoadOff)

	// スワップ・負荷・温度の無い台（PC など）。無い物は読まず、0 とも書かない。
	b = newBench(t)
	run("only the CPU", map[string]string{"system": `{"cpu":{"usage_percent":12},"memory":{"usage_percent":40}}`}, OK, "CPU 12%")
	run("no swap", map[string]string{"system": `{"cpu":{"usage_percent":12},"swap":{"total_kb":0,"usage_percent":0}}`}, OK, "CPU 12%")
	run("swap is full", system(12, 60, 1, 40), Act, "スワップ 60%")
	run("swap is removed", map[string]string{"system": `{"cpu":{"usage_percent":12},"swap":{"total_kb":0,"usage_percent":0}}`}, OK, "CPU 12%")
	run("a swap section without a value", map[string]string{"system": `{"cpu":{"usage_percent":12},"swap":{"total_kb":10}}`}, OK, "CPU 12%")
	run("no CPU", map[string]string{"system": `{"memory":{"usage_percent":40},"swap":{"total_kb":10,"usage_percent":1}}`}, Unknown, noteMissing)
	off(MetricCPU, MetricLoad)
	run("nothing that is watched exists here", map[string]string{"system": `{"cpu":{"usage_percent":12}}`}, Off, noteLoadNone)
	run("and the report fails", map[string]string{"system": failed}, Unknown, noteMissing)
	run("a zoned sensor", map[string]string{"system": `{"cpu":{"usage_percent":12},"thermal":{"zones":[{"type":"acpitz","temp_c":20},{"type":"x86_pkg_temp","temp_c":88}]}}`}, Act, "温度 88°C")
}

// 知らせの判定は、受け取ってから少しあとの時刻で数える。ちょうどの回に 1 秒足りなくても、同じ回に件にする。
func TestTheItemIsNotOneReportLaterThanTheAlert(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(93))
	b.pass(14*time.Minute + 59*time.Second).report(memoryIs(93))
	b.expect("one second short", CheckMemory, Act, "93%")
	b = newBench(t)
	b.report(memoryIs(93))
	b.pass(14*time.Minute + 50*time.Second).report(memoryIs(93))
	b.expect("ten seconds short", CheckMemory, OK, "93%")
}

// 溜まっていた報告がまとめて届いたとき、測った時刻ではなく、受け取った時刻で数える（知らせと同じ）。
func TestDelayedReportsAreCountedFromTheirArrival(t *testing.T) {
	b := newBench(t)
	b.report(memoryIs(41))
	b.pass(4 * time.Hour)
	for i := range 47 {
		b.deliver(memoryIs(93), b.now.Add(-4*time.Hour).Add(time.Duration(i+1)*fiveMinutes), b.now.Add(time.Duration(i)*time.Second))
	}
	b.pass(time.Minute)
	b.expect("three hours of reports in one minute", CheckMemory, OK, "93%（少なくとも 1 分前から）")
	b.pass(14 * time.Minute).report(memoryIs(93))
	b.expect("15 minutes later", CheckMemory, Act, "93%")
}

func disksAre(places map[string]string) map[string]string {
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(places)) {
		if places[name] == "" {
			parts = append(parts, fmt.Sprintf(`{"mount_point":%q,"total_kb":1000}`, name)) // 使用率の欄が無い
		} else {
			parts = append(parts, fmt.Sprintf(`{"mount_point":%q,"total_kb":1000,"usage_percent":%s}`, name, places[name]))
		}
	}
	return map[string]string{"system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[` + strings.Join(parts, ",") + "]}"}
}

// 戻る線を待つのは、件になった場所だけ。線を超えたことの無い場所が 2 つの線の間にあっても、件を残さない。
func TestRecoveryLineOfEachPlace(t *testing.T) {
	b := newBench(t)
	b.machine.Levels[MetricDisk] = Level{RuleID: "disk_high", On: true, Threshold: 70, Recovery: 65, Sustain: fiveMinutes}
	step := func(name string, state State, title string, places map[string]string) {
		t.Helper()
		b.pass(fiveMinutes).report(disksAre(places))
		b.expect(name, CheckDisk, state, "%")
		if item, _ := b.item(CheckDisk); !strings.Contains(item.Title, title) || (item.Title == "") != (state == OK) {
			t.Errorf("%s: item = %+v", name, item)
		}
		b.restart()
		b.expect(name+", restarted", CheckDisk, state, "%")
	}
	step("over", OK, "", map[string]string{"/": "80", "/data": "66"})
	step("5 minutes", Act, "（/）が、80%", map[string]string{"/": "80", "/data": "66"})
	step("cleaned; the other was never over", OK, "", map[string]string{"/": "30", "/data": "66"})
	step("still nothing", OK, "", map[string]string{"/": "30", "/data": "69"})

	step("over again", OK, "", map[string]string{"/": "80", "/data": "66"})
	step("both", Act, "（/）が、80%", map[string]string{"/": "80", "/data": "71"})
	// いちばん埋まった場所ではなく、線を超えていた場所を書く。
	step("between the lines", Act, "（/data）が、66%", map[string]string{"/": "30", "/data": "66", "/x": "69"})
	step("below the recovery line", OK, "", map[string]string{"/": "30", "/data": "64", "/x": "69"})
}

// 片付いた場所の古い値を、ほかの場所を読めないからと残さない。読めない場所が件になっていたなら、その場所で残す。
func TestAnUnreadablePlaceDoesNotKeepAnother(t *testing.T) {
	b := newBench(t)
	step := func(name string, state State, note string, places map[string]string) {
		t.Helper()
		b.pass(fiveMinutes).report(disksAre(places))
		b.expect(name, CheckDisk, state, note)
	}
	for range 4 {
		b.pass(fiveMinutes).report(disksAre(map[string]string{"/": "94", "/data": "30"}))
	}
	step("cleaned, the other is unreadable", Unknown, noteMissing, map[string]string{"/": "30", "/data": ""})
	if item, ok := b.item(CheckDisk); ok {
		t.Errorf("item = %+v", item)
	}
	step("the other is over: a new start", OK, "93%（", map[string]string{"/": "30", "/data": "93"})
	for range 4 {
		b.pass(fiveMinutes).report(disksAre(map[string]string{"/": "95", "/data": "93"}))
	}
	step("cleaned, the other was full", Act, "93%（", map[string]string{"/": "30", "/data": ""})
	if item, _ := b.item(CheckDisk); !strings.Contains(item.Title, "（/data）が、93%") {
		t.Errorf("item = %+v", item)
	}
	b.restart()
	b.expect("restarted", CheckDisk, Act, "93%（")
	b.pass(fiveMinutes).report(map[string]string{"system": failed})
	b.expect("the whole value fails", CheckDisk, Act, "93%（")
	step("a place without a name", Act, "96%", map[string]string{"": "96", "/data": "20"})
	step("everything is read", OK, "30%", map[string]string{"/": "30", "/data": "20"})
}

// 乱数の値の並び。題に書く場所は、件になってから戻る線を下回っていない、線を超えたことのある場所だけ。いま線を
// 超えている場所が決めた秒数続いていれば、必ず件がある。
func TestDiskItemsNameOnlyPlacesThatWereOver(t *testing.T) {
	names := []string{"/", "/data", "/var"}
	items, waiting := 0, 0
	for seed := range int64(100) {
		rng := rand.New(rand.NewSource(seed))
		b := newBench(t)
		recovery := []float64{0, 60, 65}[rng.Intn(3)]
		b.machine.Levels[MetricDisk] = Level{Threshold: 70, Recovery: recovery, Sustain: time.Duration(rng.Intn(4)) * fiveMinutes}
		crossed, over := map[string]bool{}, 0 // 線を超えてから、戻る線（無ければ線）を下回っていない・続けて線を超えている回数
		for range 80 {
			values, unread, high := map[string]string{}, false, false
			for _, name := range names {
				if rng.Intn(12) == 0 {
					values[name], unread = "", true
					continue
				}
				v := 55 + rng.Intn(20)
				values[name] = fmt.Sprint(v)
				switch {
				case v >= 70:
					crossed[name], high = true, true
				case recovery == 0 || float64(v) < recovery:
					crossed[name] = false
				}
			}
			if over++; !high {
				over = 0
			}
			b.pass(fiveMinutes).report(disksAre(values))
			if rng.Intn(10) == 0 {
				b.restart()
			}
			item, ok := b.item(CheckDisk)
			if ok {
				items++
				_, rest, _ := strings.Cut(item.Title, "（")
				place, _, _ := strings.Cut(rest, "）")
				if !crossed[place] {
					t.Fatalf("seed %d: %q was not over the line: %v", seed, item.Title, values)
				}
			}
			due := over > 0 && time.Duration(over-1)*fiveMinutes >= b.machine.Levels[MetricDisk].Sustain
			state := b.view().Machines[0].Cells[3].State
			if due && !ok || state == OK && unread || state == OK && ok {
				t.Fatalf("seed %d: over %d times, item %v, cell %v: %v", seed, over, ok, state, values)
			}
			if !ok && !unread && !high {
				waiting++
				if state != OK {
					t.Fatalf("seed %d: cell %v: %v", seed, state, values)
				}
			}
		}
	}
	if items < 500 || waiting < 500 {
		t.Errorf("%d items, %d normal; the test proves too little", items, waiting)
	}
}

// 2 つの指標が別の時刻に線を超えたら、早い方の始まりを書く。
func TestLoadSinceIsTheEarliest(t *testing.T) {
	system := func(cpu, swap int) map[string]string {
		return map[string]string{"system": fmt.Sprintf(`{"cpu":{"usage_percent":%d},"swap":{"total_kb":10,"usage_percent":%d}}`, cpu, swap)}
	}
	b := newBench(t)
	b.report(system(1, 1))
	b.pass(fiveMinutes).report(system(1, 90)) // 並びはスワップが後
	for range 5 {
		b.pass(fiveMinutes).report(system(99, 90))
	}
	if item, _ := b.item(CheckLoad); item.Title != "webのCPU・スワップが高いままです" || item.Since != "2026-12-25T14:05:00+09:00" {
		t.Errorf("item = %+v", item)
	}
}
