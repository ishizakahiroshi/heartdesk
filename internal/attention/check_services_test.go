package attention

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestServices(t *testing.T) {
	up := map[string]string{"services": services(map[string]string{"nginx": "active", "app": "active"})}
	down := map[string]string{"services": services(map[string]string{"nginx": "failed", "app": "active"})}
	const every = 5 * time.Minute

	b := newBench(t)
	b.report(up)
	b.expect("all running", CheckServices, OK, "2 つとも動いています")
	b.pass(every).report(down)
	b.expect("seen once", CheckServices, Unknown, "nginx を確かめています")
	// 同じ報告の送り直しは、2 回とは数えない。
	b.deliver(down, b.now, b.now.Add(4*time.Second))
	b.pass(8 * time.Second)
	b.expect("the same report again", CheckServices, Unknown, "nginx を確かめています")
	if _, ok := b.item("missing"); ok {
		t.Error("a service that is being checked is not missing")
	}
	b.pass(every).report(down)
	b.expect("seen twice", CheckServices, Stopped, "nginx")
	item, ok := b.item(CheckServices)
	if !ok || item.Title != "webの nginx が止まっています" || item.Detail != "nginx は、14:05 から、異常終了しています。" || item.Since != "2026-12-25T14:05:00+09:00" || item.SinceAtLeast ||
		item.Urgency != Today || item.When != "止まっている" || len(item.AlertRules) != 0 {
		t.Errorf("item = %+v", item)
	}
	if view := b.view(); view.Headline.Text != "いま 1 台で、サービスが止まっています" {
		t.Errorf("headline = %+v", view.Headline)
	}

	// 止まったあとに収集が失敗し始めても・名前が空でも・状態が分からなくても、消えない。見張りを起動し直しても同じ。
	for name, raw := range map[string]string{
		"failing": failed, "null": "null", "empty": `{"services":{},"order":[]}`, "unknown": services(map[string]string{"nginx": "unknown", "app": "active"}), "not JSON": "{",
	} {
		c := *b
		c.history.Checks, c.history.Tracks = nil, map[string]TrackHistory{}
		for key, track := range b.history.Tracks {
			c.history.Tracks[key] = track
		}
		c.machine.Latest = map[string]Sample{"services": b.machine.Latest["services"]}
		for range 3 {
			c.pass(every).report(map[string]string{"services": raw})
			c.expect(name, CheckServices, Stopped, "nginx")
			c.restart()
			c.expect(name+", restarted", CheckServices, Stopped, "nginx")
		}
		if item, _ := c.item(CheckServices); !strings.Contains(item.Detail, "最後に見たのは 14:10 です。") {
			t.Errorf("%s: detail = %q", name, item.Detail)
		}
		c.pass(48 * time.Hour).report(map[string]string{"services": raw})
		c.expect(name+" for two days", CheckServices, Stopped, "nginx")
		if missing, ok := c.item("missing"); ok && slices.Contains(missing.Checks, CheckServices) {
			t.Errorf("%s: the same thing is said twice: %+v", name, missing)
		}
	}

	// 遅れて届いた古い「動いている」では消えない。直った値と、見る一覧から外れた報告で消える。
	b.deliver(up, b.now.Add(-time.Hour), b.now.Add(time.Second))
	b.expect("an old report arrives", CheckServices, Stopped, "nginx")
	b.pass(every).report(map[string]string{"services": services(map[string]string{"app": "active"})})
	b.expect("not watched any more", CheckServices, OK, "1 つ見ていて、動いています")
	b.pass(every).report(down)
	b.expect("down again", CheckServices, Unknown, "確かめています")
	b.pass(every).report(up)
	b.expect("repaired before the second look", CheckServices, OK, "2 つとも")
	b.pass(every).report(down)
	b.expect("down once more", CheckServices, Unknown, "確かめています")
}

// 時計が少し進んでいる台は、測った時刻が受け取った時刻に丸められる。それでも、同じ報告の送り直しを 2 回と数えない。
func TestServicesOfAServerWhoseClockIsAhead(t *testing.T) {
	b := newBench(t)
	down := map[string]string{"services": services(map[string]string{"nginx": "inactive"})}
	written := b.now.Add(20 * time.Second)
	for i := range 4 {
		b.deliver(down, written, b.now.Add(time.Duration(i)*8*time.Second))
	}
	b.expect("one report, sent four times", CheckServices, Unknown, "確かめています")
	b.pass(5 * time.Minute)
	b.deliver(down, written.Add(5*time.Minute), b.now)
	b.expect("the next report", CheckServices, Stopped, "nginx")
}

// 変わったときだけ送る設定の台では、2 回目の値が来ない。最初に見えてから 10 分で止まったとみなし、値は 36 時間まで古いとしない。
func TestServicesOfAServerThatSendsOnlyChanges(t *testing.T) {
	mark := `{"schema_version":1,"states":{}}`
	b := newBench(t)
	b.report(map[string]string{"services": services(map[string]string{"nginx": "active"}), "agent_schedule": mark})
	minutes := func(n int) {
		for range n {
			b.pass(time.Minute).report(map[string]string{"agent_schedule": mark})
		}
	}
	minutes(600)
	b.expect("nothing changed for 10 hours", CheckServices, OK, "動いています")
	b.pass(time.Minute).report(map[string]string{"services": services(map[string]string{"nginx": "failed"}), "agent_schedule": mark})
	minutes(9)
	b.expect("9 minutes", CheckServices, Unknown, "確かめています")
	b.restart()
	minutes(1)
	b.expect("10 minutes", CheckServices, Stopped, "nginx")
	minutes(300)
	b.expect("5 hours", CheckServices, Stopped, "nginx")

	b.report(map[string]string{"services": services(map[string]string{"nginx": "active"}), "agent_schedule": mark})
	b.pass(36 * time.Hour).report(map[string]string{"agent_schedule": mark})
	b.expect("36 hours", CheckServices, OK, "動いています")
	b.pass(time.Minute).report(map[string]string{"agent_schedule": mark})
	b.expect("more than 36 hours", CheckServices, Unknown, noteMissing)

	// 合図の無い台は 30 分。前の設定のころの合図では、36 時間にしない。
	b.report(map[string]string{"services": services(map[string]string{"nginx": "active"})})
	b.pass(30 * time.Minute).report(memoryIs(41))
	b.expect("an old mark, 30 minutes", CheckServices, OK, "動いています")
	b.pass(time.Minute).report(memoryIs(41))
	b.expect("an old mark, 31 minutes", CheckServices, Unknown, noteMissing)
}

func TestServiceWords(t *testing.T) {
	m := server("web", time.Minute)
	m.Primary = true
	m.Levels["service_down_nginx"] = Level{RuleID: "service_down_nginx", On: true}
	m.Levels["service_down_mariadb"] = Level{RuleID: "service_down_mariadb"}
	states := map[string]string{"nginx": "inactive", "mariadb": "activating", "app": "deactivating", "x\u202e「y」": "weird", "ok": "active"}
	m.Latest["services"] = sampleAt(services(states), ago(time.Minute))
	m.Tracks = map[TrackKey]Track{}
	for name := range states {
		if name != "ok" {
			m.Tracks[TrackKey{CheckServices, name}] = Track{Since: ago(26 * time.Hour), AtLeast: name == "app", Count: 2, MeasuredAt: ago(time.Minute)}
		}
	}
	view := viewOf(everyone, Watcher{}, m)
	item := view.Items[0]
	if item.Title != "webの app・mariadb・nginx ほか 1 つが止まっています" || !strings.HasPrefix(item.Detail, "app は、少なくとも 12月24日 12:00 から、停止の途中のままです。mariadb は、12月24日 12:00 から、起動の途中のままです。") {
		t.Errorf("item = %q %q", item.Title, item.Detail)
	}
	if !slices.Equal(item.AlertRules, []string{"service_down_nginx"}) || !slices.Equal(item.Checks, []string{CheckServices}) {
		t.Errorf("item = %+v", item)
	}
	// 1 つだけ状態の分からない物があれば、正常とは言わない。
	m.Tracks = nil
	m.Latest["services"] = sampleAt(services(map[string]string{"nginx": "active", "app": "unknown"}), ago(time.Minute))
	if cell := viewOf(everyone, Watcher{}, m).Machines[0].Cells[1]; cell.State != Unknown || cell.Note != "app の状態を読めません" {
		t.Errorf("cell = %+v", cell)
	}
	if got := shown("x\u202e「y」"); got != "x??y?" {
		t.Errorf("shown = %q", got)
	}
}

// 記録が無いとき（版を上げた直後）は、測った時刻を始まりにして「少なくとも」と書く。
func TestServicesWithoutARecord(t *testing.T) {
	m := server("web", time.Minute)
	m.Latest["services"] = sampleAt(services(map[string]string{"nginx": "failed"}), ago(9*time.Minute))
	if v := (check{CheckServices, judgeServices}).decide(scene{at: testNow, now: testNow}, &m); v.State != Unknown || v.Missing {
		t.Errorf("9 minutes = %+v", v)
	}
	m.Latest["services"] = sampleAt(services(map[string]string{"nginx": "failed"}), ago(11*time.Minute))
	if v := (check{CheckServices, judgeServices}).decide(scene{at: testNow, now: testNow}, &m); v.State != Stopped || !v.SinceAtLeast || !v.Since.Equal(ago(11*time.Minute)) {
		t.Errorf("11 minutes = %+v", v)
	}
	// 値の控えのほうが古い（控えを保存できていなかった）なら、記録を信じる。同じか新しい値が「動いている」と言えば、直っている。
	m.Tracks = map[TrackKey]Track{{CheckServices, "nginx"}: {Since: ago(time.Hour), Count: 2, MeasuredAt: ago(5 * time.Minute)}}
	for age, want := range map[time.Duration]State{6 * time.Minute: Stopped, 5 * time.Minute: OK, time.Minute: OK} {
		m.Latest["services"] = sampleAt(services(map[string]string{"nginx": "active"}), ago(age))
		if v := (check{CheckServices, judgeServices}).decide(scene{at: testNow, now: testNow}, &m); v.State != want {
			t.Errorf("running %v ago = %+v", age, v)
		}
	}
}

// 並びにだけあって、状態の届いていないサービスは、動いているとは言わない。
func TestServiceThatIsOnlyInTheOrder(t *testing.T) {
	b := newBench(t)
	b.report(map[string]string{"services": `{"services":{"app":{"status":"active"}},"order":["nginx","app"]}`})
	b.expect("no state for nginx", CheckServices, Unknown, "nginx の状態を読めません")
}

// 2 つのサービスが別の時刻に止まったら、早い方の始まりを書く。
func TestServicesSinceIsTheEarliest(t *testing.T) {
	b := newBench(t)
	for _, states := range []map[string]string{{"app": "active", "nginx": "active"}, {"app": "active", "nginx": "failed"}, {"app": "failed", "nginx": "failed"}, {"app": "failed", "nginx": "failed"}} {
		b.report(map[string]string{"services": services(states)})
		b.pass(5 * time.Minute)
	}
	if item, _ := b.item(CheckServices); item.Since != "2026-12-25T14:05:00+09:00" || !strings.Contains(item.Title, "app・nginx") {
		t.Errorf("item = %+v", item)
	}
}

// 台が黙っていた間・見張りが止まっていた間は、止まっていた時間に数えない。もう止まったと決めた物は残す。
func TestSilenceIsNotCountedAsStopped(t *testing.T) {
	is := func(status string) map[string]string {
		return map[string]string{"services": services(map[string]string{"nginx": status})}
	}
	seenOnce := func() *bench {
		b := newBench(t)
		b.report(is("active"))
		b.pass(5 * time.Minute).report(is("inactive"))
		b.expect("seen once", CheckServices, Unknown, "確かめています")
		return b
	}
	for name, restart := range map[string]bool{"": false, ", heartdesk restarted": true} {
		back := func(silent time.Duration) *bench {
			b := seenOnce()
			if restart {
				b.restart()
			}
			return b.pass(silent)
		}
		b := back(72 * time.Hour)
		b.report(is("activating"))
		b.expect("starting after three days"+name, CheckServices, Unknown, "確かめています")
		b.pass(5 * time.Minute).report(is("activating"))
		b.expect("still starting"+name, CheckServices, Stopped, "nginx")
		if item, _ := b.item(CheckServices); item.Since != "2026-12-28T14:05:00+09:00" || !item.SinceAtLeast {
			t.Errorf("item%s = %+v", name, item)
		}
		b = back(72 * time.Hour)
		b.report(is("activating"))
		b.pass(5 * time.Minute).report(is("active"))
		b.expect("started"+name, CheckServices, OK, "動いています")

		// 戻った 1 通目に、サービスの値が無い。10 分は、戻ってから数える。
		for _, silent := range []time.Duration{40 * time.Minute, 72 * time.Hour} {
			b = back(silent)
			b.report(map[string]string{"services": failed})
			b.expect("no value yet"+name, CheckServices, Unknown, "確かめています")
			b.pass(9 * time.Minute).report(map[string]string{"services": failed})
			b.expect("9 minutes"+name, CheckServices, Unknown, "確かめています")
			b.pass(time.Minute).report(map[string]string{"services": failed})
			b.expect("10 minutes"+name, CheckServices, Stopped, "nginx")
		}
		// 40 分空いただけなら、続けて 2 回見たことにする（間を長く空けて送る台で、いつまでも決まらなくならない）。
		b = back(40 * time.Minute)
		b.report(is("inactive"))
		b.expect("twice, 40 minutes apart"+name, CheckServices, Stopped, "nginx")

		// もう決めた物は、黙ったあとも残る。2 回見た物も、10 分過ぎた物も。
		b = seenOnce()
		b.pass(5 * time.Minute).report(is("inactive"))
		if restart {
			b.restart()
		}
		b.pass(72 * time.Hour).report(map[string]string{"services": failed})
		b.expect("seen twice before the silence"+name, CheckServices, Stopped, "nginx")
		b = seenOnce()
		b.pass(5 * time.Minute).report(map[string]string{"services": failed})
		b.pass(5 * time.Minute).report(map[string]string{"services": failed})
		if restart {
			b.restart()
		}
		b.pass(72 * time.Hour).report(map[string]string{"services": failed})
		b.expect("10 minutes before the silence"+name, CheckServices, Stopped, "nginx")
	}

	// 見張りが 12 分止まり、台はまだ「黙っている」に当たらない。
	b := seenOnce()
	m := b.machine
	b.history.Fill(&m)
	watcher := Watcher{AliveUntil: b.now.Add(time.Minute), StartedAt: b.now.Add(13 * time.Minute)}
	for after, want := range map[time.Duration]State{14 * time.Minute: Unknown, 21 * time.Minute: Unknown, 22 * time.Minute: Stopped} {
		s := scene{at: b.now.Add(after), now: b.now.Add(after), watcher: watcher}
		m.Report.LastAt = s.at // 報告は続いていて、サービスの値だけが来ない
		if v := judgeServices(s, &m); v.State != want {
			t.Errorf("%v after, with 12 minutes without heartdesk: %+v", after, v)
		}
	}
	if v := judgeServices(scene{at: b.now.Add(14 * time.Minute), now: b.now.Add(14 * time.Minute)}, &m); v.State != Stopped {
		t.Errorf("heartdesk was running: %+v", v)
	}

	// 止まる途中を 1 回報告して、報告が途切れた。電源を切る途中かもしれないので、待っても赤くしない。
	b = seenOnce()
	b.pass(14 * time.Minute)
	b.expect("no report since", CheckServices, Unknown, "確かめています")
}

// 乱数の並び。いまの値が「動いていない」なら正常とは言わず、赤くするのは、1 時間以内に続けて 2 回見たか、台が黙らずに
// 10 分過ぎたときだけ。
func TestServicesTurnRedOnlyWithEvidence(t *testing.T) {
	reds := 0
	for seed := range int64(150) {
		rng := rand.New(rand.NewSource(seed))
		b := newBench(t)
		b.report(map[string]string{"services": services(map[string]string{"nginx": "active"})})
		bad, times, red := false, 0, false // 最後に分かった状態・続けて見た回数・もう赤か
		var watched time.Duration
		for range 60 {
			gap := []time.Duration{time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 20 * time.Minute, 50 * time.Minute, 3 * time.Hour, 72 * time.Hour}[rng.Intn(8)]
			b.pass(gap)
			if watched += gap; gap > testLine {
				watched = 0
			}
			if gap > time.Hour && !red {
				times = 0
			}
			switch rng.Intn(4) {
			case 0:
				b.report(map[string]string{"services": failed})
			case 1:
				b.report(map[string]string{"services": services(map[string]string{"nginx": "active"})})
				bad, times, red = false, 0, false
			default:
				b.report(map[string]string{"services": services(map[string]string{"nginx": "failed"})})
				if !bad || times == 0 && watched < 10*time.Minute { // 初めて見た。または、数え直してから初めて
					watched = 0
				}
				bad = true
				times++
			}
			if rng.Intn(8) == 0 {
				b.restart()
			}
			red = bad && (red || times >= 2 || watched >= 10*time.Minute)
			state := b.view().Machines[0].Cells[1].State
			if (state == Stopped) != red || bad && state == OK {
				t.Fatalf("seed %d, %s: %v, want red %v (bad %v, %d times, watched %v)", seed, b.now, state, red, bad, times, watched)
			}
			if red {
				reds++
			}
		}
	}
	if reds < 800 {
		t.Errorf("red %d times; the test proves too little", reds)
	}
}
