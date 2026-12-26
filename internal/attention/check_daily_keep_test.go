package attention

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"
)

// 守りの更新・再起動待ち・証明書・控えの、値が届いたり届かなかったりする場面。

const sameKernel = "6.8.0-1>6.8.0-1"

// often は、台が up の間、5 分ごとにほかの値を、1 時間ごとに 4 項目を送る。
func (b *bench) often(up time.Duration, daily func() map[string]string) {
	for passed := 5 * time.Minute; passed <= up; passed += 5 * time.Minute {
		b.pass(5 * time.Minute)
		if passed%hour == 0 && daily != nil {
			b.fine(daily())
			continue
		}
		b.report(map[string]string{"system": fineSystem, "services": fineServices})
	}
}

// 記録のファイルが無くなったあとや、数える部品の名前を変えたあとに収集が失敗しても、出ていた更新の件は残り、消えた件は戻らない。
func TestUpdatesWithoutARecord(t *testing.T) {
	ruined := map[string]string{"updates": failed}
	for _, auto := range []bool{false, true} {
		b := newDailyBench(t)
		b.fine(map[string]string{"updates": updatesIs(auto, b.now, sameKernel, securityLine)})
		b.file = []byte("{}")
		b.restart()
		b.pass(hour).fine(ruined)
		if auto {
			b.expect("automatic", CheckUpdates, Unknown, noteMissing)
			continue
		}
		b.expect("the record was lost", CheckUpdates, Act, "少なくとも 1 件（14:00 の値）")
		if item, _ := b.item("updates"); item.Since != "2026-12-25T14:00:00+09:00" || !item.SinceAtLeast {
			t.Errorf("item = %+v", item)
		}
		b.restart()
		b.pass(hour).fine(ruined)
		b.expect("one more restart", CheckUpdates, Act, "少なくとも 1 件")
		b.pass(hour).fine(nil)
		b.expect("installed", CheckUpdates, OK, "残っていません")
	}

	for _, restart := range []bool{false, true} {
		b := newDailyBench(t)
		change := func(packages ...string) {
			b.machine.SecurityPackages = packages
			if restart {
				b.restart()
			}
		}
		b.fine(map[string]string{"updates": updatesIs(false, b.now, sameKernel, phpLine)})
		b.expect("not counted", CheckUpdates, OK, "")
		change("php8.*")
		b.expect("counted", CheckUpdates, Act, "1 件")
		b.pass(hour).fine(ruined)
		b.expect("counted, then failing", CheckUpdates, Act, "少なくとも 1 件")
		b.pass(hour).fine(map[string]string{"updates": updatesIs(false, b.now, sameKernel, phpLine)})
		change()
		b.expect("no longer counted", CheckUpdates, OK, "")
		b.pass(hour).fine(ruined)
		b.expect("no longer counted, then failing", CheckUpdates, Unknown, noteMissing)
	}
}

// 自動で入る更新の 48 時間には、台が黙っていた間を入れない。動いていた間の合計が 48 時間になれば件になり、黙っても残る。
func TestAutomaticUpdatesDoNotWaitWhileTheServerIsOff(t *testing.T) {
	b := newDailyBench(t)
	b.machine.Intermittent = true
	pending := func() map[string]string {
		return map[string]string{"updates": updatesIs(true, b.now.Add(-hour), sameKernel, securityLine)}
	}
	b.fine(nil)
	for range 6 { // 週末ごとに電源を切る
		b.often(hour, pending)
		b.pass(62 * hour)
		b.report(map[string]string{"system": fineSystem, "services": fineServices})
		if item, ok := b.item("updates"); ok {
			t.Fatalf("back a moment ago: %+v", item)
		}
		b.fine(pending())
		if item, ok := b.item("updates"); ok {
			t.Fatalf("back, still pending: %+v", item)
		}
		b.often(hour, func() map[string]string { return nil })
		b.expect("installed", CheckUpdates, OK, "残っていません")
	}

	// 毎日 10 時間だけ動く台でも、入らないままなら、いつかは件になる。
	hours := 0
	for day := 0; ; day++ {
		if day > 7 {
			t.Fatal("it never becomes an item")
		}
		for range 10 {
			b.often(hour, pending)
			hours++
			if day == 2 && hours%10 == 5 {
				b.restart()
			}
			_, here := b.item("updates")
			if here && hours < 47 || !here && hours > 52 {
				t.Fatalf("%d hours: item = %v", hours, here)
			}
		}
		if _, here := b.item("updates"); here {
			break
		}
		b.pass(14 * hour)
	}
	b.pass(100 * hour)
	b.report(map[string]string{"system": fineSystem, "services": fineServices, "updates": failed})
	b.expect("away for days", CheckUpdates, Act, "少なくとも 1 件")
}

// 残りを 1 度見たあとに読めなくなったら、48 時間たっても「まだ入っていません」とは言わない。
func TestAutomaticUpdatesThatWereSeenOnce(t *testing.T) {
	b := newDailyBench(t)
	b.fine(map[string]string{"updates": updatesIs(true, b.now, sameKernel, securityLine)})
	for i := range 90 {
		b.often(hour, func() map[string]string { return map[string]string{"updates": failed} })
		if i == 40 {
			b.restart()
		}
		b.expect("failing", CheckUpdates, Unknown, noteMissing)
		if items := b.view().Items; len(items) != map[bool]int{true: 1}[i >= 35] {
			t.Fatalf("%d hours: %+v", i+1, items)
		}
	}
}

// 台か見張りが長く止まったあとは、4 項目の値がそろうまで「情報が届いていません」と言わない。そろわなければ言う。
func TestDailyValuesAfterALongSilence(t *testing.T) {
	other := map[string]string{"system": fineSystem, "services": fineServices}
	for name, first := range map[string]map[string]string{"all was well": nil, "one had just failed": {"ssl": failed}, "all had just failed": {"ssl": failed, "updates": failed, "backup": failed}} {
		for _, restart := range []bool{false, true} {
			b := newDailyBench(t)
			b.fine(nil)
			b.pass(hour).fine(first)
			b.pass(72 * hour)
			if restart {
				b.restart()
			}
			b.report(other)
			for i := range 23 { // 1 時間 55 分。1 回目の報告は抜けた
				if items := b.view().Items; len(items) != 0 {
					t.Fatalf("%s, %d minutes: %+v", name, 5*i, items)
				}
				b.pass(5 * time.Minute).report(other)
			}
			b.fine(nil)
			if !b.view().Headline.AllClear {
				t.Errorf("%s: %+v", name, b.view())
			}
		}
	}

	b := newDailyBench(t)
	b.fine(nil)
	b.pass(72 * hour).report(other)
	b.often(4*hour, nil)
	if item, _ := b.item("missing"); !slices.Equal(item.Checks, dailyLate) {
		t.Errorf("4 hours: %+v", b.view().Items)
	}
	// もう言った物は、短く途切れても消えない。
	b.pass(40 * time.Minute).report(other)
	if _, ok := b.item("missing"); !ok {
		t.Error("the item went away after a short silence")
	}

	// 変わったときだけ送る台は、1 日 1 回の送り直しを待つ。
	b = newDailyBench(t)
	b.fine(map[string]string{"agent_schedule": "{}"})
	b.pass(72 * hour)
	for i := range 28 * 12 {
		b.pass(5 * time.Minute).report(map[string]string{"system": fineSystem, "agent_schedule": "{}"})
		_, ok := b.item("missing")
		if passed := time.Duration(i) * 5 * time.Minute; ok && passed < 25*hour || !ok && passed > 27*hour {
			t.Fatalf("only changes, %v: item = %v", passed, ok)
		}
	}
}

// 自動更新の失敗は、うまくいったと届くか、期限が延びるまで残る。結果の分からない値では消えない。
func TestCertRenewalStaysFailed(t *testing.T) {
	cert := func(days int, status, class string) map[string]string {
		return map[string]string{"ssl": fmt.Sprintf(`{"ssl_expiry":%q,"le_status":%q,"le_status_class":%q}`, testNow.AddDate(0, 0, days).Format(time.DateTime), status, class)}
	}
	for name, good := range map[string]map[string]string{"not due": cert(25, "正常（更新不要）", "ok"), "success": cert(25, "更新成功", "ok"), "a later date": cert(80, "不明", "warning")} {
		b := newDailyBench(t)
		b.fine(cert(25, "タイマー稼働中", "ok"))
		b.expect("nothing is known", CheckCert, OK, "残り 25 日")
		b.pass(hour).fine(cert(25, "失敗", "danger"))
		for i, next := range []map[string]string{cert(25, "タイマー稼働中", "ok"), cert(25, "不明", "warning"), {"ssl": failed}, cert(25, "", ""), cert(25, "タイマー稼働中", "ok")} {
			b.pass(hour)
			// 届いたが、まだ記録に入っていない間も同じ答え。
			m := b.machine
			b.history.Fill(&m)
			m.Latest = map[string]Sample{"ssl": {Raw: json.RawMessage(next["ssl"]), MeasuredAt: b.now, ReportedAt: b.now}}
			if cell := cellIn(viewOf(everyone, Watcher{}, m), m.ID, CheckCert); cell.State != Act {
				t.Errorf("%s, value %d, not in the record yet: %+v", name, i, cell)
			}
			b.fine(next)
			b.expect(fmt.Sprint(name, ", value ", i), CheckCert, Act, "自動更新が失敗しています")
			b.restart()
			b.expect(fmt.Sprint(name, ", value ", i, ", restarted"), CheckCert, Act, "自動更新が失敗しています")
		}
		b.pass(hour).fine(good)
		b.expect(name, CheckCert, OK, "残り")
		b.pass(hour).fine(cert(25, "タイマー稼働中", "ok"))
		if name != "a later date" {
			b.expect(name+", then unknown", CheckCert, OK, "残り 24 日")
		}
	}
}

// reported_at だけを協定世界時で書く端末。日本時間の台で 72 時間、何も起きていなければ、ずっと正常。
func TestReportsInUniversalTime(t *testing.T) {
	b := newDailyBench(t)
	b.fine(nil)
	at := func(back time.Duration) string { return b.now.Add(-back).Format(time.DateTime) }
	for i := range 72 {
		b.pass(hour)
		list := time.Duration(i%24) * hour // 毎日 1 回、取り直す
		values := map[string]string{
			"system": fineSystem, "services": fineServices, "updates": updatesIs(false, b.now.Add(-list), sameKernel),
			"ssl":    fmt.Sprintf(`{"ssl_expiry":%q}`, b.now.AddDate(0, 0, 50).Format(time.DateTime)),
			"backup": fmt.Sprintf(`{"backup_files":null,"nc_backup_files":[{"date":%q,"size":"9000"}]}`, at(list)),
		}
		b.deliver(values, b.now.UTC(), b.now)
		if view := b.view(); !view.Headline.AllClear {
			t.Fatalf("%d hours: %+v", i, view)
		}
	}
	// 時差で説明できないほど先の時刻は、使わない。
	b.pass(hour).deliver(map[string]string{"updates": updatesIs(false, b.now.Add(6*hour), sameKernel)}, b.now.UTC(), b.now)
	b.expect("too far ahead", CheckUpdates, Unknown, "いまより先")
}

// 返事を作る途中で報告が届き、記録のほうが新しくなっても、答えは最後に届いた値。
func TestTheRecordIsNewerThanTheValue(t *testing.T) {
	b := newDailyBench(t)
	b.fine(nil)
	before := b.machine.Latest
	b.machine.Latest = map[string]Sample{}
	b.pass(hour).fine(nil)
	m := b.machine
	b.history.Fill(&m)
	m.Latest = map[string]Sample{}
	for name, s := range b.machine.Latest {
		m.Latest[name] = s
	}
	for _, name := range []string{"updates", "ssl", "backup"} {
		m.Latest[name] = before[name]
	}
	if view := Examine(Input{Now: b.now, Watcher: watching(Watcher{}, b.now), Machines: []Machine{m}}).For(everyone); !view.Headline.AllClear {
		t.Errorf("view = %+v", view)
	}
}

// 乱数で、報告・失敗・黙る間・起動し直し・数える部品の変更を混ぜる。手を打つと分かった項目は、直った値が届くまで、件のまま。
// 「情報が届いていません」は、報告を聞いていた間に、しばらく値が来なかったときだけ。
func TestDailyItemsStayUntilAGoodValue(t *testing.T) {
	kept, missed := 0, 0
	for seed := range int64(40) {
		rng := rand.New(rand.NewSource(seed))
		pick := func(odds int) bool { return rng.Intn(odds) == 0 }
		b := newDailyBench(t)
		b.fine(nil)
		bad := map[string]bool{}
		heard := map[string]time.Duration{} // 使える値が最後に届いてから、報告を聞いていた長さ
		for step := range 150 {
			gap := []time.Duration{5 * time.Minute, 5 * time.Minute, 10 * time.Minute, hour, 50 * hour}[rng.Intn(5)]
			for _, check := range dailyLate {
				heard[check] += min(gap, testLine)
			}
			b.pass(gap)
			if pick(15) {
				b.restart()
			}
			values := map[string]string{"system": fineSystem, "services": fineServices}
			good := fineDaily(b.now)
			for name, checks := range map[string][]string{"updates": {CheckUpdates, CheckReboot}, "ssl": {CheckCert}, "backup": {CheckBackup}} {
				switch rng.Intn(16) {
				case 0:
					values[name] = good[name]
					for _, check := range checks {
						bad[check], heard[check] = false, 0
					}
				case 1:
					values[name] = badDaily[name]
					for _, check := range checks {
						bad[check], heard[check] = true, 0
					}
				case 2:
					values[name] = []string{failed, "null", "{}"}[rng.Intn(3)]
				}
			}
			b.report(values)
			for check, is := range bad {
				_, here := b.item(check)
				if here != is {
					t.Fatalf("seed %d, step %d: %s = %v, want %v", seed, step, check, here, is)
				}
				if here {
					kept++
				}
			}
			if item, ok := b.item("missing"); ok {
				missed++
				for _, check := range item.Checks {
					if heard[check] < missingNoticeDaily {
						t.Fatalf("seed %d, step %d: %s was missing for only %v: %+v", seed, step, check, heard[check], item)
					}
				}
			}
		}
	}
	if kept < 3000 || missed < 100 {
		t.Errorf("kept %d, missing %d; the test proves too little", kept, missed)
	}
	t.Logf("kept %d, missing %d", kept, missed)
}

// 長く黙っていた台の 1 通目が届き、まだ記録に入っていない間に返事を作っても、件を点けない。
func TestTheFirstReportIsNotInTheRecordYet(t *testing.T) {
	b := newDailyBench(t)
	pending := func() string { return updatesIs(true, b.now, sameKernel, securityLine) }
	b.fine(map[string]string{"updates": pending()})
	b.pass(hour).fine(map[string]string{"updates": pending(), "ssl": failed})
	b.pass(72 * hour)
	m := b.machine
	m.Report.LastAt = b.now
	m.Latest = map[string]Sample{"system": sampleAt(fineSystem, b.now), "services": sampleAt(fineServices, b.now), "ssl": b.machine.Latest["ssl"], "updates": sampleAt(pending(), b.now)}
	b.history.Fill(&m)
	view := Examine(Input{Now: b.now, Watcher: watching(Watcher{}, b.now), Machines: []Machine{m}}).For(everyone)
	if cell := cellIn(view, m.ID, CheckUpdates); len(view.Items) != 0 || cell.State != OK {
		t.Errorf("items = %+v, updates = %+v", view.Items, cell)
	}

	// 逆に、記録のほうが先に進んでいるとき。待っている更新は、「分からない」にも件にもならない。
	b = newDailyBench(t)
	b.fine(map[string]string{"updates": pending()})
	m = b.machine
	m.Latest = map[string]Sample{}
	for name, s := range b.machine.Latest {
		m.Latest[name] = s
	}
	b.pass(10 * time.Minute).fine(map[string]string{"updates": pending()})
	b.history.Fill(&m)
	if cell := cellIn(Examine(Input{Now: b.now, Watcher: watching(Watcher{}, b.now), Machines: []Machine{m}}).For(everyone), m.ID, CheckUpdates); cell.State != OK {
		t.Errorf("the record is newer: %+v", cell)
	}
}

// 端末が、自動で更新が入るかを 1 回だけ確かめられなかった（auto_enabled が false、update_svc が空）。前の答えのままにする。
func TestAutomaticUpdatesThatCouldNotBeAsked(t *testing.T) {
	list := func(b *bench, auto bool, service string) map[string]string {
		raw := updatesIs(auto, b.now, sameKernel, securityLine)
		return map[string]string{"updates": raw[:len(raw)-1] + fmt.Sprintf(`,"update_svc":%q}`, service)}
	}
	b := newDailyBench(t)
	// 残り 0 件から 1 件に変わった回に、確かめられなかった。
	b.fine(map[string]string{"updates": updatesIs(true, b.now, sameKernel)})
	b.pass(hour).fine(list(b, false, ""))
	b.expect("not asked when it appears", CheckUpdates, OK, "")
	b.pass(hour).fine(map[string]string{"updates": failed})
	b.expect("not asked when it appears, then failing", CheckUpdates, Unknown, noteMissing)

	b = newDailyBench(t)
	b.fine(list(b, true, "active"))
	b.pass(hour).fine(list(b, false, ""))
	b.expect("not asked", CheckUpdates, OK, "")
	b.restart()
	b.expect("not asked, restarted", CheckUpdates, OK, "")
	b.pass(hour).fine(map[string]string{"updates": failed})
	b.expect("not asked, then failing", CheckUpdates, Unknown, noteMissing)
	b.pass(hour).fine(map[string]string{"updates": "{}"}) // 欄が無い。確かめた答えではない
	b.pass(hour).fine(list(b, false, ""))
	b.expect("an empty report, then not asked", CheckUpdates, OK, "")
	b.pass(hour).fine(list(b, false, "inactive"))
	b.expect("switched off", CheckUpdates, Act, "1 件")
	b.pass(hour).fine(list(b, false, ""))
	b.expect("switched off, then not asked", CheckUpdates, Act, "1 件")
}

// 電源を切っていたあとに、数える部品の名前を足した。切っていた間は、自動で入るのを待った長さに入れない。
func TestPackagesAddedAfterASilence(t *testing.T) {
	b := newDailyBench(t)
	list := map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)}
	b.fine(list)
	b.pass(60 * hour).report(map[string]string{"system": fineSystem, "services": fineServices})
	b.machine.SecurityPackages = []string{"php8.*"}
	b.pass(5 * time.Minute).report(map[string]string{"system": fineSystem, "services": fineServices})
	b.pass(5 * time.Minute).fine(map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)})
	b.expect("ten minutes after it is counted", CheckUpdates, OK, "")
}

// 黙っているとみなす長さが 2 時間の台。「情報が届いていません」の件は、報告が 2 時間より少し長く空いても、点いて消えない。
func TestMissingItemDoesNotBlinkWithALongLine(t *testing.T) {
	b := newDailyBench(t)
	b.machine.Report.Line = 2 * hour
	b.fine(nil)
	b.pass(60 * hour)
	rest := map[string]string{"system": fineSystem, "services": fineServices}
	b.report(rest)
	for range 8 {
		b.pass(10 * time.Minute).report(rest)
	}
	seen := false
	missing := func(when string) {
		t.Helper()
		_, here := b.item("missing")
		if seen && !here {
			t.Errorf("%s: the item is gone", when)
		}
		seen = seen || here
	}
	b.pass(119 * time.Minute)
	missing("119 minutes without a report")
	b.pass(11 * time.Minute).report(rest)
	missing("it is back")
	for i := range 24 {
		b.pass(10 * time.Minute).report(rest)
		missing(fmt.Sprintf("%d minutes later", 10*(i+1)))
	}
	if !seen {
		t.Error("no item at all")
	}
}

// 自動の 48 時間は、聞いていた間だけを数える。古い一覧のまま戻ったあとに部品の名前を足しても、記録のファイルが無くなっても、
// 48 時間より早くも、大きく遅くもならない。
func TestAutomaticUpdatesAreCountedFromTheRightTime(t *testing.T) {
	rest := map[string]string{"system": fineSystem, "services": fineServices}
	for name, start := range map[string]func(b *bench){
		"an old list, then the packages are added": func(b *bench) {
			old := map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)}
			b.fine(old)
			b.pass(100 * hour).fine(old)
			b.machine.SecurityPackages = []string{"php8.*"}
		},
		"restarted long after a silence, then the packages are added": func(b *bench) {
			list := func() map[string]string {
				return map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)}
			}
			b.fine(list())
			b.pass(100 * hour).report(rest)
			for range 3 {
				b.pass(10 * time.Minute).fine(list())
			}
			b.restart()
			b.machine.SecurityPackages = []string{"php8.*"}
		},
		"the record is lost after a silence": func(b *bench) {
			b.machine.SecurityPackages = []string{"php8.*"}
			b.fine(map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)})
			b.pass(60 * hour).report(rest)
			b.file = []byte("{}")
			b.restart()
		},
	} {
		b := newDailyBench(t)
		start(b)
		first := 0
		for i := 1; i <= 60 && first == 0; i++ {
			for range 5 {
				b.pass(10 * time.Minute).report(rest)
			}
			b.pass(10 * time.Minute).fine(map[string]string{"updates": updatesIs(true, b.now, sameKernel, phpLine)})
			if _, here := b.item("updates"); here {
				first = i
			}
		}
		if first < 46 || first > 50 {
			t.Errorf("%s: the item came after %d hours", name, first)
		}
	}
}

// 一覧を読めなかったという報告と、収集そのものの失敗が交互に届いても、件は点いて消えない。
func TestRefusedListStaysUntilItIsRead(t *testing.T) {
	b := newDailyBench(t)
	b.fine(nil)
	refused := `{"update_list_status":"error","update_list_error":"timeout","kernel_current":"6.8.0-1","kernel_latest":"6.8.0-1"}`
	for i := range 6 {
		b.pass(hour).fine(map[string]string{"updates": []string{refused, failed}[i%2]})
		if i == 2 {
			b.file = []byte("{}") // 記録のファイルが無くなった
			b.restart()
		}
		if _, here := b.item("missing"); !here {
			t.Errorf("report %d: no item", i)
		}
	}
	b.pass(hour).fine(nil)
	if _, here := b.item("missing"); here {
		t.Error("the list was read, but the item is still there")
	}
}
