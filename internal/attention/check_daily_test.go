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

// 守りの更新・再起動待ち・証明書・控え。

const (
	hour         = time.Hour
	day          = 24 * time.Hour
	securityLine = "curl/noble-updates,noble-security 1.2 amd64 [upgradable from: 1.1]"
	phpLine      = "php8.3-cli/noble 8.3.9 amd64 [upgradable from: 8.3.8]"
	plainLine    = "vim/noble-updates 2.0 amd64 [upgradable from: 1.9]"
)

// badDaily は、どの項目も手を打つことになる値。
var badDaily = map[string]string{
	"updates": `{"update_count":1,"update_list":["` + securityLine + `"],"update_list_status":"ok","update_list_last":"2026-12-25 05:00:00",
		"kernel_current":"6.8.0-101-generic","kernel_latest":"6.8.0-102-generic","kernel_outdated":true}`,
	"ssl":    `{"ssl_expiry":"2026-12-24(木) 10:00:00","ssl_days":0,"le_status":"失敗","le_status_class":"danger"}`,
	"backup": `{"backup_files":[],"nc_backup_files":[{"name":"a.sql.gz","date":"2026-12-20 04:00:00"}]}`,
}

// updatesIs は、更新の値。kernel は「動いている版>入っている最新」。
func updatesIs(auto bool, listAt time.Time, kernel string, lines ...string) string {
	current, latest, _ := strings.Cut(kernel, ">")
	last := ""
	if !listAt.IsZero() {
		last = listAt.Format(time.DateTime)
	}
	raw, _ := json.Marshal(map[string]any{
		"auto_enabled": auto, "update_count": len(lines), "update_list": lines, "update_list_status": "ok", "update_list_last": last,
		"kernel_current": current, "kernel_latest": latest, "kernel_outdated": current != "" && latest != "" && current != latest,
	})
	return string(raw)
}

func backupIs(places ...[]time.Time) string {
	values := map[string]any{}
	for i, dates := range places {
		if dates == nil {
			values[backupPlaces[i]] = nil
			continue
		}
		files := []map[string]string{}
		for _, at := range dates {
			files = append(files, map[string]string{"name": "x", "date": at.Format(time.DateTime)})
		}
		values[backupPlaces[i]] = files
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

// newDailyBench は、4 項目も見る bench。fine は、どれも正常な報告を送る。
func newDailyBench(t *testing.T) *bench {
	b := newBench(t)
	b.machine.NotMeasured = nil
	return b
}

func (b *bench) fine(change map[string]string) {
	b.t.Helper()
	values := map[string]string{"system": fineSystem, "services": fineServices}
	for name, raw := range fineDaily(b.now) {
		values[name] = raw
	}
	for name, raw := range change {
		values[name] = raw
		if raw == "" {
			delete(values, name)
		}
	}
	b.report(values)
}

func cellIn(view View, id, check string) Cell {
	for _, row := range view.Machines {
		for _, cell := range row.Cells {
			if row.ID == id && cell.Check == check {
				return cell
			}
		}
	}
	return Cell{}
}

// randomDaily は、4 項目の値を乱数で足す。3 回に 2 回は正常な値。
func randomDaily(rng *rand.Rand, m *Machine, fine map[string]bool) {
	pick := func(odds int) bool { return rng.Intn(odds) == 0 }
	one := func(ages ...time.Duration) time.Duration { return ages[rng.Intn(len(ages))] }
	broken := func() string { return []string{"null", failed, "{}", "[]", "{", ""}[rng.Intn(6)] }
	at := m.Report.LastAt
	put := func(name, raw string) (measured time.Time, fresh bool) {
		measured = at
		if pick(6) {
			measured = at.Add(-one(20*hour, 35*hour, 37*hour, 80*hour))
		}
		if raw != "" {
			m.Latest[name] = sampleAt(raw, measured)
		}
		return measured, testNow.Sub(measured) <= 36*hour && !measured.After(testNow.Add(futureMargin))
	}

	// 更新と再起動待ち。
	auto, listAt, kernel := pick(2), testNow.Add(-9*hour), "6.8.0-1>6.8.0-1"
	if pick(5) {
		listAt = testNow.Add(-one(40*hour, 47*hour, 49*hour, 200*hour, -10*hour, 0))
	}
	if pick(8) {
		kernel = []string{"6.8.0-1>6.8.0-2", ">6.8.0-2", "6.8.0-1>", ">"}[rng.Intn(4)]
	}
	lines := []string{plainLine}
	if pick(5) {
		lines = append(lines, securityLine)
	}
	raw := updatesIs(auto, listAt, kernel, lines...)
	if pick(12) {
		raw = strings.Replace(raw, `"ok"`, `"error"`, 1)
	}
	unread := pick(14)
	if unread {
		raw = broken()
	}
	updatesAt, fresh := put("updates", raw)
	listOK := !strings.Contains(raw, `"error"`) && testNow.Sub(listAt) <= 48*hour && !listAt.After(testNow)
	fine[CheckReboot] = fresh && !unread && kernel == "6.8.0-1>6.8.0-1"
	fine[CheckUpdates] = fresh && !unread && listOK
	if len(lines) == 2 {
		waited := one(hour, 47*hour, 49*hour, 300*hour)
		m.Tracks[TrackKey{Check: CheckUpdates}] = Track{Since: testNow.Add(-waited), Held: !auto, Value: 1}
		fine[CheckUpdates] = fine[CheckUpdates] && auto && waited-testNow.Sub(updatesAt) < 48*hour
	}

	// 証明書。
	left, status := one(60*day, 61*day, 31*day), "ok"
	if pick(5) {
		left = one(-day, hour, 6*day, 13*day, 15*day, 29*day)
	}
	if pick(5) {
		status = "danger"
	}
	expiry := testNow.Add(left).Format([]string{"2006-01-02(月) 15:04:05", time.DateTime}[rng.Intn(2)])
	raw = fmt.Sprintf(`{"ssl_expiry":%q,"ssl_days":90,"le_status_class":%q}`, expiry, status)
	fine[CheckCert] = left >= 14*day && (status == "ok" || left > 30*day)
	if pick(12) {
		raw, fine[CheckCert] = broken(), false
	}
	if _, fresh = put("ssl", raw); !fresh {
		fine[CheckCert] = false
	}

	// 控え。
	places, newest, null := [][]time.Time{nil, nil}, time.Duration(1<<62), false
	ages := make([]time.Duration, 2)
	for i := range places {
		if pick(3) {
			null = true
			continue
		}
		places[i] = []time.Time{}
		if !pick(12) {
			ages[i] = one(4*hour, 10*hour, 30*hour)
			if pick(6) {
				ages[i] = one(37*hour, 90*hour)
			}
			newest = min(newest, ages[i])
		}
	}
	measured := at
	if pick(6) {
		measured = at.Add(-one(20*hour, 35*hour, 40*hour))
	}
	for i := range places {
		if ages[i] > 0 {
			places[i] = append(places[i], measured.Add(-ages[i]), measured.Add(-ages[i]-day))
		}
	}
	_ = null
	raw = backupIs(places...)
	fine[CheckBackup] = newest < 36*hour && testNow.Sub(measured) <= 36*hour && !measured.After(testNow.Add(futureMargin))
	if pick(12) {
		raw, fine[CheckBackup] = broken(), false
	}
	if raw != "" {
		m.Latest["backup"] = sampleAt(raw, measured)
	}
}

func TestUpdates(t *testing.T) {
	fresh, old := testNow.Add(-9*hour), testNow.Add(-49*hour)
	const same = "6.8.0-1>6.8.0-1"
	for _, tt := range []struct {
		name, raw string
		since     time.Duration // 残っている状態が続いた長さ。0 なら記録が無い
		state     State
		note      string
	}{
		{"nothing is left", updatesIs(false, fresh, same, plainLine), 0, OK, "残っていません"},
		{"the list is 47 hours old", updatesIs(false, testNow.Add(-47*hour), same), 0, OK, "残っていません"},
		{"nothing is left on an old list", updatesIs(false, old, same), 0, Unknown, "更新の一覧が古いままです（取り直しは 12月23日 13:00）"},
		{"nobody knows when the list was made", updatesIs(false, time.Time{}, same), 0, Unknown, "取り直した時刻が分かりません"},
		{"the list is from the future", updatesIs(false, testNow.Add(hour), same), 0, Unknown, "いまより先になっています（15:00）"},
		{"some are left", updatesIs(false, fresh, same, plainLine, securityLine), 0, Act, "1 件"},
		{"some are left on an old list", updatesIs(false, old, same, securityLine), 0, Act, "少なくとも 1 件"},
		{"a named package", updatesIs(false, fresh, same, phpLine, securityLine), 0, Act, "2 件"},
		{"automatic, just seen", updatesIs(true, fresh, same, securityLine), 0, OK, "1 件（自動で入る予定）"},
		{"automatic, 48 hours, but seen only for 5 minutes less", updatesIs(true, fresh, same, securityLine), 48 * hour, OK, "自動で入る予定"},
		{"automatic, 48 hours", updatesIs(true, fresh, same, securityLine), 48*hour + 5*time.Minute, Act, "1 件"},
		{"automatic, but the list is not renewed", updatesIs(true, old, same, securityLine), hour, Unknown, "古いままです"},
		{"the list cannot be read", `{"update_count":0,"update_list":null,"update_list_status":"error","update_list_error":"timeout"}`, 0, Unknown, "更新の一覧を読めません"},
	} {
		m := server("web", 5*time.Minute)
		m.SecurityPackages = []string{"php8.*"}
		m.Latest["updates"] = sampleAt(tt.raw, ago(5*time.Minute))
		if tt.since > 0 {
			m.Tracks = map[TrackKey]Track{{Check: CheckUpdates}: {Since: ago(tt.since), MeasuredAt: ago(hour), Value: 1}}
		}
		view := viewOf(everyone, Watcher{}, m)
		if cell := cellIn(view, "web", CheckUpdates); cell.State != tt.state || !strings.Contains(cell.Note, tt.note) || strings.Contains(cell.Note, "少なくとも") != strings.Contains(tt.note, "少なくとも") {
			t.Errorf("%s: %s %q, want %s %q", tt.name, cell.State, cell.Note, tt.state, tt.note)
		}
		if view.Headline.AllClear != (tt.state == OK) && !strings.Contains(tt.raw, `>`) && !strings.Contains(tt.raw, "error") {
			t.Errorf("%s: %+v", tt.name, view.Headline)
		}
		if tt.state == Act {
			if item := view.Items[0]; item.Key != "updates" || item.Urgency != Soon || !slices.Equal(item.AlertRules, []string{ruleSecurityUpdates}) || !strings.Contains(item.Detail, "確かめたのは 13:55 です。") {
				t.Errorf("%s: item = %+v", tt.name, item)
			}
		}
	}
	// 印の無い部品だけなら、知らせは鳴らない。
	m := server("web", time.Minute)
	m.SecurityPackages = []string{"php8.*"}
	m.Latest["updates"] = sampleAt(updatesIs(false, fresh, same, phpLine), ago(time.Minute))
	if items := viewOf(everyone, Watcher{}, m).Items; len(items) != 1 || len(items[0].AlertRules) != 0 {
		t.Errorf("only a named package: %+v", items)
	}
	// その会社の設定を読めず、部品の名前が分からない間も、報告を受けたときの答えのまま。
	m.SecurityPackages, m.Report.ConfigUnreadable = nil, true
	m.Tracks = map[TrackKey]Track{{Check: CheckUpdates}: {Since: ago(hour), MeasuredAt: ago(time.Minute), Value: 1, Held: true}}
	if cell := cellIn(viewOf(everyone, Watcher{}, m), "web", CheckUpdates); cell.State != Act {
		t.Errorf("the settings cannot be read: %+v", cell)
	}
}

// 自動で更新が入る台。1 時間ごとの報告が届き続けても、更新の中身が入れ替わっても、始まりから 48 時間で件になる。
func TestAutomaticUpdatesWaitForTwoDays(t *testing.T) {
	b := newDailyBench(t)
	b.machine.Report.Line = 2 * hour // 1 時間ごとの報告を、黙っていたと数えない
	b.fine(nil)
	for i := range 50 {
		b.pass(hour)
		b.fine(map[string]string{"updates": updatesIs(true, b.now.Add(-hour), "6.8.0-1>6.8.0-1", fmt.Sprintf("lib%d/noble-security 1 amd64", i/12))})
		if i == 24 {
			b.restart()
		}
		_, here := b.item("updates")
		if want := i >= 48; here != want || b.view().Headline.AllClear == want {
			t.Fatalf("%d hours: item = %v, %+v", i, here, b.view().Headline)
		}
	}
	item, _ := b.item("updates")
	if item.Since != "2026-12-25T15:00:00+09:00" || item.SinceAtLeast || !strings.Contains(item.Detail, "自動で更新が入る設定ですが、まだ入っていません。") {
		t.Errorf("item = %+v", item)
	}
	b.pass(hour)
	b.fine(nil)
	if !b.view().Headline.AllClear {
		t.Errorf("installed: %+v", b.view())
	}
}

// 残っていると分かったあとに読めなくなっても、件は残る。待っている途中なら、件も「届いていません」も早く出さない。
func TestUpdatesThatCannotBeReadAnyMore(t *testing.T) {
	pending := func(b *bench, auto bool) map[string]string {
		return map[string]string{"updates": updatesIs(auto, b.now.Add(-hour), "6.8.0-1>6.8.0-1", securityLine, securityLine)}
	}
	for name, raw := range map[string]string{"failed": failed, "null": "null", "empty": "{}", "not sent": ""} {
		b := newDailyBench(t)
		b.fine(pending(b, false))
		for i := range 100 {
			b.pass(hour)
			b.fine(map[string]string{"updates": raw})
			if i == 50 {
				b.restart()
			}
			if _, ok := b.item("updates"); !ok || b.view().Headline.AllClear {
				t.Fatalf("%s, %d hours: %+v", name, i, b.view().Items)
			}
			if missing, ok := b.item("missing"); ok && slices.Contains(missing.Checks, CheckUpdates) {
				t.Fatalf("%s: told twice: %+v", name, missing)
			}
		}
		if item, _ := b.item("updates"); !strings.Contains(item.Detail, "少なくとも 2 件残っています。最後に見たのは 12月25日 14:00 です。") {
			t.Errorf("%s: %+v", name, item)
		}
	}

	// 一覧を読めないと届いたら、待たずに「届いていません」の件。読めるようになれば消える。
	refused := map[string]string{"updates": `{"update_count":0,"update_list":null,"update_list_status":"error","kernel_current":"a","kernel_latest":"a"}`}
	for _, before := range []bool{false, true} {
		b := newDailyBench(t)
		if before {
			b.fine(pending(b, true))
			b.pass(hour)
		}
		b.fine(refused)
		item, ok := b.item("missing")
		if !ok || !slices.Equal(item.Checks, []string{CheckUpdates}) || !slices.Equal(item.AlertRules, []string{ruleUpdatesFailed}) || len(b.view().Items) != 1 {
			t.Errorf("before=%v: %+v", before, b.view().Items)
		}
		b.expect("refused", CheckUpdates, Unknown, noteListUnread)
		b.expect("the kernel can still be read", CheckReboot, OK, "")
		b.pass(hour)
		b.fine(nil)
		if !b.view().Headline.AllClear {
			t.Errorf("before=%v, repaired: %+v", before, b.view())
		}
	}

	// 収集の失敗では、36 時間までは件にしない。
	b := newDailyBench(t)
	b.fine(pending(b, true))
	for i := range 35 {
		b.pass(hour)
		b.fine(map[string]string{"updates": failed})
		if view := b.view(); len(view.Items) != 0 || view.Headline.Kind != KindQuietUnknown {
			t.Fatalf("%d hours: %+v", i+1, view)
		}
	}
	b.pass(hour)
	b.fine(map[string]string{"updates": failed})
	if item, ok := b.item("missing"); !ok || !slices.Equal(item.Checks, []string{CheckUpdates, CheckReboot}) {
		t.Errorf("36 hours: %+v", item)
	}
}

func TestReboot(t *testing.T) {
	b := newDailyBench(t)
	b.fine(nil)
	kernel := func(text string) map[string]string {
		return map[string]string{"updates": updatesIs(false, b.now, text)}
	}
	b.pass(hour).fine(kernel("6.8.0-1>6.8.0-2"))
	b.expect("another kernel", CheckReboot, Act, "入っている最新は 6.8.0-2")
	item, _ := b.item("reboot")
	if item.Key != "reboot" || item.Urgency != Soon || item.Since != "2026-12-25T15:00:00+09:00" || item.SinceAtLeast || !slices.Equal(item.AlertRules, []string{ruleReboot}) ||
		item.Detail != "15:00 から、新しいカーネル（6.8.0-2）が、再起動を待っています。動いているカーネルは 6.8.0-1 です。確かめたのは 15:00 です。" {
		t.Errorf("item = %+v", item)
	}
	// 版が空・収集の失敗・見張りの起動し直しのあとも残る。
	for _, raw := range []string{updatesIs(false, b.now, ">"), updatesIs(false, b.now, "6.8.0-1>"), failed, "null", ""} {
		b.pass(30 * hour).fine(map[string]string{"updates": raw})
		b.expect(raw, CheckReboot, Act, "6.8.0-2（12月25日 15:00 の値）")
		b.restart()
	}
	b.pass(hour).fine(kernel("6.8.0-2>6.8.0-2"))
	b.expect("rebooted", CheckReboot, OK, "最新のカーネル")
	b.pass(hour).fine(kernel(">"))
	b.expect("no versions", CheckReboot, Unknown, noteNoKernel)

	// 端末が「違う」と言っていれば、動いている版が空でも、知らせと同じく件にする。
	m := server("web", time.Minute)
	m.Latest["updates"] = sampleAt(`{"update_count":0,"kernel_latest":"6.8.0-2","kernel_outdated":true}`, ago(time.Minute))
	if cell := cellIn(viewOf(everyone, Watcher{}, m), "web", CheckReboot); cell.State != Act {
		t.Errorf("cell = %+v", cell)
	}
	// 36 時間より古い「同じ」は、答えにならない。
	for since, want := range map[time.Duration]State{36 * hour: OK, 36*hour + time.Second: Unknown} {
		m = server("web", time.Minute)
		m.Latest["updates"] = sampleAt(updatesIs(false, testNow, "a>a"), ago(since))
		if cell := cellIn(viewOf(everyone, Watcher{}, m), "web", CheckReboot); cell.State != want {
			t.Errorf("%v: %+v", since, cell)
		}
	}
}

func TestCert(t *testing.T) {
	for _, tt := range []struct {
		expiry, class string
		state         State
		urgency       Urgency
		note, title   string
	}{
		{"2027-01-29(金) 10:00:00", "ok", OK, NoUrgency, "残り 34 日", ""},
		{"2027-01-29", "ok", OK, NoUrgency, "残り 34 日", ""},
		{"2027-01-08(金) 14:00:00", "ok", OK, NoUrgency, "残り 14 日", ""},
		{"2027-01-08(金) 13:59:59", "ok", Act, Later, "残り 13 日", "webの証明書が、あと 13 日で切れます"},
		{"2027-01-01(金) 14:00:00", "ok", Act, Soon, "残り 7 日", "webの証明書が、あと 7 日で切れます"},
		{"2026-12-28(月) 10:00:00", "ok", Act, Soon, "残り 2 日", "webの証明書が、あと 2 日で切れます"},
		{"2026-12-28", "ok", Act, Soon, "残り 2 日", "webの証明書が、あと 2 日で切れます"},
		{"2026-12-26(土) 14:00:00", "ok", Act, Today, "残り 1 日", "webの証明書が、あと 1 日で切れます"},
		{"2026-12-26(土) 10:00:00", "ok", Act, Today, "残り 1 日以内", "webの証明書が、1 日以内に切れます"},
		{"2026-12-25(金) 14:00:00", "ok", Act, Today, "期限切れ", "webの証明書が切れています"},
		{"2026-12-25", "ok", Act, Today, "残り 1 日以内", "webの証明書が、1 日以内に切れます"}, // 今日のどこかで切れる
		{"2026-12-24", "ok", Act, Today, "期限切れ", "webの証明書が切れています"},
		{"2027-01-24(日) 14:00:00", "danger", Act, Later, "残り 30 日（自動更新が失敗しています）", "webの証明書が、あと 30 日で切れます"},
		{"2027-01-24(日) 14:00:01", "danger", OK, NoUrgency, "残り 30 日（自動更新が失敗しています）", ""},
		{"9999-12-31", "ok", OK, NoUrgency, "残り 106751 日", ""},
		{"2027-01-24(日) 14:00:00", "warning", OK, NoUrgency, "残り 30 日", ""},
		{"", "ok", Unknown, NoUrgency, noteNoExpiry, ""},
		{"2027-02-30", "ok", Unknown, NoUrgency, noteNoExpiry, ""},
		{"soon", "ok", Unknown, NoUrgency, noteNoExpiry, ""},
	} {
		m := server("web", time.Minute)
		// 端末が数えた残り日数は、使わない。
		m.Latest["ssl"] = sampleAt(fmt.Sprintf(`{"ssl_expiry":%q,"ssl_days":77,"le_status_class":%q}`, tt.expiry, tt.class), ago(time.Minute))
		view := viewOf(everyone, Watcher{}, m)
		cell := cellIn(view, "web", CheckCert)
		if cell.State != tt.state || cell.Urgency != tt.urgency || cell.Note != tt.note || view.Headline.AllClear != (tt.state == OK) {
			t.Errorf("%s: %+v", tt.expiry, cell)
		}
		if tt.title != "" && (len(view.Items) != 1 || view.Items[0].Title != tt.title || view.Items[0].Due == "" || view.Items[0].Key != "cert:web") {
			t.Errorf("%s: %+v", tt.expiry, view.Items)
		}
	}

	// 時差は、同じ報告の reported_at から。記録に入れて戻しても、同じ時刻のまま。
	b := newDailyBench(t)
	b.now = b.now.In(time.FixedZone("", -5*3600)) // いまは 0:00
	b.fine(map[string]string{"ssl": `{"ssl_expiry":"2026-12-25(金) 03:00:00","ssl_days":0}`})
	b.pass(time.Minute).fine(map[string]string{"ssl": failed})
	if item, _ := b.item("cert"); item.Due != "2026-12-25T03:00:00-05:00" || !strings.Contains(item.Detail, "最後に見たのは 0:00 です。") {
		t.Errorf("another zone: %+v", item)
	}
}

// 証明書の収集が止まっても、期限切れの件は残り、期限が近づけば件になる。
func TestCertAfterTheCollectorStopped(t *testing.T) {
	expired := map[string]string{"ssl": `{"ssl_expiry":"2026-12-25(金) 10:00:00","ssl_days":0}`}
	for name, raw := range map[string]string{"not sent": "", "failed": failed, "null": "null", "no date": `{"ssl_expiry":"","ssl_days":0}`} {
		b := newDailyBench(t)
		b.fine(expired)
		for i := range 40 {
			b.pass(hour).fine(map[string]string{"ssl": raw})
			if i == 20 {
				b.restart()
			}
		}
		b.expect(name, CheckCert, Act, "期限切れ（12月25日 14:00 の値）")
		if items := b.view().Items; len(items) != 1 {
			t.Errorf("%s: %+v", name, items)
		}
		b.pass(hour).fine(nil)
		if !b.view().Headline.AllClear {
			t.Errorf("%s, renewed: %+v", name, b.view())
		}
	}
	b := newDailyBench(t)
	b.fine(map[string]string{"ssl": `{"ssl_expiry":"2027-01-10(日) 14:00:00","ssl_days":16}`})
	for range 40 {
		b.pass(hour).fine(map[string]string{"ssl": failed})
	}
	b.expect("still 14 days", CheckCert, Unknown, noteMissing)
	if item, ok := b.item("missing"); !ok || !slices.Equal(item.Checks, []string{CheckCert}) {
		t.Errorf("missing = %+v", item)
	}
	for range 10 {
		b.pass(hour).fine(map[string]string{"ssl": failed})
	}
	b.expect("less than 14 days", CheckCert, Act, "残り 13 日")
	if items := b.view().Items; len(items) != 1 {
		t.Errorf("told twice: %+v", items)
	}
}

func TestBackup(t *testing.T) {
	copies := func(ages ...time.Duration) []time.Time {
		dates := []time.Time{}
		for _, age := range ages {
			dates = append(dates, ago(hour).Add(-age))
		}
		return dates
	}
	sized := func(a string, ageA time.Duration, b string, ageB time.Duration) string {
		return fmt.Sprintf(`{"backup_files":null,"nc_backup_files":[{"date":%q,"size":%q},{"date":%q,"size":%q}]}`,
			ago(hour).Add(-ageA).Format(time.DateTime), a, ago(hour).Add(-ageB).Format(time.DateTime), b)
	}
	for _, tt := range []struct {
		name  string
		raw   string
		state State
		note  string
	}{
		{"one is null, the other is from this morning", backupIs(nil, copies(9*hour, 33*hour)), OK, "最後は 4:00"},
		{"the other way round", backupIs(copies(9*hour), nil), OK, "最後は 4:00"},
		{"one is empty, the other is from this morning", backupIs(copies(), copies(9*hour)), OK, "最後は 4:00"},
		{"only one of two is new", backupIs(copies(100*hour), copies(9*hour)), OK, "最後は 4:00（もう 1 つの置き場の最後は 12月21日 9:00）"},
		{"35 hours", backupIs(nil, copies(35*hour)), OK, "最後は"},
		{"36 hours", backupIs(nil, copies(36*hour)), Act, "最後は 12月24日 1:00"},
		{"one is null, the other is 37 hours old", backupIs(nil, copies(37*hour)), Act, "最後は 12月24日 0:00"},
		{"both are old", backupIs(copies(50*hour), copies(37*hour)), Act, "最後は 12月24日 0:00"},
		{"both are empty", backupIs(copies(), copies()), Act, "1 つもありません"},
		{"both are null", backupIs(nil, nil), Unknown, noteNoBackupPlace},
		{"one is null, the other is empty", backupIs(nil, copies()), Unknown, noteNoBackupPlace},
		{"a field is missing", `{"backup_files":[]}`, Unknown, noteNoBackupPlace},
		{"only from the future", backupIs(copies(), copies(-10*hour)), Unknown, noteBackupDate},
		{"one from the future, one old", backupIs(nil, copies(-10*hour, 90*hour)), Unknown, noteBackupDate},
		{"one from the future, one new", backupIs(nil, copies(-10*hour, 9*hour)), OK, "最後は 4:00"},
		{"an unreadable date and an old one", `{"backup_files":[],"nc_backup_files":[{"date":"?"},{"date":"2026-12-01 04:00:00"}]}`, Unknown, noteBackupDate},
		{"a new file of size 0, one old", sized("0", 9*hour, "52000000", 200*hour), Act, "最後は 12月17日 5:00（中身の無いファイルがあります）"},
		{"a new file of size 0, one from yesterday", sized("0", 9*hour, "52000000", 33*hour), OK, "最後は 12月24日 4:00（中身の無いファイルがあります）"},
		{"an old file of size 0", sized("52000000", 9*hour, "0", 33*hour), OK, "最後は 4:00"},
		{"only files of size 0", sized("0", 9*hour, "0", 33*hour), Act, "1 つもありません（中身の無いファイルがあります）"},
		{"an empty file that was compressed", sized("20", 9*hour, "52000000", 200*hour), Act, "最後は 12月17日 5:00（中身の無いファイルがあります）"},
		{"a size that is no number", sized("51M", 9*hour, "", 33*hour), OK, "最後は 4:00"},
		{"a size that is not text", `{"backup_files":null,"nc_backup_files":[{"date":"2026-12-25 04:00:00","size":0},{"date":"2026-12-25 04:00:00","size":7000}]}`, OK, "最後は 4:00"},
		{"no readable date", `{"backup_files":[],"nc_backup_files":[{"date":"?"}]}`, Unknown, noteBackupDate},
		{"not a list", `{"backup_files":[],"nc_backup_files":"x"}`, Unknown, noteNoBackupPlace},
		{"failed", failed, Unknown, noteMissing},
	} {
		m := server("web", time.Minute)
		m.Latest["backup"] = sampleAt(tt.raw, ago(hour))
		view := viewOf(everyone, Watcher{}, m)
		cell := cellIn(view, "web", CheckBackup)
		if cell.State != tt.state || !strings.HasPrefix(cell.Note, tt.note) || view.Headline.AllClear != (tt.state == OK) {
			t.Errorf("%s: %+v", tt.name, cell)
		}
		if tt.state == Act && (len(view.Items) != 1 || view.Items[0].Key != "backup:web" || view.Items[0].Urgency != Today) {
			t.Errorf("%s: %+v", tt.name, view.Items)
		}
	}

	// 控えの収集だけが止まった。古いのは報告で、写しではない。
	b := newDailyBench(t)
	b.fine(nil)
	for i := range 40 {
		b.pass(hour).fine(map[string]string{"backup": ""})
		if want := map[bool]State{true: OK, false: Unknown}[i < 36]; cellIn(b.view(), "alpha-vps-1", CheckBackup).State != want {
			t.Fatalf("%d hours: %+v", i+1, cellIn(b.view(), "alpha-vps-1", CheckBackup))
		}
	}
	b.expect("40 hours", CheckBackup, Unknown, noteMissing)
	if item, ok := b.item("missing"); !ok || !slices.Equal(item.Checks, []string{CheckBackup}) || len(b.view().Items) != 1 {
		t.Errorf("items = %+v", b.view().Items)
	}
	// 遅れて届いた報告の写しも、測った時刻と比べる。
	b = newDailyBench(t)
	late := b.now.Add(-30 * hour)
	b.deliver(map[string]string{"backup": backupIs(nil, []time.Time{late.Add(-9 * hour)})}, late, b.now)
	b.expect("a late report", CheckBackup, OK, "最後は")
	// 古いと分かったあとに読めなくなっても、件は残る。
	b = newDailyBench(t)
	b.fine(map[string]string{"backup": backupIs(nil, []time.Time{b.now.Add(-40 * hour)})})
	for range 50 {
		b.pass(hour).fine(map[string]string{"backup": backupIs(nil, nil)})
	}
	b.restart()
	b.expect("null after an old one", CheckBackup, Act, "最後は 12月23日 22:00（12月25日 14:00 の値）")
	if items := b.view().Items; len(items) != 1 {
		t.Errorf("told twice: %+v", items)
	}
}

// 遅れて届いた古い報告では、始まりも、最後の値も動かない。
func TestLateDailyValues(t *testing.T) {
	b := newDailyBench(t)
	b.fine(badDaily)
	if n := len(b.view().Items); n != 4 {
		t.Fatalf("fixture: %d items", n)
	}
	old := fineDaily(b.now.Add(-2 * hour))
	b.pass(5 * time.Minute)
	b.deliver(old, b.now.Add(-2*hour), b.now)
	if n := len(b.view().Items); n != 4 {
		t.Errorf("a late good value: %+v", b.view().Items)
	}
	b.deliver(map[string]string{"updates": failed, "ssl": failed, "backup": failed}, b.now, b.now)
	if n := len(b.view().Items); n != 4 {
		t.Errorf("failing: %+v", b.view().Items)
	}
	b.pass(hour).fine(nil)
	saved := b.saves
	for range 10 {
		b.pass(5 * time.Minute)
		b.report(map[string]string{"system": fineSystem, "services": fineServices})
	}
	if !b.view().Headline.AllClear || b.saves != saved {
		t.Errorf("repaired: %+v, saved %d times more", b.view(), b.saves-saved)
	}
}

// 前の形の記録（4 項目の値も、数も入っていない）を読み、最後の値から続ける。
func TestDailyHistoryOfTheFormerShape(t *testing.T) {
	b := newDailyBench(t)
	b.fine(badDaily)
	b.file = []byte(`{"checks":{"updates":{"usable_at":"2026-12-22T09:00:00+09:00"},"memory":{"usable_at":"2026-12-25T14:00:00+09:00"}},
		"tracks":{"updates|":{"since":"2026-12-22T09:00:00+09:00","measured_at":"2026-12-22T09:00:00+09:00","count":2}}}`)
	b.restart()
	b.pass(5 * time.Minute).report(map[string]string{"updates": failed, "ssl": failed, "backup": failed})
	view := b.view()
	if len(view.Items) != 4 {
		t.Fatalf("items = %+v", view.Items)
	}
	item, _ := b.item("updates")
	if item.Since != "2026-12-22T09:00:00+09:00" || !strings.Contains(item.Detail, "1 件") || item.MeasuredAt != "2026-12-25T14:00:00+09:00" {
		t.Errorf("updates = %+v", item)
	}
	// 記録に残っていても、最後の一覧が空なら、もう終わっている。
	b = newDailyBench(t)
	b.fine(map[string]string{"updates": updatesIs(false, b.now, "a>a")})
	b.file = []byte(`{"tracks":{"updates|":{"since":"2026-12-22T09:00:00+09:00","measured_at":"2026-12-22T09:00:00+09:00"},"reboot|":{"since":"2026-12-22T09:00:00+09:00","measured_at":"2026-12-22T09:00:00+09:00"}}}`)
	b.restart()
	b.pass(5 * time.Minute).report(map[string]string{"system": fineSystem, "services": fineServices, "updates": failed})
	if view = b.view(); len(view.Items) != 0 {
		t.Errorf("already installed: %+v", view.Items)
	}
}
