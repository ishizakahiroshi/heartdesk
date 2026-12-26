package attention

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

func pendingServer(id, company string, count int, since, measured time.Duration) Machine {
	m := server(id, 2*time.Minute)
	m.Company = Company{ID: company, Name: strings.ToUpper(company)}
	m.Latest["updates"] = sampleAt(updatesIs(false, ago(measured+hour), "6.8.0-1>6.8.0-2", slices.Repeat([]string{securityLine}, count)...), ago(measured))
	m.Tracks = map[TrackKey]Track{{Check: CheckUpdates}: {Since: ago(since), Held: true}, {Check: CheckReboot}: {Since: ago(since)}}
	return m
}

// 守りの更新と再起動待ちは、台をまたいで 1 件。
func TestUpdatesOfManyServersAreOneItem(t *testing.T) {
	a, b := pendingServer("alpha-vps-1", "alpha", 3, 5*hour, 10*time.Minute), pendingServer("beta-vps-1", "beta", 12, 70*hour, 50*time.Minute)
	c, unread := server("alpha-vps-2", time.Minute), with(server("beta-vps-2", time.Minute), func(m *Machine) { m.Company.ID = "beta" })
	delete(unread.Latest, "updates")
	view := viewOf(everyone, Watcher{}, b, a, c, unread)
	if len(view.Items) != 2 || view.Headline.Text != "いま手を打つことは 2 件です" || view.Counts.Unknown != 1 {
		t.Fatalf("view = %+v", view)
	}
	item := view.Items[0]
	if item.Key != "updates" || item.Title != "2 台に、セキュリティ更新が残っています" || item.Detail != "alpha-vps-1 3 件・beta-vps-1 12 件。確かめたのは、いちばん古い台で 13:10 です。" ||
		item.Since != "2026-12-22T16:00:00+09:00" || item.MeasuredAt != "2026-12-25T13:10:00+09:00" || item.Urgency != Soon || item.When != "数日のうちに" ||
		!slices.Equal(item.Machines, []MachineRef{{"alpha-vps-1", "alpha-vps-1"}, {"beta-vps-1", "beta-vps-1"}}) ||
		!slices.Equal(item.Companies, []Company{{"alpha", "ALPHA"}, {"beta", "BETA"}}) || !slices.Equal(item.Actions, []Action{listAction}) ||
		!slices.Equal(item.AlertRules, []string{ruleSecurityUpdates}) {
		t.Errorf("item = %+v", item)
	}
	if next := view.Items[1]; next.Key != "reboot" || next.Title != "2 台が、再起動を待っています" || !strings.Contains(next.Detail, "alpha-vps-1・beta-vps-1。") {
		t.Errorf("reboot = %+v", next)
	}
	for id, want := range map[string]string{"alpha-vps-1": "updates", "beta-vps-1": "updates", "alpha-vps-2": "", "beta-vps-2": ""} {
		if cell := cellIn(view, id, CheckUpdates); cell.ItemKey != want {
			t.Errorf("%s: %+v", id, cell)
		}
	}

	// 1 社の人には、その会社の台だけ。1 台なら、その台の文と行き先。
	view = viewOf(Viewer{Company: "alpha", CanOpen: func(string) bool { return true }}, Watcher{}, b, a, c, unread)
	item = view.Items[0]
	if item.Key != "updates" || item.Title != "alpha-vps-1に、セキュリティ更新が残っています" || item.Detail != "9:00 から、3 件残っています。確かめたのは 13:50 です。" || len(item.Machines) != 1 || len(item.Companies) != 1 ||
		item.Actions[0].Href != "?view=server_detail&agent=alpha-vps-1" || strings.Contains(strings.ToLower(toJSON(t, view)), "beta") {
		t.Errorf("one server: %+v", item)
	}
	// 台が多ければ、説明は途中まで。machines には全部入る。
	var many []Machine
	for i := range 14 {
		many = append(many, pendingServer(fmt.Sprintf("m-%02d", i), "alpha", 1, hour, time.Minute))
	}
	if item = viewOf(everyone, Watcher{}, many...).Items[0]; len(item.Machines) != 14 || len(item.Companies) != 1 || !strings.Contains(item.Detail, "m-09 1 件 ほか 4 台。") {
		t.Errorf("many: %+v", item)
	}
}

// まとめた 1 件の急ぎ・期限・「いつから」は、いちばん早い物。並べる順番には、よらない。
func TestGatheredItemTakesTheEarliest(t *testing.T) {
	answers := map[string]Verdict{
		"a": {State: Act, Urgency: Later, Since: ago(hour), Due: testNow.Add(3 * day), MeasuredAt: ago(2 * hour)},
		"b": {State: Act, Urgency: Today, MeasuredAt: ago(time.Hour)},
		"c": {State: Act, Urgency: Soon, Since: ago(5 * hour), SinceAtLeast: true, Due: testNow.Add(day), MeasuredAt: ago(3 * hour)},
	}
	view := examine(Input{Now: testNow, Machines: []Machine{server("a", 0), server("b", 0), server("c", 0)}}, table{checks: []check{fixed(CheckUpdates, answers)}}).For(everyone)
	if len(view.Items) != 1 {
		t.Fatalf("items = %+v", view.Items)
	}
	item := view.Items[0]
	if item.Urgency != Today || item.When != "今日中に" || item.Since != stamp(testNow, ago(5*hour)) || !item.SinceAtLeast || item.Due != stamp(testNow, testNow.Add(day)) || item.MeasuredAt != stamp(testNow, ago(3*hour)) {
		t.Errorf("item = %+v", item)
	}
}

// ほかの会社の台の数・急ぎ・時刻・並びは、窓口の人の返事に出ない。
func TestGatheredItemsStayInsideTheCompany(t *testing.T) {
	rng := rand.New(rand.NewSource(20261228))
	one := func(id, company string) Machine {
		m := pendingServer(id, company, 1+rng.Intn(9), time.Duration(rng.Intn(90)+1)*hour, time.Duration(rng.Intn(600)+3)*time.Minute)
		if rng.Intn(3) == 0 {
			m.Latest["updates"] = sampleAt(updatesIs(rng.Intn(2) == 0, ago(hour), "a>a", securityLine), ago(time.Minute))
		}
		return m
	}
	merged := 0
	for range 100 {
		own := []Machine{one("m-3", "alpha"), one("m-5", "alpha")}
		alpha := Viewer{Company: "alpha"}
		want := toJSON(t, viewOf(alpha, Watcher{}, own...))
		for range 5 {
			machines := slices.Clone(own)
			for i := range 1 + rng.Intn(4) {
				machines = append(machines, one(fmt.Sprintf("m-%d", 2*i), "beta"))
			}
			rng.Shuffle(len(machines), func(i, j int) { machines[i], machines[j] = machines[j], machines[i] })
			if got := toJSON(t, viewOf(alpha, Watcher{}, machines...)); got != want {
				t.Fatalf("the answer changed:\n got %s\nwant %s", got, want)
			}
			if items := viewOf(everyone, Watcher{}, machines...).Items; len(items) > 0 && len(items[0].Companies) == 2 {
				merged++
			}
		}
	}
	if merged < 200 {
		t.Errorf("merged across companies %d times; the test proves too little", merged)
	}
}

// 入れた初日の見本。3 件と、分からない所 2 台。測らない項目を書かないと、分からない所は 5 台。
func TestTheFirstDay(t *testing.T) {
	const same, other = "6.8.0-101-generic>6.8.0-101-generic", "6.8.0-101-generic>6.8.0-104-generic"
	build := func(settings bool) []Machine {
		one := func(id, company, name string, change func(*Machine)) Machine {
			m := server(id, 2*time.Minute)
			m.Company, m.Name = Company{ID: company}, name
			change(&m)
			if !settings {
				m.NotMeasured = nil
			}
			return m
		}
		updates := func(m *Machine, auto bool, kernel string, count int) {
			m.Latest["updates"] = sampleAt(updatesIs(auto, ago(20*hour), kernel, slices.Repeat([]string{securityLine}, count)...), ago(30*time.Minute))
		}
		noBackup := func(m *Machine) { m.Latest["backup"] = sampleAt(backupIs(nil, nil), ago(30*time.Minute)) }
		skip := func(m *Machine, checks ...string) {
			m.NotMeasured = map[string]string{}
			for _, check := range checks {
				m.NotMeasured[check] = "ほかで見る"
				delete(m.Latest, map[string]string{CheckCert: "ssl", CheckBackup: "backup"}[check])
			}
		}
		return []Machine{
			one("alpha-vps-1", "alpha", "alpha", func(m *Machine) { m.Primary = true; updates(m, false, same, 40); noBackup(m) }),
			one("alpha-vps-2", "alpha", "office", func(m *Machine) { updates(m, true, other, 0); skip(m, CheckCert, CheckBackup) }),
			one("alpha-rental-1", "alpha", "rental", func(m *Machine) { m.Kind = KindRental; m.Report.LastAt = ago(15 * day); m.Latest = nil }),
			one("beta-vps-1", "beta", "beta", func(m *Machine) {
				updates(m, false, same, 30)
				noBackup(m)
				m.Latest["services"] = sampleAt("null", ago(2*time.Minute))
			}),
			one("beta-vps-2", "beta", "blog", func(m *Machine) { updates(m, true, other, 0); skip(m, CheckBackup) }),
			one("gamma-vps-1", "gamma", "gamma", func(m *Machine) { updates(m, false, same, 35); skip(m, CheckBackup) }),
		}
	}
	view := viewOf(everyone, Watcher{}, build(true)...)
	var titles, places []string
	for _, item := range view.Items {
		titles = append(titles, item.Title)
	}
	for _, place := range view.Unknown {
		places = append(places, place.Machine.Name+" "+place.Check)
	}
	if got := strings.Join(titles, " / "); got != "rentalから、報告が止まっています / 3 台に、セキュリティ更新が残っています / 2 台が、再起動を待っています" {
		t.Errorf("items = %s", got)
	}
	slices.Sort(places)
	if got := strings.Join(places, " / "); got != "alpha backup / beta backup / beta services" || view.Counts.Unknown != 2 {
		t.Errorf("unknown = %s (%d servers)", got, view.Counts.Unknown)
	}
	if !strings.Contains(view.Items[1].Detail, "alpha 40 件・beta 30 件・gamma 35 件。") || view.Headline.Text != "いま手を打つことは 3 件です" {
		t.Errorf("view = %+v", view.Items[1])
	}
	if view = viewOf(everyone, Watcher{}, build(false)...); len(view.Items) != 3 || view.Counts.Unknown != 5 {
		t.Errorf("without the settings: %d items, %d servers unknown", len(view.Items), view.Counts.Unknown)
	}
}
