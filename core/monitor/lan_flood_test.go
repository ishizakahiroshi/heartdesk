package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
)

// 騒ぐ機器がいても、台帳にある機器の動きが届くこと。大きな記録と、報告の丸ごとの控えのこと。

// lanFill は、気づいたことの表に n 個を足す。名前は device に番号を入れた物。
func lanFill(t *testing.T, n int, device string, at time.Time) {
	t.Helper()
	cur := lanTable(t)
	for i := range n {
		id := fmt.Sprintf(device, i)
		cur.Notices = append(cur.Notices, &watchNotice{ID: "lan_sweep|" + id, Kind: lanEventSweep, At: at, Since: at, Device: id, Hosts: 20, Minutes: 15})
	}
	if err := saveWatchTable(lanPathsFor(t), cur); err != nil {
		t.Fatal(err)
	}
}

// lanNoticed は、残っている気づきの数を、名前の初めの 1 語ごとに返す。lost は、残せなかった数。
func lanNoticed(t *testing.T) (kinds map[string]int, lost int64) {
	t.Helper()
	kinds = map[string]int{}
	for _, n := range lanTable(t).Notices {
		if n.Kind == watchTooMany {
			lost += n.Count
		} else {
			kinds[strings.Split(nonEmpty(n.Device, n.Kind), "-")[0]]++
		}
	}
	return kinds, lost
}

// 台帳の機器の 1 台が、うその固有番号を 1 分に 20 個ずつ使って騒いでも、台帳にある機器の動きは、前の分も後の分も
// 残って、知らせに入る。押し出した数も分かる。
func TestLanFloodDoesNotHideListedDevices(t *testing.T) {
	setupState(t)
	lanSend(t, min0(0), lanSweep(min0(0), "dev-0012", 60))
	for m := 1; m <= 120; m++ {
		var events []egEvent
		for i := range 20 {
			events = append(events, lanSweep(min0(m), fmt.Sprintf("unknown-%03d%02d", m, i), 20))
		}
		if m == 110 {
			events = append(events, lanKnock(min0(m), "dev-0031", 23), lanSweep(min0(m), "dev-0040", 60))
		}
		lanSend(t, min0(m), events...)
	}
	kinds, lost := lanNoticed(t)
	if kinds["dev"] != 3 || kinds["dev"]+kinds["unknown"] != watchMaxNotices || lost != int64(2400-kinds["unknown"]) {
		t.Fatalf("%v, lost %d", kinds, lost)
	}
	// 残っているのは、新しいほう。
	if last := lanTable(t).Notices; !slices.ContainsFunc(last, func(n *watchNotice) bool { return n.Device == "unknown-12019" }) || slices.ContainsFunc(last, func(n *watchNotice) bool { return n.Device == "unknown-00100" }) {
		t.Fatal("the newest findings were not kept")
	}
	msg, _ := lanAlerts(t, min0(120), map[string]bool{})
	egWant(t, msg, "探しました（12/25 12:00）、家電 dev-0040 が、15 分のうちに", "スマホ dev-0031 が、23 番", fmt.Sprintf("知らせることが多すぎて、%d 件を残せませんでした", lost))
}

// 台帳にある機器の分は、台帳に無い機器の分のためには落とさない。
func TestLanListedDevicesAreNotPushedOut(t *testing.T) {
	setupState(t)
	lanSend(t, min0(0))
	lanFill(t, watchMaxNotices, "dev-%04d", min0(0))
	lanSend(t, min0(1), lanSweep(min0(1), "unknown-3fa9c1", 60), lanSweep(min0(1), "dev-new", 60))
	if kinds, lost := lanNoticed(t); kinds["dev"] != watchMaxNotices || kinds["unknown"] != 0 || lost != 2 {
		t.Fatalf("%v, lost %d", kinds, lost)
	}
	// 古くてもう知らせない分なら、台帳にある機器の新しい分のためにだけ、場所を空ける。
	at := min0(0).Add(25 * time.Hour)
	lanSend(t, at, lanSweep(at, "unknown-3fa9c2", 60))
	if kinds, lost := lanNoticed(t); kinds["dev"] != watchMaxNotices || kinds["unknown"] != 0 || lost != 3 {
		t.Fatalf("a day later: %v, lost %d", kinds, lost)
	}
	lanSend(t, at, lanSweep(at, "dev-newer", 60), lanSweep(at, "unknown-3fa9c3", 60))
	if kinds, lost := lanNoticed(t); kinds["dev"] != 1 || kinds["unknown"] != 1 || lost != 1 { // 前の日の「残せませんでした」も、もう知らせない分
		t.Fatalf("a listed device: %v, lost %d", kinds, lost)
	}
}

// 外へ出た通信と家の網の知らせは、別の 1 通でも、同じ 1 台の数に入る。
func TestLanAndEgressCountForOneServer(t *testing.T) {
	setupState(t)
	lanSend(t, min0(0), lanSweep(min0(0), "dev-0012", 60))
	egSend(t, min0(0), egCounting(min0(0), "missing"))
	old := stateEventsNow
	stateEventsNow = func() time.Time { return min0(0) }
	defer func() { stateEventsNow = old }()
	status := alerts.DigestStatus{Enabled: func(string) bool { return true }, Done: func(string, string) bool { return false }}
	traffic, err := EgressAlertDigests(egConfig(7), status)
	home, err2 := LanAlertDigests(lanConfig(7), status)
	if err != nil || err2 != nil || len(traffic) != 1 || len(home) != 1 {
		t.Fatalf("%v %v %v %v", traffic, err, home, err2)
	}
	if traffic[0].Server != stateTestAgent || home[0].Server != stateTestAgent || traffic[0].Group == home[0].Group {
		t.Fatalf("servers %q and %q, groups %q and %q", traffic[0].Server, home[0].Server, traffic[0].Group, home[0].Group)
	}
}

// もう知らせた分は、何も失わずに落とせるので、「残せませんでした」に数えない。待たせている分は、古くても数える。
func TestLanToldFindingsMakeRoomFirst(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_LAN_TOLD") != "1" { // 出どころの登録は、そのプロセスでずっと残る
		cmd := exec.Command(os.Args[0], "-test.run=^TestLanToldFindingsMakeRoomFirst$", "-test.timeout=300s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_LAN_TOLD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	setupState(t)
	n := &egTestNotifier{}
	alerts.RegisterNotifier(n)
	alerts.RegisterDigestSource(LanAlertDigests, LanAlertRuleIDs...)
	cfg, now := lanConfig(7), time.Now().UTC().Truncate(time.Second)
	lanSend(t, now)
	lanFill(t, watchMaxNotices-1, "unknown-%04d", now)
	lanFill(t, 1, "dev-%04d", now)
	if _, err := alerts.Run(cfg); err != nil || len(n.sent) != 1 {
		t.Fatalf("%v %q", err, n.sent)
	}
	lanSend(t, now, lanSweep(now, "unknown-3fa9c1", 60))
	if kinds, lost := lanNoticed(t); kinds["unknown"] != 1 || kinds["dev"] != 1 || lost != 0 {
		t.Fatalf("after the message: %v, lost %d", kinds, lost)
	}

	// 1 日の上限で、2 日前から待たせている分。
	setupState(t)
	lanSend(t, now)
	old := now.Add(-48 * time.Hour)
	lanFill(t, watchMaxNotices, "unknown-%04d", old)
	state := fmt.Sprintf(`{"digest_paces":{"urgent":{"waiting":{"%s lan_watch":{"since":"%s"}}}}}`, stateTestAgent, old.Format(time.RFC3339))
	if err := os.MkdirAll(filepath.Dir(alerts.StatePath(cfg)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alerts.StatePath(cfg), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	lanSend(t, now, lanSweep(now, "dev-0012", 60))
	if kinds, lost := lanNoticed(t); kinds["unknown"] != watchMaxNotices-1 || kinds["dev"] != 1 || lost != 1 {
		t.Fatalf("while waiting: %v, lost %d", kinds, lost)
	}
}

// 画面のために読む記録は、新しい方から 20 MB まで。古い分を調べていないことは、画面に出す。
func TestLanScreenReadsALimitedAmount(t *testing.T) {
	setupState(t)
	var days []time.Time
	for i := range 4 {
		days = append(days, stateT0.Add(time.Duration(i)*egDay))
		lanSend(t, days[i], lanSweep(days[i], fmt.Sprintf("dev-%d", i), 60))
	}
	labels := map[string]string{stateTestAgent: ""}
	texts := func() (got LanWatchResponse, devices string) {
		got = lanWatchFor(labels, 10, days[3])
		for _, ev := range got.Events {
			devices += strings.Fields(ev.Text)[1] + " "
		}
		return got, devices
	}
	if got, devices := texts(); got.Cut || devices != "dev-3 dev-2 dev-1 dev-0 " {
		t.Fatalf("%v %s", got.Cut, devices)
	}
	// 1 日 9 MB ずつの、読めない行で太らせる。3 日目の途中で 20 MB になる（その日の出来事は、ファイルの初めにある）。
	filler := bytes.Repeat(append(bytes.Repeat([]byte{'x'}, 1<<20-1), '\n'), 9)
	for _, day := range days {
		f, err := os.OpenFile(lanPathsFor(t).day(stateDay(day)), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(filler); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if got, devices := texts(); !got.Cut || devices != "dev-3 dev-2 " {
		t.Fatalf("large records: %v %s", got.Cut, devices)
	}
	// 途中から読んだ日でも、後ろのほうの出来事は出る。
	lanSend(t, days[1], lanSweep(days[1], "dev-late", 60))
	if got, devices := texts(); !got.Cut || devices != "dev-3 dev-2 dev-late " {
		t.Fatalf("the end of a day: %v %s", got.Cut, devices)
	}
	if got := lanWatchFor(labels, 2, days[3]); got.Cut || len(got.Events) != 2 {
		t.Fatalf("enough was found: %v %d", got.Cut, len(got.Events))
	}
}

// 報告の丸ごとの控えには、家の網の出来事だけを残さない。ほかの項目とほかの collector は、そのまま残る。
func TestLanEventsAreNotInTheCopyOfTheReport(t *testing.T) {
	collectors := func(now time.Time) map[string]json.RawMessage {
		return map[string]json.RawMessage{
			lanCollector:    lanRaw(t, now, map[string]any{"omitted_events": 3}, lanSweep(now, "dev-0012", 60)),
			egressCollector: egRaw(t, now, nil, egNew(now, "root", "203.0.113.5", 443, "example-agent")),
			"resources":     json.RawMessage(`{"cpu":1.50}`),
		}
	}
	check := func(where string, now time.Time, sent, kept map[string]json.RawMessage) {
		t.Helper()
		var lan map[string]any
		if err := json.Unmarshal(kept[lanCollector], &lan); err != nil {
			t.Fatalf("%s: %v in %v", where, err, kept)
		}
		if _, have := lan["events"]; have || strings.Contains(string(kept[lanCollector]), "dev-0012") || lan["listed"] != 38.0 || lan["status"] != "ok" || lan["omitted_events"] != 3.0 {
			t.Errorf("%s: %s", where, kept[lanCollector])
		}
		if len(kept) != 3 || string(kept[egressCollector]) != string(sent[egressCollector]) || string(kept["resources"]) != string(sent["resources"]) {
			t.Errorf("%s: the others changed: %s", where, kept)
		}
	}
	recorded := func(where string) {
		t.Helper()
		if rows := lanRows(t); !slices.ContainsFunc(rows, func(r lanLogRow) bool { return r.Device == "dev-0012" }) || lanTable(t).Devices["dev-0012"] == nil {
			t.Errorf("%s: the event is not in the records", where)
		}
	}

	setupState(t)
	send := setupSignedReports(t)
	now := time.Now().UTC().Truncate(time.Second)
	sent := collectors(now)
	if code := send(now, sent); code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	files, err := filepath.Glob(filepath.Join(agentReportDirPath(), "*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	var record agentReportRecord
	if err := json.Unmarshal(readFile(t, files[0]), &record); err != nil {
		t.Fatal(err)
	}
	check("the record of the reports", now, sent, record.Collectors)
	latest, ok := loadAgentLatestFile(stateTestAgent)
	if !ok {
		t.Fatal("no last values")
	}
	values := map[string]json.RawMessage{}
	for name, e := range latest.Collectors {
		values[name] = e.Value
	}
	check("the last values", now, sent, values)
	recorded("files")

	// 報告を SQLite に残す設定でも同じ。
	setupState(t)
	db, err := vendorsvc.OpenDB(filepath.Join(t.TempDir(), "vendorsvc.db"))
	if err != nil {
		t.Fatal(err)
	}
	stores := &store.Stores{Tenant: store.NewTenantStore(db), Agent: store.NewAgentStore(db), Report: store.NewReportStore(db)}
	SetAgentReportStores(stores)
	t.Cleanup(func() { SetAgentReportStores(nil); db.Close() })
	send = setupSignedReports(t)
	if code := send(now, sent); code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	rows, err := stores.Report.ListLatestReportsAcrossTenants(context.Background(), 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	inDB := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(rows[0].CollectorsJSON), &inDB); err != nil {
		t.Fatal(err)
	}
	check("the database", now, sent, inDB)
	recorded("database")

	// lan_watch の無い報告と、形の違う lan_watch は、受け取ったまま。
	for _, raw := range []string{``, `null`, `[1]`, `{"_error":"boom"}`, `{"schema_version":1,"status":"ok"}`} {
		in := map[string]json.RawMessage{"resources": json.RawMessage(`{}`)}
		if raw != "" {
			in[lanCollector] = json.RawMessage(raw)
		}
		if out := withoutLanEvents(in); len(out) != len(in) || string(out[lanCollector]) != raw {
			t.Errorf("%q became %q", raw, out[lanCollector])
		}
	}
}
