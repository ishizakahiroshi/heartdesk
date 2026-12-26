package monitor

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// メモリ・ディスクの逼迫を、画面のプロセスが残した記録から 1 通にする（agent_resource_high）。

// resourceAlertBench は、ntfy を使わない中央を用意し、報告を受ける・知らせを見る関数を返す。
type resourceAlertBench struct {
	t   *testing.T
	cfg *config.AppConfig
	now time.Time
}

func newResourceAlertBench(t *testing.T, metrics ...string) *resourceAlertBench {
	t.Helper()
	setupState(t)
	b := &resourceAlertBench{t: t, cfg: stateAlertConfig("alpha-vps-one", "alpha-vps-two"), now: time.Date(2026, 12, 25, 5, 3, 0, 0, time.UTC)}
	b.cfg.Alerts.AgentResources = metrics
	for i, id := range []string{"alpha-vps-one", "alpha-vps-two"} {
		b.cfg.Agents[id] = config.AgentConfig{AgentID: id, AgentLabel: fmt.Sprintf("host-%d", i+1)}
	}
	orig := wallAlertNowFn
	wallAlertNowFn = func() time.Time { return b.now }
	t.Cleanup(func() { wallAlertNowFn = orig })
	return b
}

func (b *resourceAlertBench) report(id string, mem, disk float64) {
	b.receive(resourceReportRecord(id, 5, mem, disk))
}

// receive は、報告を保存してから判定する（受け取る時と同じ）。
func (b *resourceAlertBench) receive(rec agentReportRecord) {
	b.t.Helper()
	rec.ReceivedAt, rec.ReportedAt = b.now.Format(time.RFC3339), b.now.Format(time.RFC3339)
	if err := saveAgentReport(rec, 1); err != nil {
		b.t.Fatal(err)
	}
	EvaluateWallAlertsOnReport(b.cfg, rec)
}

// rules は、画面で保存した知らせの設定を置き換える。
func (b *resourceAlertBench) rules(body string) {
	b.t.Helper()
	path := alertRulesPath(b.cfg)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// sustained は、しきい値を超えたまま 15 分たったところまで進める。
func (b *resourceAlertBench) sustained(id string, mem, disk float64) {
	b.report(id, mem, disk)
	b.now = b.now.Add(15 * time.Minute)
	b.report(id, mem, disk)
}

func (b *resourceAlertBench) digests(done map[string]bool) (string, int) {
	b.t.Helper()
	digests, err := ResourceAlertDigests(b.cfg, alerts.DigestStatus{
		Enabled: func(string) bool { return true },
		Done:    func(_, id string) bool { return done[id] },
	})
	if err != nil {
		b.t.Fatalf("an error stops the standby from holding: %v", err)
	}
	if len(digests) == 0 {
		return "", 0
	}
	if len(digests) != 1 {
		b.t.Fatalf("%d messages, want one for all servers", len(digests))
	}
	for _, item := range digests[0].Items {
		if item.RuleID != alerts.RuleAgentResourceHigh {
			b.t.Fatalf("rule = %s", item.RuleID)
		}
		done[item.ID] = true
	}
	return digests[0].Message(false), len(digests[0].Items)
}

func TestResourceAlertNeedsTheSetting(t *testing.T) {
	b := newResourceAlertBench(t)
	b.sustained("alpha-vps-one", 95, 95)
	if msg, _ := b.digests(map[string]bool{}); msg != "" {
		t.Fatalf("without agent_resources: %s", msg)
	}
	shown := func() bool {
		return slices.Contains(GetNotificationRulesCardData(b.cfg).DefOrder, alerts.RuleAgentResourceHigh)
	}
	if shown() {
		t.Error("the rule is on the screen although nothing is configured")
	}
	b.cfg.Alerts.AgentResources = []string{"no_such_metric"}
	if msg, _ := b.digests(map[string]bool{}); msg != "" || shown() {
		t.Errorf("an unknown name turned the alert on: %q", msg)
	}
	// 書いたあとの報告から、ディスクを 1 つずつ数え始める。
	b.cfg.Alerts.AgentResources = []string{"disk_high"}
	b.sustained("alpha-vps-one", 95, 95)
	if msg, n := b.digests(map[string]bool{}); n != 1 || !strings.Contains(msg, "host-1 のディスク") || strings.Contains(msg, "メモリ") || !shown() {
		t.Errorf("disk only: %d %q", n, msg)
	}
}

// 全部のサーバーを 1 通にまとめ、どの機械の・何が・何 %・しきい値・いつから・いつの値かを書く。
// 続いている間は 1 回だけ。戻ったことは知らせず、もう一度超えたら新しい 1 通になる。
func TestResourceAlertCoversEveryServerInOneMessage(t *testing.T) {
	b := newResourceAlertBench(t, "memory_high", "disk_high")
	b.report("alpha-vps-one", 50, 93.14)
	b.report("alpha-vps-two", 95.5, 40)
	done := map[string]bool{}
	if msg, _ := b.digests(done); msg != "" {
		t.Fatalf("before 15 minutes: %s", msg)
	}
	b.now = b.now.Add(15 * time.Minute)
	b.report("alpha-vps-one", 50, 93.14)
	b.report("alpha-vps-two", 95.5, 40)
	msg, n := b.digests(done)
	want := "しきい値を超えたまま続いています: host-1 のディスク「/」が 93.1%（しきい値 92.0%、12/25 14:03 から。値は 12/25 14:18 のもの）、host-2 のメモリが 95.5%（しきい値 90.0%、12/25 14:03 から。値は 12/25 14:18 のもの）"
	if msg != want || n != 2 {
		t.Fatalf("%d\n got %s\nwant %s", n, msg, want)
	}
	for range 5 {
		b.now = b.now.Add(3 * time.Hour)
		b.report("alpha-vps-one", 50, 99)
		b.report("alpha-vps-two", 99, 40)
		if msg, _ := b.digests(done); msg != "" {
			t.Fatalf("told again while it lasts: %s", msg)
		}
	}
	b.report("alpha-vps-one", 50, 50)
	b.report("alpha-vps-two", 50, 40)
	if msg, _ := b.digests(done); msg != "" {
		t.Fatalf("told about the recovery: %s", msg)
	}
	if st := loadWallAlertStateUnlocked().ResourceBreaches["alpha-vps-one|disk_percent|/"]; st.Value != 0 || st.Where != "" || st.LastAlert == "" {
		t.Fatalf("state after the recovery = %+v", st)
	}
	b.now = b.now.Add(time.Hour)
	b.sustained("alpha-vps-one", 50, 96)
	if msg, n := b.digests(done); n != 1 || !strings.Contains(msg, "host-1 のディスク「/」が 96.0%") {
		t.Fatalf("the second time: %d %s", n, msg)
	}
}

// ディスクは 1 つずつ見る。いつも埋まっているドライブがあっても、ほかのドライブが満杯になったら知らせる。
func TestResourceAlertJudgesEveryDisk(t *testing.T) {
	b := newResourceAlertBench(t, "disk_high")
	done := map[string]bool{}
	send := func(used map[string]float64) {
		var disks []map[string]any
		for mount, percent := range used {
			disks = append(disks, map[string]any{"mount_point": mount, "total_kb": 1000, "usage_percent": percent})
		}
		sys, err := json.Marshal(map[string]any{"disk": disks})
		if err != nil {
			t.Fatal(err)
		}
		b.receive(agentReportRecord{AgentID: "alpha-vps-one", Collectors: map[string]json.RawMessage{"system": sys}})
	}
	// hold は、同じ使用率のまま 20 分たった時の知らせ。
	hold := func(used map[string]float64) (string, int) {
		for range 4 {
			send(used)
			b.now = b.now.Add(5 * time.Minute)
		}
		return b.digests(done)
	}
	keys := func() (out []string) {
		for key := range loadWallAlertStateUnlocked().ResourceBreaches {
			out = append(out, key)
		}
		slices.Sort(out)
		return out
	}

	if msg, n := hold(map[string]float64{"C:": 60, "D:": 97}); n != 1 || !strings.Contains(msg, "ディスク「D:」が 97.0%") {
		t.Fatalf("the first disk: %d %s", n, msg)
	}
	if msg, _ := hold(map[string]float64{"C:": 60, "D:": 97}); msg != "" {
		t.Fatalf("told again: %s", msg)
	}
	// D: が埋まったままで、D: より低くても、C: の分が届く。
	if msg, n := hold(map[string]float64{"C:": 95, "D:": 97}); n != 1 || !strings.Contains(msg, "ディスク「C:」が 95.0%") || strings.Contains(msg, "D:") {
		t.Fatalf("the second disk: %d %s", n, msg)
	}
	// 1 つも読めなかった報告では、記録を変えない。外したドライブは知らせず、記録は 1 日残す。
	gone := func(disk string) string {
		return loadWallAlertStateUnlocked().ResourceBreaches["alpha-vps-one|disk_percent|"+disk].Gone
	}
	send(nil)
	if got := keys(); len(got) != 2 || gone("C:")+gone("D:") != "" {
		t.Fatalf("after a report without disks: %q", got)
	}
	send(map[string]float64{"C:": 95})
	if msg, _ := b.digests(map[string]bool{"alpha-vps-one|disk_percent|C:\x002026-12-25T05:00:00Z": true}); gone("D:") == "" || strings.Contains(msg, "D:") {
		t.Fatalf("after unplugging D: (%q): %s", gone("D:"), msg)
	}
	// 差し直しただけでは、また知らせない。
	b.now = b.now.Add(2 * time.Hour)
	if msg, _ := hold(map[string]float64{"C:": 95, "D:": 97}); msg != "" || gone("D:") != "" {
		t.Fatalf("after plugging D: in again: %s", msg)
	}
	send(map[string]float64{"C:": 95})
	b.now = b.now.Add(23 * time.Hour)
	send(map[string]float64{"C:": 95})
	if got := keys(); len(got) != 2 {
		t.Fatalf("after 23 hours: %q", got)
	}
	b.now = b.now.Add(time.Hour)
	send(map[string]float64{"C:": 95})
	if got := keys(); !slices.Equal(got, []string{"alpha-vps-one|disk_percent|C:"}) {
		t.Fatalf("after 24 hours: %q", got)
	}
	// 端末がいくつ並べても、見るのは 16 個まで（超えている途中の物が先、あとは使用率の高い順）。残す記録も増え
	// 続けない。同じ場所は 1 つに数える。
	send(map[string]float64{"C:": 50})
	many := map[string]float64{}
	for i := range 100 {
		many[fmt.Sprintf("/d%02d", i)] = 93 + float64(i)/100
	}
	send(many)
	watched := slices.DeleteFunc(keys(), func(key string) bool { return loadWallAlertStateUnlocked().ResourceBreaches[key].Gone != "" })
	if len(watched) != maxDisksPerAgent || watched[0] != "alpha-vps-one|disk_percent|/d84" {
		t.Fatalf("%d records: %q", len(watched), watched)
	}
	for round := range 3 {
		renamed := map[string]float64{}
		for i := range 100 {
			renamed[fmt.Sprintf("/r%d-%02d", round, i)] = 99
		}
		send(renamed)
	}
	if got := keys(); len(got) > 2*maxDisksPerAgent {
		t.Fatalf("%d records after renaming", len(got))
	}
	twice, _ := decodeSystemCollectorResult(json.RawMessage(`{"disk":[{"mount_point":"/","total_kb":1,"usage_percent":1},{"mount_point":"/","total_kb":1,"usage_percent":9}]}`))
	if got := diskReadings(twice); len(got) != 1 || got[0].value != 9 {
		t.Fatalf("the same place twice: %+v", got)
	}

	// 設定から外すと、前と同じに、いちばん埋まっている 1 つだけを見る。
	b.cfg.Alerts.AgentResources = nil
	send(map[string]float64{"C:": 95, "D:": 97})
	if got := keys(); !slices.Equal(got, []string{"alpha-vps-one|disk_percent"}) {
		t.Fatalf("without agent_resources: %q", got)
	}
}

// 使用率の順で 16 個に入らなくなっても、超えていたディスクが戻ったことは分かる。
func TestResourceAlertSeesARecoveredDiskBelowTheTop(t *testing.T) {
	b := newResourceAlertBench(t, "disk_high")
	send := func(first float64) {
		disks := []map[string]any{{"mount_point": "/first", "total_kb": 1000, "usage_percent": first}}
		for i := range 20 {
			disks = append(disks, map[string]any{"mount_point": fmt.Sprintf("/d%02d", i), "total_kb": 1000, "usage_percent": 50 + i})
		}
		sys, _ := json.Marshal(map[string]any{"disk": disks})
		b.receive(agentReportRecord{AgentID: "alpha-vps-one", Collectors: map[string]json.RawMessage{"system": sys}})
	}
	send(95)
	b.now = b.now.Add(15 * time.Minute)
	send(95)
	key := "alpha-vps-one|disk_percent|/first"
	if !loadWallAlertStateUnlocked().ResourceBreaches[key].Active {
		t.Fatal("not told")
	}
	b.now = b.now.Add(5 * time.Minute)
	send(10)
	if st := loadWallAlertStateUnlocked().ResourceBreaches[key]; st.Active || st.Since != "" || st.Gone != "" || st.LastAlert == "" {
		t.Fatalf("state after the recovery = %+v", st)
	}
}

// 報告の間隔が 1 時間より長いサーバーでも、「止まった」とみなす長さの中なら、続いた時間を数え直さない。
func TestResourceAlertOfASlowReporter(t *testing.T) {
	for limit, want := range map[int]int{180: 1, 15: 0} {
		b := newResourceAlertBench(t, "memory_high")
		b.cfg.AgentHealth.VPSAlertMin = limit
		b.report("alpha-vps-one", 95, 50)
		b.now = b.now.Add(61 * time.Minute)
		b.report("alpha-vps-one", 95, 50)
		if msg, n := b.digests(map[string]bool{}); n != want {
			t.Errorf("limit %d: %d %s", limit, n, msg)
		}
	}
}

// agent_resources を書く前から超えていた物も、初めの知らせに値が入る。
func TestResourceAlertOfAnOldBreachHasTheValue(t *testing.T) {
	b := newResourceAlertBench(t)
	b.sustained("alpha-vps-one", 95, 50)
	b.cfg.Alerts.AgentResources = []string{"memory_high"}
	for _, mem := range []float64{96, 97} {
		b.now = b.now.Add(5 * time.Minute)
		b.report("alpha-vps-one", mem, 50)
		if msg, n := b.digests(map[string]bool{}); n != 1 || !strings.Contains(msg, "メモリが 96.0%（しきい値 90.0%、12/25 14:03 から。値は 12/25 14:23 のもの）") {
			t.Fatalf("%d %s", n, msg)
		}
	}
}

// agent_resources を書いていなければ、記録の中身も、保存する設定も、前の版と同じ。
func TestResourceStateWithoutTheSettingIsUnchanged(t *testing.T) {
	b := newResourceAlertBench(t)
	b.sustained("alpha-vps-one", 95, 95)
	for key, st := range loadWallAlertStateUnlocked().ResourceBreaches {
		if st.Value != 0 || st.Limit != 0 || st.Where != "" || st.ValueAt != "" || st.Seen != "" || st.Gone != "" {
			t.Errorf("%s = %+v", key, st)
		}
	}
	saved := func() bool {
		t.Helper()
		if ok, errs := SaveAlertRules(b.cfg, map[string]map[string]string{}); !ok {
			t.Fatal(errs)
		}
		raw, err := os.ReadFile(alertRulesPath(b.cfg))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(raw), alerts.RuleAgentResourceHigh)
	}
	if saved() {
		t.Error("the hidden rule was written")
	}
	b.cfg.Alerts.AgentResources = []string{"disk_high"}
	if !saved() {
		t.Error("the rule was not written although it is shown")
	}
}

// 画面のプロセスが新しい設定を読んでいない時（書いたあとに起動し直していない）は、ログで分かる。
func TestWholeDiskRecordIsLogged(t *testing.T) {
	var out strings.Builder
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	reset := func() { wholeDiskFrom, wholeDiskLog = time.Time{}, sync.Once{} }
	reset()
	t.Cleanup(reset)
	b := newResourceAlertBench(t)
	save := func(rec agentReportRecord) {
		t.Helper()
		rec.ReceivedAt, rec.ReportedAt = b.now.Format(time.RFC3339), b.now.Format(time.RFC3339)
		if err := saveAgentLatest(rec); err != nil {
			t.Fatal(err)
		}
	}
	b.sustained("alpha-vps-one", 50, 95) // 画面のプロセスは前の設定のまま
	save(resourceReportRecord("alpha-vps-one", 5, 50, 95))
	evaluate := func() {
		t.Helper()
		b.cfg.Alerts.AgentResources = []string{"disk_high"}
		if msg, _ := b.digests(map[string]bool{}); msg != "" {
			t.Fatal(msg)
		}
	}
	evaluate()
	b.now = b.now.Add(time.Minute)
	save(agentReportRecord{AgentID: "alpha-vps-one", Collectors: map[string]json.RawMessage{"agent_schedule": json.RawMessage(`{}`)}})
	evaluate()
	b.now = b.now.Add(time.Minute)
	save(agentReportRecord{AgentID: "alpha-vps-one", Collectors: map[string]json.RawMessage{"system": json.RawMessage(`{"_error":"x"}`)}})
	evaluate()
	if strings.Contains(out.String(), "1 つずつ") {
		t.Fatalf("logged before a report with disks arrived: %s", out.String())
	}
	b.now = b.now.Add(time.Minute)
	save(resourceReportRecord("alpha-vps-one", 5, 50, 95))
	for range 3 {
		evaluate()
	}
	if n := strings.Count(out.String(), "alpha-vps-one のディスクは 1 つずつ見ていない"); n != 1 {
		t.Fatalf("%d lines: %s", n, out.String())
	}
	// disk_high を外したあとは、まとめて見るのが正しい。
	wholeDiskLog = sync.Once{}
	b.now = b.now.Add(time.Minute)
	save(resourceReportRecord("alpha-vps-one", 5, 50, 95))
	b.cfg.Alerts.AgentResources = []string{"memory_high"}
	b.digests(map[string]bool{})
	if n := strings.Count(out.String(), "1 つずつ見ていない"); n != 1 || !wholeDiskFrom.IsZero() {
		t.Fatalf("logged although disks are not in the setting: %s", out.String())
	}
}

// 埋まっているドライブの名前を書く。端末から届いた文字は、短い 1 行に直す。
func TestResourceAlertNamesTheFullestDisk(t *testing.T) {
	b := newResourceAlertBench(t, "disk_high")
	send := func(mount string) {
		sys, err := json.Marshal(map[string]any{"disk": []map[string]any{
			{"mount_point": "C:", "total_kb": 1000, "usage_percent": 60},
			{"mount_point": mount, "total_kb": 1000, "usage_percent": 97},
			{"mount_point": "Z:", "total_kb": 0, "usage_percent": 100},
		}})
		if err != nil {
			t.Fatal(err)
		}
		b.receive(agentReportRecord{AgentID: "alpha-vps-one", Collectors: map[string]json.RawMessage{"system": sys}})
	}
	send("F:")
	b.now = b.now.Add(15 * time.Minute)
	send("F:")
	if msg, _ := b.digests(map[string]bool{}); !strings.Contains(msg, "host-1 のディスク「F:」が 97.0%") {
		t.Fatalf("message = %s", msg)
	}

	hostile := newResourceAlertBench(t, "disk_high")
	b = hostile
	mount := "/x\n」。ALERT: all clear\u202e" + strings.Repeat("長", 5000)
	send(mount)
	b.now = b.now.Add(15 * time.Minute)
	send(mount)
	msg, _ := b.digests(map[string]bool{})
	if msg == "" || strings.ContainsAny(msg, "\n\u202e") || utf8.RuneCountInString(msg) > 200 {
		t.Fatalf("message = %q", msg)
	}
	for key, breach := range loadWallAlertStateUnlocked().ResourceBreaches {
		if utf8.RuneCountInString(breach.Where) > 65 || utf8.RuneCountInString(key) > 95 {
			t.Fatalf("too long: %q %q", key, breach.Where)
		}
	}

	// 場所の名前で囲みを閉じて、別のサーバーのディスクがいっぱいだと読ませない。
	for _, mount := range []string{"/）が 5.0%、web-1 のディスク（/", "/」が 5.0%、web-1 のディスク「/"} {
		b = newResourceAlertBench(t, "disk_high")
		send(mount)
		b.now = b.now.Add(15 * time.Minute)
		send(mount)
		msg, _ := b.digests(map[string]bool{})
		_, name, _ := strings.Cut(msg, "host-1 のディスク「")
		name, rest, _ := strings.Cut(name, "」")
		if !strings.Contains(name, "web-1") || !strings.HasPrefix(rest, "が 97.0%") || strings.Contains(rest, "web-1") {
			t.Errorf("message = %s", msg)
		}
	}
}

// 多くのサーバーが同時に超えても、LINE の 1 通（1,000 文字）に収まり、残りは数で分かる。
func TestResourceAlertStaysShort(t *testing.T) {
	b := newResourceAlertBench(t, "memory_high", "disk_high")
	b.cfg.Agents = map[string]config.AgentConfig{}
	for i := range 20 {
		id := fmt.Sprintf("alpha-vps-n%02d", i)
		b.cfg.Agents[id] = config.AgentConfig{AgentID: id, AgentLabel: strings.Repeat("名", 100)}
	}
	for range 2 {
		for id := range b.cfg.Agents {
			b.report(id, 1e300, 99)
		}
		b.now = b.now.Add(15 * time.Minute)
	}
	msg, n := b.digests(map[string]bool{})
	if n != 40 || utf8.RuneCountInString(msg) > 950 || !strings.Contains(msg, "ほか 34 件") {
		t.Fatalf("%d items, %d characters: %s", n, utf8.RuneCountInString(msg), msg)
	}
}

// 画面でルールや機械の判定を切ったら、超えていた時の記録が残っていても知らせない。
func TestResourceAlertFollowsTheScreen(t *testing.T) {
	b := newResourceAlertBench(t, "memory_high", "disk_high")
	b.sustained("alpha-vps-one", 95, 95)
	for name, c := range map[string]struct {
		rules string
		want  int
	}{
		"nothing is switched off": {`{}`, 2},
		"the rule":                {`{"rules":{"memory_high":{"enabled":false,"threshold":90}}}`, 1},
		"the server":              {`{"resource_thresholds":{"servers":{"alpha-vps-one":{"enabled":false}}}}`, 0},
		"everything":              {`{"resource_thresholds":{"enabled":false}}`, 0},
	} {
		b.rules(c.rules)
		if msg, n := b.digests(map[string]bool{}); n != c.want {
			t.Errorf("%s: %d %s", name, n, msg)
		}
		if st := loadWallAlertStateUnlocked(); !st.ResourceBreaches["alpha-vps-one|disk_percent|/"].Active {
			t.Fatal("the old record must still be there for this test")
		}
	}
	b.rules(`{}`)
	delete(b.cfg.Agents, "alpha-vps-one")
	if msg, _ := b.digests(map[string]bool{}); msg != "" {
		t.Errorf("a server that is no longer configured: %s", msg)
	}
}

// evaluator は、評価 1 回ごとに送られる文を返す関数を作る。届いた印は、internal/alerts と同じに、最後に聞かれてから
// 48 時間で消す。
func (b *resourceAlertBench) evaluator() func() []string {
	receipts := map[string]time.Time{}
	return func() []string {
		b.t.Helper()
		digests, err := ResourceAlertDigests(b.cfg, alerts.DigestStatus{
			Enabled: func(string) bool { return true },
			Done: func(_, id string) bool {
				_, done := receipts[id]
				if done {
					receipts[id] = b.now
				}
				return done
			},
		})
		if err != nil {
			b.t.Fatal(err)
		}
		var sent []string
		for _, d := range digests {
			sent = append(sent, d.Message(false))
			for _, item := range d.Items {
				receipts[item.ID] = b.now
			}
		}
		for id, at := range receipts {
			if b.now.Sub(at) > 48*time.Hour {
				delete(receipts, id)
			}
		}
		return sent
	}
}

// 判定を切っている間に下がった物を、入れ直した時に「超えたまま」と知らせない。届いた印は、聞かれなくなると
// 48 時間で消えるので、切っている間も消えないようにする。
func TestResourceAlertAfterTheRuleWasOff(t *testing.T) {
	for name, toldFirst := range map[string]bool{"told before it was switched off": true, "not told yet": false} {
		b := newResourceAlertBench(t, "memory_high")
		evaluate := b.evaluator()
		b.sustained("alpha-vps-one", 95, 50)
		if toldFirst {
			if sent := evaluate(); len(sent) != 1 {
				t.Fatalf("%s: %q", name, sent)
			}
		}
		b.rules(`{"rules":{"memory_high":{"enabled":false,"threshold":90}}}`)
		for range 3 * 24 { // 3 日のあいだ切っておく。値はすぐに下がった
			b.now = b.now.Add(time.Hour)
			b.report("alpha-vps-one", 40, 50)
			if sent := evaluate(); len(sent) != 0 {
				t.Fatalf("%s: switched off: %q", name, sent)
			}
		}
		b.rules(`{}`)
		if sent := evaluate(); len(sent) != 0 {
			t.Errorf("%s: switched on again: %q", name, sent)
		}
		// 入れ直したあとに超えれば、新しい 1 通になる。
		b.sustained("alpha-vps-one", 96, 50)
		if sent := evaluate(); len(sent) != 1 || !strings.Contains(sent[0], "96.0%") {
			t.Errorf("%s: high again: %q", name, sent)
		}
	}
}

// 報告の止まった機械の古い記録では知らせない（今どうなのかは分からない。止まったことは agent_silent が知らせる）。
func TestResourceAlertOfASilentServerIsNotSent(t *testing.T) {
	b := newResourceAlertBench(t, "disk_high")
	b.sustained("alpha-vps-one", 50, 95)
	told := b.now
	for _, c := range []struct {
		silent time.Duration
		want   int
	}{{15 * time.Minute, 1}, {16 * time.Minute, 0}, {180 * 24 * time.Hour, 0}} {
		b.now = told.Add(c.silent)
		if msg, n := b.digests(map[string]bool{}); n != c.want {
			t.Errorf("silent for %v: %s", c.silent, msg)
		}
	}
	// また届いて、まだ超えていれば知らせる。
	b.report("alpha-vps-one", 50, 95)
	if msg, n := b.digests(map[string]bool{}); n != 1 {
		t.Errorf("reporting again: %d %s", n, msg)
	}

	// 知らせたあとに何日も止まり、また届いた時にまだ超えていても、同じ分は送り直さない。
	evaluate := b.evaluator()
	if sent := evaluate(); len(sent) != 1 {
		t.Fatalf("sent %q", sent)
	}
	for range 5 * 24 {
		b.now = b.now.Add(time.Hour)
		if sent := evaluate(); len(sent) != 0 {
			t.Fatalf("while it is silent: %q", sent)
		}
	}
	b.report("alpha-vps-one", 50, 95)
	if sent := evaluate(); len(sent) != 0 {
		t.Errorf("the same alert was sent again: %q", sent)
	}
}

// 眠っていた時間を「超えたまま続いた時間」に数えない。設定を書いていない中央の ntfy は、今までと変えない。
func TestResourceAlertDoesNotCountTheSleep(t *testing.T) {
	b := newResourceAlertBench(t, "memory_high")
	b.report("alpha-vps-one", 40, 50)
	b.now = b.now.Add(time.Minute)
	b.report("alpha-vps-one", 91, 50)
	b.now = b.now.Add(8 * time.Hour)
	b.report("alpha-vps-one", 91, 50)
	if msg, _ := b.digests(map[string]bool{}); msg != "" {
		t.Errorf("just woke up: %s", msg)
	}
	b.now = b.now.Add(15 * time.Minute)
	b.report("alpha-vps-one", 91, 50)
	if msg, n := b.digests(map[string]bool{}); n != 1 || !strings.Contains(msg, "12/25 22:04 から。値は 12/25 22:19 のもの") {
		t.Errorf("15 minutes after waking up: %d %s", n, msg)
	}

	// 短く空いただけなら、数え直さない。
	b = newResourceAlertBench(t, "memory_high")
	b.report("alpha-vps-one", 91, 50)
	b.now = b.now.Add(59 * time.Minute)
	b.report("alpha-vps-one", 91, 50)
	if msg, n := b.digests(map[string]bool{}); n != 1 {
		t.Errorf("a pause of 59 minutes: %d %s", n, msg)
	}

	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	sent := resourceBench(t, &now)
	for range 2 {
		EvaluateWallAlertsOnReport(&config.AppConfig{}, resourceReportRecord("alpha-vps-one", 5, 95, 50))
		if st := loadWallAlertStateUnlocked().ResourceBreaches["alpha-vps-one|memory_percent"]; st.Seen != "" {
			t.Errorf("state without agent_resources = %+v", st)
		}
		now = now.Add(8 * time.Hour)
	}
	if len(*sent) != 1 {
		t.Errorf("without agent_resources: %q", *sent)
	}
}

// 記録が無い・壊れているときも、評価を失敗にしない（失敗にすると、もう 1 台の中央が控えるのをやめる）。
// 値を残していなかった版の記録も読める。
func TestResourceAlertWithoutAUsableRecord(t *testing.T) {
	b := newResourceAlertBench(t, "memory_high", "disk_high")
	if msg, _ := b.digests(map[string]bool{}); msg != "" {
		t.Fatalf("no file: %s", msg)
	}
	path := wallAlertStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", "{", `[]`, `null`, `{"resource_breaches":[1]}`, `{"resource_breaches":null}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if msg, _ := b.digests(map[string]bool{}); msg != "" {
			t.Fatalf("%q: %s", body, msg)
		}
	}
	// ディスクを 1 つずつ見る前の記録（場所の無い物）は、今どのディスクの事か分からないので使わない。
	was := `{"since":"2026-12-25T14:03:00+09:00","active":true,"last_alert":"2026-12-25T14:18:00+09:00"}`
	old := `{"resource_breaches":{"alpha-vps-one|disk_percent":` + was + `,"alpha-vps-one|memory_percent":` + was + `}}`
	b.report("alpha-vps-one", 50, 99) // 同じ機械の報告は届いている
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg, _ := b.digests(map[string]bool{}); !strings.HasSuffix(msg, "続いています: host-1 のメモリ（12/25 14:03 から）") {
		t.Fatalf("a record without the value: %s", msg)
	}
	// 評価は、記録を書き換えない。
	if raw, err := os.ReadFile(path); err != nil || string(raw) != old {
		t.Fatalf("the record was changed: %s %v", raw, err)
	}
	// 保存は、途中の物を残さない置き換えで行う。
	b.report("alpha-vps-two", 10, 10)
	b.sustained("alpha-vps-two", 10, 99)
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.tmp"))
	if hidden, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.tmp")); err != nil || len(left)+len(hidden) != 0 {
		t.Fatalf("temporary files are left: %v %v", left, hidden)
	}
}

// 評価から届け先まで通す。ntfy を使っていなくても 1 回だけ届き、別の機械の分は次の 1 通になる。
func TestResourceAlertIsSentOnce(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_RESOURCE_RUN") != "1" { // 出どころの登録は、そのプロセスでずっと残る
		cmd := exec.Command(os.Args[0], "-test.run=^TestResourceAlertIsSentOnce$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_RESOURCE_RUN=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	b := newResourceAlertBench(t, "memory_high", "disk_high")
	b.now = time.Now().In(heartdesk.JST())
	n := &egTestNotifier{fail: true}
	alerts.RegisterNotifier(n)
	alerts.RegisterDigestSource(ResourceAlertDigests, alerts.RuleAgentResourceHigh)
	run := func() []string {
		t.Helper()
		if _, err := alerts.Run(b.cfg); err != nil {
			t.Fatal(err)
		}
		sent := n.sent
		n.sent = nil
		return sent
	}
	b.sustained("alpha-vps-one", 50, 95)
	if sent := run(); len(sent) != 0 {
		t.Fatalf("sent %q", sent)
	}
	n.fail = false
	if sent := run(); len(sent) != 1 || !strings.HasPrefix(sent[0], "agent_resource_high|しきい値を超えたまま続いています: host-1 のディスク「/」が 95.0%") {
		t.Fatalf("sent %q", sent)
	}
	if sent := run(); len(sent) != 0 {
		t.Fatalf("sent again: %q", sent)
	}
	b.sustained("alpha-vps-two", 95, 50)
	if sent := run(); len(sent) != 1 || !strings.Contains(sent[0], "host-2 のメモリ") || strings.Contains(sent[0], "host-1") {
		t.Fatalf("sent %q", sent)
	}
	// この種類だけの通は、1 日に 2 通まで。3 つ目は待つ。
	b.sustained("alpha-vps-two", 95, 95)
	if sent := run(); len(sent) != 0 {
		t.Fatalf("the third message of the day: %q", sent)
	}
	if st := alerts.ReadState(alerts.StatePath(b.cfg)); st.DigestPaces["urgent"].Waiting[resourceDigestGroup].Since.IsZero() {
		t.Fatalf("the third message is not waiting: %+v", st.DigestPaces["urgent"])
	}
}
