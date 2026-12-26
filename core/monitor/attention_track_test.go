package monitor

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// acceptForTest は、受け口（AgentReportHandler）と同じ順で 1 通を受ける。受け取った時刻を決められる。守りの更新・証明書・控えの
// 値は、書いてなければ正常な物を足す（足さないのは acceptOnlyForTest）。
func acceptForTest(t *testing.T, cfg *config.AppConfig, id string, reported, received time.Time, collectors map[string]string) {
	t.Helper()
	all := fineDaily(reported)
	maps.Copy(all, collectors)
	if agentRegistered(cfg, id) {
		knowDiskUse(id, received.AddDate(0, 0, -1))
	}
	acceptOnlyForTest(t, cfg, id, reported, received, all)
}

func acceptOnlyForTest(t *testing.T, cfg *config.AppConfig, id string, reported, received time.Time, collectors map[string]string) {
	t.Helper()
	previous := wallAlertNowFn
	wallAlertNowFn = func() time.Time { return received }
	defer func() { wallAlertNowFn = previous }()
	record := receiveForTest(t, id, received, reported, collectors)
	trackAttentionOnReport(cfg, record)
	queueWallAlertsOnReport(cfg, record)
}

// restartForTest は、見張りの起動し直し。メモリを捨て、起動のときと同じ順で復元する。
func restartForTest(cfg *config.AppConfig) {
	clearAgentMemory()
	RestoreAgentLastSeen()
	StartAttentionTrack(cfg)
}

func writeAlertRules(t *testing.T, body string) {
	t.Helper()
	path := heartdesk.Path("data/json/alert_rules.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func cellOf(view attention.View, id, check string) attention.Cell {
	for _, row := range view.Machines {
		for _, cell := range row.Cells {
			if row.ID == id && cell.Check == check {
				return cell
			}
		}
	}
	return attention.Cell{}
}

func itemOf(view attention.View, key string) (attention.Item, bool) {
	for _, item := range view.Items {
		if item.Key == key {
			return item, true
		}
	}
	return attention.Item{}, false
}

const (
	nginxUp   = `{"services":{"nginx":{"status":"active"}},"order":["nginx"]}`
	nginxDown = `{"services":{"nginx":{"status":"failed"}},"order":["nginx"]}`
)

// 同じ値の並びを、報告ごとの知らせの判定と ?api=attention に流すと、線を超えたと言う時刻が同じ（97% 以上は待たないので使わない）。
// 失敗・欄の欠け・遅れて届く報告・溜まっていた報告・送り直し・見張りの起動し直し・線と秒数の変更を、乱数で混ぜる（種は固定）。
func TestAttentionCrossesTheLineTogetherWithTheAlert(t *testing.T) {
	const id = "default-vps-1"
	metrics := map[string]string{ // 指標 → 項目
		attention.MetricMemory: attention.CheckMemory, attention.MetricDisk: attention.CheckDisk, attention.MetricCPU: attention.CheckLoad,
		attention.MetricSwap: attention.CheckLoad, attention.MetricLoad: attention.CheckLoad, attention.MetricTemp: attention.CheckLoad,
	}
	events, fired, ended, restarts := 0, map[string]int{}, map[string]int{}, 0
	for seed := range uint64(5) {
		cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\nagent_type = \"vps\"\n"})
		random := rand.New(rand.NewPCG(20261226, seed))
		pick := func(odds int) bool { return random.IntN(odds) == 0 }
		rules := func() {
			// cooldown は 0 にする。続いているかは、知らせたあとの休みに左右されない。
			writeAlertRules(t, fmt.Sprintf(`{"rules":{"cpu_high":{"enabled":true,"threshold":%d,"sustain_sec":60}},"resource_thresholds":{"cooldown_sec":0,"sustain_sec":%d,
				"defaults":{"disk_percent":10},"servers":{%q:{"sustain_sec":%d,"thresholds":{"memory_percent":%d,"swap_percent":%d}}}}}`,
				60+random.IntN(30), random.IntN(3)*600, []string{id, "default-vps-other"}[random.IntN(2)], []int{0, 300, 900, 5400}[random.IntN(4)], 60+random.IntN(30), 40+random.IntN(30)))
		}
		rules()
		now := time.Date(2026, 12, 26, 0, 0, 0, 0, heartdesk.JST())
		high, active := map[string]bool{}, map[string]bool{}
		value := func(metric string, low, line float64) float64 {
			if pick(9) {
				high[metric] = !high[metric]
			}
			if high[metric] {
				return line + float64(random.IntN(40))/10
			}
			return low + float64(random.IntN(40))/10
		}
		var last map[string]string
		reported := now
		for range 110 {
			now = now.Add([]time.Duration{time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 14 * time.Minute, 70 * time.Minute}[random.IntN(6)])
			parts := []string{fmt.Sprintf(`"cpu":{"usage_percent":%v}`, value(attention.MetricCPU, 5, 90))}
			section := func(odds int, text string) {
				if !pick(odds) {
					parts = append(parts, text)
				}
			}
			section(10, fmt.Sprintf(`"memory":{"total_kb":1000,"usage_percent":%v}`, value(attention.MetricMemory, 40, 90)))
			disk := value(attention.MetricDisk, 20, 92)
			section(10, fmt.Sprintf(`"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":%v},{"mount_point":"/data","total_kb":1000,"usage_percent":%v},{"mount_point":"/none","total_kb":0,"usage_percent":0}]`, min(disk, 60), disk))
			section(10, fmt.Sprintf(`"swap":{"total_kb":1000,"usage_percent":%v}`, value(attention.MetricSwap, 5, 70)))
			section(10, fmt.Sprintf(`"load":{"load5":%v},"host":{"cpu_cores":2}`, 2*value(attention.MetricLoad, 0, 2)))
			section(4, fmt.Sprintf(`"thermal":{"cpu_package_temp_c":%v}`, value(attention.MetricTemp, 40, 86)))
			values := map[string]string{"system": "{" + strings.Join(parts, ",") + "}"}
			reported = now
			switch {
			case pick(8):
				values["system"] = []string{`{"_error":"timeout"}`, "null", "{}"}[random.IntN(3)]
			case pick(10):
				delete(values, "system") // system の無い報告
				values["services"] = nginxUp
			case pick(12):
				reported = now.Add(-time.Duration(1+random.IntN(200)) * time.Minute) // 遅れて届いた。持っている値より古いことも、新しいこともある
			case pick(12) && last != nil:
				values, reported = last, reported.Add(-time.Minute) // 送り直し（端末が書いた時刻は下で直す）
			case pick(12):
				rules()
			}
			acceptForTest(t, cfg, id, reported, now, values)
			if pick(12) { // 応答が届かず、端末が同じ報告をもう 1 度送る
				now = now.Add(time.Duration(random.IntN(20)) * time.Minute)
				acceptForTest(t, cfg, id, reported, now, values)
			}
			last = values
			if pick(10) {
				restartForTest(cfg)
				restarts++
			}

			view := attentionFor(cfg, attentionStaff, true, now)
			state := loadWallAlertStateUnlocked()
			for _, def := range alerts.ResourceMetricDefs {
				check, watched := metrics[def.Key]
				if !watched {
					continue
				}
				alert := state.ResourceBreaches[id+"|"+def.Key].Active
				item, ok := itemOf(view, check+":"+id)
				here := ok && slices.Contains(item.AlertRules, def.ID)
				if alert != here {
					history, _ := json.Marshal(attentionTracks.agents[id])
					t.Fatalf("seed %d, event %d, %s: %s: the alert says %v, here %v\n%+v\n%s\n%v", seed, events, now.Format("01-02 15:04"), def.Key, alert, here, state.ResourceBreaches, history, values)
				}
				if alert && !active[def.Key] {
					fired[def.Key]++
				}
				if !alert && active[def.Key] {
					ended[def.Key]++
				}
				active[def.Key] = alert
			}
			events++
		}
	}
	for metric := range metrics {
		if fired[metric] < 8 || ended[metric] < 5 {
			t.Errorf("%s crossed the line %d times and came back %d times; the test proves too little", metric, fired[metric], ended[metric])
		}
	}
	t.Logf("%d reports, %d restarts, crossed %v, came back %v", events, restarts, fired, ended)
}

// restIsFine は、ディスクのほかの資源の、正常な値。「すべて正常」になりうるようにする。
const restIsFine = `"cpu":{"usage_percent":5},"memory":{"total_kb":1000,"usage_percent":30},"load":{"load5":0},"host":{"cpu_cores":2}`

// 場所ごとに知らせる設定で、線を超えたドライブを抜き差しした・長く読めなかった、の決まった場面。
func TestAttentionKeepsCountingADriveThatComesBack(t *testing.T) {
	const id = "default-vps-1"
	// 5 分ごとの報告。u=/usb が 94%、-=/usb が一覧に無い、?=/usb の使用率が読めない、x=/usb が無くて / が 93%、
	// y=/usb が無くて / が読めない、f=ディスクの欄が無い、z=25 時間あとの u、F と Y=1 時間あとの f と y。
	disks := map[rune]string{
		'u': `40},{"mount_point":"/usb","total_kb":1000,"usage_percent":94`, '-': `40`, 'x': `93`,
		'?': `40},{"mount_point":"/usb"`, 'y': "",
	}
	long := strings.Repeat("f", 14)
	for name, tt := range map[string]struct {
		line    int // 負なら、agent_resources を書かない
		rules   string
		reports string
	}{
		"before the alert":                                       {15, "{}", "u-uu"},
		"after the alert":                                        {15, "{}", "uuuu-u"},
		"back, but not readable at first":                        {15, "{}", "uuuu-?u"},
		"the same before the alert":                              {15, "{}", "u-?uu"},
		"another place is unreadable meanwhile":                  {15, "{}", "uuuu-xx" + strings.Repeat("y", 14) + "u"},
		"asleep for a day":                                       {15, "{}", "uuuu-z"},
		"not told one by one, removed while nothing is readable": {-15, "{}", "uuuuYx"},
		"removed, unreadable for a day":                          {15, "{}", "uuuu-" + strings.Repeat("F", 26) + "u"},
		"removed while nothing is readable":                      {15, "{}", "uuuu" + strings.Repeat("Y", 26) + "-u"},
		"unreadable for longer than an hour":                     {180, "{}", "u" + long + "u"},
		"the monitor's own alert is faster": {15, `{"rules":{"disk_high":{"enabled":true,"threshold":92,"sustain_sec":600}},"resource_thresholds":{"sustain_sec":5400}}`,
			"uu" + long + "ffu"},
	} {
		t.Run(name, func(t *testing.T) {
			told, key := "[alerts]\nagent_resources = [\"disk_high\"]\n", "|/usb"
			if tt.line < 0 {
				tt.line, told, key = -tt.line, "", ""
			}
			cfg := attentionSite(t, "", map[string]string{"config.toml": fmt.Sprintf(
				"%s[agent_health]\nvps_alert_min = %d\n[agent.%q]\nagent_type = \"vps\"\nis_primary = true\n", told, tt.line, id)})
			writeAlertRules(t, tt.rules)
			now := time.Date(2026, 12, 26, 9, 0, 0, 0, heartdesk.JST())
			for _, r := range tt.reports {
				now = now.Add(5 * time.Minute)
				switch r {
				case 'z':
					now, r = now.Add(25*time.Hour), 'u'
				case 'F', 'Y': // 1 時間あとの f と y
					now, r = now.Add(55*time.Minute), r+'a'-'A'
				}
				disk := `,"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":` + disks[r] + "}]"
				switch r {
				case 'y':
					disk = `,"disk":[{"mount_point":"/"}]`
				case 'f':
					disk = ""
				}
				acceptForTest(t, cfg, id, now, now, map[string]string{"system": "{" + restIsFine + disk + "}", "services": nginxUp})
			}
			breach := loadWallAlertStateUnlocked().ResourceBreaches[id+"|"+diskMetricKey+key]
			if view := attentionFor(cfg, attentionStaff, true, now); !breach.Active || len(view.Items) != 1 || view.Headline.AllClear {
				t.Errorf("alert %+v, answer %+v", breach, view)
			}
		})
	}
}

// ディスクを場所ごとに知らせる設定（[alerts] agent_resources）と、書かない設定。ドライブを抜き差ししても・読めない間があっても・報告が空いても、
// 知らせが続いている間は件があり、「すべて正常」と言わない。全部の場所が線を下回れば、件は消える。
func TestAttentionHasTheDisksThatAreToldOneByOne(t *testing.T) {
	const id = "default-vps-1"
	places := []string{"/", "/data", "/usb"}
	ringing, back, clear := 0, 0, 0
	for seed := range uint64(8) {
		random := rand.New(rand.NewPCG(20261227, seed))
		pick := func(odds int) bool { return random.IntN(odds) == 0 }
		line := []int{15, 15, 180}[seed%3]
		told := []string{"[alerts]\nagent_resources = [\"disk_high\", \"memory_high\"]\n", ""}[seed%2]
		cfg := attentionSite(t, "", map[string]string{"config.toml": fmt.Sprintf(
			"%s[agent_health]\nvps_alert_min = %d\n[agent.%q]\nagent_type = \"vps\"\n", told, line, id)})
		writeAlertRules(t, fmt.Sprintf(`{"rules":{},"resource_thresholds":{"cooldown_sec":0,"sustain_sec":%d}}`, []int{0, 300, 900, 5400}[random.IntN(4)]))
		now := time.Date(2026, 12, 26, 0, 0, 0, 0, heartdesk.JST())
		high, out := map[string]bool{}, map[string]bool{}
		for event := range 100 {
			now = now.Add(5 * time.Minute)
			if pick(20) {
				now = now.Add([]time.Duration{7 * time.Minute, 65 * time.Minute, 26 * time.Hour}[random.IntN(3)])
			}
			var disks []string
			over, unread, blind := false, false, pick(8) // blind は、どの場所の使用率も読めない
			for _, place := range places {
				if pick(15) {
					high[place] = !high[place]
				}
				if place != "/" && pick(6) {
					out[place] = !out[place]
				}
				used := 40 + random.IntN(10)
				if high[place] {
					used += 53 - 5
				}
				switch {
				case out[place]:
				case blind || pick(12):
					unread = true
					disks = append(disks, fmt.Sprintf(`{"mount_point":%q}`, place))
				default:
					over = over || used >= 92
					disks = append(disks, fmt.Sprintf(`{"mount_point":%q,"total_kb":1000,"usage_percent":%d}`, place, used))
				}
			}
			system := fmt.Sprintf(`{%s,"disk":[%s]}`, restIsFine, strings.Join(disks, ","))
			if pick(10) {
				system, unread = `{"_error":"timeout"}`, true
			}
			acceptForTest(t, cfg, id, now, now, map[string]string{"system": system, "services": nginxUp})
			if pick(15) {
				restartForTest(cfg)
			}
			ring := false
			for key, breach := range loadWallAlertStateUnlocked().ResourceBreaches {
				ring = ring || strings.HasPrefix(key, id+"|"+diskMetricKey) && breach.Active && breach.Gone == ""
			}
			view := attentionFor(cfg, attentionStaff, true, now)
			_, here := itemOf(view, attention.CheckDisk+":"+id)
			if ring {
				ringing++
			}
			if view.Headline.AllClear {
				clear++
			}
			if ring && !here && !unread || ring && view.Headline.AllClear {
				history, _ := json.Marshal(attentionTracks.agents[id])
				t.Fatalf("seed %d, event %d, %s: the alert is active, the answer is %+v\n%s\n%s\n%+v", seed, event, now.Format("01-02 15:04"), view.Headline, system, history, loadWallAlertStateUnlocked().ResourceBreaches)
			}
			if here && !over && !unread {
				t.Fatalf("seed %d, event %d: every disk is below the line, but there is an item: %+v\n%s", seed, event, view.Items, system)
			}
			if here {
				back++
			}
		}
	}
	if ringing < 80 || back < 80 || clear < 30 {
		t.Errorf("%d answers with an alert, %d with an item, %d all clear; the test proves too little", ringing, back, clear)
	}
}

// 受け口に報告を送って、最後まで通す。止まったサービスは、起動し直しと、設定の読み直しのどちらのあとも残る。
func TestAttentionStoppedServiceSurvivesARestartAndAReload(t *testing.T) {
	cfg := ownSite(t, nil)
	send := func(id, key, services string, reported time.Time) {
		t.Helper()
		values := fineValues(reported)
		values["services"] = json.RawMessage(services)
		body, err := json.Marshal(AgentReport{AgentID: id, AgentType: "vps", ReportedAt: reported.Format(time.RFC3339), Collectors: values})
		if err != nil {
			t.Fatal(err)
		}
		if code := postReport(id, body, signedAgentHeaders(id, key, body, time.Now().Unix()), "192.0.2.10"); code != 200 {
			t.Fatalf("status = %d", code)
		}
	}
	start := time.Now().Add(-10 * time.Second)
	send("own-vps-main", "test-own", nginxUp, start)
	send("beta-vps-1", "test-agg-1", nginxDown, start)
	send("beta-vps-1", "test-agg-1", nginxDown, start) // 送り直し
	cell := func() attention.Cell {
		return cellOf(attentionFor(cfg, attentionStaff, false, time.Now()), "beta-vps-1", attention.CheckServices)
	}
	if got := cell(); got.State != attention.Unknown || got.Note != "nginx を確かめています" {
		t.Errorf("one report, sent twice: %+v", got)
	}
	send("beta-vps-1", "test-agg-1", nginxDown, start.Add(5*time.Second))
	red := func(name string) {
		t.Helper()
		if got := cell(); got.State != attention.Stopped || !strings.HasPrefix(got.Note, "nginx") {
			t.Errorf("%s: %+v", name, got)
		}
		view := attentionFor(cfg, attentionStaff, false, time.Now())
		if view.Headline.Text != "いま 1 台で、サービスが止まっています" || view.Headline.AllClear {
			t.Errorf("%s: %+v", name, view.Headline)
		}
	}
	red("two reports")
	restartForTest(cfg)
	red("restarted")
	writeAttentionConfig(t, map[string]string{"config.toml": twoCompanies["config.toml"] + "\n[ui]\ndefault_agent = \"own-vps-main\"\n"})
	red("reloaded")
	send("beta-vps-1", "test-agg-1", `{"_error":"timeout"}`, start.Add(6*time.Second))
	red("the collector fails")
	restartForTest(cfg)
	red("failing and restarted")
	writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": "[broken"})
	if got := cell(); got.State != attention.Stopped {
		t.Errorf("the settings of the tenant are broken: %+v", got)
	}
	writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": ""})
	send("beta-vps-1", "test-agg-1", nginxUp, start.Add(7*time.Second))
	for _, id := range []string{"own-vps-main", "beta-vps-1"} {
		knowDiskUse(id, time.Now())
	}
	if view := attentionFor(cfg, attentionStaff, false, time.Now()); !view.Headline.AllClear {
		t.Errorf("repaired: %+v", view)
	}
}

// 受け付けたあとの保存（入室の記録など）が失敗し続けて 500 を返していても、いつから続いているかは進む。進まないと、
// いっぱいに近いディスクが、いつまでも「線を超えたばかりで正常」のままになる。
func TestAttentionTrackMovesWhenALaterSaveFails(t *testing.T) {
	cfg := ownSite(t, nil)
	path := agentEventDirPath("own-vps-main")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil { // フォルダの場所にファイルがあり、入室の記録を書けない
		t.Fatal(err)
	}
	writeAlertRules(t, `{"resource_thresholds":{"sustain_sec":0,"defaults":{},"servers":{"own-vps-main":{"thresholds":{"disk_percent":40}}}}}`)
	now := time.Now()
	for _, reported := range []time.Time{now.Add(-2 * time.Second), now.Add(-time.Second)} {
		body, err := json.Marshal(AgentReport{AgentID: "own-vps-main", ReportedAt: reported.Format(time.RFC3339), Collectors: map[string]json.RawMessage{
			"system": json.RawMessage(partialSystem), "services": json.RawMessage(nginxDown), "activity": json.RawMessage(partialActivity(now)),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if code := postReport("own-vps-main", body, signedAgentHeaders("own-vps-main", "test-own", body, now.Unix()), "192.0.2.10"); code != 500 {
			t.Fatalf("status = %d, want 500", code)
		}
	}
	history := attentionTracks.agents["own-vps-main"]
	if history == nil || len(history.Tracks) != 3 { // サービス・ディスクの全体・ディスクの場所
		t.Fatalf("history = %+v", history)
	}
	view := attentionFor(cfg, attentionStaff, false, time.Now())
	for check, want := range map[string]attention.State{attention.CheckServices: attention.Stopped, attention.CheckDisk: attention.Act} {
		if got := cellOf(view, "own-vps-main", check); got.State != want {
			t.Errorf("%s = %+v", check, got)
		}
	}
}

// 記録のファイルが壊れていても・書けなくても、手元の値で続ける。
func TestAttentionTrackFile(t *testing.T) {
	const id = "default-vps-1"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n"})
	now := time.Now().Truncate(time.Second)
	at := now.Add(-time.Hour)
	down := func(times int) {
		for range times {
			acceptForTest(t, cfg, id, at, at, map[string]string{"system": partialSystem, "services": nginxDown})
			at = at.Add(5 * time.Minute)
		}
	}
	state := func() attention.State {
		return cellOf(attentionFor(cfg, attentionStaff, true, at), id, attention.CheckServices).State
	}
	path := attentionTrackPath()
	down(2)
	if info, err := os.Stat(path); err != nil || state() != attention.Stopped {
		t.Fatalf("saved: %v %v %v", info, err, state())
	}

	for name, body := range map[string]string{
		"broken": "{", "empty": "", "another version": `{"version":2,"agents":{}}`, "another shape": `{"version":1,"agents":[]}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		restartForTest(cfg)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s: the file is still there: %v", name, err)
		}
		if raw, err := os.ReadFile(path + ".broken"); err != nil || string(raw) != body {
			t.Errorf("%s: put aside: %q %v", name, raw, err)
		}
		if got := state(); got == attention.OK {
			t.Errorf("%s: a stopped service is normal", name)
		}
		down(2)
		if state() != attention.Stopped {
			t.Errorf("%s: %v after two reports", name, state())
		}
	}
	for _, body := range []string{`{"version":1,"agents":{"` + id + `":null,"":{}}}`, `{"version":1}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		restartForTest(cfg)
		down(2)
		if state() != attention.Stopped {
			t.Errorf("%s: %v", body, state())
		}
	}

	// 書けない。フォルダの場所にファイルを置けないので、ファイルの場所にフォルダを置く。
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	acceptForTest(t, cfg, id, at, at, map[string]string{"services": nginxUp})
	at = at.Add(5 * time.Minute)
	if state() != attention.OK {
		t.Errorf("repaired, not saved: %v", state())
	}
	down(2)
	if state() != attention.Stopped || !attentionTracks.unsaved {
		t.Errorf("not saved: %v", state())
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	down(1) // 変わっていなくても、書けなかった分を書く
	if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), "services|nginx") {
		t.Errorf("after the repair: %s %v", raw, err)
	}
}

// 登録の無い台は覚えない。設定から消えて、30 日報告の無い台は、次に保存するときに消える。
func TestAttentionTrackForgetsServers(t *testing.T) {
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n[agent.\"default-vps-old\"]\n"})
	now := time.Now().Truncate(time.Second)
	send := func(id string, at time.Time, services string) {
		acceptForTest(t, cfg, id, at, at, map[string]string{"services": services})
	}
	saved := func() []string {
		var file attentionTrackFile
		raw, err := os.ReadFile(attentionTrackPath())
		if err != nil || json.Unmarshal(raw, &file) != nil {
			t.Fatalf("%s %v", raw, err)
		}
		var ids []string
		for id := range file.Agents {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids
	}
	send("default-vps-old", now.Add(-29*24*time.Hour-5*time.Minute), nginxDown)
	send("default-vps-old", now.Add(-29*24*time.Hour), nginxDown)
	send("default-vps-stranger", now, nginxDown)
	send("default-vps-1", now, nginxDown)
	if got := saved(); !slices.Equal(got, []string{"default-vps-1", "default-vps-old"}) {
		t.Errorf("saved = %v", got)
	}
	// 設定に残っている間は、どれだけ黙っていても残し、「最後に見た答え」も変えない。
	send("default-vps-1", now.Add(2*24*time.Hour), nginxUp)
	if got := saved(); !slices.Equal(got, []string{"default-vps-1", "default-vps-old"}) {
		t.Errorf("after 31 days, still in the settings = %v", got)
	}
	if got := cellOf(attentionFor(cfg, attentionStaff, true, now.Add(2*24*time.Hour)), "default-vps-old", attention.CheckServices); got.LastText != "止まっている" {
		t.Errorf("silent for 31 days: %+v", got)
	}
	// 設定から外しても、起動し直すまでは、起動したときの設定に残っている。
	StartAttentionTrack(cfg)
	writeAttentionConfig(t, map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n"})
	send("default-vps-1", now.Add(3*24*time.Hour), nginxDown)
	if got := saved(); !slices.Contains(got, "default-vps-old") {
		t.Errorf("removed by a reload = %v", got)
	}
	restarted, err := config.LoadAppConfigForTenant("")
	if err != nil {
		t.Fatal(err)
	}
	restartForTest(restarted)
	send("default-vps-1", now.Add(4*24*time.Hour), nginxUp)
	if got := saved(); slices.Contains(got, "default-vps-old") || !slices.Contains(got, "default-vps-1") {
		t.Errorf("removed from the settings = %v", got)
	}
}

// 何台もの報告が同時に届き、返事も同時に作っても、止まらず、記録も壊れない。
func TestAttentionTrackIsSafeForConcurrentReports(t *testing.T) {
	var body strings.Builder
	for i := range 8 {
		fmt.Fprintf(&body, "[agent.\"default-vps-%d\"]\n", i)
	}
	cfg := attentionSite(t, "", map[string]string{"config.toml": body.String()})
	now := time.Now().Truncate(time.Second)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 10 {
				at := now.Add(time.Duration(round) * time.Second)
				record := agentReportRecord{AgentID: fmt.Sprintf("default-vps-%d", i), AgentType: "vps", ReceivedAt: at.Format(time.RFC3339), ReportedAt: at.Format(time.RFC3339),
					Collectors: map[string]json.RawMessage{"system": json.RawMessage(partialSystem), "services": json.RawMessage([]string{nginxDown, nginxUp}[round/2%2])}}
				updateAgentLastSeen(record, cfg)
				trackAttentionOnReport(cfg, record)
				attentionFor(cfg, attentionStaff, true, at)
			}
		}()
	}
	wg.Wait()
	restartForTest(cfg)
	view := attentionFor(cfg, attentionStaff, true, now.Add(10*time.Second))
	if len(view.Machines) != 8 || view.Headline.Text != "いま 8 台で、サービスが止まっています" {
		t.Errorf("view = %+v", view.Headline)
	}
}

// 線は、受け口がその台の報告に使う設定の alert_rules.json で決める。見張り自身の設定でも、起動したときの設定でもない。
func TestAttentionLevelsComeFromTheReceiverSettings(t *testing.T) {
	rules := filepath.ToSlash(filepath.Join(t.TempDir(), "beta_rules.json"))
	if err := os.WriteFile(rules, []byte(`{"rules":{"disk_high":{"enabled":true,"threshold":30},"cpu_high":{"enabled":false,"threshold":20}},"resource_thresholds":{"sustain_sec":600,"servers":{"beta-vps-1":{"thresholds":{"memory_percent":35}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := ownSite(t, map[string]string{"tenants/beta/config.toml": "[alerts]\nrules_file = \"" + rules + "\"\n"})
	now := time.Now()
	receiver, err := agentReportConfigForTenant("beta")
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range []time.Duration{10 * time.Minute, 5 * time.Minute, 0} {
		acceptForTest(t, receiver, "beta-vps-1", now.Add(-before), now.Add(-before), map[string]string{"system": partialSystem, "services": nginxUp})
	}
	lastSeenAt("own-vps-main", now)
	machines := machineByID(attentionMachines(cfg, false, now))
	if got := machines["beta-vps-1"].Levels; got[attention.MetricDisk].Threshold != 30 || got[attention.MetricMemory].Threshold != 35 || got[attention.MetricDisk].Sustain != 10*time.Minute || got[attention.MetricCPU].On {
		t.Errorf("beta = %+v", got)
	}
	if got := machines["own-vps-main"].Levels; got[attention.MetricDisk].Threshold != 92 || got[attention.MetricMemory].Threshold != 90 || got[attention.MetricDisk].Sustain != 15*time.Minute || !got[attention.MetricCPU].On {
		t.Errorf("own = %+v", got)
	}
	// 知らせも、同じ台で鳴っている（ディスク 42%・メモリ 41%）。
	view := attentionFor(cfg, attentionStaff, false, now)
	state := loadWallAlertStateUnlocked()
	for check, metric := range map[string]string{attention.CheckMemory: attention.MetricMemory, attention.CheckDisk: attention.MetricDisk} {
		if cell := cellOf(view, "beta-vps-1", check); cell.State != attention.Act || !state.ResourceBreaches["beta-vps-1|"+metric].Active {
			t.Errorf("%s: %+v, the alert: %+v", check, cell, state.ResourceBreaches)
		}
		if cell := cellOf(view, "own-vps-main", check); cell.State != attention.OK {
			t.Errorf("%s of another tenant: %+v", check, cell)
		}
	}
	// 会社の設定を読めない間は、最後の報告を受けたときの線のまま。見張り自身の線を変えても、窓口の人の返事は変わらない。
	writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": "[broken"})
	desk := auth.Session{Role: "tenant_admin", TenantID: "beta"}
	var first string
	for _, body := range []string{`{}`, `{"rules":{"disk_high":{"enabled":true,"threshold":20}}}`, `{"rules":{"disk_high":{"enabled":true,"threshold":77},"cpu_high":{"enabled":true,"threshold":1}}}`} {
		writeAlertRules(t, body)
		restartForTest(cfg)
		view := attentionFor(cfg, desk, false, now)
		item, _ := itemOf(view, "disk:beta-vps-1")
		if cell := cellOf(view, "beta-vps-1", attention.CheckDisk); cell.State != attention.Act || !strings.Contains(item.Detail, "線の 30% を") {
			t.Errorf("broken settings: %+v %+v", cell, item)
		}
		raw, _ := json.Marshal(view)
		if first == "" {
			first = string(raw)
		}
		if string(raw) != first {
			t.Errorf("the answer changed with the lines of another tenant:\n%s\n%s", first, raw)
		}
		if got := cellOf(attentionFor(cfg, desk, false, now.Add(20*time.Minute)), "beta-vps-1", attention.CheckDisk); got.LastText != "手を打つ" {
			t.Errorf("silent with broken settings: %+v", got)
		}
	}
	// 線の記録も無ければ、分からない。
	if err := os.Remove(attentionTrackPath()); err != nil {
		t.Fatal(err)
	}
	restartForTest(cfg)
	if got := cellOf(attentionFor(cfg, desk, false, now), "beta-vps-1", attention.CheckDisk); got.State != attention.Unknown {
		t.Errorf("no line at all: %+v", got)
	}
}

// 時差の書き方がおかしい・年が端の報告が 1 通あっても、ほかの会社の台の記録はファイルに残る。
func TestAttentionTrackIsSavedDespiteAStrangeTime(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	there := now.UTC().Add(24*time.Hour).Format("2006-01-02T15:04:05") + "+24:00"
	for _, reported := range []string{there, "9999-12-31T23:00:00-10:00", "0000-01-01T00:00:00+23:00"} {
		cfg := ownSite(t, nil)
		StartAttentionTrack(cfg)
		at := now.Add(-20 * time.Minute)
		for range 5 {
			acceptForTest(t, cfg, "own-vps-main", at, at, map[string]string{"system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":10,"usage_percent":94}]}`, "services": nginxUp})
			body, err := json.Marshal(AgentReport{AgentID: "beta-vps-1", ReportedAt: reported, Collectors: map[string]json.RawMessage{"system": json.RawMessage(partialSystem), "services": json.RawMessage(nginxDown)}})
			if err != nil {
				t.Fatal(err)
			}
			if code := postReport("beta-vps-1", body, signedAgentHeaders("beta-vps-1", "test-agg-1", body, time.Now().Unix()), "192.0.2.10"); code != 200 {
				t.Fatalf("status = %d", code)
			}
			at = at.Add(5 * time.Minute)
		}
		for range 2 { // 2 回目は、値の控えから戻した時刻で書き直したあと
			restartForTest(cfg)
			if cell := cellOf(attentionFor(cfg, attentionStaff, false, now), "own-vps-main", attention.CheckDisk); cell.State != attention.Act {
				t.Errorf("%s: after a restart: %+v", reported, cell)
			}
			attentionTracks.unsaved = true
			attentionTracks.save(now)
			if raw, err := os.ReadFile(attentionTrackPath()); err != nil || attentionTracks.unsaved || !strings.Contains(string(raw), "own-vps-main") || !strings.Contains(string(raw), "beta-vps-1") {
				t.Errorf("%s: saved: %s %v", reported, raw, err)
			}
		}
	}

	// 1 台の記録を書けなくても、ほかの台は書く。
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n[agent.\"default-vps-2\"]\n"})
	for _, id := range []string{"default-vps-1", "default-vps-2"} {
		acceptForTest(t, cfg, id, now, now, map[string]string{"services": nginxDown})
	}
	attentionTracks.agents["default-vps-2"].Levels = map[string]attention.Level{"x": {Threshold: math.NaN()}}
	attentionTracks.unsaved = true
	attentionTracks.save(now)
	if raw, err := os.ReadFile(attentionTrackPath()); err != nil || !strings.Contains(string(raw), "default-vps-1") || strings.Contains(string(raw), "default-vps-2") {
		t.Errorf("one server cannot be written: %s %v", raw, err)
	}
}

// 記録に入れる途中で落ちても、その報告の知らせも、次の報告も、返事も止まらない。その台は、正常とは言わない。
func TestAttentionTrackPanicDoesNotStopTheReports(t *testing.T) {
	const id, other = "default-vps-1", "default-vps-2"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n[agent.\"" + other + "\"]\n"})
	writeAlertRules(t, `{"resource_thresholds":{"sustain_sec":0,"defaults":{},"servers":{"`+id+`":{"thresholds":{"disk_percent":40}}}}}`)
	real := attentionObserve
	defer func() { attentionObserve = real }()
	attentionObserve = func(h *attention.History, a attention.Arrival, newer func(string) bool) bool {
		if a.HasSystem() {
			panic("test")
		}
		return real(h, a, newer)
	}
	now := time.Now().Truncate(time.Second)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		acceptForTest(t, cfg, id, now, now, map[string]string{"system": partialSystem, "services": nginxUp})
		acceptForTest(t, cfg, other, now, now, map[string]string{"services": nginxUp})
		attentionFor(cfg, attentionStaff, true, now)
	}()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("the lock is still held")
	}
	if !loadWallAlertStateUnlocked().ResourceBreaches[id+"|disk_percent"].Active {
		t.Error("the alert did not fire")
	}
	view := attentionFor(cfg, attentionStaff, true, now)
	for _, check := range []string{attention.CheckServices, attention.CheckMemory, attention.CheckDisk, attention.CheckLoad, attention.CheckUpdates, attention.CheckReboot, attention.CheckCert, attention.CheckBackup} {
		if cell := cellOf(view, id, check); cell.State == attention.OK {
			t.Errorf("%s is normal although it is not counted: %+v", check, cell)
		}
	}
	if cell := cellOf(view, other, attention.CheckServices); cell.State != attention.OK {
		t.Errorf("another server: %+v", cell)
	}
	attentionObserve = real
	acceptForTest(t, cfg, id, now.Add(time.Second), now.Add(time.Second), map[string]string{"system": partialSystem, "services": nginxUp})
	view = attentionFor(cfg, attentionStaff, true, now.Add(time.Second))
	if a, b := cellOf(view, id, attention.CheckServices), cellOf(view, id, attention.CheckDisk); a.State != attention.OK || b.State != attention.Act {
		t.Errorf("after the repair: %+v %+v", a, b)
	}
}

// 見張りの本体の印を足して・移して読み直しただけでも、起動し直したときと同じ線で見る。
func TestAttentionMonitorHostAfterAReload(t *testing.T) {
	const body = "[agent.\"own-vps-1\"]\n%s[agent.\"own-vps-2\"]\n%s"
	const mark = "is_primary = true\n"
	for name, before := range map[string]string{"added": fmt.Sprintf(body, "", ""), "moved": fmt.Sprintf(body, "", mark)} {
		cfg := attentionSite(t, "own", map[string]string{"config.toml": before})
		writeAlertRules(t, `{"rules":{"disk_high":{"enabled":true,"threshold":70,"recovery":65,"sustain_sec":300}}}`)
		StartAttentionTrack(cfg)
		writeAttentionConfig(t, map[string]string{"config.toml": fmt.Sprintf(body, mark, "")})
		now := time.Now().Truncate(time.Second).Add(-time.Hour)
		for i, percent := range []int{72, 72, 72, 67} {
			now = now.Add(5 * time.Minute)
			receiver, err := agentReportConfigForTenant("own")
			if err != nil {
				t.Fatal(err)
			}
			acceptForTest(t, receiver, "own-vps-1", now, now, map[string]string{"services": nginxUp, "system": fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":10,"usage_percent":%d}]}`, percent)})
			if got := cellOf(attentionFor(cfg, attentionStaff, false, now), "own-vps-1", attention.CheckDisk); i > 0 && got.State != attention.Act {
				t.Errorf("%s, %d%%: %+v", name, percent, got)
			}
		}
	}
}

// 画面で長い秒数を保存してある本体の台でも、報告ごとの知らせが鳴ったら件がある。
func TestAttentionMonitorHostIsNotLaterThanTheReportAlert(t *testing.T) {
	const id = "own-vps-1"
	cfg := attentionSite(t, "own", map[string]string{"config.toml": "[agent.\"" + id + "\"]\nis_primary = true\n"})
	writeAlertRules(t, `{"rules":{"disk_high":{"enabled":true,"threshold":90,"recovery":80,"sustain_sec":3600}}}`)
	StartAttentionTrack(cfg)
	now, fired := time.Now().Truncate(time.Second).Add(-2*time.Hour), 0
	for range 14 {
		acceptForTest(t, cfg, id, now, now, map[string]string{"services": nginxUp, "system": `{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":10,"usage_percent":95}]}`})
		alert := loadWallAlertStateUnlocked().ResourceBreaches[id+"|disk_percent"].Active
		if alert {
			fired++
		}
		view := attentionFor(cfg, attentionStaff, false, now)
		if _, here := itemOf(view, "disk:"+id); here != alert || alert && view.Headline.AllClear {
			t.Errorf("%s: the alert says %v, here %v", now.Format("15:04"), alert, here)
		}
		now = now.Add(5 * time.Minute)
	}
	if fired < 5 {
		t.Errorf("fired in %d reports", fired)
	}
}

// 見張りの設定に集約の鍵なしで書いてある、ほかの会社の台。その会社の設定だけに「測らない」と書いてあっても、マスが
// 「分からない」のままなら、36 時間で件になる。
func TestAttentionMissingDoesNotDependOnTheReceiverSettings(t *testing.T) {
	const id = "beta-vps-1"
	cfg := ownSite(t, map[string]string{
		"config.toml":                     "[agent.\"own-vps-main\"]\n[agent.\"" + id + "\"]\n",
		"tenants/own/secrets.toml":        "[agent_keys]\n\"own-vps-main\" = \"test-own\"\n",
		"tenants/beta/config.toml":        "[agent.\"" + id + "\"]\nnot_measured = { services = \"x\" }\n",
		"tenants/beta/vps/one.agent.toml": "[agent]\nid = \"" + id + "\"\n[agent.not_measured]\nservices = \"x\"\n",
	})
	receiver, err := agentReportConfigForTenant("beta")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(time.Second).Add(-50 * time.Hour)
	for range 40 {
		acceptForTest(t, receiver, id, at, at, map[string]string{"system": partialSystem})
		at = at.Add(time.Hour)
	}
	at = at.Add(-time.Hour)
	view := attentionFor(cfg, attentionStaff, false, at)
	if cell := cellOf(view, id, attention.CheckServices); cell.State == attention.Unknown {
		if item, ok := itemOf(view, "missing:"+id); !ok || !slices.Contains(item.Checks, attention.CheckServices) {
			t.Errorf("cell = %+v, items = %+v", cell, view.Items)
		}
	} else {
		t.Errorf("fixture: %+v", cell)
	}
}

// 指標の名前と決まりの ID は、知らせの一覧（ResourceMetricDefs）と同じ。1 つでもずれると、その指標は「線が分からない」になる。
func TestAttentionLevelsCoverEveryMetric(t *testing.T) {
	attentionSite(t, "", map[string]string{"config.toml": ""})
	want := map[string]string{
		attention.MetricMemory: "memory_high", attention.MetricDisk: "disk_high", attention.MetricCPU: "cpu_high",
		attention.MetricSwap: "swap_high", attention.MetricLoad: "load_high", attention.MetricTemp: "temp_high",
	}
	rules, err := loadResourceRules(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := attentionLevels(rules, rules, "default-vps-1", false)
	if len(got) != len(want) {
		t.Errorf("levels = %+v", got)
	}
	for metric, id := range want {
		def, _ := alerts.ResourceMetricDefByID(id)
		if l := got[metric]; l.RuleID != id || l.Threshold != def.DefaultThreshold || !l.On || l.Sustain != 15*time.Minute || l.Recovery != 0 {
			t.Errorf("%s = %+v", metric, l)
		}
	}
	// 壊れたファイルでは、組み込みの値。知らせの判定と同じ。
	writeAlertRules(t, "{")
	if rules, err = loadResourceRules(nil); err == nil || attentionLevels(rules, rules, "default-vps-1", true)[attention.MetricDisk].Threshold != 92 {
		t.Errorf("broken file: %v %+v", err, rules)
	}
}

// 見張りの本体の台は、画面で保存した秒数と戻る線を使う。ほかの台は使わない。
func TestAttentionLevelsOfTheMonitorHost(t *testing.T) {
	const saved = `"disk_high":{"enabled":true,"threshold":70,"recovery":65,"sustain_sec":300}`
	for _, tt := range []struct {
		name, body  string
		disk        attention.Level // 本体の台
		diskOfOther attention.Level // ほかの台
	}{
		{"nothing is written", `{}`,
			attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}, attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}},
		{"saved on the screen", `{"rules":{` + saved + `}}`,
			attention.Level{On: true, Threshold: 70, Recovery: 65, Sustain: 5 * time.Minute}, attention.Level{On: true, Threshold: 70, Sustain: 15 * time.Minute}},
		{"longer than the default", `{"rules":{"disk_high":{"enabled":true,"threshold":70,"sustain_sec":3600}}}`,
			attention.Level{On: true, Threshold: 70, Sustain: 15 * time.Minute}, attention.Level{On: true, Threshold: 70, Sustain: 15 * time.Minute}},
		{"a lower line for the monitor itself", `{"resource_thresholds":{"servers":{"local":{"sustain_sec":60,"thresholds":{"disk_percent":50}}}}}`,
			attention.Level{On: true, Threshold: 50, Sustain: time.Minute}, attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}},
		{"a higher line for the monitor itself", `{"resource_thresholds":{"servers":{"local":{"thresholds":{"disk_percent":99}}}}}`,
			attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}, attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}},
		{"only the monitor itself is watched", `{"resource_thresholds":{"servers":{"own-vps-1":{"enabled":false},"local":{"thresholds":{"disk_percent":95}}}}}`,
			attention.Level{On: true, Threshold: 95, Sustain: 15 * time.Minute}, attention.Level{On: true, Threshold: 92, Sustain: 15 * time.Minute}},
		{"switched off", `{"rules":{"disk_high":{"enabled":false,"threshold":70,"recovery":65,"sustain_sec":300}}}`,
			attention.Level{Threshold: 70, Recovery: 65, Sustain: 5 * time.Minute}, attention.Level{Threshold: 70, Sustain: 15 * time.Minute}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := attentionSite(t, "own", map[string]string{"config.toml": "[agent.\"own-vps-1\"]\nis_primary = true\n[agent.\"own-vps-2\"]\n"})
			writeAlertRules(t, tt.body)
			now := time.Now()
			lastSeenAt("own-vps-1", now)
			lastSeenAt("own-vps-2", now)
			machines := machineByID(attentionMachines(cfg, false, now))
			tt.disk.RuleID, tt.diskOfOther.RuleID = "disk_high", "disk_high"
			tt.disk.Bridge, tt.diskOfOther.Bridge = 15*time.Minute, 15*time.Minute // どちらも、報告ごとの知らせの秒数
			if got := machines["own-vps-1"].Levels[attention.MetricDisk]; got != tt.disk {
				t.Errorf("the monitor = %+v, want %+v", got, tt.disk)
			}
			if got := machines["own-vps-2"].Levels[attention.MetricDisk]; got != tt.diskOfOther {
				t.Errorf("another server = %+v, want %+v", got, tt.diskOfOther)
			}
			if _, ok := machines["own-vps-2"].Levels["service_down_nginx"]; ok || machines["own-vps-1"].Levels["service_down_nginx"].On {
				t.Error("the service alert is off")
			}
		})
	}

	// 記録のほうも、本体の台では戻る線を使う。使わないと、線を下回った所で「いつから」が消える。
	cfg := attentionSite(t, "own", map[string]string{"config.toml": "[agent.\"own-vps-1\"]\nis_primary = true\n[agent.\"own-vps-2\"]\n"})
	writeAlertRules(t, `{"rules":{`+saved+`,"service_down_nginx":{"enabled":true}}}`)
	StartAttentionTrack(cfg)
	now := time.Now().Truncate(time.Second).Add(-time.Hour)
	for _, percent := range []int{71, 71, 71, 71, 66} {
		now = now.Add(5 * time.Minute)
		for _, id := range []string{"own-vps-1", "own-vps-2"} {
			acceptForTest(t, cfg, id, now, now, map[string]string{"services": nginxDown, "system": fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":10,"usage_percent":%d}]}`, percent)})
		}
		if percent == 66 {
			restartForTest(cfg)
		}
	}
	view := attentionFor(cfg, attentionStaff, false, now)
	if got := cellOf(view, "own-vps-1", attention.CheckDisk); got.State != attention.Act || got.Note != "66%" {
		t.Errorf("the monitor, between the lines: %+v", got)
	}
	if got := cellOf(view, "own-vps-2", attention.CheckDisk); got.State != attention.OK {
		t.Errorf("another server, below the line: %+v", got)
	}
	for id, want := range map[string][]string{"own-vps-1": {"service_down_nginx"}, "own-vps-2": {}} {
		if item, _ := itemOf(view, "services:"+id); !slices.Equal(item.AlertRules, want) {
			t.Errorf("%s: alert rules = %v", id, item.AlertRules)
		}
	}
}

// 1 回の返事で、alert_rules.json を台の数だけ読み直さない。
func TestAttentionReadsTheAlertRulesOnce(t *testing.T) {
	files := resourceRuleFiles{}
	attentionSite(t, "", map[string]string{"config.toml": ""})
	writeAlertRules(t, `{"rules":{"disk_high":{"enabled":true,"threshold":70}}}`)
	first := files.of(&config.AppConfig{})
	writeAlertRules(t, `{"rules":{"disk_high":{"enabled":true,"threshold":80}}}`)
	if again := files.of(&config.AppConfig{}); again.report["disk_high"].Threshold != 70 || first.report["disk_high"].Threshold != 70 {
		t.Errorf("read twice: %+v", again.report["disk_high"])
	}
}

// 36 時間届かない項目は、台ごとに 1 件。もっと長く黙った台は、報告の 1 件だけになる。
func TestAttentionMissingValues(t *testing.T) {
	const id = "default-vps-1"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n"})
	at := time.Now().Truncate(time.Second).Add(-90 * time.Hour)
	acceptForTest(t, cfg, id, at, at, map[string]string{"system": partialSystem, "services": nginxUp})
	for range 36 {
		if _, ok := itemOf(attentionFor(cfg, attentionStaff, true, at), "missing:"+id); ok {
			t.Fatal("too early")
		}
		at = at.Add(time.Hour)
		acceptForTest(t, cfg, id, at, at, map[string]string{"system": partialSystem, "services": `{"_error":"timeout"}`})
	}
	restartForTest(cfg)
	view := attentionFor(cfg, attentionStaff, true, at)
	if item, ok := itemOf(view, "missing:"+id); !ok || !slices.Equal(item.Checks, []string{attention.CheckServices}) || len(view.Items) != 1 {
		t.Errorf("items = %+v", view.Items)
	}
	at = at.Add(40 * time.Hour)
	if view = attentionFor(cfg, attentionStaff, true, at); len(view.Items) != 1 || view.Items[0].Checks[0] != attention.CheckReport {
		t.Errorf("a silent server: %+v", view.Items)
	}
}
