package alerts

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/attention"
)

// 見張りの本体が自分で鳴らす知らせ（この package）と、「いま手を打つこと」（internal/attention）が、食い違わないこと。
// 報告ごとの知らせとの突き合わせは、core/monitor の attention_track_test.go にある。

// attentionHost は、見張りの本体の台 1 台に、1 回分の値を入れて、件のある項目を返す。
type attentionHost struct {
	history attention.History
	levels  map[string]attention.Level
}

func (h *attentionHost) items(now time.Time, collectors map[string]string) map[string]bool {
	raws, latest := map[string]json.RawMessage{}, map[string]attention.Sample{}
	for name, raw := range collectors {
		raws[name] = json.RawMessage(raw)
		latest[name] = attention.Sample{Raw: raws[name], MeasuredAt: now, ReceivedAt: now, ReportedAt: now}
	}
	arrival := attention.NewArrival(raws, attention.Sample{}, nil)
	arrival.ReceivedAt, arrival.MeasuredAt, arrival.ReportedAt, arrival.Levels = now, now, now, h.levels
	h.history.Observe(arrival, nil)
	m := attention.Machine{ID: "host-1", Name: "host-1", Primary: true, Latest: latest, Levels: h.levels,
		Report: attention.ReportFacts{Seen: attention.SeenYes, LastAt: now, Line: 15 * time.Minute}}
	h.history.Fill(&m)
	found := map[string]bool{}
	for _, item := range attention.Examine(attention.Input{Now: now, Machines: []attention.Machine{m}}).For(attention.Viewer{All: true}).Items {
		for _, check := range item.Checks {
			found[check] = true
		}
	}
	return found
}

// 画面で保存した線・戻る線・秒数で、本体の知らせが発報中の間は件があり、戻れば消える（97% 以上は待たないので使わない）。
func TestAttentionFollowsTheResourceAlertOfTheMonitorHost(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 20261226))
	fired, between := 0, 0
	for round := range 20 {
		recovery := []string{"", `,"recovery":65`}[round%2]
		var rules AlertRules
		body := fmt.Sprintf(`{"rules":{"disk_high":{"enabled":true,"threshold":70%s,"sustain_sec":%d,"cooldown_sec":0}}}`, recovery, []int{0, 300, 1200}[round%3])
		if err := json.Unmarshal([]byte(body), &rules); err != nil {
			t.Fatal(err)
		}
		def, _ := ResourceMetricDefByID("disk_high")
		local := rules.LocalResource(def)
		host := attentionHost{levels: map[string]attention.Level{attention.MetricDisk: {
			RuleID: def.ID, On: local.Enabled, Threshold: local.Threshold, Recovery: local.Recovery, Sustain: time.Duration(local.SustainSec) * time.Second,
		}}}
		now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
		withStubs(t, now, func(string) string { return "active" })
		path, state := filepath.Join(t.TempDir(), "resource_log.csv"), newAlertState()
		for range 60 {
			now = now.Add(5 * time.Minute)
			nowFn = func() time.Time { return now }
			percent := 60 + random.IntN(20)
			if err := os.WriteFile(path, []byte(fmt.Sprintf("%s\n%s,1,1,%d\n", ResourceLogColumns, now.Format(time.RFC3339), percent)), 0o600); err != nil {
				t.Fatal(err)
			}
			evaluateResourceAlerts(path, rules, state)
			found := host.items(now, map[string]string{"system": fmt.Sprintf(`{"disk":[{"mount_point":"/","total_kb":1000,"usage_percent":%d}]}`, percent)})
			if state.Active["disk_high"] != found[attention.CheckDisk] {
				t.Fatalf("%s at %d%%: the alert says %v, here %v", body, percent, state.Active["disk_high"], found)
			}
			if found[attention.CheckDisk] {
				fired++
				if percent < 70 {
					between++
				}
			}
		}
	}
	if fired < 100 || between < 20 {
		t.Fatalf("%d times over the line, %d between the lines; the test proves too little", fired, between)
	}
}

// サービスの停止の知らせが鳴る状態なら、2 回続けて届けば件になる。unknown だけは違う（止まっているのか、調べられなかったのかを
// 分けられないので、知らせは鳴り、件は「分からない」になる）。
func TestAttentionHasAnItemWhenTheServiceAlertFires(t *testing.T) {
	for _, status := range []string{"active", "inactive", "failed", "activating", "deactivating", "unknown"} {
		now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
		withStubs(t, now, func(string) string { return status })
		rules := AlertRules{Rules: map[string]AlertRule{"service_down_nginx": {Enabled: true}}}
		alert := len(evaluateServiceAlerts(rules, newAlertState())) > 0
		host := attentionHost{}
		report := map[string]string{"services": strings.ReplaceAll(`{"services":{"nginx":{"status":"STATUS"}},"order":["nginx"]}`, "STATUS", status)}
		host.items(now, report)
		item := host.items(now.Add(5*time.Minute), report)[attention.CheckServices]
		if alert != (status != "active") || item != (alert && status != "unknown") {
			t.Errorf("%s: the alert fires %v, item %v", status, alert, item)
		}
	}
}

// 見張りの本体の知らせの条件。画面で保存した決まりがあれば、その秒数と戻る線を使う。
func TestLocalResource(t *testing.T) {
	def, _ := ResourceMetricDefByID("cpu_high")
	sec := func(n int) *int { return &n }
	on, off := true, false
	saved := AlertRule{Enabled: true, Threshold: 80, Recovery: 70, SustainSec: 120, CooldownSec: 60, NotifyRecovery: true}
	for _, tt := range []struct {
		name  string
		rules AlertRules
		want  LocalResource
	}{
		{"nothing written", AlertRules{}, LocalResource{ResolvedThreshold: ResolvedThreshold{85, true, 900, 21600, true}}},
		{"thresholds only", AlertRules{ResourceThresholds: ResourceThresholds{SustainSec: sec(30), Servers: map[string]ResourceServerThresholds{"local": {Thresholds: map[string]float64{"cpu_percent": 50}}}}},
			LocalResource{ResolvedThreshold: ResolvedThreshold{50, true, 30, 21600, true}}},
		{"saved", AlertRules{Rules: map[string]AlertRule{"cpu_high": saved}, ResourceThresholds: ResourceThresholds{SustainSec: sec(30), Enabled: &on}},
			LocalResource{ResolvedThreshold{80, true, 120, 60, true}, 70, true}},
		{"saved, off", AlertRules{Rules: map[string]AlertRule{"cpu_high": {Threshold: 80}}}, LocalResource{ResolvedThreshold{80, false, 0, 0, false}, 0, true}},
		{"saved, all are off", AlertRules{Rules: map[string]AlertRule{"cpu_high": saved}, ResourceThresholds: ResourceThresholds{Enabled: &off}},
			LocalResource{ResolvedThreshold{80, false, 120, 60, true}, 70, true}},
	} {
		if got := tt.rules.LocalResource(def); got != tt.want {
			t.Errorf("%s = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}
