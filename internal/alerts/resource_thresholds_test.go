package alerts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resBoolPtr(v bool) *bool { return &v }
func resIntPtr(v int) *int    { return &v }

func TestResourceThresholdsResolveDefaults(t *testing.T) {
	def, _ := ResourceMetricDefByID("self_cpu_high")
	r := ResourceThresholds{}.Resolve("host-1", def, 0)
	if !r.Enabled || r.Threshold != 50 || r.SustainSec != 900 || r.CooldownSec != 21600 || !r.NotifyRecovery {
		t.Fatalf("unexpected defaults: %+v", r)
	}
}

func TestResourceThresholdsResolvePrecedence(t *testing.T) {
	def, _ := ResourceMetricDefByID("disk_high")
	cfg := ResourceThresholds{
		Defaults: map[string]float64{"disk_percent": 80},
		Servers: map[string]ResourceServerThresholds{
			"host-1": {Thresholds: map[string]float64{"disk_percent": 70}},
			"host-2": {Enabled: resBoolPtr(false)},
			"host-3": {Thresholds: map[string]float64{"disk_percent": -5}},
		},
	}
	if r := cfg.Resolve("host-1", def, 88); r.Threshold != 70 {
		t.Errorf("server override should win, got %v", r.Threshold)
	}
	if r := cfg.Resolve("host-9", def, 88); r.Threshold != 88 {
		t.Errorf("UI threshold should win over defaults, got %v", r.Threshold)
	}
	if r := cfg.Resolve("host-9", def, 0); r.Threshold != 80 {
		t.Errorf("defaults should win over builtin, got %v", r.Threshold)
	}
	if r := cfg.Resolve("host-2", def, 0); r.Enabled {
		t.Errorf("server enabled=false should disable")
	}
	if r := cfg.Resolve("host-3", def, 0); r.Threshold != 80 {
		t.Errorf("invalid server threshold should be ignored, got %v", r.Threshold)
	}
	off := ResourceThresholds{Enabled: resBoolPtr(false), SustainSec: resIntPtr(60)}
	if r := off.Resolve("host-1", def, 0); r.Enabled || r.SustainSec != 60 {
		t.Errorf("master switch / sustain not applied: %+v", r)
	}
}

func TestLoadResourceThresholds(t *testing.T) {
	dir := t.TempDir()
	if cfg, err := LoadResourceThresholds(filepath.Join(dir, "missing.json")); err != nil || cfg.Enabled != nil {
		t.Fatalf("missing file should give defaults, got %+v err=%v", cfg, err)
	}
	path := filepath.Join(dir, "alert_rules.json")
	body := `{"rules":{},"resource_thresholds":{"servers":{"host-1":{"enabled":false}}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadResourceThresholds(path)
	if err != nil {
		t.Fatal(err)
	}
	def, _ := ResourceMetricDefByID("cpu_high")
	if cfg.Resolve("host-1", def, 0).Enabled {
		t.Errorf("host-1 should be disabled")
	}
	if !cfg.Resolve("host-2", def, 0).Enabled {
		t.Errorf("unconfigured server should stay enabled")
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadResourceThresholds(path); err == nil {
		t.Errorf("broken JSON should error")
	}
}

// 旧形式 4 列と新形式 9 列（空欄あり）の両方を読めること。
func TestParseResourceLineFormats(t *testing.T) {
	old := parseResourceLine("2026-12-17T00:00:00+09:00,10,95,10")
	if old["cpu_percent"] != 10 || old["memory_percent"] != 95 || old["disk_percent"] != 10 {
		t.Errorf("old format: %v", old)
	}
	if _, ok := old["self_cpu_percent"]; ok {
		t.Errorf("old format should not invent self cpu")
	}
	neu := parseResourceLine("2026-12-17T00:00:00+09:00,10,20,30,40,2.5,,109.0,99.0")
	if neu["swap_percent"] != 40 || neu["load_ratio"] != 2.5 || neu["self_cpu_percent"] != 109 || neu["self_memory_percent"] != 99 {
		t.Errorf("new format: %v", neu)
	}
	if _, ok := neu["temp_celsius"]; ok {
		t.Errorf("empty temp should be missing")
	}
}

// 未保存ルールでも既定で有効になり、sustain 経過後に発報すること。
// 明示的に切った指標と servers.local.enabled=false では発報しないこと。
func TestEvaluateResourceAlertsDefaultOn(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "resource_log.csv")
	row := "2026-12-17T00:00:00+09:00,10,20,30,0,0.5,60,109.0,99.0\n"
	if err := os.WriteFile(csvPath, []byte(ResourceLogColumns+"\n"+row), 0o600); err != nil {
		t.Fatal(err)
	}
	origSender := sender
	var sent []string
	sender = func(_ AlertRules, ruleID, message string) bool {
		sent = append(sent, ruleID+": "+message)
		return true
	}
	t.Cleanup(func() { sender = origSender })

	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	origNow := nowFn
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = origNow })

	rules := AlertRules{Rules: map[string]AlertRule{}}
	state := newAlertState()
	if got := evaluateResourceAlerts(csvPath, rules, state); len(got) != 0 {
		t.Fatalf("sustain 前に発報した: %v", got)
	}
	// 次の行を足して 16 分進める（sustain 900 秒を超える）。
	f, err := os.OpenFile(csvPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("2026-12-17T00:16:00+09:00,10,20,30,0,0.5,60,110.0,99.0\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	now = now.Add(16 * time.Minute)
	got := evaluateResourceAlerts(csvPath, rules, state)
	if len(got) != 2 {
		t.Fatalf("self cpu/mem の 2 件を期待, got %v (sent %v)", got, sent)
	}
	joined := strings.Join(sent, "\n")
	if !strings.Contains(joined, "self_cpu_high") || !strings.Contains(joined, "self_memory_high") {
		t.Errorf("unexpected alerts: %s", joined)
	}

	// 明示的に切った指標は発報しない。
	rules2 := AlertRules{Rules: map[string]AlertRule{
		"self_cpu_high":    {Enabled: false},
		"self_memory_high": {Enabled: false},
	}}
	state2 := newAlertState()
	now = now.Add(30 * time.Minute)
	if got := evaluateResourceAlerts(csvPath, rules2, state2); len(got) != 0 {
		t.Errorf("disabled rules fired: %v", got)
	}

	// servers.local.enabled=false でも発報しない。
	rules3 := AlertRules{
		Rules: map[string]AlertRule{},
		ResourceThresholds: ResourceThresholds{Servers: map[string]ResourceServerThresholds{
			LocalServerID: {Enabled: resBoolPtr(false)},
		}},
	}
	state3 := newAlertState()
	now = now.Add(30 * time.Minute)
	if got := evaluateResourceAlerts(csvPath, rules3, state3); len(got) != 0 {
		t.Errorf("local disabled but fired: %v", got)
	}
}
