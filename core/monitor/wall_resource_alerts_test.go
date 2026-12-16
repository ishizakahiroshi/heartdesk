package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func resourceReportRecord(agentID string, cpu, mem, disk float64) agentReportRecord {
	sys, _ := json.Marshal(map[string]interface{}{
		"cpu":    map[string]interface{}{"usage_percent": cpu},
		"memory": map[string]interface{}{"usage_percent": mem, "total_kb": 1000, "used_kb": 500},
		"disk": []map[string]interface{}{
			{"mount_point": "/", "total_kb": 1000, "used_kb": 500, "usage_percent": disk},
		},
		"load": map[string]interface{}{"load1": 1.0, "load5": 1.0, "load15": 1.0},
		"host": map[string]interface{}{"cpu_cores": 4},
		"swap": map[string]interface{}{"total_kb": 0, "usage_percent": 0},
	})
	now := time.Now().In(heartdesk.JST()).Format(time.RFC3339)
	return agentReportRecord{
		ReceivedAt: now,
		AgentID:    agentID,
		AgentLabel: agentID,
		AgentType:  "vps",
		Collectors: map[string]json.RawMessage{"system": sys},
	}
}

// 設定に無いサーバーでも既定値で判定し、sustain 経過後に 1 回だけ通知、
// 復帰でも通知すること。servers で切ったサーバーは通知しないこと。
func TestEvaluateResourceThresholdsOnReport(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", tmp)

	s := DefaultWallSettings()
	s.NtfyEnabled = true
	s.NtfyURL = "http://127.0.0.1:2586"
	s.NtfyTopic = "watch-demo"
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}
	// host-2 だけ無効化した設定を置く。
	rulesPath := filepath.Join(tmp, "data", "json", "alert_rules.json")
	if err := os.MkdirAll(filepath.Dir(rulesPath), 0o750); err != nil {
		t.Fatal(err)
	}
	body := `{"rules":{},"recipients":[],"resource_thresholds":{"servers":{"host-2":{"enabled":false}}}}`
	if err := os.WriteFile(rulesPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var sent []string
	origSend := wallNtfySendOverride
	wallNtfySendOverride = func(_ WallSettings, title, message, _, _ string) error {
		sent = append(sent, title+": "+message)
		return nil
	}
	t.Cleanup(func() { wallNtfySendOverride = origSend })

	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	origNow := wallAlertNowFn
	wallAlertNowFn = func() time.Time { return now }
	t.Cleanup(func() { wallAlertNowFn = origNow })

	cfg := &config.AppConfig{}
	hot := resourceReportRecord("host-1", 95, 50, 50)
	EvaluateWallAlertsOnReport(cfg, hot)
	if len(sent) != 0 {
		t.Fatalf("sustain 前に通知した: %v", sent)
	}
	now = now.Add(16 * time.Minute)
	EvaluateWallAlertsOnReport(cfg, hot)
	EvaluateWallAlertsOnReport(cfg, hot) // 同じ超過中は再通知しない
	if len(sent) != 1 || !strings.Contains(sent[0], "CPU高騰") {
		t.Fatalf("expected 1 cpu alert, got %v", sent)
	}

	// 無効化したサーバーは sustain を過ぎても通知しない。
	hot2 := resourceReportRecord("host-2", 99, 50, 50)
	EvaluateWallAlertsOnReport(cfg, hot2)
	now = now.Add(30 * time.Minute)
	EvaluateWallAlertsOnReport(cfg, hot2)
	if len(sent) != 1 {
		t.Fatalf("disabled server notified: %v", sent)
	}

	// 復帰通知。
	cool := resourceReportRecord("host-1", 10, 50, 50)
	EvaluateWallAlertsOnReport(cfg, cool)
	if len(sent) != 2 || !strings.Contains(sent[1], "復帰") {
		t.Fatalf("expected recovery notice, got %v", sent)
	}
}
