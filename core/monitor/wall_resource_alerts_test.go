package monitor

import (
	"encoding/json"
	"errors"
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

// resourceBench は、しきい値の知らせを試す置き場を作り、送られた知らせの列を返す。
func resourceBench(t *testing.T, now *time.Time) *[]string {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	s := DefaultWallSettings()
	s.NtfyEnabled, s.NtfyURL, s.NtfyTopic = true, "http://127.0.0.1:2586", "watch-demo"
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}
	sent := &[]string{}
	origSend, origNow := wallNtfySendOverride, wallAlertNowFn
	wallNtfySendOverride = func(_ WallSettings, title, _, _, _ string) error { *sent = append(*sent, title); return nil }
	wallAlertNowFn = func() time.Time { return *now }
	t.Cleanup(func() { wallNtfySendOverride, wallAlertNowFn = origSend, origNow })
	return sent
}

// 届かなかったしきい値の知らせは、次の報告の時に送り直す（1 回失敗しただけで無くさない）。
func TestResourceAlertIsKeptUntilDelivered(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	sent := resourceBench(t, &now)
	deliver := wallNtfySendOverride
	wallNtfySendOverride = func(WallSettings, string, string, string, string) error { return errors.New("down") }
	hot := resourceReportRecord("host-1", 95, 50, 50)
	EvaluateWallAlertsOnReport(&config.AppConfig{}, hot)
	now = now.Add(16 * time.Minute)
	EvaluateWallAlertsOnReport(&config.AppConfig{}, hot)
	if n := len(loadWallAlertStateUnlocked().Queue); n != 1 || len(*sent) != 0 {
		t.Fatalf("queued %d, sent %v", n, *sent)
	}
	wallNtfySendOverride = deliver
	EvaluateWallAlertsOnReport(&config.AppConfig{}, hot)
	if len(*sent) != 1 || !strings.Contains((*sent)[0], "CPU高騰") {
		t.Fatalf("sent %v", *sent)
	}
}

// 遅れて届いた古い値で、「超えた」「戻った」を知らせない。
func TestResourceAlertIgnoresLateReports(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	sent := resourceBench(t, &now)
	const id = "host-late"
	report := func(cpu float64, at time.Time) {
		rec := resourceReportRecord(id, cpu, 50, 50)
		rec.ReceivedAt, rec.ReportedAt = now.Format(time.RFC3339), at.Format(time.RFC3339)
		agentLastSeenMu.Lock()
		mergeLatestCollectorsLocked(id, rec.Collectors, newCollectorStamp(rec.ReceivedAt, rec.ReportedAt))
		agentLastSeenMu.Unlock()
		EvaluateWallAlertsOnReport(&config.AppConfig{}, rec)
	}
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		delete(agentLatestCollectors, id)
		delete(agentLatestStamps, id)
		agentLastSeenMu.Unlock()
	})
	report(95, now)
	now = now.Add(16 * time.Minute)
	report(95, now)
	if len(*sent) != 1 {
		t.Fatalf("sent %v, want the alert", *sent)
	}
	report(10, now.Add(-time.Hour)) // 1 時間前の、低かった時の値が今ごろ届く
	if len(*sent) != 1 || !loadWallAlertStateUnlocked().ResourceBreaches[id+"|cpu_percent"].Active {
		t.Fatalf("a late value ended the alert: %v", *sent)
	}
	now = now.Add(time.Minute)
	report(10, now)
	if len(*sent) != 2 {
		t.Fatalf("sent %v, want the recovery", *sent)
	}
}
