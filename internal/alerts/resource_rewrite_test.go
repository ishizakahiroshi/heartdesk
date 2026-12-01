package alerts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// collect は上限の行数を超えると先頭の行を捨ててファイルを丸ごと書き直す。書き直しの前後で
// ファイルの大きさが変わらなくても、新しいサンプルを評価する。
func TestEvaluateResourceAlerts_SeesNewSampleAfterSameSizeRewrite(t *testing.T) {
	now := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, func(string) string { return "active" })

	rules := AlertRules{Rules: map[string]AlertRule{"memory_high": {Enabled: true, Threshold: 90, CooldownSec: 3600}}}
	csvPath := filepath.Join(t.TempDir(), "resource_log.csv")
	row := func(i, mem int) string { return fmt.Sprintf("2026-10-21T11:%02d:00Z,10,%02d,10", i, mem) }
	lines := []string{ResourceLogColumns}
	for i := 0; i < 5; i++ {
		lines = append(lines, row(i, 10))
	}
	write := func() {
		if err := os.WriteFile(csvPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	state := newAlertState()
	if got := evaluateResourceAlerts(csvPath, rules, state); len(got) != 0 {
		t.Fatalf("no alert expected on normal values, got %v", got)
	}
	before, _ := os.Stat(csvPath)

	// trim と同じ形: 一番古いデータ行を捨て、同じ長さの新しい行を足して書き直す。
	lines = append([]string{lines[0]}, lines[2:]...)
	lines = append(lines, row(5, 95))
	write()
	after, _ := os.Stat(csvPath)
	if before.Size() != after.Size() {
		t.Fatalf("fixture must keep the file size: %d -> %d", before.Size(), after.Size())
	}
	if got := evaluateResourceAlerts(csvPath, rules, state); len(got) != 1 {
		t.Fatalf("memory_high should fire on the rewritten file, got %v (sent %v)", got, *captured)
	}

	// 新しい行が無い回は、同じサンプルを数え直さない（評価を飛ばす）。
	*captured = nil
	state.Active["memory_high"] = false
	state.LastAlertTime = map[string]time.Time{}
	if got := evaluateResourceAlerts(csvPath, rules, state); len(got) != 0 {
		t.Fatalf("an already evaluated sample was evaluated again: %v", got)
	}
}

// alert_state.json が書きかけで壊れても、Run は止まらずに退避して空の状態から続ける。
func TestRunRecoversFromCorruptAlertState(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	withStubs(t, time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC), func(string) string { return "active" })
	captureLog(t)

	statePath := filepath.Join(base, "alert_state.json")
	if err := os.WriteFile(statePath, []byte(`{"active": {"memory_hi`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.AppConfig{}
	cfg.Alerts.StateFile = statePath
	cfg.Alerts.RulesFile = filepath.Join(base, "alert_rules.json")

	if _, err := Run(cfg); err != nil {
		t.Fatalf("Run stopped on a corrupt state file: %v", err)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var st AlertState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("state file was not rewritten as valid JSON: %v", err)
	}
	quarantined, _ := filepath.Glob(statePath + ".corrupt-*")
	if len(quarantined) != 1 {
		t.Fatalf("corrupt state should be kept aside once, found %v", quarantined)
	}
	// 画面用の ReadState は退避しない（読むだけ）。
	if err := os.WriteFile(statePath, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = ReadState(statePath)
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("ReadState must not move the state file: %v", err)
	}
}

// 保存は一時ファイルを経由し、作業用のファイルを残さない。
func TestSaveAlertStateLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alert_state.json")
	st := newAlertState()
	st.Active["memory_high"] = true
	if err := saveAlertState(path, st); err != nil {
		t.Fatal(err)
	}
	if err := saveAlertState(path, st); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "alert_state.json" {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("unexpected files after save: %v", names)
	}
	loaded, err := loadAlertState(path)
	if err != nil || !loaded.Active["memory_high"] {
		t.Fatalf("saved state not readable: %v %v", loaded, err)
	}
}
