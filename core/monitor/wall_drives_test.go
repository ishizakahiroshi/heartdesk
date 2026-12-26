package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// Windows の報告には / が無い。いちばん埋まっているドライブを棒に出し、詳細には全部のドライブを出す。
func TestWallShowsWindowsDrives(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	now := time.Now()
	summary := func(id, system string) WallServerSummary {
		rec := agentReportRecord{AgentID: id, AgentType: "vps", ReportedAt: now.Format(time.RFC3339),
			ReceivedAt: now.Format(time.RFC3339), Collectors: map[string]json.RawMessage{"system": json.RawMessage(system)}}
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		dir := agentReportDirPath()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "report_"+id+"_"+now.Format("200601")+".jsonl"), append(line, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{id: {AgentID: id}}}
		return buildWallServerSummary(cfg, AgentOverviewItem{AgentID: id, ReceivedAt: rec.ReceivedAt}, DefaultWallSettings(), now)
	}

	pc := summary("alpha-vps-drives", `{"cpu":{"usage_percent":12.5},"memory":{"usage_percent":56.2},"disk":[
		{"mount_point":"C:","total_kb":209715200,"available_kb":104857600,"usage_percent":50},
		{"mount_point":"F:","total_kb":104857600,"available_kb":10485760,"usage_percent":90},
		{"mount_point":"G:","total_kb":104857600,"available_kb":52428800,"usage_percent":50}],
		"host":{"os_name":"Windows","os_version":"11"}}`)
	want := "C: 空き 100.0G（使用 50%）・F: 空き 10.0G（使用 90%）・G: 空き 50.0G（使用 50%）"
	if pc.DiskPercent == nil || *pc.DiskPercent != 90 || pc.DiskSummary != want || pc.Subtitle != "Windows 11" {
		t.Errorf("drives: percent=%v summary=%q subtitle=%q", pc.DiskPercent, pc.DiskSummary, pc.Subtitle)
	}

	if pc.Metrics == nil || pc.Metrics.Load1 != nil {
		t.Errorf("a load average that Windows does not have is shown: %+v", pc.Metrics)
	}

	linux := summary("alpha-vps-root", `{"disk":[{"mount_point":"/boot","usage_percent":99},{"mount_point":"/","usage_percent":30}]}`)
	if linux.DiskPercent == nil || *linux.DiskPercent != 30 || linux.DiskSummary != "" {
		t.Errorf("control: percent=%v summary=%q", linux.DiskPercent, linux.DiskSummary)
	}
}

func TestIntermittentAgentIsStoppedNotBad(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	id := "alpha-vps-pc"
	now := time.Now()
	silent := AgentOverviewItem{AgentID: id, ReceivedAt: now.Add(-time.Hour).Format(time.RFC3339)}
	for _, c := range []struct {
		name         string
		intermittent bool
		item         AgentOverviewItem
		status, text string
	}{
		{"stopped", true, silent, "stopped", "停止中"},
		{"never reported", true, AgentOverviewItem{AgentID: id}, "bad", "未受信"},
		{"ordinary server", false, silent, "bad", "連絡なし 60分"},
	} {
		cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{id: {AgentID: id, Intermittent: c.intermittent}}}
		got := buildWallServerSummary(cfg, c.item, DefaultWallSettings(), now)
		if got.Status != c.status || got.StatusReason != c.text || !got.Stale {
			t.Errorf("%s: %s %q stale=%v", c.name, got.Status, got.StatusReason, got.Stale)
		}
	}
}
