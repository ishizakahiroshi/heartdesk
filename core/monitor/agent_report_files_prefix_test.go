package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 名前が「agentID_…」の別 agent の報告ファイルを、glob の前方一致で自分のものとして読まない。
func writePrefixAgentReports(t *testing.T) (dir, ym string) {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	dir = filepath.Join(base, "data", "json", "agent_reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ym = time.Now().Format("200601")
	record := func(agentID, label string, usage int) string {
		return fmt.Sprintf(`{"agent_id":%q,"agent_label":%q,"reported_at":%q,"collectors":{"system":{"disk":[{"mount_point":"/","usage_percent":%d}]}}}`+"\n",
			agentID, label, time.Now().Add(-time.Minute).Format(time.RFC3339), usage)
	}
	files := map[string]string{
		"report_alpha-vps-web_" + ym + ".jsonl":   record("alpha-vps-web", "own", 10),
		"report_alpha-vps-web_x_" + ym + ".jsonl": record("alpha-vps-web_x", "other", 90),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, ym
}

func TestLatestAgentRecordIgnoresUnderscoreSuffixedAgent(t *testing.T) {
	writePrefixAgentReports(t)
	rec := loadLatestAgentRecord("alpha-vps-web")
	if rec == nil {
		t.Fatal("own report was not found")
	}
	if rec.AgentID != "alpha-vps-web" || rec.AgentLabel != "own" {
		t.Fatalf("latest record came from another agent: agent_id=%q label=%q", rec.AgentID, rec.AgentLabel)
	}
}

func TestResourceHistoryIgnoresUnderscoreSuffixedAgent(t *testing.T) {
	writePrefixAgentReports(t)
	points, _ := readResourcePoints("alpha-vps-web")
	if len(points) != 1 || points[0].disk != 10 {
		t.Fatalf("resource points mixed another agent: %+v", points)
	}
	now := time.Now()
	graph := loadGraphReportsJSONL("alpha-vps-web", now.Add(-time.Hour), now.Add(time.Hour))
	if len(graph) != 1 {
		t.Fatalf("graph reports mixed another agent: got %d reports", len(graph))
	}
}

func TestCleanOldAgentReportsKeepsUnderscoreSuffixedAgentFiles(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "report_alpha-vps-web_x_202001.jsonl")
	own := filepath.Join(dir, "report_alpha-vps-web_202001.jsonl")
	for _, p := range []string{other, own} {
		if err := os.WriteFile(p, []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cleanOldAgentReports(dir, "alpha-vps-web", 1, time.Date(2026, 11, 15, 12, 0, 0, 0, time.Local))
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another agent's report file was removed: %v", err)
	}
	if _, err := os.Stat(own); !os.IsNotExist(err) {
		t.Fatalf("own expired report file should be removed: %v", err)
	}
}
