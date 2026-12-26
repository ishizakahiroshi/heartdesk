package monitor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
)

func diskReport(used, avail int) string {
	return fmt.Sprintf(`{"cpu":{"usage_percent":1},"memory":{"usage_percent":1},"disk":[{"mount_point":"/","total_kb":%d,"usage_percent":%d,"used_kb":%d,"available_kb":%d}]}`, used+avail, 100*used/(used+avail), used, avail)
}

// 記録を始める前の日の分は、起動のあと、報告の記録から 1 回だけ読む。月をまたいでも読み、壊れた行は飛ばす。
func TestAttentionReadsPastDiskUseOnce(t *testing.T) {
	const id = "default-vps-1"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n"})
	now := time.Now().Truncate(time.Second)
	dir := heartdesk.Path("data/json/agent_reports")
	write := func(received, measured time.Time, system string) {
		t.Helper()
		received = received.In(heartdesk.JST())
		path := filepath.Join(dir, "report_"+id+"_"+received.Format("200601")+".jsonl")
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if system != "" {
			system = fmt.Sprintf(`{"received_at":%q,"reported_at":%q,"agent_id":%q,"collectors":{"system":%s}}`, received.Format(time.RFC3339), measured.Format(time.RFC3339), id, system)
		} else {
			system = `{"received_at":"broken`
		}
		if _, err := f.WriteString(system + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(now.AddDate(0, 0, -40), now.AddDate(0, 0, -40), diskReport(1, 999_999)) // 前の前の月まで続くファイル
	for hours := 8 * 24; hours > 0; hours -= 6 {
		at := now.Add(-time.Duration(hours) * time.Hour)
		write(at, at, diskReport(900_000-hours*400, 100_000+hours*400))
		if hours == 48 {
			write(at, at, "")
			write(at, at, "null")
			write(at, at.Add(-60*time.Hour), diskReport(5, 999_995)) // 遅れて届いた、その日の途中の値
		}
	}
	restartForTest(cfg)
	acceptOnlyForTest(t, cfg, id, now, now, map[string]string{"system": diskReport(900_000, 100_000), "services": nginxUp})
	if cell := cellOf(attentionFor(cfg, attentionStaff, true, now), id, attention.CheckDiskFull); cell.State != attention.Unknown {
		t.Fatalf("before = %+v", cell)
	}
	ReadPastDiskUse(context.Background())
	view := attentionFor(cfg, attentionStaff, true, now)
	if cell := cellOf(view, id, attention.CheckDiskFull); cell.State != attention.Act || !strings.Contains(cell.Note, "約 10 日") {
		t.Fatalf("after = %+v", cell)
	}

	// 読み終えたことも、読んだ物も、起動し直しても残る。報告の記録は、もう読まない。
	reports, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(reports) == 0 {
		t.Fatal(reports, err)
	}
	restartForTest(cfg)
	for _, path := range reports {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	ReadPastDiskUse(context.Background())
	if cell := cellOf(attentionFor(cfg, attentionStaff, true, now), id, attention.CheckDiskFull); cell.State != attention.Act {
		t.Errorf("restarted = %+v", cell)
	}
	attentionTracks.mu.Lock()
	defer attentionTracks.mu.Unlock()
	if !attentionTracks.agents[id].PastRead {
		t.Error("would be read again")
	}
}

// 途中で止められた・読めなかったときは、読み終えたことにしない。
func TestAttentionPastDiskUseThatCannotBeRead(t *testing.T) {
	const id = "default-vps-1"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n"})
	now := time.Now().Truncate(time.Second)
	acceptOnlyForTest(t, cfg, id, now, now, map[string]string{"system": diskReport(500, 500), "services": nginxUp})
	read := func() bool {
		attentionTracks.mu.Lock()
		defer attentionTracks.mu.Unlock()
		return attentionTracks.agents[id].PastRead
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if ReadPastDiskUse(stopped); read() {
		t.Error("stopped, but it counts as read")
	}
	if runtime.GOOS == "windows" {
		return // 開けても読めないファイルを作れない
	}
	// ファイルの名前のフォルダは、開けても読めない。
	bad := heartdesk.Path("data/json/agent_reports/report_" + id + "_209901.jsonl")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if ReadPastDiskUse(context.Background()); read() {
		t.Error("unreadable, but it counts as read")
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if ReadPastDiskUse(context.Background()); !read() {
		t.Error("not read")
	}
}
