package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResourceHistoryContinuesAfterLargeReport(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	dir := filepath.Join(base, "data", "json", "agent_reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour).Format(time.RFC3339)
	current := time.Now().Add(-time.Minute).Format(time.RFC3339)
	record := func(ts string, padding string) string {
		return fmt.Sprintf(`{"reported_at":%q,"padding":%q,"collectors":{"system":{"disk":[{"mount_point":"/","usage_percent":25}]}}}`+"\n", ts, padding)
	}
	body := record(old, strings.Repeat("x", 600000)) + record(current, "") + record(time.Now().Format(time.RFC3339), "")
	path := filepath.Join(dir, "report_alpha-vps-host_202611.jsonl")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	got := GetStorageForecast("alpha-vps-host")
	if !got.HasData || got.Samples != 2 || got.Current != 25 {
		t.Fatalf("forecast = %+v", got)
	}
	// An oversized record inside the window still marks the history
	// incomplete. (Records older than the window are no longer read at
	// all: tail scans stop at the window edge.)
	if err := os.WriteFile(path, []byte(body+record(current, strings.Repeat("x", 9*1024*1024))), 0600); err != nil {
		t.Fatal(err)
	}
	got = GetStorageForecast("alpha-vps-host")
	if got.HasData || !got.Incomplete {
		t.Fatalf("oversized history should not produce a forecast: %+v", got)
	}
}

func TestResourceHistorySkipsUnchangedOldFilesAndRejectsCorruption(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	dir := filepath.Join(base, "data", "json", "agent_reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(dir, "report_alpha-vps-host_202501.jsonl")
	if err := os.WriteFile(oldPath, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if _, incomplete := readResourcePoints("alpha-vps-host"); incomplete {
		t.Fatal("old file should not affect the recent window")
	}
	currentPath := filepath.Join(dir, "report_alpha-vps-host_202502.jsonl")
	if err := os.WriteFile(currentPath, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := GetStorageForecast("alpha-vps-host")
	if got.HasData || !got.Incomplete {
		t.Fatalf("corrupt history should not produce a forecast: %+v", got)
	}
}

func BenchmarkResourceHistory(b *testing.B) {
	base := b.TempDir()
	b.Setenv("HEARTDESK_BASE_DIR", base)
	dir := filepath.Join(base, "data", "json", "agent_reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		b.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "report_alpha-vps-host_202611.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	line := fmt.Sprintf(`{"reported_at":%q,"padding":%q,"collectors":{"system":{"disk":[{"mount_point":"/","usage_percent":25}]}}}`+"\n", time.Now().Format(time.RFC3339), strings.Repeat("x", 4096))
	for i := 0; i < 16384; i++ {
		if _, err := f.WriteString(line); err != nil {
			b.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(line) * 16384))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := GetStorageForecast("alpha-vps-host"); !got.HasData {
			b.Fatal("missing forecast")
		}
	}
}

func TestScanReportFileTailOrderAndBoundaries(t *testing.T) {
	cases := []struct {
		body string
		want []string
	}{
		{"a\nbb\nccc", []string{"ccc", "bb", "a"}},
		{"a\nbb\n", []string{"", "bb", "a"}},
		{"only", []string{"only"}},
		{"", nil},
		{"\n\n", []string{"", "", ""}},
		{strings.Repeat("x", 100) + "\nshort\n" + strings.Repeat("y", 50), []string{strings.Repeat("y", 50), "short", strings.Repeat("x", 100)}},
	}
	for _, tc := range cases {
		f, err := os.CreateTemp(t.TempDir(), "tail-*.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(tc.body); err != nil {
			t.Fatal(err)
		}
		var got []string
		// Tiny chunks force lines to span chunk boundaries.
		if err := scanReportFileTail(f, 8, func(line []byte, tooLarge bool) bool {
			if tooLarge {
				t.Fatalf("unexpected tooLarge for %q", tc.body)
			}
			got = append(got, string(line))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if len(got) != len(tc.want) {
			t.Fatalf("body %q: got %q want %q", tc.body, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("body %q: got %q want %q", tc.body, got, tc.want)
			}
		}
	}
}

func TestGraphReportsTailStopsAtWindow(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	dir := filepath.Join(base, "data", "json", "agent_reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	record := func(ts time.Time, usage int) string {
		return fmt.Sprintf(`{"reported_at":%q,"padding":%q,"collectors":{"system":{"cpu":{"usage_percent":%d},"disk":[{"mount_point":"/","usage_percent":25}]}}}`+"\n",
			ts.Format(time.RFC3339), strings.Repeat("x", 4096), usage)
	}
	now := time.Now()
	var body strings.Builder
	body.WriteString("corrupt-old-line\n")
	for i := 0; i < 2000; i++ {
		body.WriteString(record(now.Add(-8*24*time.Hour), 99))
	}
	body.WriteString(record(now.Add(-30*time.Minute), 10))
	body.WriteString(record(now.Add(-20*time.Minute), 20))
	body.WriteString(record(now.Add(-10*time.Minute), 30))
	path := filepath.Join(dir, "report_alpha-vps-host_"+now.Format("200601")+".jsonl")
	if err := os.WriteFile(path, []byte(body.String()), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGraphReportsJSONL("alpha-vps-host", now.Add(-time.Hour), now)
	if len(got) != 3 {
		t.Fatalf("got %d reports, want 3 recent ones", len(got))
	}
	for i, want := range []float64{10, 20, 30} {
		if got[i].sys.CPU.UsagePercent != want {
			t.Fatalf("report %d cpu=%v want %v (chronological order)", i, got[i].sys.CPU.UsagePercent, want)
		}
	}
	points, incomplete := readResourcePoints("alpha-vps-host")
	if incomplete {
		t.Fatal("corrupt line older than the window should not mark history incomplete")
	}
	if len(points) != 3 {
		t.Fatalf("got %d resource points, want 3 recent ones", len(points))
	}
}
