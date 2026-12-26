package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func extractTestLoginLine(i int) string {
	return fmt.Sprintf("{\"level\":1,\"message\":\"Login failed: synthetic\",\"reqId\":\"req-%03d\",\"url\":\"/login\"}\n", i)
}

func extractTestAccessLine(i int) string {
	ts := time.Date(2026, 10, 21, 12, 0, i, 0, time.UTC).Format("02/Jan/2006:15:04:05 -0700")
	return fmt.Sprintf("198.51.100.%d - - [%s] \"GET /nextcloud/item-%03d HTTP/1.1\" 403 1 \"-\" \"synthetic\"\n", i, ts, i)
}

func readExtractState(t *testing.T, dir string) extractState {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "extract_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st extractState
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func countLinesIn(t *testing.T, path string) int {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	return strings.Count(string(body), "\n")
}

// 1 回に読む行数の上限に達した回でも、読んでいない行を飛ばさずに次の回へ残す。
func TestExtractLineLimitDoesNotSkipLines(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	origMain, origAccess := extractMaxLinesPerRun, extractNC4xxMaxLines
	extractMaxLinesPerRun, extractNC4xxMaxLines = 3, 3
	t.Cleanup(func() { extractMaxLinesPerRun, extractNC4xxMaxLines = origMain, origAccess })

	const total = 10
	var src, acc strings.Builder
	for i := 0; i < total; i++ {
		src.WriteString(extractTestLoginLine(i))
		acc.WriteString(extractTestAccessLine(i))
	}
	source := filepath.Join(base, "source.jsonl")
	access := filepath.Join(base, "access.log")
	if err := os.WriteFile(source, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(access, []byte(acc.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SchedulerConfig{NCEventBaseDir: filepath.Join(base, "events"), NC4xxDir: filepath.Join(base, "nc4xx")}

	for run := 0; run < 5; run++ {
		if err := extractNextcloudEventsAt(context.Background(), cfg, source, access); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile(filepath.Join(cfg.NCEventBaseDir, "login_events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		if n := strings.Count(string(body), fmt.Sprintf("req-%03d", i)); n != 1 {
			t.Fatalf("login event req-%03d recorded %d times, want 1\n%s", i, n, body)
		}
	}
	st := readExtractState(t, cfg.NCEventBaseDir)
	if st.Offset != int64(len(src.String())) || st.NC4xxOffset != int64(len(acc.String())) {
		t.Fatalf("offsets = %d/%d, want %d/%d", st.Offset, st.NC4xxOffset, len(src.String()), len(acc.String()))
	}
	files, _ := filepath.Glob(filepath.Join(cfg.NC4xxDir, "nc4xx_*.jsonl"))
	got := 0
	for _, f := range files {
		got += countLinesIn(t, f)
	}
	if got != total {
		t.Fatalf("nc4xx records = %d, want %d", got, total)
	}
}

// ファイルの最後の行が書きかけ（改行で終わっていない）なら処理せず、書き終わった次の回に 1 回だけ処理する。
func TestExtractLeavesUnterminatedLastLine(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	source := filepath.Join(base, "source.jsonl")
	full := extractTestLoginLine(1)
	half := len(full) / 2
	if err := os.WriteFile(source, []byte(extractTestLoginLine(0)+full[:half]), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SchedulerConfig{NCEventBaseDir: filepath.Join(base, "events"), NC4xxDir: filepath.Join(base, "nc4xx")}
	missingAccess := filepath.Join(base, "missing-access.log")
	if err := extractNextcloudEventsAt(context.Background(), cfg, source, missingAccess); err != nil {
		t.Fatal(err)
	}
	if st := readExtractState(t, cfg.NCEventBaseDir); st.Offset != int64(len(extractTestLoginLine(0))) {
		t.Fatalf("offset = %d, want the end of the first complete line %d", st.Offset, len(extractTestLoginLine(0)))
	}
	f, err := os.OpenFile(source, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(full[half:]); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := extractNextcloudEventsAt(context.Background(), cfg, source, missingAccess); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(cfg.NCEventBaseDir, "login_events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"req-000", "req-001"} {
		if n := strings.Count(string(body), id); n != 1 {
			t.Fatalf("%s recorded %d times, want 1\n%s", id, n, body)
		}
	}
}

// Nextcloud の無い構成では「材料が無い」。置き場がある・前は読めていたのに無いときは、失敗。
func TestExtractWithoutNextcloud(t *testing.T) {
	base, site := t.TempDir(), t.TempDir()
	cfg := &config.SchedulerConfig{NCEventBaseDir: base, NC4xxDir: filepath.Join(base, "nc4xx")}
	source := filepath.Join(site, "data", "nextcloud.log")
	run := func() error {
		return extractNextcloudEventsAt(context.Background(), cfg, source, filepath.Join(site, "access.log"))
	}
	if err := run(); !errors.Is(err, ErrNothingToDo) {
		t.Errorf("no Nextcloud: %v", err)
	}
	if err := os.WriteFile(filepath.Join(base, "extract_state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || errors.Is(err, ErrNothingToDo) {
		t.Errorf("it was there before: %v", err)
	}
	if err := os.Remove(filepath.Join(base, "extract_state.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || errors.Is(err, ErrNothingToDo) {
		t.Errorf("only the log is missing: %v", err)
	}
}
