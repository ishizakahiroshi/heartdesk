package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
)

// 長すぎる 1 行があっても、その後の記録を読み続ける。時刻は JST で表示する。
func TestGetLoginHistorySkipsOversizedLinesAndUsesJST(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login.jsonl")
	t.Setenv("HEARTDESK_LOGIN_LOG_PATH", path)
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())

	now := time.Now().UTC().Truncate(time.Second)
	var sb strings.Builder
	write := func(e auth.LoginLogEntry) {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	write(auth.LoginLogEntry{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Result: "fail", User: strings.Repeat("x", 200<<10), IP: "192.0.2.40"})
	write(auth.LoginLogEntry{Time: now.Format(time.RFC3339), Result: "success", User: "after-long-line", IP: "192.0.2.41"})
	if err := os.WriteFile(path, []byte(sb.String()), 0600); err != nil {
		t.Fatal(err)
	}

	res := GetLoginHistory()
	found := false
	for _, e := range res.Entries {
		if e.User == "after-long-line" {
			found = true
			want := now.In(time.FixedZone("JST", 9*3600)).Format("02/Jan/2006:15:04:05 +0900")
			if e.Time != want {
				t.Fatalf("time = %q, want %q (JST)", e.Time, want)
			}
		}
	}
	if !found {
		t.Fatal("entries after an oversized line were dropped")
	}
}
