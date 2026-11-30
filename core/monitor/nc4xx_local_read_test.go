package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeLocalNC4xx は scheduler の extract と同じ形（status は JSON の数値）で
// data/json/nc4xx/nc4xx_YYYYMM.jsonl に書く。
func writeLocalNC4xx(t *testing.T, base string, lines map[string][]string) {
	t.Helper()
	dir := filepath.Join(base, "data", "json", "nc4xx")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for ym, rows := range lines {
		body := strings.Join(rows, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, "nc4xx_"+ym+".jsonl"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func nc4xxLine(ts time.Time, ip, path string, status int) string {
	return fmt.Sprintf(`{"ts":%q,"ip":%q,"method":"GET","path":%q,"status":%d,"ua":"curl/8.0"}`,
		ts.Format(time.RFC3339), ip, path, status)
}

func TestLocalNC4xxNumericStatusIsRead(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	ts := time.Now().Add(-time.Hour)
	writeLocalNC4xx(t, base, map[string][]string{
		ts.Format("200601"): {nc4xxLine(ts, "203.0.113.51", "/nextcloud/remote.php", 404)},
	})

	got := GetSearchIP("203.0.113.51")
	found := false
	for _, r := range got.Results {
		if r.Type == "NC 4xx (404)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("search_ip (local) dropped the NC 4xx record: %+v", got.Results)
	}

	hist := GetThreatEventHistory("203.0.113.51")
	found = false
	for _, ev := range hist.Events {
		if ev.Category == "4XX" && strings.Contains(ev.Detail, "404") {
			found = true
		}
	}
	if !found {
		t.Fatalf("threat_event_history (local) dropped the NC 4xx record: %+v", hist.Events)
	}
}

func TestNC4xxFileRecordStatusAcceptsNumberAndString(t *testing.T) {
	for raw, want := range map[string]string{
		`{"status":404}`:   "404",
		`{"status":"403"}`: "403",
		`{"status":null}`:  "",
		`{}`:               "",
	} {
		var rec nc4xxFileRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if string(rec.Status) != want {
			t.Fatalf("%s: status=%q want %q", raw, rec.Status, want)
		}
	}
}

func TestLocalNC4xxAccessKeepsNewestWhenOverLimit(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	now := time.Now()
	lines := map[string][]string{}
	const total = 150
	for i := 0; i < total; i++ {
		ts := now.Add(-time.Duration(total-i) * time.Minute) // i が大きいほど新しい
		ym := ts.Format("200601")
		lines[ym] = append(lines[ym], nc4xxLine(ts, "203.0.113.60", fmt.Sprintf("/nextcloud/p%03d", i), 404))
	}
	writeLocalNC4xx(t, base, lines)

	got := GetNC4xxAccess(1, 100)
	if len(got.Records) != 100 {
		t.Fatalf("records = %d, want 100", len(got.Records))
	}
	if got.Records[0].Path != fmt.Sprintf("/nextcloud/p%03d", total-1) {
		t.Fatalf("first record = %q, want the newest /nextcloud/p%03d", got.Records[0].Path, total-1)
	}
	for _, r := range got.Records {
		if r.Path < fmt.Sprintf("/nextcloud/p%03d", total-100) {
			t.Fatalf("an older record %q was kept while newer ones were dropped", r.Path)
		}
	}
}
