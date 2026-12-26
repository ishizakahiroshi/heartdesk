package audit

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// ログインしていない人が長い URL で 1 回失敗しても、監査ログは読める。
func TestLongQueryDoesNotMakeTheAuditLogUnreadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("HEARTDESK_AUDIT_LOG_PATH", path)
	for _, query := range []string{"next=/monitor/", strings.Repeat("&", 180000), "next=/monitor/"} {
		r := httptest.NewRequest("POST", "/login?"+query, nil)
		LogRequest(r, "LOGIN_FAILED", "synthetic-user", "", "fail", "bad_credential", map[string]string{"k": strings.Repeat("あ", 5000)})
	}
	rows, err := List(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	for _, s := range []string{rows[1].Query, rows[1].Metadata["k"]} {
		if n := utf8.RuneCountInString(s); n != maxFieldRunes+1 || !strings.HasSuffix(s, "…") {
			t.Errorf("long value was not cut: %d runes", n)
		}
	}
}

// すでに書かれている長すぎる行は、その行だけを飛ばす。
func TestListSkipsOnlyTheOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("HEARTDESK_AUDIT_LOG_PATH", path)
	row := func(user, message string) string {
		return `{"time":"2026-12-01T00:00:00+09:00","event":"LOGIN","user":"` + user + `","result":"success","message":"` + message + `"}`
	}
	body := row("before", "") + "\n" + row("oversized", strings.Repeat("a", 3*maxLineBytes)) + "\n" + row("after", "") + "\r\n\n" + row("last", "")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := List(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var users []string
	for _, r := range rows {
		users = append(users, r.User)
	}
	if got := strings.Join(users, ","); got != "last,after,before" {
		t.Fatalf("users = %s, want last,after,before", got)
	}
}
