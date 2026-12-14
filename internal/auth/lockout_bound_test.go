package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 期限を過ぎた未ロックの行と、ロックの時間を過ぎた行は、次の失敗の記録のときに消える。
func TestLockoutPrunesStaleEntries(t *testing.T) {
	m := newTestLockoutManager()
	t0 := time.Now()
	for i := 0; i < 100; i++ {
		m.RegisterFailure(fmt.Sprintf("stale%d", i), "203.0.113.10", t0)
	}
	// 1 人はロックまで進める（ロック中は消えない・期限後は消える）。
	for i := 0; i < defaultLockoutThreshold; i++ {
		m.RegisterFailure("locked", "203.0.113.11", t0)
	}
	later := t0.Add(defaultLockoutDuration + time.Minute)
	m.RegisterFailure("fresh", "203.0.113.12", later)
	m.mu.RLock()
	n := len(m.users)
	m.mu.RUnlock()
	if n != 2 { // fresh の複合キーとユーザー単独キー
		t.Fatalf("stale lockout entries were not pruned: %d entries remain", n)
	}
}

// 長すぎる username は lockout の表にもログイン履歴にも載せずに断る。
func TestLoginRejectsOversizedUsernameWithoutRecording(t *testing.T) {
	h := testHTTPHandler(t)
	logPath := filepath.Join(t.TempDir(), "login.jsonl")
	t.Setenv("HEARTDESK_LOGIN_LOG_PATH", logPath)
	t.Setenv("HEARTDESK_USERS_TOML", filepath.Join(t.TempDir(), "users.toml"))

	username := strings.Repeat("a", 4096)
	form := url.Values{"csrf_token": {"synthetic-csrf"}, "username": {username}, "password": {"x"}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: configuredCSRFCookieName(), Value: "synthetic-csrf"})
	r.RemoteAddr = "192.0.2.30:1234"
	h.Login(httptest.NewRecorder(), r)

	lm := DefaultLockoutManager()
	lm.mu.RLock()
	for _, table := range []map[string]lockoutState{lm.users, lm.unknown} {
		for k := range table {
			if strings.HasPrefix(k, username) {
				lm.mu.RUnlock()
				t.Fatal("oversized username was stored in the lockout table")
			}
		}
	}
	lm.mu.RUnlock()
	if b, err := os.ReadFile(logPath); err == nil && strings.Contains(string(b), username[:200]) {
		t.Fatal("oversized username was written to the login log")
	}
}

// ログインの本文は上限で切る（上限を超えた本文の username は読まない）。
func TestLoginBodyIsLimited(t *testing.T) {
	h := testHTTPHandler(t)
	logPath := filepath.Join(t.TempDir(), "login.jsonl")
	t.Setenv("HEARTDESK_LOGIN_LOG_PATH", logPath)
	t.Setenv("HEARTDESK_USERS_TOML", filepath.Join(t.TempDir(), "users.toml"))

	form := url.Values{"csrf_token": {"synthetic-csrf"}, "username": {"bodylimit"}, "password": {"x"}, "pad": {strings.Repeat("p", 64<<10)}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: configuredCSRFCookieName(), Value: "synthetic-csrf"})
	r.RemoteAddr = "192.0.2.31:1234"
	h.Login(httptest.NewRecorder(), r)

	if b, err := os.ReadFile(logPath); err == nil && strings.Contains(string(b), "bodylimit") {
		t.Fatal("a login request over the body limit was processed")
	}
}
