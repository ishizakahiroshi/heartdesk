package app_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
)

// 前後に空白のあるパスワードへ変えたら、そのとおりに入力してログインできる。
// 長すぎるパスワードは、長さが理由だと分かる文で断る。
func TestPasswordChangeKeepsSpacesAndExplainsTheLengthLimit(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")

	change := func(path, current, next string) (int, string) {
		w := h.postForm(session, path, url.Values{"current_password": {current}, "new_password": {next}, "confirm_password": {next}})
		return w.Code, w.Body.String()
	}
	for _, path := range []string{"/monitor/?api=update_password", "/settings/password"} {
		if _, body := change(path, "synthetic-password", strings.Repeat("a", 73)); !strings.Contains(body, "72バイト以内") {
			t.Errorf("%s: the length limit is not explained: %.200s", path, body)
		}
	}
	if w := h.postJSON(session, "/monitor/?api=user_mgmt_create", map[string]any{"username": "alice", "role": "tenant_user", "password": strings.Repeat("あ", 25)}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "72バイト以内") {
		t.Errorf("create: %d %.200s", w.Code, w.Body.String())
	}

	const spaced = "  spaced password "
	if code, body := change("/monitor/?api=update_password", "synthetic-password", spaced); code != http.StatusOK {
		t.Fatalf("change: %d %s", code, body)
	}
	if s, _ := h.login("boss", spaced); s == "" {
		t.Error("the user cannot sign in with the password as entered")
	}
	if code, body := change("/monitor/?api=update_password", spaced, "synthetic-password"); code != http.StatusOK {
		t.Errorf("changing back from the spaced password: %d %s", code, body)
	}
}

// 管理者が利用者を作るときのパスワードにも、本人が変えるときと同じ 8 文字以上の決まりを掛ける。
func TestCreatingUserRequiresTheSamePasswordLengthAsChangingIt(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")
	create := func(password string) *httptest.ResponseRecorder {
		return h.postJSON(session, "/monitor/?api=user_mgmt_create", map[string]any{
			"username": "alice", "role": "tenant_user", "password": password, "access_screens": []string{"monitor"},
		})
	}
	if w := create(strings.Repeat("a", 7)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "8文字以上") {
		t.Errorf("7 characters: %d %.200s", w.Code, w.Body.String())
	}
	if s, _ := h.login("alice", strings.Repeat("a", 7)); s != "" {
		t.Error("the user was created with a short password")
	}
	wantStatus(t, create(strings.Repeat("a", 8)), http.StatusOK, "8 characters")
	if s, _ := h.login("alice", strings.Repeat("a", 8)); s == "" {
		t.Error("the created user cannot sign in")
	}
}

// パスワードを変えた画面はそのまま使え、ほかの端末の画面は入り直しになる（変える入口は 2 つ）。
// 権限を変えた利用者の開いたままの画面も、次の要求で入り直しになる。
func TestOpenScreensAfterPasswordAndRoleChange(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password-0", "monitor")
	const page = "/monitor/?api=wall_summary"
	current := "synthetic-password-0"
	for i, path := range []string{"/monitor/?api=update_password", "/settings/password"} {
		mine, _ := h.login("boss", current)
		other, _ := h.login("boss", current)
		wantStatus(t, h.get(mine, page), http.StatusOK, path+" before")
		wantStatus(t, h.get(other, page), http.StatusOK, path+" other device before")
		next := "synthetic-password-" + string(rune('1'+i))
		w := h.postForm(mine, path, url.Values{"current_password": {current}, "new_password": {next}, "confirm_password": {next}})
		wantStatus(t, w, http.StatusOK, path)
		current = next
		wantStatus(t, h.get(mine, page), http.StatusOK, path+" after")
		wantStatus(t, h.get(other, page), http.StatusFound, path+" other device after")
	}

	session, _ := h.login("boss", current)
	if err := auth.DefaultStore().UpdateAccessScreens("boss", []string{"monitor", "vendor"}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, h.get(session, page), http.StatusFound, "after the screens changed")
	session, _ = h.login("boss", current)
	wantStatus(t, h.get(session, page), http.StatusOK, "after signing in again")
}
