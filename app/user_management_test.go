package app_test

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
)

type userMgmtRow struct {
	Username      string   `json:"username"`
	AccessScreens []string `json:"access_screens"`
	AuthnStatus   struct {
		Locked bool `json:"locked"`
	} `json:"authn_status"`
}

func (h *webHarness) userRow(session, username string) userMgmtRow {
	h.t.Helper()
	w := h.get(session, "/monitor/?api=user_mgmt")
	wantStatus(h.t, w, http.StatusOK, "user_mgmt")
	var list struct {
		Users []userMgmtRow `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		h.t.Fatal(err)
	}
	for _, u := range list.Users {
		if u.Username == username {
			return u
		}
	}
	h.t.Fatalf("user %s is not listed", username)
	return userMgmtRow{}
}

// 「ロール既定にリセット」は、ロールの既定の画面へ戻す（空にしてログインできなくしない）。
func TestResetToRoleDefaultsKeepsTheUserAbleToSignIn(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")
	wantStatus(t, h.postJSON(session, "/monitor/?api=user_mgmt_reset", map[string]string{"username": "boss"}), http.StatusOK, "reset")

	session, _ = h.login("boss", "synthetic-password")
	if session == "" {
		t.Fatal("the user cannot sign in after the reset")
	}
	if got, want := h.userRow(session, "boss").AccessScreens, auth.DefaultAccessScreens("vendor_staff"); !slices.Equal(got, want) {
		t.Fatalf("access_screens = %v, want the role defaults %v", got, want)
	}
}

// 権限の編集画面が出す画面の一覧には、利用者に付けられる画面がすべて要る。
// 一覧に無い画面は、編集して保存するだけで外れる。
func TestUserManagementCatalogListsEveryAssignableScreen(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor", "vendor")
	session, _ := h.login("boss", "synthetic-password")
	w := h.get(session, "/monitor/?api=user_mgmt_catalog")
	wantStatus(t, w, http.StatusOK, "catalog")
	var catalog struct {
		Roles []struct {
			DefaultScreens []string `json:"default_screens"`
		} `json:"roles"`
		Screens []struct {
			ID string `json:"id"`
		} `json:"screens"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, s := range catalog.Screens {
		listed[s.ID] = true
	}
	for _, role := range catalog.Roles {
		for _, screen := range role.DefaultScreens {
			if !listed[screen] {
				t.Errorf("screen %q is a role default but is missing from the catalog", screen)
			}
		}
	}
}

// ロック中の利用者は画面でもロック中と出て、画面のボタンが送る POST で解除できる。
func TestLockedUserIsShownAndCanBeUnlocked(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")
	for i := 0; i < 5; i++ {
		h.login("alice", "wrong")
	}
	if s, _ := h.login("alice", "synthetic-password"); s != "" {
		t.Fatal("alice should be locked")
	}
	if !h.userRow(session, "alice").AuthnStatus.Locked {
		t.Error("a locked user is shown as not locked")
	}
	if h.userRow(session, "boss").AuthnStatus.Locked {
		t.Error("another user is shown as locked")
	}
	wantStatus(t, h.postForm(session, "/admin/unlock", url.Values{"username": {"alice"}}), http.StatusFound, "unlock")
	if h.userRow(session, "alice").AuthnStatus.Locked {
		t.Error("the user is still shown as locked after unlocking")
	}
	if s, _ := h.login("alice", "synthetic-password"); s == "" {
		t.Error("the user cannot sign in after unlocking")
	}
}

// 利用者を消して同じ名前で作り直した人に、前の人の 2FA とロックを引き継がない。
func TestRecreatedUserDoesNotInheritTwoFactorAndLockout(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	auth.DefaultTOTPManager().SetSecret("alice", secret, true)
	for i := 0; i < 5; i++ {
		h.login("alice", "wrong")
	}

	wantStatus(t, h.postJSON(session, "/monitor/?api=user_mgmt_delete", map[string]string{"username": "alice"}), http.StatusOK, "delete")
	if _, _, ok := auth.DefaultTOTPManager().Get("alice"); ok {
		t.Error("the deleted user's 2FA secret is still stored")
	}
	// 前の版で消した利用者の鍵が残っている場合も、作り直すときに消す。
	auth.DefaultTOTPManager().SetSecret("alice", secret, true)
	wantStatus(t, h.postJSON(session, "/monitor/?api=user_mgmt_create", map[string]any{
		"username": "alice", "role": "tenant_user", "password": "another-password", "access_screens": []string{"monitor"},
	}), http.StatusOK, "create")
	if s, _ := h.login("alice", "another-password"); s == "" {
		t.Error("the new user cannot sign in with the correct password")
	}
}

// 送り始めてから消された管理者の操作は、残りの本文が届いても行わない。トークンや値を、見出し・URL・
// 本文のどこに書いても同じ。消されていなければ、同じ要求は通る（この試験が別の理由で断られていないことの確かめ）。
func TestDeletedAdministratorCannotFinishASlowRequest(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, testOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	boss, _ := h.login("boss", "synthetic-password")
	userExists := func(name string) bool { _, ok := auth.DefaultStore().GetUser(name); return ok }
	const form, jsonType = "application/x-www-form-urlencoded", "application/json"
	for i, tc := range []struct {
		name, path, contentType, body string
		header                        bool // CSRF のトークンを見出しで送る
	}{
		{"create a user (JSON)", "/monitor/?api=user_mgmt_create", jsonType, `{"username":"new-%d","role":"vendor_staff","password":"synthetic-password","access_screens":["monitor"]}`, true},
		{"allow an address, values in the URL", "/monitor/?api=wl_add&name=x&ip=203.0.113.%d", form, "x=1", true},
		{"allow an address, token and values in the URL", "/monitor/?api=wl_add&name=x&ip=203.0.113.%d&csrf_token=%s", form, "x=1", false},
		{"allow an address, multipart", "/monitor/?api=wl_add&name=x&ip=203.0.113.%d", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--b--\r\n", true},
	} {
		for _, deleted := range []bool{true, false} {
			n := 10 + 2*i
			if deleted {
				n++
			}
			leaver := "leaver-" + strconv.Itoa(n)
			h.addUser(leaver, "vendor_staff", "", "synthetic-password", "monitor")
			session, _ := h.login(leaver, "synthetic-password")
			s, ok := auth.DefaultSessionManager().Get(session)
			if !ok {
				t.Fatal("no session")
			}
			path := strings.ReplaceAll(strings.ReplaceAll(tc.path, "%d", strconv.Itoa(n)), "%s", s.CSRFToken)
			body := &bodyWithDelay{Reader: strings.NewReader(strings.ReplaceAll(tc.body, "%d", strconv.Itoa(n))), before: func() {
				if deleted {
					wantStatus(t, h.postJSON(boss, "/monitor/?api=user_mgmt_delete", map[string]string{"username": leaver}), http.StatusOK, "delete")
				}
			}}
			r := httptest.NewRequest(http.MethodPost, "http://example.com"+path, body)
			r.Header.Set("Content-Type", tc.contentType)
			r.Header.Set("X-Requested-With", "XMLHttpRequest")
			if tc.header {
				r.Header.Set("X-CSRF-Token", s.CSRFToken)
			}
			r.AddCookie(&http.Cookie{Name: "example_session", Value: session})
			r.AddCookie(&http.Cookie{Name: "example_csrf", Value: s.CSRFToken})
			w := h.do(r)
			done := userExists("new-"+strconv.Itoa(n)) || managedIPsContain(t, h, "203.0.113."+strconv.Itoa(n))
			if done == deleted || (w.Code == http.StatusOK) == deleted {
				t.Errorf("%s, deleted meanwhile = %v: status %d, done = %v (%.120s)", tc.name, deleted, w.Code, done, w.Body.String())
			}
			if userExists(leaver) == deleted {
				t.Fatalf("%s: the administrator was not deleted while the body was on its way", tc.name)
			}
		}
	}
}

// managedIPsContain は、保存先のファイルに ip があるかを見る。
func managedIPsContain(t *testing.T, h *webHarness, ip string) bool {
	t.Helper()
	found := false
	_ = filepath.WalkDir(h.baseDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(d.Name(), "managed_ips") {
			raw, _ := os.ReadFile(path)
			found = found || strings.Contains(string(raw), `"`+ip+`"`)
		}
		return nil
	})
	return found
}

// bodyWithDelay は、最初に読まれる直前に before を 1 回だけ行う本文。
type bodyWithDelay struct {
	*strings.Reader
	before func()
}

func (b *bodyWithDelay) Read(p []byte) (int, error) {
	if b.before != nil {
		run := b.before
		b.before = nil
		run()
	}
	return b.Reader.Read(p)
}
