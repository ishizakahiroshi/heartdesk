package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/authz"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

const settingsChangeUsers = `[[users]]
id = "alice"
username = "alice"
name = "Alice"
role = "tenant_admin"
password_hash = "bcrypt$synthetic-1"
access_screens = ["monitor", "vendor"]
tenant_id = "alpha"

[[users]]
id = "bob"
username = "bob"
name = "Bob"
role = "tenant_admin"
password_hash = "bcrypt$synthetic-2"
access_screens = ["monitor"]
tenant_id = "alpha"
`

// settingsChangeStore は、手で直せる users.toml と、それを引く SessionManager を用意する。
// edit は users.toml を書き換え、読み置き（usersCacheTTL）が切れたあとの状態にする。
func settingsChangeStore(t *testing.T) (m *SessionManager, login func(string) string, edit func(from, to string)) {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir()) // 単独で回したときも DefaultStore を作れるようにする
	path := filepath.Join(t.TempDir(), "users.toml")
	if err := os.WriteFile(path, []byte(settingsChangeUsers), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &UserStore{path: path}
	prev := DefaultStore()
	defaultStore = store
	t.Cleanup(func() { defaultStore = prev })

	t.Setenv("HEARTDESK_CONFIG_DIR", t.TempDir())
	resetPolicies := func() { authz.ResetActionsCache(); authz.ResetCardsCache() }
	resetPolicies()
	t.Cleanup(resetPolicies)

	m = newIsolatedSessionManager()
	login = func(username string) string {
		t.Helper()
		u, ok := store.GetUser(username)
		if !ok {
			t.Fatalf("no user %s", username)
		}
		s, err := m.create(u, u, "192.0.2.1", "synthetic", config.CardsConfig{DefaultMode: "full"}, u.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	edit = func(from, to string) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), from) {
			t.Fatalf("users.toml does not contain %q", from)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(raw), from, to, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		store.mu.Lock()
		store.loadedAt = store.loadedAt.Add(-2 * usersCacheTTL)
		store.mu.Unlock()
	}
	return m, login, edit
}

// 使い続けている画面のログインは切れないので、users.toml を手で直して権限やパスワードを変えたら、
// 開いたままの画面も入り直しになる。関係のない利用者と、表示名だけの変更では切れない。
func TestOpenSessionEndsWhenUsersFileIsEditedByHand(t *testing.T) {
	cases := []struct {
		name     string
		from, to string
		wantEnds bool
	}{
		{name: "role lowered", from: `role = "tenant_admin"`, to: `role = "tenant_user"`, wantEnds: true},
		{name: "screen removed", from: `["monitor", "vendor"]`, to: `["monitor"]`, wantEnds: true},
		{name: "all screens removed", from: `["monitor", "vendor"]`, to: `[]`, wantEnds: true},
		{name: "moved to another tenant", from: `tenant_id = "alpha"`, to: `tenant_id = "beta"`, wantEnds: true},
		{name: "password replaced", from: "synthetic-1", to: "synthetic-3", wantEnds: true},
		{name: "stopped", from: `role = "tenant_admin"`, to: "role = \"tenant_admin\"\ndisabled = true", wantEnds: true},
		{name: "display name only", from: `name = "Alice"`, to: `name = "Alice A"`},
		{name: "screens in another order", from: `["monitor", "vendor"]`, to: `["vendor", "monitor"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, login, edit := settingsChangeStore(t)
			alice, bob := login("alice"), login("bob")
			if _, ok := m.Get(alice); !ok {
				t.Fatal("the session ended before any change")
			}
			edit(tc.from, tc.to)
			if _, ok := m.Get(alice); ok == tc.wantEnds {
				t.Errorf("alice's session is alive = %v, want %v", ok, !tc.wantEnds)
			}
			if _, ok := m.Get(bob); !ok {
				t.Error("the session of a user whose settings did not change ended")
			}
		})
	}
}

// Cookie の出し直しも同じ判定を通る。権限が変わった画面の Cookie は延ばさない。
func TestCookieIsNotRenewedAfterSettingsChanged(t *testing.T) {
	_, _, edit := settingsChangeStore(t)
	u, _ := DefaultStore().GetUser("alice")
	m := DefaultSessionManager()
	s, err := m.create(u, u, "192.0.2.1", "synthetic", config.CardsConfig{}, u.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Delete(s.ID) })
	renew := func() int {
		r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/", nil)
		r.AddCookie(&http.Cookie{Name: m.cookieName, Value: s.ID})
		w := httptest.NewRecorder()
		RenewSessionCookies(w, r)
		return len(w.Result().Cookies())
	}
	if got := renew(); got == 0 {
		t.Fatal("the cookie of an unchanged session was not renewed")
	}
	AgeSessionCookieForTest(m, s.ID, m.TTL())
	edit(`role = "tenant_admin"`, `role = "tenant_user"`)
	if got := renew(); got != 0 {
		t.Errorf("%d cookies were renewed for a session whose role was lowered", got)
	}
}

// 「禁止」と「非表示」のファイルを手で直したときも、当たる利用者だけが入り直しになる。
func TestOpenSessionEndsWhenPolicyFileIsEditedByHand(t *testing.T) {
	for file, body := range map[string]string{
		"actions_user.toml":    "[users.alice]\ndeny = [\"nginx_log\"]\n",
		"cards_user.toml":      "[users.alice]\nhide_cards = [\"sec-services\"]\n",
		"actions_tenants.toml": "[tenants.alpha.actions]\nnginx_log = false\n",
	} {
		t.Run(file, func(t *testing.T) {
			m, login, _ := settingsChangeStore(t)
			alice, bob := login("alice"), login("bob")
			if err := os.WriteFile(filepath.Join(os.Getenv("HEARTDESK_CONFIG_DIR"), file), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			authz.ResetActionsCache()
			authz.ResetCardsCache()
			if _, ok := m.Get(alice); ok {
				t.Error("alice's session kept the permissions from before the change")
			}
			if _, ok := m.Get(bob); ok != strings.Contains(file, "_user") {
				t.Errorf("bob's session is alive = %v", ok)
			}
			s, ok := m.Get(login("alice"))
			if !ok {
				t.Fatal("alice cannot sign in again")
			}
			if s.ActionPermissions["nginx_log"] && s.CardModes["sec-services"] != "hidden" {
				t.Error("the new session does not have the new restriction")
			}
		})
	}
}

// 組み込む側が、users.toml と違う役割や画面を渡して作ったセッションは、そのまま使える。
func TestSessionCreatedWithOverriddenUserStaysValid(t *testing.T) {
	m, _, edit := settingsChangeStore(t)
	u, _ := DefaultStore().GetUser("bob")
	u.Role, u.AccessScreens = string(RoleVendorStaff), []string{"monitor", "vendor"}
	s, err := m.Create(u, "192.0.2.1", "synthetic", config.CardsConfig{}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := m.Get(s.ID)
	if !ok || got.Role != string(RoleVendorStaff) || len(got.AccessScreens) != 2 {
		t.Fatalf("session = %+v, alive = %v", got, ok)
	}
	edit("synthetic-2", "synthetic-4")
	if _, ok := m.Get(s.ID); ok {
		t.Error("the session survived a password change in users.toml")
	}
}

// 本人がパスワードを変えている最中に、同じ画面のほかの要求が来ても、その画面は切れない。
// ほかの端末のセッションは切れる。
func TestChangePasswordKeepsOnlyTheScreenInUse(t *testing.T) {
	m, login, _ := settingsChangeStore(t)
	const name = "alice"
	mine, other, bob := login(name), login(name), login("bob")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					m.Get(mine) // 休まず引き続け、書き換えと後始末の間に割り込める所があれば必ず割り込む
				}
			}
		}()
	}
	err := m.ChangePassword(name, "bcrypt$synthetic-1", "synthetic-password-2", mine)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(mine); !ok {
		t.Error("the screen that changed the password was signed out")
	}
	if _, ok := m.Get(other); ok {
		t.Error("the session on the other device survived")
	}
	if _, ok := m.Get(bob); !ok {
		t.Error("the session of another user ended")
	}
	u, _ := DefaultStore().GetUser(name)
	if err := m.ChangePassword(name, u.PasswordHash, "  ", mine); err == nil {
		t.Error("a blank password was accepted")
	}
	if _, err := DefaultStore().Authenticate(name, "synthetic-password-2"); err != nil {
		t.Errorf("cannot sign in with the new password: %v", err)
	}
}

// 入口で確かめたセッションは、その要求が終わるまで同じ物を使う。途中で設定が変わって切れても、
// 「セッションが無い」と見た判定が「非表示」を飛ばすことは無い。次の要求からは切れている。
func TestRequestKeepsTheSessionItWasLetInWith(t *testing.T) {
	m, login, edit := settingsChangeStore(t)
	id := login("alice")
	r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/", nil)
	r.AddCookie(&http.Cookie{Name: m.cookieName, Value: id})
	s, ok := m.SessionFromRequest(r)
	if !ok {
		t.Fatal("no session")
	}
	inside := r.WithContext(WithSession(r.Context(), s))
	edit(`role = "tenant_admin"`, `role = "tenant_user"`)
	if _, ok := m.SessionFromRequest(r); ok {
		t.Fatal("the next request was let in with the old role")
	}
	if got, ok := m.SessionFromRequest(inside); !ok || got.CardModes["sec-login-history"] != "hidden" {
		t.Errorf("the request in progress lost its session (ok = %v)", ok)
	}
}

// 旧方式のハッシュは、照合できたときに heartdesk が自分で書き換える。パスワードは変わっていないので、
// ほかの端末の画面も、続けてパスワードを変える本人の画面も切れない。
func TestHashUpgradeDoesNotEndOpenScreens(t *testing.T) {
	m, login, edit := settingsChangeStore(t)
	useSessionManager(t, m)
	const salt = "00112233445566778899aabbccddeeff"
	saltBytes, _ := hex.DecodeString(salt)
	sum := sha256.Sum256(append(saltBytes, ":synthetic-old-password"...))
	edit("bcrypt$synthetic-1", "sha256$"+salt+"$"+hex.EncodeToString(sum[:]))
	wall, mine := login("alice"), login("alice")
	if _, err := DefaultStore().Authenticate("alice", "synthetic-old-password"); err != nil {
		t.Fatalf("the legacy hash of this test is not accepted: %v", err)
	}
	if u, _ := DefaultStore().GetUser("alice"); !strings.HasPrefix(u.PasswordHash, "bcrypt$") {
		t.Fatal("the hash was not upgraded")
	}
	for name, id := range map[string]string{"wall": wall, "mine": mine} {
		if _, ok := m.Get(id); !ok {
			t.Errorf("%s: the screen was signed out although the password is the same", name)
		}
	}
	useLockoutTestManager(t)
	verified, err := VerifyCurrentPassword("alice", "synthetic-old-password", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ChangePassword("alice", verified, "synthetic-new-password", mine); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(mine); !ok {
		t.Error("the screen that changed the password was signed out")
	}
	if _, ok := m.Get(wall); ok {
		t.Error("the other screen survived the password change")
	}
	// 同じ変更がもう一度届いても（ボタンの二度押し）、変わったことを失敗と言わない。
	if err := m.ChangePassword("alice", verified, "synthetic-new-password", mine); err != nil {
		t.Errorf("the same change sent twice: %v", err)
	}
	if _, ok := m.Get(mine); !ok {
		t.Error("the screen was signed out by the second request")
	}
}

// 管理者が users.toml のハッシュを差し替えたら、読み置きが切れる前でも、古いパスワードの側から上書きできない。
func TestReplacedPasswordIsNotOverwrittenFromTheOldOne(t *testing.T) {
	m, login, edit := settingsChangeStore(t)
	useSessionManager(t, m)
	mine := login("alice")
	edit("bcrypt$synthetic-1", "bcrypt$replaced-by-admin")
	store := DefaultStore()
	store.mu.Lock()
	store.loadedAt = time.Now() // 読み置きは、まだ差し替え前の内容のまま
	store.mu.Unlock()
	// 操作中の画面からでも、その画面のセッションが先に切れていても、一覧に無いセッション（信頼した中継）でも同じ。
	for _, keepID := range []string{mine, "already-ended", "proxy:alice", ""} {
		if err := m.ChangePassword("alice", "bcrypt$synthetic-1", "synthetic-new-password", keepID); !errors.Is(err, errPasswordReplaced) {
			t.Errorf("keep %q: err = %v, want errPasswordReplaced", keepID, err)
		}
	}
	if err := m.upgradePasswordHash(store, "alice", "bcrypt$synthetic-1", "bcrypt$upgraded"); !errors.Is(err, errPasswordReplaced) {
		t.Errorf("upgrade: err = %v, want errPasswordReplaced", err)
	}
	raw, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "bcrypt$replaced-by-admin") {
		t.Error("the hash set by the administrator is gone")
	}
	// 「ログインし直して」と案内するので、そのあとは差し替えたパスワードですぐ入れる。
	if u, _ := store.GetUser("alice"); u.PasswordHash != "bcrypt$replaced-by-admin" {
		t.Error("the store still answers with the old hash")
	}
	if _, ok := m.Get(mine); ok {
		t.Error("the screen signed in with the old password is still open")
	}
}

// 2 段階認証のコードを待つ間にパスワードが差し替えられたら、古いパスワードで通った人は入れない。
func TestTOTPLoginIsRefusedWhenThePasswordWasReplacedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		upgraded       bool // 待つ間に、別の端末のログインが旧方式のハッシュを書き換える
		wantIn         bool
	}{
		{name: "nothing changed", from: `name = "Alice"`, to: `name = "Alice A"`, wantIn: true},
		{name: "password replaced", from: "bcrypt$synthetic-1", to: "bcrypt$replaced-by-admin"},
		{name: "hash format upgraded", from: `name = "Alice"`, to: `name = "Alice A"`, upgraded: true, wantIn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, edit := settingsChangeStore(t)
			useSessionManager(t, m)
			useLockoutTestManager(t)
			secret, err := GenerateTOTPSecret()
			if err != nil {
				t.Fatal(err)
			}
			useTOTPTestManager(t).SetSecret("alice", secret, true)
			u, _ := DefaultStore().GetUser("alice")
			u.TenantID = ""
			form := httptest.NewRequest(http.MethodPost, "http://example.com/login", nil)
			challenge, err := DefaultLoginChallengeManager().Create(u, "/monitor/", ClientIP(form), "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DefaultLoginChallengeManager().Delete(challenge.ID) })
			edit(tc.from, tc.to)
			if tc.upgraded {
				if err := m.upgradePasswordHash(DefaultStore(), "alice", "bcrypt$synthetic-1", "bcrypt$new-format"); err != nil {
					t.Fatal(err)
				}
			}
			form.Form = url.Values{"stage": {"totp"}, "challenge_id": {challenge.ID}, "totp_code": {codeFor(t, secret, time.Now())}}
			w := httptest.NewRecorder()
			testHTTPHandler(t).loginPostTOTP(w, form)
			if got := len(m.sessions) == 1; got != tc.wantIn {
				t.Errorf("signed in = %v, want %v (status %d)", got, tc.wantIn, w.Code)
			}
			if _, ok := DefaultLoginChallengeManager().Get(challenge.ID); ok {
				t.Error("the challenge can still be used")
			}
		})
	}
}

func useSessionManager(t *testing.T, m *SessionManager) {
	t.Helper()
	prev := DefaultSessionManager()
	defaultSessionMgr = m
	t.Cleanup(func() { defaultSessionMgr = prev })
}
