package auth

import (
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// useTOTPTestManager は共有の TOTP マネージャを、テスト専用の一時ファイルを持つものへ差し替える。
func useTOTPTestManager(t *testing.T) *TOTPManager {
	t.Helper()
	_ = DefaultTOTPManager()
	old := totpMgr
	m := newTestTOTPManager(t)
	totpMgr = m
	t.Cleanup(func() { totpMgr = old })
	return m
}

// useLockoutTestManager は共有の lockout を、空のテスト専用のものへ差し替える。
func useLockoutTestManager(t *testing.T) *LockoutManager {
	t.Helper()
	_ = DefaultLockoutManager()
	old := lockoutMgr
	m := &LockoutManager{
		threshold: defaultLockoutThreshold,
		duration:  defaultLockoutDuration,
		users:     map[string]lockoutState{},
		unknown:   map[string]lockoutState{},
	}
	lockoutMgr = m
	t.Cleanup(func() { lockoutMgr = old })
	return m
}

func syntheticMonitorUser(username string) User {
	return User{
		ID:            username,
		Username:      username,
		Name:          "Synthetic User",
		Role:          string(RoleTenantUser),
		AccessScreens: []string{string(ScreenMonitor)},
	}
}

func ncUIDServer(t *testing.T, uid string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ocs":{"meta":{"statuscode":200},"data":{"id":"` + uid + `"}}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func challengeCookieSet(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == CurrentIdentity().LoginChallengeCookieName && c.Value != "" {
			return true
		}
	}
	return false
}

// U2-S4: heartdesk で 2FA を有効にした利用者は、Nextcloud 経由でも TOTP を通らずには入れない。
func TestLoginNCRequiresTOTPWhenEnabled(t *testing.T) {
	h := testHTTPHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	useLockoutTestManager(t)
	m := useTOTPTestManager(t)
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	m.SetSecret("alice", secret, true)

	r := httptest.NewRequest(http.MethodGet, "/login/nc?next=/monitor", nil)
	r.Header.Set("Cookie", "oc_sessionPassphrase=synthetic")
	w := httptest.NewRecorder()
	h.loginNCWithBase(w, r, ncUIDServer(t, "alice").URL)

	if c := ncSessionCookie(w); c != nil {
		t.Fatal("session cookie was issued without the TOTP step")
	}
	if got := len(sessionMgr.sessions); got != 0 {
		t.Fatalf("sessions = %d, want 0 before the TOTP step", got)
	}
	if !challengeCookieSet(w) {
		t.Fatal("TOTP challenge cookie was not set")
	}
}

// U2-S4: ロックアウト中の利用者は、Nextcloud 経由でも入れない。
func TestLoginNCRejectsLockedUser(t *testing.T) {
	h := testHTTPHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	useTOTPTestManager(t)
	lm := useLockoutTestManager(t)
	now := time.Now()
	for i := 0; i < defaultLockoutThreshold; i++ {
		lm.RegisterFailure("alice", "192.0.2.1", now)
	}

	r := httptest.NewRequest(http.MethodGet, "/login/nc?next=/monitor", nil)
	r.Header.Set("Cookie", "oc_sessionPassphrase=synthetic")
	w := httptest.NewRecorder()
	h.loginNCWithBase(w, r, ncUIDServer(t, "alice").URL)

	if c := ncSessionCookie(w); c != nil {
		t.Fatal("session cookie was issued for a locked user")
	}
	if got := len(sessionMgr.sessions); got != 0 {
		t.Fatalf("sessions = %d, want 0 for a locked user", got)
	}
}

// U2-S4: 2FA も lockout も無い利用者は、今までどおり Nextcloud 経由で入れる。
func TestLoginNCStillWorksWithoutTOTP(t *testing.T) {
	h := testHTTPHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	useTOTPTestManager(t)
	useLockoutTestManager(t)

	r := httptest.NewRequest(http.MethodGet, "/login/nc?next=/monitor", nil)
	r.Header.Set("Cookie", "oc_sessionPassphrase=synthetic")
	w := httptest.NewRecorder()
	h.loginNCWithBase(w, r, ncUIDServer(t, "alice").URL)

	if w.Code != http.StatusFound || ncSessionCookie(w) == nil || len(sessionMgr.sessions) != 1 {
		t.Fatalf("status=%d sessions=%d, want a session for a user without 2FA", w.Code, len(sessionMgr.sessions))
	}
}

// settingsTestHandler は 2FA 設定画面の Secret と URI を本文へ出すテンプレートを持つ。
func settingsTestHandler(t *testing.T) *HTTPHandler {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	tmpl := template.Must(template.New("").Parse(
		`{{define "login"}}ok{{end}}` +
			`{{define "settings_password"}}msg={{.Message}};err={{.Error}}{{end}}` +
			`{{define "settings_2fa"}}enabled={{.Enabled}};secret={{.Secret}};uri={{.ProvisioningURI}};msg={{.Message}};err={{.Error}}{{end}}`,
	))
	routes := routing.Config{
		MonitorBase:          "/monitor",
		StaticBase:           "/static",
		LoginPath:            "/login",
		SettingsPasswordPath: "/settings/password",
		Settings2FAPath:      "/settings/2fa",
	}
	return NewHTTPHandler(tmpl, routes, config.CardsConfig{}, config.SystemInfoData{})
}

// sessionRequest は sessionMgr に作ったセッションと CSRF を付けた要求を返す。
func sessionRequest(t *testing.T, sessionMgr *SessionManager, user User, method, path string, form url.Values) *http.Request {
	t.Helper()
	s, err := sessionMgr.Create(user, "192.0.2.1", "synthetic-client", config.CardsConfig{}, "")
	if err != nil {
		t.Fatal(err)
	}
	var r *http.Request
	if form != nil {
		form.Set("csrf_token", s.CSRFToken)
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("User-Agent", "synthetic-client")
	r.AddCookie(&http.Cookie{Name: sessionCookieName(), Value: s.ID})
	r.AddCookie(&http.Cookie{Name: configuredCSRFCookieName(), Value: s.CSRFToken})
	return r
}

// U2-S5: 有効化済みの 2FA の秘密鍵を、設定画面に出さない。
func TestSettings2FAHidesSecretOnceEnabled(t *testing.T) {
	h := settingsTestHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)

	w := httptest.NewRecorder()
	h.Settings2FA(w, sessionRequest(t, sessionMgr, syntheticMonitorUser("alice"), http.MethodGet, "/settings/2fa", nil))

	body := w.Body.String()
	if !strings.Contains(body, "enabled=true") {
		t.Fatalf("page should still report 2FA as enabled: %q", body)
	}
	if strings.Contains(body, secret) {
		t.Fatal("enabled TOTP secret was shown on the settings page")
	}
}

// U2-S5: 有効化の前（生成した直後）は、登録のために秘密鍵を出す。
func TestSettings2FAShowsPendingSecret(t *testing.T) {
	h := settingsTestHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, false)

	w := httptest.NewRecorder()
	h.Settings2FA(w, sessionRequest(t, sessionMgr, syntheticMonitorUser("alice"), http.MethodGet, "/settings/2fa", nil))

	if !strings.Contains(w.Body.String(), secret) {
		t.Fatal("pending (not yet enabled) secret must be shown for enrollment")
	}
}

// U2-B7: 2FA が有効なあいだの「秘密鍵を生成する」は、2FA を外さずに断る。
func TestSettings2FAGenerateRejectedWhileEnabled(t *testing.T) {
	h := settingsTestHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)

	w := httptest.NewRecorder()
	h.Settings2FA(w, sessionRequest(t, sessionMgr, syntheticMonitorUser("alice"), http.MethodPost, "/settings/2fa", url.Values{"action": {"generate"}}))

	got, enabled, _ := m.Get("alice")
	if !enabled {
		t.Fatal("generate silently disabled 2FA")
	}
	if got != secret {
		t.Fatal("generate replaced the secret of an enabled 2FA")
	}
	if strings.HasSuffix(w.Body.String(), "err=") {
		t.Fatalf("expected an error message, got %q", w.Body.String())
	}
}

// U2-S6: パスワード変更の「現在のパスワード」の照合にも、ログインと同じ回数制限が掛かる。
func TestSettingsPasswordCurrentPasswordIsRateLimited(t *testing.T) {
	h := settingsTestHandler(t)
	hash, err := HashPassword("synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	alice := syntheticMonitorUser("alice")
	alice.PasswordHash = hash
	store, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": alice})
	useLockoutTestManager(t)

	post := func(current string) string {
		w := httptest.NewRecorder()
		h.SettingsPassword(w, sessionRequest(t, sessionMgr, alice, http.MethodPost, "/settings/password", url.Values{
			"current_password": {current},
			"new_password":     {"synthetic-pass-2"},
			"confirm_password": {"synthetic-pass-2"},
		}))
		return w.Body.String()
	}
	for i := 0; i < defaultLockoutThreshold; i++ {
		post("wrong-guess-" + string(rune('a'+i)))
	}
	post("synthetic-pass-1")

	if _, err := store.Authenticate("alice", "synthetic-pass-2"); err == nil {
		t.Fatal("password was changed after the failure limit was reached")
	}
	if _, err := store.Authenticate("alice", "synthetic-pass-1"); err != nil {
		t.Fatal("original password should remain")
	}
}

// U2-B5: totp.toml が壊れていたら、全員の 2FA を外さず、ほかの利用者の秘密鍵も消さない。
func TestTOTPManagerBrokenFileFailsClosedAndDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totp.toml")
	broken := []byte("this is = = not toml [[[\n")
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &TOTPManager{users: map[string]totpEntry{}, path: path}
	m.mu.Lock()
	m.loadLocked()
	m.mu.Unlock()

	if !m.IsEnabled("alice") {
		t.Fatal("broken totp.toml must not silently turn 2FA off")
	}
	secret, _ := GenerateTOTPSecret()
	now := time.Now()
	if m.Verify("alice", codeFor(t, secret, now), now) {
		t.Fatal("Verify must fail while totp.toml is unreadable")
	}
	m.SetSecret("bob", secret, false)
	m.Disable("alice")
	m.Reset("carol")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(broken) {
		t.Fatal("broken totp.toml was overwritten")
	}
}

// U2-B5: 読めない（ファイルでない）totp.toml でも同じく止まる。
func TestTOTPManagerUnreadableFileFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totp.toml")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &TOTPManager{users: map[string]totpEntry{}, path: path}
	m.mu.Lock()
	m.loadLocked()
	m.mu.Unlock()
	if !m.IsEnabled("alice") {
		t.Fatal("unreadable totp.toml must not silently turn 2FA off")
	}
}

// U2-B5: 起動時の確認は、壊れた totp.toml をエラーにし、無いときは通す。
func TestValidateTOTPFile(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	t.Setenv("HEARTDESK_CONFIG_DIR", "")
	if err := ValidateTOTPFile(); err != nil {
		t.Fatalf("missing totp.toml must be accepted: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "config", "totp.toml")
	if err := os.WriteFile(path, []byte("[[users]]\nusername = \"alice\"\nsecret = \"ABC\"\nenabled = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTOTPFile(); err != nil {
		t.Fatalf("valid totp.toml must be accepted: %v", err)
	}
	if err := os.WriteFile(path, []byte("this is = = not toml [[[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTOTPFile(); err == nil {
		t.Fatal("broken totp.toml must be rejected")
	}
}

// U2-B7: SetSecretIfNotEnabled は、有効な 2FA の鍵を置き換えない。未設定・有効化前なら置く。
func TestSetSecretIfNotEnabled(t *testing.T) {
	m := newTestTOTPManager(t)
	first, _ := GenerateTOTPSecret()
	if !m.SetSecretIfNotEnabled("alice", first) {
		t.Fatal("first secret should be set")
	}
	second, _ := GenerateTOTPSecret()
	if !m.SetSecretIfNotEnabled("alice", second) {
		t.Fatal("a pending (not enabled) secret may be regenerated")
	}
	now := time.Now()
	if !m.EnableAfterVerify("alice", codeFor(t, second, now), now) {
		t.Fatal("enable failed")
	}
	third, _ := GenerateTOTPSecret()
	if m.SetSecretIfNotEnabled("alice", third) {
		t.Fatal("secret of an enabled 2FA must not be replaced")
	}
	if got, enabled, _ := m.Get("alice"); got != second || !enabled {
		t.Fatal("enabled 2FA was changed")
	}
}

// U2-S6: ロック中は照合せずに ErrCurrentPasswordLocked を返し、成功で数を戻す。
func TestVerifyCurrentPasswordLockout(t *testing.T) {
	hash, err := HashPassword("synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	alice := syntheticMonitorUser("alice")
	alice.PasswordHash = hash
	useNCSessionTestDefaults(t, map[string]User{"alice": alice})
	lm := useLockoutTestManager(t)

	if _, err := VerifyCurrentPassword("alice", "wrong-guess", "192.0.2.1"); err == nil || errors.Is(err, ErrCurrentPasswordLocked) {
		t.Fatalf("first wrong guess: err = %v, want a plain mismatch", err)
	}
	if _, err := VerifyCurrentPassword("alice", "synthetic-pass-1", "192.0.2.1"); err != nil {
		t.Fatalf("correct password: %v", err)
	}
	if lm.IsLocked("alice", "192.0.2.1", time.Now()) {
		t.Fatal("should not be locked")
	}
	for i := 0; i < defaultLockoutThreshold; i++ {
		_, _ = VerifyCurrentPassword("alice", "wrong-guess", "192.0.2.1")
	}
	if _, err := VerifyCurrentPassword("alice", "synthetic-pass-1", "192.0.2.1"); !errors.Is(err, ErrCurrentPasswordLocked) {
		t.Fatalf("after the limit: err = %v, want ErrCurrentPasswordLocked", err)
	}
}

// U2-B5: ファイルが無いのは正常（今までどおり 2FA 無し）。
func TestTOTPManagerMissingFileIsNormal(t *testing.T) {
	m := &TOTPManager{users: map[string]totpEntry{}, path: filepath.Join(t.TempDir(), "totp.toml")}
	m.mu.Lock()
	m.loadLocked()
	m.mu.Unlock()
	if m.IsEnabled("alice") {
		t.Fatal("missing totp.toml means no 2FA yet")
	}
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, false)
	if _, err := os.Stat(m.path); err != nil {
		t.Fatalf("save should work when the file was simply missing: %v", err)
	}
}
