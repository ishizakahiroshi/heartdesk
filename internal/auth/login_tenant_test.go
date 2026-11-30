package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// useLoginTenants は tenants.toml の一覧（ログイン時のテナントの照合に使う）をテスト用に差し替える。
func useLoginTenants(t *testing.T, tenants []routing.TenantConfig) {
	t.Helper()
	old := loginTenants
	loginTenants = func() []routing.TenantConfig { return tenants }
	t.Cleanup(func() { loginTenants = old })
}

// syntheticTenants は合成の 2 テナント（alpha / beta。サブドメイン方式）。
func syntheticTenants() []routing.TenantConfig {
	return []routing.TenantConfig{
		{TenantID: "alpha", TenantSlug: "alpha", RoutingMode: "subdomain", BaseHost: "example.com"},
		{TenantID: "beta", TenantSlug: "beta", RoutingMode: "subdomain", BaseHost: "example.com"},
	}
}

func tenantUser(username, tenantID string) User {
	u := syntheticMonitorUser(username)
	u.TenantID = tenantID
	return u
}

func requestToHost(host string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://"+host+"/login", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	return r
}

// Q02 / U2-B3 / U2-S3: セッションのテナントは利用者の登録（users.toml の tenant_id）で決め、Host は照合だけに使う。
func TestSessionTenantForLogin(t *testing.T) {
	tenants := syntheticTenants()
	vendor := syntheticMonitorUser("vendor")
	vendor.Role = string(RoleVendorStaff)
	for _, tc := range []struct {
		name    string
		user    User
		host    string
		tenants []routing.TenantConfig
		want    string
		refused bool
	}{
		{"own tenant host", tenantUser("alice", "alpha"), "alpha.example.com", tenants, "alpha", false},
		{"another tenant host is refused", tenantUser("alice", "alpha"), "beta.example.com", tenants, "", true},
		{"host matching no tenant uses the registered tenant", tenantUser("alice", "alpha"), "x.invalid", tenants, "alpha", false},
		{"tenant user without tenant_id is refused", tenantUser("alice", ""), "alpha.example.com", tenants, "", true},
		{"tenant_id not in tenants.toml is refused", tenantUser("alice", "gamma"), "x.invalid", tenants, "", true},
		{"no tenants.toml keeps the current behavior", tenantUser("alice", "alpha"), "beta.example.com", nil, "", false},
		{"no tenants.toml and no tenant_id keeps the current behavior", tenantUser("alice", ""), "x.invalid", nil, "", false},
		{"vendor_staff keeps the host tenant", vendor, "beta.example.com", tenants, "beta", false},
		{"vendor_staff on an unknown host", vendor, "x.invalid", tenants, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sessionTenantForLogin(requestToHost(tc.host), tc.user, tc.tenants)
			if tc.refused {
				if !errors.Is(err, errLoginTenant) {
					t.Fatalf("err = %v, want errLoginTenant", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.want {
				t.Fatalf("tenant = %q, want %q", got, tc.want)
			}
		})
	}
}

// Q02: 別テナントの宛先名でログインしても、セッションを作らない。自分のテナントの宛先なら、そのテナントのセッションになる。
func TestCompleteLoginUsesRegisteredTenant(t *testing.T) {
	h := testHTTPHandler(t)
	alice := tenantUser("alice", "alpha")
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": alice})
	useLoginTenants(t, syntheticTenants())

	w := httptest.NewRecorder()
	if err := h.completeLogin(w, requestToHost("beta.example.com"), alice, "/monitor"); !errors.Is(err, errLoginTenant) {
		t.Fatalf("login under another tenant's host: err = %v, want errLoginTenant", err)
	}
	if n := len(sessionMgr.sessions); n != 0 {
		t.Fatalf("sessions = %d, want 0 after a refused login", n)
	}

	w = httptest.NewRecorder()
	if err := h.completeLogin(w, requestToHost("x.invalid"), alice, "/monitor"); err != nil {
		t.Fatalf("login on a host matching no tenant: %v", err)
	}
	if n := len(sessionMgr.sessions); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
	for _, s := range sessionMgr.sessions {
		if s.TenantID != "alpha" {
			t.Fatalf("session tenant = %q, want alpha (from users.toml, not from the Host)", s.TenantID)
		}
	}
}

// Q02: Nextcloud 経由のログインでも、別テナントの宛先名なら TOTP の画面にも進めずに断る。
func TestLoginNCRefusesAnotherTenantHost(t *testing.T) {
	h := testHTTPHandler(t)
	alice := tenantUser("alice", "alpha")
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": alice})
	useLockoutTestManager(t)
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	useLoginTenants(t, syntheticTenants())

	r := httptest.NewRequest(http.MethodGet, "http://beta.example.com/login/nc?next=/monitor", nil)
	r.Header.Set("Cookie", "oc_sessionPassphrase=synthetic")
	w := httptest.NewRecorder()
	h.loginNCWithBase(w, r, ncUIDServer(t, "alice").URL)

	if ncSessionCookie(w) != nil || len(sessionMgr.sessions) != 0 {
		t.Fatal("session issued under another tenant's host")
	}
	if challengeCookieSet(w) {
		t.Fatal("TOTP challenge issued under another tenant's host")
	}
}

// Q02: パスワードの経路でも、別テナントの宛先名なら TOTP の画面にも進めずに断る。
// 自分のテナントの宛先なら、同じ利用者が TOTP の画面へ進む（断ったのが TOTP の手前だと分かるように）。
func TestLoginPostRefusesAnotherTenantHostBeforeTOTP(t *testing.T) {
	h := testHTTPHandler(t)
	t.Setenv("HEARTDESK_LOGIN_LOG_PATH", filepath.Join(t.TempDir(), "login.jsonl"))
	hash, err := HashPassword("synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	alice := tenantUser("alice", "alpha")
	alice.PasswordHash = hash
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": alice})
	useLockoutTestManager(t)
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	useLoginTenants(t, syntheticTenants())

	post := func(host string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {"synthetic-csrf"}, "username": {"alice"}, "password": {"synthetic-pass-1"}, "next": {"/monitor"}}
		r := httptest.NewRequest(http.MethodPost, "http://"+host+"/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: configuredCSRFCookieName(), Value: "synthetic-csrf"})
		r.RemoteAddr = "192.0.2.1:1234"
		w := httptest.NewRecorder()
		h.Login(w, r)
		return w
	}

	w := post("beta.example.com")
	if challengeCookieSet(w) {
		t.Fatal("TOTP challenge issued under another tenant's host")
	}
	if ncSessionCookie(w) != nil || len(sessionMgr.sessions) != 0 {
		t.Fatal("session issued under another tenant's host")
	}

	w = post("alpha.example.com")
	if !challengeCookieSet(w) {
		t.Fatal("own tenant's host should reach the TOTP step")
	}
	if len(sessionMgr.sessions) != 0 {
		t.Fatal("session issued before the TOTP step")
	}
}

// Q02: users.toml の tenant_id は、ほかの項目の更新（パスワード変更など）で消えない。
func TestUserTenantIDSurvivesMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.toml")
	hash, err := HashPassword("synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	body := "[[users]]\nusername = \"alice\"\nname = \"Synthetic\"\npassword_hash = \"" + hash + "\"\nrole = \"tenant_user\"\ntenant_id = \"alpha\"\naccess_screens = [\"monitor\"]\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &UserStore{path: path, users: map[string]User{}}
	if u, ok := s.GetUser("alice"); !ok || u.TenantID != "alpha" {
		t.Fatalf("GetUser = %+v, want tenant alpha", u)
	}
	if err := s.UpdatePassword("alice", "synthetic-pass-2"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `tenant_id = "alpha"`) {
		t.Fatalf("tenant_id was dropped when users.toml was rewritten:\n%s", raw)
	}
}

// Q02: tenant_id の形が悪い行は、起動時の検証で止める。
func TestValidateRejectsMalformedTenantID(t *testing.T) {
	useLoginTenants(t, nil)
	path := filepath.Join(t.TempDir(), "users.toml")
	body := "[[users]]\nusername = \"alice\"\nrole = \"tenant_user\"\ntenant_id = \"../alpha\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&UserStore{path: path, users: map[string]User{}}).ValidateAll(); err == nil {
		t.Fatal("malformed tenant_id was accepted")
	}
}

// Q02: tenants.toml を使う構成では、テナントの利用者に tenant_id が要り、tenants.toml に在るテナントでなければならない。
// tenants.toml が無い構成は今までどおり（tenant_id が無くても起動できる）。
func TestValidateAllRequiresTenantIDWithTenantsToml(t *testing.T) {
	write := func(t *testing.T, body string) *UserStore {
		t.Helper()
		path := filepath.Join(t.TempDir(), "users.toml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return &UserStore{path: path, users: map[string]User{}}
	}
	vendorRow := "[[users]]\nusername = \"vendor\"\nrole = \"vendor_staff\"\n"
	noTenant := write(t, vendorRow+"[[users]]\nusername = \"alice\"\nrole = \"tenant_user\"\n")
	unknown := write(t, vendorRow+"[[users]]\nusername = \"alice\"\nrole = \"tenant_admin\"\ntenant_id = \"gamma\"\n")
	good := write(t, vendorRow+"[[users]]\nusername = \"alice\"\nrole = \"tenant_user\"\ntenant_id = \"alpha\"\n")

	useLoginTenants(t, syntheticTenants())
	if err := noTenant.ValidateAll(); err == nil {
		t.Fatal("tenant user without tenant_id was accepted while tenants.toml is in use")
	}
	if err := unknown.ValidateAll(); err == nil {
		t.Fatal("tenant_id that is not in tenants.toml was accepted")
	}
	if err := good.ValidateAll(); err != nil {
		t.Fatalf("valid users.toml rejected: %v", err)
	}

	useLoginTenants(t, nil)
	if err := noTenant.ValidateAll(); err != nil {
		t.Fatalf("without tenants.toml, tenant_id must stay optional: %v", err)
	}
}

// Q02: 画面からの利用者の作成・ロールの変更でも、tenants.toml を使う構成ではテナントの利用者に所属テナントを求める。
func TestCheckUserTenantForRole(t *testing.T) {
	useLoginTenants(t, syntheticTenants())
	if err := CheckUserTenantForRole(string(RoleTenantUser), ""); err == nil {
		t.Fatal("tenant_user without tenant was accepted")
	}
	if err := CheckUserTenantForRole(string(RoleTenantAdmin), "gamma"); err == nil {
		t.Fatal("unknown tenant was accepted")
	}
	if err := CheckUserTenantForRole(string(RoleTenantUser), "alpha"); err != nil {
		t.Fatalf("valid tenant rejected: %v", err)
	}
	if err := CheckUserTenantForRole(string(RoleVendorStaff), ""); err != nil {
		t.Fatalf("vendor_staff needs no tenant: %v", err)
	}
	if err := CheckUserTenantForRole(string(RoleTenantUser), "Bad/../x"); err == nil {
		t.Fatal("malformed tenant was accepted")
	}
	useLoginTenants(t, nil)
	if err := CheckUserTenantForRole(string(RoleTenantUser), ""); err != nil {
		t.Fatalf("without tenants.toml, tenant stays optional: %v", err)
	}
}

// Q02: 公開の AddUser / AddUserWithTenant も、tenants.toml を使う構成では、次の起動を止める利用者を書かない。
func TestAddUserRefusesTenantRoleWithoutValidTenant(t *testing.T) {
	useLoginTenants(t, syntheticTenants())
	path := filepath.Join(t.TempDir(), "users.toml")
	s := &UserStore{path: path, users: map[string]User{}}
	if err := s.AddUser("alice", "Synthetic", string(RoleTenantUser), "synthetic-pass-1"); err == nil {
		t.Fatal("AddUser wrote a tenant_user without tenant_id while tenants.toml is in use")
	}
	if err := s.AddUserWithTenant("bob", "Synthetic", string(RoleTenantAdmin), "synthetic-pass-1", "gamma"); err == nil {
		t.Fatal("AddUserWithTenant wrote a tenant that is not in tenants.toml")
	}
	if _, err := os.Stat(path); err == nil {
		s.loadedAt = time.Time{}
		if err := s.ValidateAll(); err != nil {
			t.Fatalf("refused writes still left a users.toml that stops the next start-up: %v", err)
		}
	}
	if err := s.AddUser("vendor", "Synthetic", string(RoleVendorStaff), "synthetic-pass-1"); err != nil {
		t.Fatalf("vendor_staff needs no tenant: %v", err)
	}
	if err := s.AddUserWithTenant("carol", "Synthetic", string(RoleTenantUser), "synthetic-pass-1", "alpha"); err != nil {
		t.Fatalf("valid tenant rejected: %v", err)
	}
	s.loadedAt = time.Time{}
	if err := s.ValidateAll(); err != nil {
		t.Fatalf("users.toml written by AddUser fails the start-up check: %v", err)
	}

	useLoginTenants(t, nil)
	if err := s.AddUser("dave", "Synthetic", string(RoleTenantUser), "synthetic-pass-1"); err != nil {
		t.Fatalf("without tenants.toml, AddUser keeps working for tenant users: %v", err)
	}
}

// Q02: 公開の UpdateUserRole / UpdateUserTenant も、tenants.toml を使う構成では、
// 変えたあとのロールと所属テナントの組み合わせを確かめ、次の起動を止める users.toml を書かない。
func TestUpdateUserRoleAndTenantRefuseTenantRoleWithoutValidTenant(t *testing.T) {
	useLoginTenants(t, syntheticTenants())
	path := filepath.Join(t.TempDir(), "users.toml")
	s := &UserStore{path: path, users: map[string]User{}}
	if err := s.AddUserWithTenant("alice", "Synthetic", string(RoleTenantUser), "synthetic-pass-1", "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUser("vendor", "Synthetic", string(RoleVendorStaff), "synthetic-pass-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUser("vendor2", "Synthetic", string(RoleVendorStaff), "synthetic-pass-1"); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateUserTenant("alice", ""); err == nil {
		t.Fatal("UpdateUserTenant removed the tenant of a tenant_user while tenants.toml is in use")
	}
	if err := s.UpdateUserTenant("alice", "gamma"); err == nil {
		t.Fatal("UpdateUserTenant stored a tenant that is not in tenants.toml")
	}
	if err := s.UpdateUserRole("vendor2", string(RoleTenantUser)); err == nil {
		t.Fatal("UpdateUserRole made a user without tenant_id a tenant_user while tenants.toml is in use")
	}
	s.loadedAt = time.Time{}
	if err := s.ValidateAll(); err != nil {
		t.Fatalf("refused updates still left a users.toml that stops the next start-up: %v", err)
	}
	s.loadedAt = time.Time{}
	if u, _ := s.GetUser("alice"); u.TenantID != "alpha" {
		t.Fatalf("tenant after refused updates = %q, want alpha", u.TenantID)
	}
	if u, _ := s.GetUser("vendor2"); u.Role != string(RoleVendorStaff) {
		t.Fatalf("role after refused update = %q, want vendor_staff", u.Role)
	}

	// 合う組み合わせは今までどおり通る。
	if err := s.UpdateUserTenant("alice", "beta"); err != nil {
		t.Fatalf("valid tenant rejected: %v", err)
	}
	if err := s.UpdateUserRole("alice", string(RoleTenantAdmin)); err != nil {
		t.Fatalf("role change within a valid tenant rejected: %v", err)
	}
	if err := s.UpdateUserRole("alice", string(RoleVendorStaff)); err != nil {
		t.Fatalf("change to vendor_staff rejected: %v", err)
	}
	if err := s.UpdateUserTenant("vendor2", "alpha"); err != nil {
		t.Fatalf("tenant for vendor_staff rejected: %v", err)
	}
	if err := s.UpdateUserRole("vendor2", string(RoleTenantUser)); err != nil {
		t.Fatalf("role change after the tenant was set rejected: %v", err)
	}
	s.loadedAt = time.Time{}
	if err := s.ValidateAll(); err != nil {
		t.Fatalf("users.toml written by the updates fails the start-up check: %v", err)
	}

	useLoginTenants(t, nil)
	if err := s.UpdateUserRole("vendor", string(RoleTenantUser)); err != nil {
		t.Fatalf("without tenants.toml, UpdateUserRole keeps working for tenant users: %v", err)
	}
	if err := s.UpdateUserTenant("vendor2", ""); err != nil {
		t.Fatalf("without tenants.toml, UpdateUserTenant can clear the tenant: %v", err)
	}
}

// Q02: AddUserWithTenant は tenant_id を users.toml に残す。
func TestAddUserWithTenant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.toml")
	s := &UserStore{path: path, users: map[string]User{}}
	if err := s.AddUserWithTenant("alice", "Synthetic", string(RoleTenantUser), "synthetic-pass-1", "alpha"); err != nil {
		t.Fatal(err)
	}
	s.loadedAt = time.Time{}
	if u, ok := s.GetUser("alice"); !ok || u.TenantID != "alpha" {
		t.Fatalf("GetUser = %+v, want tenant alpha", u)
	}
	if err := s.UpdateUserTenant("alice", "beta"); err != nil {
		t.Fatal(err)
	}
	s.loadedAt = time.Time{}
	if u, _ := s.GetUser("alice"); u.TenantID != "beta" {
		t.Fatalf("tenant after update = %q, want beta", u.TenantID)
	}
	if err := s.UpdateUserTenant("alice", "Bad/../x"); err == nil {
		t.Fatal("malformed tenant was stored")
	}
}
