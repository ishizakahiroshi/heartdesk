package app_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
)

const syntheticProxyKey = "synthetic-proxy-key-value"

// newProxyHarness は、手前のプロキシの鍵を設定した構成。configFiles は config/ に置くファイル。
func newProxyHarness(t *testing.T, users string, configFiles map[string]string) *webHarness {
	t.Helper()
	opts := testOptions(t)
	opts.Config.Agents = map[string]app.AgentConfig{"alpha-vps-own": {}, "beta-vps-other": {}}
	configDir := filepath.Join(opts.BaseDir, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"proxy.key": syntheticProxyKey, "users.toml": users}
	for name, body := range configFiles {
		files[name] = body
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(configDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HEARTDESK_TRUSTED_PROXY_KEY_FILE", filepath.Join(configDir, "proxy.key"))
	return newWebHarness(t, opts)
}

func (h *webHarness) viaProxy(user, role, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("User-Agent", "synthetic")
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	r.Header.Set(auth.HeaderProxyKey, syntheticProxyKey)
	r.Header.Set(auth.HeaderProxyUser, user)
	r.Header.Set(auth.HeaderProxyRole, role)
	w := httptest.NewRecorder()
	h.rt.Handler().ServeHTTP(w, r)
	return w
}

func userEntry(name, role, extra string) string {
	return "[[users]]\nusername = \"" + name + "\"\nrole = \"" + role + "\"\naccess_screens = [\"monitor\"]\n" + extra + "\n"
}

// プロキシ経由でも、users.toml で無効にした利用者は断る。tenants.toml が無い構成では、
// 一覧に無い人は今までどおり通す（利用者の管理をプロキシ側だけで行っている構成を止めない）。
func TestTrustedProxyRefusesDisabledUsers(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newProxyHarness(t, userEntry("boss", "vendor_staff", "")+
		userEntry("alice", "tenant_user", "")+
		userEntry("mallory", "tenant_user", "disabled = true")+
		userEntry("oldboss", "vendor_staff", "disabled = true"), nil)
	for _, c := range []struct {
		user, role string
		want       int
	}{
		{"alice", "tenant_user", http.StatusOK},
		{"boss", "vendor_staff", http.StatusOK},
		{"mallory", "tenant_user", http.StatusUnauthorized},
		{"Mallory", "tenant_user", http.StatusUnauthorized}, // 一覧の名前は小文字。ログインと同じ引き方をする
		{"mallory", "vendor_staff", http.StatusUnauthorized},
		{"oldboss", "vendor_staff", http.StatusUnauthorized},
		{"unlisted", "tenant_user", http.StatusOK},
		{"unlisted", "vendor_staff", http.StatusOK},
	} {
		if got := h.viaProxy(c.user, c.role, "/monitor/?api=agent_status").Code; got != c.want {
			t.Errorf("%s as %s = %d, want %d", c.user, c.role, got, c.want)
		}
	}
}

// 起動したあとに users.toml が壊れても、無効にした人を「一覧に無い人」として通さない。
func TestTrustedProxyRefusesDisabledUsersWhenTheListBreaksAfterTheStart(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newProxyHarness(t, userEntry("alice", "tenant_user", "")+userEntry("mallory", "tenant_user", "disabled = true"), nil)
	path := filepath.Join(filepath.Dir(os.Getenv("HEARTDESK_TRUSTED_PROXY_KEY_FILE")), "users.toml")
	if err := os.WriteFile(path, []byte("[[users]\nnot toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]int{"alice": http.StatusOK, "mallory": http.StatusUnauthorized} {
		if got := h.viaProxy(user, "tenant_user", "/monitor/?api=agent_status").Code; got != want {
			t.Errorf("%s = %d, want %d", user, got, want)
		}
	}
}

// tenants.toml を使う構成では、プロキシ経由の利用者の所属も users.toml から取る。見える Agent と、
// テナント単位で隠したカードが、普通のログインと同じになる。一覧に無いテナントの利用者は断る。
func TestTrustedProxyTakesTheTenantFromTheUserList(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newProxyHarness(t, userEntry("boss", "vendor_staff", ""), map[string]string{
		"tenants.toml":       "[[tenants]]\ntenant_id = \"alpha\"\n\n[[tenants]]\ntenant_id = \"beta\"\n",
		"cards_tenants.toml": "[tenants.alpha.cards]\n\"sec-services\" = \"hidden\"\n",
	})
	h.addUser("alice", "tenant_user", "alpha", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_admin", "beta", "synthetic-password", "monitor")
	for user, c := range map[string]struct{ role, sees, hides string }{
		"alice": {"tenant_user", "alpha-vps-own", "beta-vps-other"},
		"bob":   {"tenant_admin", "beta-vps-other", "alpha-vps-own"},
	} {
		session, _ := h.login(user, "synthetic-password")
		for _, path := range []string{"/monitor/?api=agent_status", "/monitor/?api=services"} {
			want, got := h.get(session, path), h.viaProxy(user, c.role, path)
			if got.Code != want.Code {
				t.Errorf("%s %s: via the proxy = %d, normal login = %d", user, path, got.Code, want.Code)
			}
		}
		body := h.viaProxy(user, c.role, "/monitor/?api=agent_status").Body.String()
		if !strings.Contains(body, c.sees) || strings.Contains(body, c.hides) {
			t.Errorf("%s via the proxy sees the wrong agents: %s", user, body)
		}
	}
	if got := h.viaProxy("alice", "tenant_user", "/monitor/?api=services").Code; got != http.StatusForbidden {
		t.Errorf("a card hidden for the tenant via the proxy = %d, want 403", got)
	}
	for _, c := range []struct {
		user, role string
		want       int
	}{
		{"unlisted", "tenant_user", http.StatusUnauthorized},
		{"unlisted", "tenant_admin", http.StatusUnauthorized},
		{"unlisted", "", http.StatusUnauthorized}, // 役割の見出しが無いときは tenant_user
		{"unlisted", "vendor_staff", http.StatusOK},
		{"boss", "vendor_staff", http.StatusOK},
		{"boss", "tenant_user", http.StatusOK}, // 一覧にいて無効でないので断らない（所属が無いので、テナントの物は見えない）
	} {
		if got := h.viaProxy(c.user, c.role, "/monitor/?api=agent_status").Code; got != c.want {
			t.Errorf("%s as %q = %d, want %d", c.user, c.role, got, c.want)
		}
	}

	// 消した利用者は、次の要求から見られない。
	if err := auth.DefaultStore().DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if got := h.viaProxy("alice", "tenant_user", "/monitor/?view=wall").Code; got != http.StatusUnauthorized {
		t.Errorf("a deleted user via the proxy = %d, want 401", got)
	}
}

// ?api=attention も、プロキシ経由の利用者を同じように絞る。無効の人は断り、見える台と隠したカードは所属に合わせる。
func TestTrustedProxyAttention(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newProxyHarness(t, userEntry("boss", "vendor_staff", "")+
		userEntry("alice", "tenant_user", "tenant_id = \"alpha\"")+
		userEntry("mallory", "tenant_user", "tenant_id = \"alpha\"\ndisabled = true"), map[string]string{
		"tenants.toml":       "[[tenants]]\ntenant_id = \"alpha\"\n\n[[tenants]]\ntenant_id = \"beta\"\n",
		"cards_tenants.toml": "[tenants.alpha.cards]\n\"sec-services\" = \"hidden\"\n",
	})
	for user, role := range map[string]string{"mallory": "tenant_user", "unlisted": "tenant_user"} {
		if w := h.viaProxy(user, role, attentionPath); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "alpha-vps") {
			t.Errorf("%s = %d %s", user, w.Code, w.Body)
		}
	}
	w := h.viaProxy("alice", "tenant_user", attentionPath)
	wantStatus(t, w, http.StatusOK, "alice")
	if a := attentionOf(t, w); len(a.ids()) != 1 || a.ids()[0] != "alpha-vps-own" || a.Scope.HiddenChecks == 0 || a.Scope.Unlisted != nil {
		t.Errorf("alice: %s", w.Body)
	}
	// 所属の無い人（役割はプロキシが決める）には、どの台も見せない。
	w = h.viaProxy("boss", "tenant_user", attentionPath)
	wantStatus(t, w, http.StatusOK, "boss as a tenant user")
	if a := attentionOf(t, w); len(a.ids()) != 0 {
		t.Errorf("boss as a tenant user: %s", w.Body)
	}
}
