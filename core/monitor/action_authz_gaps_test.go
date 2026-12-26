package monitor

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/authz"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// TestActionAuthzGaps covers the read-only action deny on GET APIs, the agent
// layer of the primary agent for requests without ?agent=, session removal after
// a partly failed policy save, and the tenant filter of the agent memo list.
func TestActionAuthzGaps(t *testing.T) {
	// Environment, session and policy stores are process-wide; isolate this fixture.
	if os.Getenv("HEARTDESK_TEST_ACTION_AUTHZ_GAPS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestActionAuthzGaps$", "-test.timeout=120s", "-test.v")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_ACTION_AUTHZ_GAPS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	heartdesk.ConfigureEnvironment(map[string]string{
		"HEARTDESK_BASE_DIR":   root,
		"HEARTDESK_CONFIG_DIR": configDir,
		"HEARTDESK_USERS_TOML": filepath.Join(configDir, "users.toml"),
	})
	// tenants.toml is read once per process, so it is written before any request resolves a tenant.
	// Only beta.example.com maps to a tenant; the other subtests use example.com.
	if err := os.WriteFile(filepath.Join(configDir, "tenants.toml"), []byte("[[tenants]]\ntenant_id = \"beta\"\ntenant_slug = \"beta\"\nrouting_mode = \"subdomain\"\nbase_host = \"example.com\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig := func(t *testing.T, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(configDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		authz.ResetActionsCache()
	}
	removeConfig := func(name string) {
		_ = os.Remove(filepath.Join(configDir, name))
		authz.ResetActionsCache()
	}
	newSession := func(t *testing.T, username, role, tenant string) auth.Session {
		t.Helper()
		if _, ok := auth.DefaultStore().GetUser(username); !ok {
			// tenants.toml is in use, so tenant users need a registered tenant that tenants.toml lists.
			// The session tenant below is set directly and does not depend on this registration.
			registered := ""
			if role != "vendor_staff" {
				registered = "beta"
			}
			if err := auth.DefaultStore().AddUserWithTenant(username, username, role, "synthetic-password", registered); err != nil {
				t.Fatal(err)
			}
		}
		u, _ := auth.DefaultStore().GetUser(username)
		u.AccessScreens = []string{"monitor"}
		s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full"}, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	withSession := func(req *http.Request, s auth.Session) *http.Request {
		req.RemoteAddr = "192.0.2.1:1"
		req.Header.Set("User-Agent", "synthetic-client")
		req.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: s.ID})
		return req
	}

	t.Run("read-only action deny applies to GET api", func(t *testing.T) {
		cfg := &config.AppConfig{}
		cfg.Cards.DefaultMode = "full"
		h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)
		for _, api := range []string{"search_ip", "threat_score_history"} {
			for _, allowed := range []bool{true, false} {
				s := newSession(t, "reader", "tenant_user", "alpha")
				s.ActionPermissions[api] = allowed
				req := withSession(httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?api="+api+"&ip=not-an-ip", nil), s)
				w := httptest.NewRecorder()
				h.dispatchAPI(w, req, api)
				want := http.StatusForbidden
				if allowed {
					want = http.StatusOK
				}
				if w.Code != want {
					t.Fatalf("api %s allowed=%v: status %d, want %d (%s)", api, allowed, w.Code, want, w.Body.String())
				}
			}
			req := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?api="+api+"&ip=not-an-ip", nil)
			w := httptest.NewRecorder()
			h.dispatchAPI(w, req, api)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("api %s without session: status %d, want 401", api, w.Code)
			}
		}
	})

	t.Run("read-only action deny applies to export of the same data", func(t *testing.T) {
		cfg := &config.AppConfig{}
		cfg.Cards.DefaultMode = "full"
		h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)
		for _, tc := range []struct {
			export string
			action string
		}{
			{"nginx", "nginx_log"},
			{"honeypot", "honeypot_access"},
			{"honeypot", "honeypot_all"},
		} {
			for _, allowed := range []bool{true, false} {
				s := newSession(t, "exporter", "tenant_user", "alpha")
				for _, key := range []string{"nginx_log", "honeypot_access", "honeypot_all"} {
					s.ActionPermissions[key] = true
				}
				s.ActionPermissions[tc.action] = allowed
				req := withSession(httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?export="+tc.export, nil), s)
				w := httptest.NewRecorder()
				h.dispatchExport(w, req, tc.export)
				want := http.StatusForbidden
				if allowed {
					want = http.StatusOK
				}
				if w.Code != want {
					t.Fatalf("export %s with %s allowed=%v: status %d, want %d", tc.export, tc.action, allowed, w.Code, want)
				}
			}
		}
	})

	t.Run("primary agent layer applies without agent parameter", func(t *testing.T) {
		cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
			"alpha-vps-local": {AgentID: "alpha-vps-local", IsPrimary: true},
			"alpha-vps-other": {AgentID: "alpha-vps-other"},
		}}
		cfg.Cards.DefaultMode = "full"
		h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)
		previous := restartSelf
		restarts := 0
		restartSelf = func(string) error { restarts++; return nil }
		t.Cleanup(func() { restartSelf = previous; removeConfig("actions_tenants.toml") })
		post := func(t *testing.T, query string) int {
			t.Helper()
			s := newSession(t, "operator", "vendor_staff", "alpha")
			req := withSession(httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=restart_heartdesk"+query, nil), s)
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
			req.Header.Set("X-CSRF-Token", s.CSRFToken)
			req.AddCookie(&http.Cookie{Name: "heartdesk_csrf", Value: s.CSRFToken})
			w := httptest.NewRecorder()
			middleware.RequireScreen(auth.ScreenMonitor)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.dispatchAction(w, r, "restart_heartdesk")
			})).ServeHTTP(w, req)
			return w.Code
		}

		writeConfig(t, "actions_tenants.toml", "[tenants.alpha.agents.alpha-vps-local.actions]\nrestart_heartdesk = false\n")
		if code := post(t, "&agent=alpha-vps-local"); code != http.StatusForbidden {
			t.Fatalf("explicit primary agent: status %d, want 403", code)
		}
		if code := post(t, ""); code != http.StatusForbidden {
			t.Fatalf("request without agent bypassed the primary agent deny: status %d", code)
		}
		if restarts != 0 {
			t.Fatalf("denied restart ran %d times", restarts)
		}

		// A deny on a non-primary agent must not block actions on the local host.
		writeConfig(t, "actions_tenants.toml", "[tenants.alpha.agents.alpha-vps-other.actions]\nrestart_heartdesk = false\n")
		if code := post(t, ""); code != http.StatusOK {
			t.Fatalf("non-primary agent deny blocked local action: status %d", code)
		}
		if restarts != 1 {
			t.Fatalf("allowed restart ran %d times, want 1", restarts)
		}
	})

	t.Run("agent layer deny of the agent's own tenant applies under another tenant's host", func(t *testing.T) {
		t.Cleanup(func() { removeConfig("actions_tenants.toml") })
		cfg := &config.AppConfig{}
		s := auth.Session{Role: "tenant_user", TenantID: "alpha", ActionPermissions: map[string]bool{"restart_heartdesk": true}}
		allowed := func(host string) bool {
			req := httptest.NewRequest(http.MethodPost, "http://"+host+"/monitor/?api=restart_heartdesk&agent=alpha-vps-local", nil)
			return isMonitorActionAllowed(req, s, "restart_heartdesk", cfg)
		}
		if routing.GetTenantByRequest(httptest.NewRequest(http.MethodGet, "http://beta.example.com/monitor/", nil)) == nil {
			t.Fatal("fixture: beta host does not resolve to a tenant")
		}

		writeConfig(t, "actions_tenants.toml", "[tenants.alpha.agents.alpha-vps-local.actions]\nrestart_heartdesk = false\n")
		if allowed("example.com") {
			t.Fatal("agent deny ignored on a host without a tenant")
		}
		if allowed("beta.example.com") {
			t.Fatal("agent deny of tenant alpha skipped by sending the host of tenant beta")
		}

		// A deny written under the host's tenant still applies.
		writeConfig(t, "actions_tenants.toml", "[tenants.beta.agents.alpha-vps-local.actions]\nrestart_heartdesk = false\n")
		if allowed("beta.example.com") {
			t.Fatal("agent deny under the host tenant ignored")
		}

		// A deny on another agent does not block this one.
		writeConfig(t, "actions_tenants.toml", "[tenants.alpha.agents.alpha-vps-other.actions]\nrestart_heartdesk = false\n")
		if !allowed("beta.example.com") || !allowed("example.com") {
			t.Fatal("deny on another agent blocked alpha-vps-local")
		}
	})

	// Q02: the agent layer deny written under the session's tenant (from users.toml) applies even
	// when the request host resolves to no tenant and the agent ID carries no tenant prefix.
	t.Run("agent layer deny of the session tenant applies on a host without a tenant", func(t *testing.T) {
		t.Cleanup(func() { removeConfig("actions_tenants.toml") })
		cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"local": {AgentID: "local", IsPrimary: true}}}
		s := auth.Session{Role: "tenant_user", TenantID: "alpha", ActionPermissions: map[string]bool{"restart_heartdesk": true}}
		allowed := func(query string) bool {
			req := httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=restart_heartdesk"+query, nil)
			return isMonitorActionAllowed(req, s, "restart_heartdesk", cfg)
		}
		if !allowed("") || !allowed("&agent=local") {
			t.Fatal("fixture: restart should be allowed before the deny is written")
		}
		writeConfig(t, "actions_tenants.toml", "[tenants.alpha.agents.local.actions]\nrestart_heartdesk = false\n")
		if allowed("") {
			t.Fatal("primary agent deny of the session tenant ignored on a host without a tenant")
		}
		if allowed("&agent=local") {
			t.Fatal("agent deny of the session tenant ignored on a host without a tenant")
		}
	})

	// Q02: with tenants.toml in use, user management does not create or leave a tenant user without
	// a tenant_id (that users.toml would stop the next start-up).
	t.Run("user management requires a tenant for tenant users", func(t *testing.T) {
		call := func(t *testing.T, handler http.HandlerFunc, body string) int {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=user_mgmt", strings.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
			w := httptest.NewRecorder()
			handler(w, req)
			return w.Code
		}
		if code := call(t, CreateUser, `{"username":"q02-no-tenant","password":"synthetic-password","role":"tenant_user"}`); code != http.StatusBadRequest {
			t.Fatalf("create without tenant: status %d, want 400", code)
		}
		if _, ok := auth.DefaultStore().GetUser("q02-no-tenant"); ok {
			t.Fatal("tenant user without tenant was created")
		}
		if code := call(t, CreateUser, `{"username":"q02-unknown","password":"synthetic-password","role":"tenant_user","tenant_id":"gamma"}`); code != http.StatusBadRequest {
			t.Fatalf("create with unknown tenant: status %d, want 400", code)
		}
		if code := call(t, CreateUser, `{"username":"q02-member","password":"synthetic-password","role":"tenant_user","tenant_id":"beta","access_screens":["monitor"]}`); code != http.StatusOK {
			t.Fatalf("create with tenant: status %d, want 200", code)
		}
		if u, ok := auth.DefaultStore().GetUser("q02-member"); !ok || u.TenantID != "beta" {
			t.Fatalf("created user = %+v, want tenant beta", u)
		}
		if err := auth.DefaultStore().AddUser("q02-vendor", "q02-vendor", "vendor_staff", "synthetic-password"); err != nil {
			t.Fatal(err)
		}
		if code := call(t, SaveAuthzPolicy, `{"username":"q02-vendor","role":"tenant_user","access_screens":["monitor"],"policy":{}}`); code != http.StatusBadRequest {
			t.Fatalf("role change to tenant_user without tenant: status %d, want 400", code)
		}
		if u, _ := auth.DefaultStore().GetUser("q02-vendor"); u.Role != "vendor_staff" {
			t.Fatalf("role changed to %q despite the missing tenant", u.Role)
		}
		// The store refuses a tenant role without a tenant, so one save that gives both must still go through.
		if code := call(t, SaveAuthzPolicy, `{"username":"q02-vendor","role":"tenant_user","tenant_id":"beta","access_screens":["monitor"],"policy":{}}`); code != http.StatusOK {
			t.Fatalf("role change to tenant_user with tenant: status %d, want 200", code)
		}
		if u, _ := auth.DefaultStore().GetUser("q02-vendor"); u.Role != "tenant_user" || u.TenantID != "beta" {
			t.Fatalf("user after save = role %q tenant %q, want tenant_user / beta", u.Role, u.TenantID)
		}
		if err := auth.DefaultStore().ValidateAll(); err != nil {
			t.Fatalf("users.toml after the saves fails the start-up check: %v", err)
		}
	})

	t.Run("failed policy save still removes old sessions", func(t *testing.T) {
		t.Cleanup(func() { removeConfig("actions_user.toml") })
		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
			body    string
		}{
			// tenants.toml is in use in this fixture, so a tenant_user needs a tenant_id (Q02).
			{"save", SaveAuthzPolicy, `{"username":"demoted","role":"tenant_user","tenant_id":"beta","access_screens":["monitor"],"policy":{}}`},
			{"reset", ResetAuthzPolicy, `{"username":"demoted"}`},
		} {
			removeConfig("actions_user.toml")
			s := newSession(t, "demoted", "vendor_staff", "alpha")
			if _, ok := auth.DefaultSessionManager().Get(s.ID); !ok {
				t.Fatal("fixture session missing")
			}
			writeConfig(t, "actions_user.toml", "this is = = not toml\n")
			req := httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=user_mgmt_save", strings.NewReader(tc.body))
			req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
			w := httptest.NewRecorder()
			tc.handler(w, req)
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("%s: status %d, want 500 (%s)", tc.name, w.Code, w.Body.String())
			}
			if _, ok := auth.DefaultSessionManager().Get(s.ID); ok {
				t.Fatalf("%s: session kept its old permissions after a partly applied change", tc.name)
			}
		}
	})

	t.Run("agent memo list is limited to the session tenant", func(t *testing.T) {
		previous := globalMemoStore
		globalMemoStore = NewAgentMemoStore(filepath.Join(root, "memo"))
		t.Cleanup(func() { globalMemoStore = previous })
		for id, memo := range map[string]string{"alpha-vps-a": "memo a", "beta-vps-b": "memo b"} {
			if err := globalMemoStore.Set(id, memo); err != nil {
				t.Fatal(err)
			}
		}
		cfg := &config.AppConfig{}
		cfg.Cards.DefaultMode = "full"
		h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)
		get := func(t *testing.T, s auth.Session) map[string]string {
			t.Helper()
			req := withSession(httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?api=agent_memo", nil), s)
			w := httptest.NewRecorder()
			h.dispatchAPI(w, req, "agent_memo")
			if w.Code != http.StatusOK {
				t.Fatalf("status %d (%s)", w.Code, w.Body.String())
			}
			out := map[string]string{}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		tenantUser := newSession(t, "memo-reader", "tenant_user", "alpha")
		if got := get(t, tenantUser); len(got) != 1 || got["alpha-vps-a"] != "memo a" {
			t.Fatalf("tenant user memo list = %v, want only alpha-vps-a", got)
		}
		vendor := newSession(t, "memo-vendor", "vendor_staff", "alpha")
		if got := get(t, vendor); len(got) != 2 {
			t.Fatalf("vendor memo list = %v, want both", got)
		}
		w := httptest.NewRecorder()
		h.dispatchAPI(w, httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?api=agent_memo", nil), "agent_memo")
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "memo a") {
			t.Fatalf("memo list without session: status %d (%s), want 401", w.Code, w.Body.String())
		}
	})
}
