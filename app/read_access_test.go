package app_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartpost/agentsig"
)

// 「サービス」カードを隠した利用者には、古い入口（/api/monitor/services）からも見せない。
func TestLegacyServicesEndpointHonorsHiddenCard(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	if err := os.MkdirAll(filepath.Join(opts.BaseDir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.BaseDir, "config", "cards_user.toml"), []byte("[users.alice]\nhide_cards = [\"sec-services\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newWebHarness(t, opts)
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_user", "", "synthetic-password", "monitor")
	for user, want := range map[string]int{"alice": http.StatusForbidden, "bob": http.StatusOK} {
		session, _ := h.login(user, "synthetic-password")
		wantStatus(t, h.get(session, "/monitor/?api=services"), want, user+" ?api=services")
		wantStatus(t, h.get(session, "/api/monitor/services"), want, user+" /api/monitor/services")
	}
}

// tenants.toml を使う構成の「Agent 死活状況」のカードと API は、テナントの利用者には自分のテナントの agent だけを出す。
func TestAgentStatusCardShowsOnlyTheTenantsOwnAgents(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	if err := os.MkdirAll(filepath.Join(opts.BaseDir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	tenants := "[[tenants]]\ntenant_id = \"alpha\"\n\n[[tenants]]\ntenant_id = \"beta\"\n"
	if err := os.WriteFile(filepath.Join(opts.BaseDir, "config", "tenants.toml"), []byte(tenants), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Config.Agents = map[string]app.AgentConfig{"alpha-vps-own": {}, "beta-vps-other": {}}
	opts.Extensions.APIs = []app.Endpoint{{Name: "legacy_agent_status", CardID: "sec-agent-status", AliasFor: "agent_status"}}
	h := newWebHarness(t, opts)
	h.addUser("alice", "tenant_user", "alpha", "synthetic-password", "monitor")
	h.addUser("carol", "tenant_admin", "alpha", "synthetic-password", "monitor")
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	for user, seesOther := range map[string]bool{"alice": false, "carol": false, "boss": true} {
		session, _ := h.login(user, "synthetic-password")
		for _, path := range []string{"/monitor/card?card=agent_status", "/monitor/?api=agent_status", "/monitor/?api=legacy_agent_status"} {
			w := h.get(session, path)
			wantStatus(t, w, http.StatusOK, user+" "+path)
			if !strings.Contains(w.Body.String(), "alpha-vps-own") {
				t.Errorf("%s %s: the tenant's own agent is missing", user, path)
			}
			if got := strings.Contains(w.Body.String(), "beta-vps-other"); got != seesOther {
				t.Errorf("%s %s: another tenant's agent shown = %v, want %v", user, path, got, seesOther)
			}
		}
	}
}

// tenants.toml が無い構成（README の最小の手順）ではセッションのテナントが空なので、
// どのロールにも、tenant_id の有無によらず、設定した agent を出す。
func TestAgentStatusCardWithoutTenantsFileShowsTheAgents(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	opts.Config.Agents = map[string]app.AgentConfig{"alpha-vps-own": {}}
	h := newWebHarness(t, opts)
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_user", "alpha", "synthetic-password", "monitor")
	h.addUser("carol", "tenant_admin", "", "synthetic-password", "monitor")
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	for _, user := range []string{"alice", "bob", "carol", "boss"} {
		session, _ := h.login(user, "synthetic-password")
		for _, path := range []string{"/monitor/card?card=agent_status", "/monitor/?api=agent_status"} {
			w := h.get(session, path)
			wantStatus(t, w, http.StatusOK, user+" "+path)
			if !strings.Contains(w.Body.String(), "alpha-vps-own") {
				t.Errorf("%s %s: the configured agent is missing", user, path)
			}
		}
	}
}

// 信頼するプロキシ経由の利用者にも、普通のログインと同じ「禁止」と「非表示」が効く。
func TestTrustedProxySessionHonorsUserAndSystemPolicies(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	configDir := filepath.Join(opts.BaseDir, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const proxyKey = "synthetic-proxy-key-value"
	for name, body := range map[string]string{
		"cards_user.toml":   "[users.alice]\nhide_cards = [\"sec-services\"]\n",
		"actions_user.toml": "[users.alice]\ndeny = [\"search_ip\", \"nginx_log\"]\n",
		"proxy.key":         proxyKey,
	} {
		if err := os.WriteFile(filepath.Join(configDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HEARTDESK_TRUSTED_PROXY_KEY_FILE", filepath.Join(configDir, "proxy.key"))
	opts.Config.Cards.Defaults = map[string]string{"sec-agent-status": "hidden"}
	h := newWebHarness(t, opts)
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_user", "", "synthetic-password", "monitor")
	viaProxy := func(user, path string) int {
		r := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("User-Agent", "synthetic")
		r.Header.Set(auth.HeaderProxyKey, proxyKey)
		r.Header.Set(auth.HeaderProxyUser, user)
		r.Header.Set(auth.HeaderProxyRole, "tenant_user")
		w := httptest.NewRecorder()
		h.rt.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, path := range []string{"/monitor/?api=services", "/monitor/?api=nginx_log", "/monitor/?api=search_ip&ip=192.0.2.9", "/monitor/card?card=agent_status"} {
		for _, user := range []string{"alice", "bob"} {
			session, _ := h.login(user, "synthetic-password")
			want := h.get(session, path).Code
			if user == "alice" && want != http.StatusForbidden {
				t.Fatalf("alice %s: normal login status = %d, want 403", path, want)
			}
			if got := viaProxy(user, path); got != want {
				t.Errorf("%s %s: via the proxy = %d, normal login = %d", user, path, got, want)
			}
		}
	}
	// 利用者の設定は小文字の名前で引く（普通のログインと同じ）。
	if got := viaProxy("Alice", "/monitor/?api=services"); got != http.StatusForbidden {
		t.Errorf("Alice via the proxy = %d, want 403", got)
	}
}

// 監視ボードの設定（ntfy の宛先・知っている端末）は、保存と同じく vendor_staff だけが読める。
// 読めない利用者の監視ボードには、設定のボタンを出さない。
func TestWallSettingsAreReadableOnlyByVendorStaff(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	jsonDir := filepath.Join(opts.BaseDir, "data", "json")
	if err := os.MkdirAll(jsonDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := `{"ntfy_url":"https://ntfy.example.com","ntfy_topic":"synthetic-topic","known_devices":[{"id":"dev-1","label":"synthetic-laptop","match_ip":"192.0.2.9"}]}`
	if err := os.WriteFile(filepath.Join(jsonDir, "wall_settings.json"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newWebHarness(t, opts)
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	h.addUser("carol", "tenant_admin", "", "synthetic-password", "monitor")
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	const hiddenButton = `<button type="button" id="wall-settings-btn" class="wall-btn" hidden`
	for user, reads := range map[string]bool{"alice": false, "carol": false, "boss": true} {
		session, _ := h.login(user, "synthetic-password")
		w := h.get(session, "/monitor/?api=wall_settings")
		want := http.StatusForbidden
		if reads {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Errorf("%s: wall_settings = %d, want %d", user, w.Code, want)
		}
		for _, value := range []string{"https://ntfy.example.com", "synthetic-topic", "synthetic-laptop", "192.0.2.9"} {
			if got := strings.Contains(w.Body.String(), value); got != reads {
				t.Errorf("%s: wall_settings contains %q = %v, want %v", user, value, got, reads)
			}
		}
		wantStatus(t, h.get(session, "/monitor/?api=wall_summary"), http.StatusOK, user+" wall_summary")
		page := h.get(session, "/monitor/?view=wall")
		wantStatus(t, page, http.StatusOK, user+" wall")
		if got := strings.Contains(page.Body.String(), hiddenButton); got == reads {
			t.Errorf("%s: the settings button is hidden = %v, want %v", user, got, !reads)
		}
	}
}

// heartdesk 自身のログイン履歴（全テナントの利用者名と IP）は vendor_staff だけに見せる。
// phpMyAdmin のログイン履歴のカードは、今までどおりテナントの利用者にも出す。
func TestLoginHistoryIsShownOnlyToVendorStaff(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	if err := os.MkdirAll(filepath.Join(opts.BaseDir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.BaseDir, "config", "tenants.toml"), []byte("[[tenants]]\ntenant_id = \"alpha\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Config.Agents = map[string]app.AgentConfig{"alpha-vps-own": {AgentType: "vps"}}
	opts.Config.AgentKeys = map[string]string{"alpha-vps-own": "synthetic-hmac"}
	opts.Config.AgentAllowedIPs = map[string][]string{"alpha-vps-own": {"192.0.2.1"}}
	strict := false
	opts.Config.AgentReport.StrictLicense = &strict
	h := newWebHarness(t, opts)
	// サーバーの詳細画面は、報告が 1 回届いた agent だけが開ける。
	body := `{"agent_id":"alpha-vps-own","agent_type":"vps","collectors":{}}`
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	report := httptest.NewRequest(http.MethodPost, "http://example.com/api/agent/report", strings.NewReader(body))
	report.Header.Set("X-Agent-Id", "alpha-vps-own")
	report.Header.Set("X-Agent-Timestamp", ts)
	report.Header.Set("X-Agent-Signature", agentsig.Compute("synthetic-hmac", ts, []byte(body)))
	wantStatus(t, h.do(report), http.StatusOK, "agent report")
	h.addUser("alice", "tenant_user", "alpha", "synthetic-password", "monitor")
	h.addUser("carol", "tenant_admin", "alpha", "synthetic-password", "monitor")
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	auth.AppendLoginLog(auth.LoginLogEntry{Result: "fail", User: "synthetic-other", IP: "192.0.2.77"})
	for user, sees := range map[string]bool{"alice": false, "carol": false, "boss": true} {
		session, _ := h.login(user, "synthetic-password")
		for _, path := range []string{"/monitor/?api=login_history", "/monitor/?api=nginx_login_histories", "/monitor/?export=login_history"} {
			w := h.get(session, path)
			want := http.StatusForbidden
			if sees {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Errorf("%s %s = %d, want %d", user, path, w.Code, want)
			}
			if got := strings.Contains(w.Body.String(), "synthetic-other"); got != sees {
				t.Errorf("%s %s: another user's record shown = %v, want %v", user, path, got, sees)
			}
		}
		page := h.get(session, "/monitor/?view=server_detail&agent=alpha-vps-own")
		wantStatus(t, page, http.StatusOK, user+" server_detail")
		for id, want := range map[string]bool{"sec-login-history": sees, "sec-phpmyadmin-login-history": true} {
			if got := strings.Contains(page.Body.String(), `id="`+id+`"`); got != want {
				t.Errorf("%s: card %s shown = %v, want %v", user, id, got, want)
			}
		}
		if !strings.Contains(page.Body.String(), `"sec-phpmyadmin-login-history":"phpmyadmin_login_history"`) {
			t.Errorf("%s: the phpMyAdmin card reads an API of another card", user)
		}
		w := h.get(session, "/monitor/?api=phpmyadmin_login_history")
		wantStatus(t, w, http.StatusOK, user+" phpmyadmin_login_history")
		if strings.Contains(w.Body.String(), "synthetic-other") {
			t.Errorf("%s: the phpMyAdmin history contains heartdesk logins", user)
		}
	}
}
