package monitor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// trusted_proxies に登録したループバック以外のプロキシ経由の報告は、
// プロキシの IP ではなく X-Real-IP の agent の IP で許可リストを判定する。
func TestAgentReportAcceptsRegisteredNonLoopbackProxy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", dir)
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	config.ReloadConfigCache()
	t.Cleanup(config.ReloadConfigCache)
	writeConfig := func(name, body string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("config.toml", `
[agent_report]
strict_license = false
timestamp_skew_sec = 120

[agent."t201-vps-proxy"]
agent_type = "vps"

[agent_allowed_ips]
"t201-vps-proxy" = ["192.0.2.20"]
`)
	writeConfig("tenants/t201/secrets.toml", `
[agent_keys]
"t201-vps-proxy" = "test-local-201"
`)
	auth.SetTrustedProxies([]string{"198.51.100.5"})
	t.Cleanup(func() { auth.SetTrustedProxies(nil) })
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		defer agentLastSeenMu.Unlock()
		delete(agentLastSeen, "t201-vps-proxy")
		delete(agentLatestCollectors, "t201-vps-proxy")
	})

	cases := []struct {
		name       string
		remoteIP   string
		realIP     string
		wantStatus int
	}{
		{name: "registered proxy forwards allowed agent", remoteIP: "198.51.100.5", realIP: "192.0.2.20", wantStatus: http.StatusOK},
		{name: "registered proxy forwards other address", remoteIP: "198.51.100.5", realIP: "192.0.2.21", wantStatus: http.StatusForbidden},
		{name: "untrusted direct peer cannot borrow header", remoteIP: "198.51.100.6", realIP: "192.0.2.20", wantStatus: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(AgentReport{
				AgentID: "t201-vps-proxy", AgentType: "vps", ReportedAt: time.Now().Format(time.RFC3339),
				Collectors: map[string]json.RawMessage{},
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/agent/report", bytes.NewReader(body))
			req.RemoteAddr = tc.remoteIP + ":12345"
			req.Header = signedAgentHeaders("t201-vps-proxy", "test-local-201", body, time.Now().Unix())
			req.Header.Set("X-Agent-Id", "t201-vps-proxy")
			req.Header.Set("X-Real-IP", tc.realIP)
			res := httptest.NewRecorder()
			AgentReportHandler(res, req)
			if res.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", res.Code, tc.wantStatus, res.Body.String())
			}
		})
	}
}

// state = "retired" の署名鍵は、報告と heartbeat の JWT 検証に使わない。
func TestVendorPublicKeyResolverSkipsRetiredKeys(t *testing.T) {
	newKey := func() string {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(pub)
	}
	cfg := &config.AppConfig{}
	cfg.VendorLicense.SigningKeys = map[string]config.SigningKeyEntry{
		"kid-active":   {State: "active", PublicKeyB64: newKey()},
		"kid-valid":    {State: "valid", PublicKeyB64: newKey()},
		"kid-legacy":   {PublicKeyB64: newKey()},
		"kid-retired":  {State: "retired", RetiredAt: "2026-01-01T00:00:00+09:00", PublicKeyB64: newKey()},
		"kid-retired2": {State: " Retired ", PublicKeyB64: newKey()},
	}
	resolve, err := vendorPublicKeyResolver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"kid-active", "kid-valid", "kid-legacy"} {
		if _, ok := resolve(kid); !ok {
			t.Errorf("%s should still verify", kid)
		}
	}
	for _, kid := range []string{"kid-retired", "kid-retired2"} {
		if _, ok := resolve(kid); ok {
			t.Errorf("%s is retired and must not verify", kid)
		}
	}

	onlyRetired := &config.AppConfig{}
	onlyRetired.VendorLicense.SigningKeys = map[string]config.SigningKeyEntry{
		"kid-retired": {State: "retired", PublicKeyB64: newKey()},
	}
	if _, err := vendorPublicKeyResolver(onlyRetired); err == nil {
		t.Fatal("a configuration with only retired keys must not produce a resolver")
	}
}
