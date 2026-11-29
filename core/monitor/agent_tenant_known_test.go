package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// countingTenantLoader は読み込まれたテナント ID を数える合成の loader を入れる。
func countingTenantLoader(t *testing.T, dir string) func() map[string]int {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	config.SetRuntimeLoader(func(tenant string) (*config.AppConfig, error) {
		mu.Lock()
		seen[tenant]++
		mu.Unlock()
		return config.LoadAppConfigForTenantAt(dir, tenant)
	})
	t.Cleanup(func() { config.SetRuntimeLoader(nil) })
	return func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]int{}
		for k, v := range seen {
			out[k] = v
		}
		return out
	}
}

func setupKnownTenantFixture(t *testing.T) (string, func() map[string]int) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", dir)
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	t.Setenv("HEARTDESK_TENANT_ID", "")
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(`
[agent_report]
strict_license = false
[agent."t201-vps-demo"]
agent_type = "vps"
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tenants", "t202"), 0700); err != nil {
		t.Fatal(err)
	}
	loaded := countingTenantLoader(t, dir)
	config.ReloadConfigCache()
	t.Cleanup(config.ReloadConfigCache)
	return dir, loaded
}

func postLicenseVerify(t *testing.T, agentID string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"agent_id": agentID, "license_key": "a.b.c"})
	req := httptest.NewRequest(http.MethodPost, "/api/license/verify", bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.20:12345"
	res := httptest.NewRecorder()
	LicenseVerifyHandler(res, req)
	return res.Code
}

func TestLicenseVerifyRejectsMalformedAgentIDBeforeConfigLoad(t *testing.T) {
	_, loaded := setupKnownTenantFixture(t)
	for _, id := range []string{"../../outside-x", "UPPER-vps-a", strings.Repeat("a", 200) + "-x"} {
		if code := postLicenseVerify(t, id); code != http.StatusBadRequest {
			t.Fatalf("agent_id %q: status = %d, want 400", id[:min(len(id), 20)], code)
		}
	}
	for tenant := range loaded() {
		if strings.ContainsAny(tenant, "/\\.") || len(tenant) > 128 {
			t.Fatalf("malformed tenant reached the config loader: %q", tenant)
		}
	}
}

func TestUnknownTenantDoesNotLoadOrCacheConfig(t *testing.T) {
	_, loaded := setupKnownTenantFixture(t)

	// license/verify
	for _, id := range []string{"zz1-vps-a", "zz2-vps-a", "zz3-vps-a"} {
		if code := postLicenseVerify(t, id); code != http.StatusUnauthorized {
			t.Fatalf("verify %s: status = %d, want 401", id, code)
		}
	}
	// agent/report（署名なし）
	for _, id := range []string{"zz4-vps-a", "zz5-vps-a"} {
		req := httptest.NewRequest(http.MethodPost, "/api/agent/report", bytes.NewReader([]byte(`{}`)))
		req.RemoteAddr = "192.0.2.20:12345"
		req.Header.Set("X-Agent-Id", id)
		res := httptest.NewRecorder()
		AgentReportHandler(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("report %s: status = %d, want 401", id, res.Code)
		}
	}
	// license/heartbeat（署名なしの JWT 形）
	{
		req := httptest.NewRequest(http.MethodPost, "/api/license/heartbeat", nil)
		req.Header.Set("X-Agent-Id", "zz6-vps-a")
		req.Header.Set("Authorization", "Bearer eyJhbGciOiJFZERTQSJ9.eyJqdGkiOiJ4In0.c2ln")
		res := httptest.NewRecorder()
		LicenseHeartbeatHandler(res, req)
		if res.Code == http.StatusOK || res.Code == http.StatusInternalServerError {
			t.Fatalf("heartbeat unknown tenant: status = %d", res.Code)
		}
	}
	for tenant := range loaded() {
		if strings.HasPrefix(tenant, "zz") {
			t.Fatalf("unknown tenant %q was loaded into the config cache", tenant)
		}
	}
}

// 埋め込み側の ConfigLoader がテナントの正本のときは、tenants.toml・ディレクトリ・agent の接頭辞が
// 無くても、その loader が読めるテナントは設定まで届く。読めないテナントはキャッシュに入らない。
func TestEmbedderLoaderTenantsAreKnown(t *testing.T) {
	t.Setenv("HEARTDESK_CONFIG_DIR", t.TempDir())
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	t.Setenv("HEARTDESK_TENANT_ID", "")
	var mu sync.Mutex
	calls := map[string]int{}
	loader := func(tenant string) (*config.AppConfig, error) {
		mu.Lock()
		calls[tenant]++
		mu.Unlock()
		if tenant == config.DefaultTenantID || tenant == "t301" {
			return &config.AppConfig{TenantID: tenant}, nil
		}
		return nil, errors.New("tenant not served")
	}
	config.SetRuntimeLoader(loader)
	config.SetRuntimeLoaderServesTenants(true)
	t.Cleanup(func() {
		config.SetRuntimeLoader(nil)
		config.ReloadConfigCache()
	})

	for i := 0; i < 3; i++ {
		if code := postLicenseVerify(t, "t301-vps-a"); code != http.StatusUnauthorized {
			t.Fatalf("verify t301: status = %d, want 401", code)
		}
		if code := postLicenseVerify(t, "zz7-vps-a"); code != http.StatusUnauthorized {
			t.Fatalf("verify zz7: status = %d, want 401", code)
		}
	}
	if !config.IsAppConfigCached("t301") {
		t.Fatal("tenant served by the embedding loader did not reach the config cache")
	}
	if config.IsAppConfigCached("zz7") {
		t.Fatal("tenant the embedding loader does not serve was cached")
	}
	mu.Lock()
	t301Calls := calls["t301"]
	mu.Unlock()
	if t301Calls > 2 {
		t.Fatalf("embedding loader called %d times for a cached tenant, want at most 2", t301Calls)
	}

	// 印のない loader（標準の読み込み）では、従来どおり目印の無いテナントは知らないものとする。
	config.SetRuntimeLoader(loader)
	if config.RuntimeLoaderServesTenants() {
		t.Fatal("SetRuntimeLoader kept the previous mark")
	}
	if isKnownAgentTenant("t301") {
		t.Fatal("tenant without markers is known without the embedding loader mark")
	}
}

func TestKnownTenantsStillReachConfig(t *testing.T) {
	_, loaded := setupKnownTenantFixture(t)
	// default テナントの config.toml に agent がある別テナント（集約構成）と、
	// tenants/<id> ディレクトリがあるテナントは、従来どおり設定まで届く（鍵が無いので 401）。
	for _, id := range []string{"t201-vps-demo", "t202-vps-demo", "default-vps-demo"} {
		if code := postLicenseVerify(t, id); code != http.StatusUnauthorized {
			t.Fatalf("verify %s: status = %d, want 401", id, code)
		}
	}
	got := loaded()
	for _, tenant := range []string{"t201", "t202", config.DefaultTenantID} {
		if got[tenant] == 0 {
			t.Fatalf("known tenant %q did not reach the config loader: %v", tenant, got)
		}
	}
}
