package monitor

import (
	"bytes"
	"encoding/json"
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

// 埋め込み側の loader が LoadConfig を包むだけで、どのテナント ID でも読み込みに成功する構成でも、
// 読み込みの成功はテナントの実在の証拠にしない。知らないテナントは loader まで届かず、キャッシュにも入らない。
// 埋め込み側が TenantExists を渡したときは、それが真を返すテナントだけが設定まで届く。
func TestEmbedderLoaderSuccessIsNotTenantEvidence(t *testing.T) {
	t.Setenv("HEARTDESK_CONFIG_DIR", t.TempDir())
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	t.Setenv("HEARTDESK_TENANT_ID", "")
	var mu sync.Mutex
	calls := map[string]int{}
	// どのテナント ID でも成功する（LoadConfig を包むだけの読み込み口を模す）。
	loader := func(tenant string) (*config.AppConfig, error) {
		mu.Lock()
		calls[tenant]++
		mu.Unlock()
		return &config.AppConfig{TenantID: tenant}, nil
	}
	config.SetRuntimeLoader(loader)
	t.Cleanup(func() {
		config.SetRuntimeLoader(nil)
		config.ReloadConfigCache()
	})
	callsFor := func(tenant string) int {
		mu.Lock()
		defer mu.Unlock()
		return calls[tenant]
	}

	// TenantExists が無いとき: 目印の無いテナントは、loader が読めても知らないものとする。
	for i := 0; i < 3; i++ {
		if code := postLicenseVerify(t, "t301-vps-a"); code != http.StatusUnauthorized {
			t.Fatalf("verify t301: status = %d, want 401", code)
		}
	}
	if callsFor("t301") != 0 || config.IsAppConfigCached("t301") {
		t.Fatalf("a loader that accepts every tenant made t301 known: calls=%d", callsFor("t301"))
	}

	// TenantExists があるとき: それが真を返すテナントだけが設定まで届く。
	config.SetRuntimeTenantExists(func(tenant string) bool { return tenant == "t301" })
	for i := 0; i < 3; i++ {
		if code := postLicenseVerify(t, "t301-vps-a"); code != http.StatusUnauthorized {
			t.Fatalf("verify t301: status = %d, want 401", code)
		}
		if code := postLicenseVerify(t, "zz7-vps-a"); code != http.StatusUnauthorized {
			t.Fatalf("verify zz7: status = %d, want 401", code)
		}
	}
	if callsFor("t301") == 0 || !config.IsAppConfigCached("t301") {
		t.Fatal("tenant accepted by TenantExists did not reach the config cache")
	}
	if callsFor("zz7") != 0 || config.IsAppConfigCached("zz7") {
		t.Fatal("tenant rejected by TenantExists reached the loader or the cache")
	}

	// SetRuntimeLoader は TenantExists を外す。
	config.SetRuntimeLoader(loader)
	if isKnownAgentTenant("t301") {
		t.Fatal("SetRuntimeLoader kept the previous TenantExists hook")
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
