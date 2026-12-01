package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
)

// Options.ConfigLoader がどのテナント ID でも読み込みに成功しても、それだけではテナントを
// 知っているものとしない。Options.TenantExists が真を返すテナントは、tenants.toml やテナントの
// ディレクトリが無くても agent の入口（license verify）から設定まで届き、それ以外は設定まで届かない。
func TestTenantExistsDecidesAgentEndpointTenants(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_LOADER_TENANT") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTenantExistsDecidesAgentEndpointTenants$")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_LOADER_TENANT=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	opts := testOptions(t)
	opts.Config = nil
	var mu sync.Mutex
	calls := map[string]int{}
	// どのテナント ID でも成功する（LoadConfig を包むだけの読み込み口を模す）。
	opts.ConfigLoader = func(tenant string) (*app.Config, error) {
		mu.Lock()
		calls[tenant]++
		mu.Unlock()
		cfg := &app.Config{}
		cfg.Server.ListenAddr = "127.0.0.1:0"
		cfg.Cards.DefaultMode = "full"
		return cfg, nil
	}
	opts.TenantExists = func(tenant string) bool { return tenant == "alpha" || tenant == "beta" }
	rt, err := app.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	verify := func(agentID string) int {
		body, _ := json.Marshal(map[string]string{"agent_id": agentID, "license_key": "a.b.c"})
		r := httptest.NewRequest(http.MethodPost, "http://example.com/api/license/verify", strings.NewReader(string(body)))
		r.RemoteAddr = "192.0.2.1:1234"
		w := httptest.NewRecorder()
		rt.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, id := range []string{"beta-vps-example", "gamma-vps-example"} {
		if code := verify(id); code != http.StatusUnauthorized {
			t.Fatalf("verify %s: status = %d, want 401", id, code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls["beta"] == 0 {
		t.Fatalf("tenant accepted by TenantExists did not reach the configuration: %v", calls)
	}
	if calls["gamma"] != 0 {
		t.Fatalf("tenant rejected by TenantExists reached ConfigLoader: %v", calls)
	}
}
