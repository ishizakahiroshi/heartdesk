package app_test

import (
	"context"
	"encoding/json"
	"errors"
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

// Options.ConfigLoader が読めるテナントは、tenants.toml やテナントのディレクトリが無くても、
// agent の入口（license verify）から設定まで届く。読めないテナントは設定まで届かない。
func TestConfigLoaderTenantsReachAgentEndpoints(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_LOADER_TENANT") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfigLoaderTenantsReachAgentEndpoints$")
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
	opts.ConfigLoader = func(tenant string) (*app.Config, error) {
		mu.Lock()
		calls[tenant]++
		mu.Unlock()
		if tenant != "alpha" && tenant != "beta" {
			return nil, errors.New("tenant not served")
		}
		cfg := &app.Config{}
		cfg.Server.ListenAddr = "127.0.0.1:0"
		cfg.Cards.DefaultMode = "full"
		return cfg, nil
	}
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
		t.Fatalf("tenant served by ConfigLoader did not reach the configuration: %v", calls)
	}
}
