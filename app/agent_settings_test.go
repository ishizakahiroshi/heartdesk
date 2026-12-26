package app_test

import (
	"bytes"
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// サーバーごとの設定が、起動から、自分のテナントと、ほかのテナントの設定まで残る。
// 書き間違いは起動のときにログへ 1 回だけ出て、起動は止まらない。
// runtime は 1 プロセスに 1 つだけなので、子プロセスで確かめる。
func TestAgentSettingsReachTheRunningApplication(t *testing.T) {
	const env = "HEARTDESK_TEST_AGENT_SETTINGS"
	if os.Getenv(env) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAgentSettingsReachTheRunningApplication$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	opts := testOptions(t)
	opts.ConfigDir = filepath.Join(opts.BaseDir, "config")
	for name, body := range map[string]string{
		"config.toml": `
[agent."alpha-vps-host1"]
agent_id = "alpha-vps-host1"
short_name = "one"
not_measured = { backup = "made by the hosting provider", certs = "a typing mistake" }
security_packages = ["php8.*", "php8.["]

[agent."beta-vps-host2"]
agent_id = "beta-vps-host2"
short_name = "two"
not_measured = { cert = "no web site", report = "switched off at night" }
security_packages = ["libexample-*"]
`,
		"tenants/alpha/vps/host1.agent.toml": "[agent]\nid = \"alpha-vps-host1\"\ntype = \"vps\"\n",
		"tenants/beta/vps/host2.agent.toml":  "[agent]\nid = \"beta-vps-host2\"\ntype = \"vps\"\n",
	} {
		name = filepath.Join(opts.ConfigDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shared, err := app.LoadConfig(opts.ConfigDir, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	opts.Config = shared

	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	countLogged := func(want map[string]int) {
		t.Helper()
		for text, n := range want {
			if got := strings.Count(logged.String(), text); got != n {
				t.Fatalf("%q is in the log %d times, want %d:\n%s", text, got, n, logged.String())
			}
		}
	}
	rt, err := app.New(opts)
	if err != nil {
		t.Fatalf("a mistake in the settings must not stop start-up: %v", err)
	}
	defer rt.Close()
	countLogged(map[string]int{`unknown check "certs"`: 1, `"php8.[" is not a valid pattern`: 1, `"report" cannot be left out`: 0})

	// 渡した設定を呼び出し側があとから変えても、動いている側には届かない。
	shared.Agents["alpha-vps-host1"].NotMeasured["backup"] = "changed"
	shared.Agents["alpha-vps-host1"].SecurityPackages[0] = "changed"
	for tenant, want := range map[string]app.AgentConfig{
		"alpha": {AgentID: "alpha-vps-host1", AgentType: "vps", ShortName: "one",
			NotMeasured:      map[string]string{"backup": "made by the hosting provider", "certs": "a typing mistake"},
			SecurityPackages: []string{"php8.*", "php8.["}},
		"beta": {AgentID: "beta-vps-host2", AgentType: "vps", ShortName: "two",
			NotMeasured:      map[string]string{"cert": "no web site", "report": "switched off at night"},
			SecurityPackages: []string{"libexample-*"}},
	} {
		// 2 回目は、1 回目に受け取った設定を書き換えたあとで読み直す。
		for range 2 {
			config.ReloadConfigCache()
			cfg, err := config.CachedAppConfigForTenant(tenant)
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.Agents[want.AgentID]
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: agent = %+v, want %+v", tenant, got, want)
			}
			clear(got.NotMeasured)
			got.SecurityPackages[0] = "changed"
		}
	}
	countLogged(map[string]int{`unknown check "certs"`: 1, `"php8.[" is not a valid pattern`: 1, `"report" cannot be left out`: 1})

	// 読み直しを頼んだあとは、まだ残っている間違いをもう 1 回だけ出す（黙ると、直ったと読める）。
	app.ReloadConfigCache()
	for range 2 {
		if _, err := config.CachedAppConfigForTenant("alpha"); err != nil {
			t.Fatal(err)
		}
	}
	countLogged(map[string]int{`unknown check "certs"`: 2, `"report" cannot be left out`: 1})
}
