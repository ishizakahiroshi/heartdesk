package app_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
)

// テナントと権限の設定ファイルが壊れたまま起動すると、テナントの境界・操作の禁止・カードの非表示が
// 何も言わずに外れるので、起動を止める。runtime は 1 プロセスに 1 つだけなので、子プロセスで確かめる。
func TestNewStopsOnBrokenAuthorizationFile(t *testing.T) {
	const env = "HEARTDESK_TEST_BROKEN_CONFIG"
	if name := os.Getenv(env); name != "" {
		opts := testOptions(t)
		configDir := filepath.Join(opts.BaseDir, "config")
		if err := os.MkdirAll(configDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(configDir, name), []byte("[users.alice]\nname = \"alice\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rt, err := app.New(opts)
		if err == nil {
			_ = rt.Close()
			t.Fatalf("broken %s was accepted at startup", name)
		}
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error should name %s: %v", name, err)
		}
		return
	}
	for _, name := range []string{"tenants.toml", "actions_tenants.toml", "actions_user.toml", "cards_tenants.toml", "cards_user.toml"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNewStopsOnBrokenAuthorizationFile$", "-test.v")
			cmd.Env = append(os.Environ(), env+"="+name)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}
