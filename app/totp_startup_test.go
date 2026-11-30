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

// 壊れた totp.toml のまま起動すると 2FA が黙って外れるので、起動を止める（U2-B5）。
// runtime は 1 プロセスに 1 つだけなので、ほかのシナリオと同じく子プロセスで確かめる。
func TestPrepareStopsOnBrokenTOTPFile(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_TOTP_STARTUP") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPrepareStopsOnBrokenTOTPFile$", "-test.v")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_TOTP_STARTUP=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	opts := testOptions(t)
	configDir := filepath.Join(opts.BaseDir, "config")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "totp.toml"), []byte("this is = = not toml [[[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 初期化（New）か準備（Prepare）のどちらかで止まればよい。
	rt, err := app.New(opts)
	if err == nil {
		defer rt.Close()
		err = rt.Prepare(context.Background())
	}
	if err == nil {
		t.Fatal("broken totp.toml was accepted at startup")
	}
	if !strings.Contains(err.Error(), "totp.toml") {
		t.Fatalf("error should name totp.toml: %v", err)
	}
}
