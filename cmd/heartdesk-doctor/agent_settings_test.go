package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// サーバーごとの設定の書き間違いを全部並べて、NG で終わる。正しい設定は今までどおり通る。
// main は os.Exit で終わるので、子プロセスで確かめる。
func TestDoctorReportsAgentSettings(t *testing.T) {
	const env = "HEARTDESK_TEST_DOCTOR_MAIN"
	if os.Getenv(env) == "1" {
		t.Chdir(filepath.Join("..", ".."))
		os.Args = []string{"heartdesk-doctor"}
		main()
		return
	}
	run := func(settings string) (string, int) {
		t.Helper()
		dir := t.TempDir()
		body := "[agent.\"alpha-vps-host1\"]\nagent_id = \"alpha-vps-host1\"\n" + settings
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDoctorReportsAgentSettings$")
		cmd.Env = append(os.Environ(), env+"=1", "HEARTDESK_CONFIG_DIR="+dir, "HEARTDESK_TENANT_ID=alpha")
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}

	out, code := run("not_measured = { backups = \"x\", cert = \"\", report = \"x\" }\nsecurity_packages = [\"php8.[\"]\n")
	if code != 1 || strings.Contains(out, "doctor ok") {
		t.Errorf("exit code = %d:\n%s", code, out)
	}
	for _, want := range []string{`unknown check "backups"`, `"cert" has no reason`, `"report" cannot be left out`, `"php8.[" is not a valid pattern`} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %s:\n%s", want, out)
		}
	}

	out, code = run("not_measured = [\"backup\"]\n")
	if code != 1 || !strings.Contains(out, `"backup" has no reason`) {
		t.Errorf("a list without reasons: exit code = %d:\n%s", code, out)
	}

	out, code = run("intermittent = true\nawake_with = [\"alpha-vps-typo\"]\n")
	if code != 1 || !strings.Contains(out, `there is no agent "alpha-vps-typo"`) {
		t.Errorf("awake_with: exit code = %d:\n%s", code, out)
	}

	out, code = run("[[watch_files]]\nid = \"hourly-export\"\npath = \"stamps/a\"\n")
	if code != 1 || !strings.Contains(out, "path must be an absolute path") {
		t.Errorf("watch_files: exit code = %d:\n%s", code, out)
	}

	out, code = run("short_name = \"one\"\nnot_measured = { backup = \"made by the hosting provider\" }\nsecurity_packages = [\"php8.*\"]\n")
	if code != 0 || !strings.Contains(out, "doctor ok") {
		t.Errorf("correct settings: exit code = %d:\n%s", code, out)
	}
}
