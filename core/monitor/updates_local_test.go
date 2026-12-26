package monitor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/command"
)

type fakeAptList struct {
	out string
	err error
}

func (f fakeAptList) Run(context.Context, command.Spec) (string, error) { return f.out, f.err }

// hangingAptList は、上限時間まで戻らない apt list。
type hangingAptList struct{}

func (hangingAptList) Run(ctx context.Context, _ command.Spec) (string, error) {
	<-ctx.Done()
	return "", errors.New("signal: killed")
}

// localUpdatesForTest は、apt list だけを runner に替えて、本体の更新の情報を取る。
// PATH を空にして、ほかのコマンドは動かさない。
func localUpdatesForTest(t *testing.T, runner command.Runner) UpdatesData {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	old := aptListRunner
	aptListRunner = runner
	t.Cleanup(func() { aptListRunner = old })
	return GetUpdatesData()
}

// Monitor の載った台で更新の一覧を読めなかったとき、「0 件」と見分けられる印が付く。
func TestLocalUpdateListFailureIsMarked(t *testing.T) {
	d := localUpdatesForTest(t, fakeAptList{out: "alpha/noble 1.2 amd64", err: errors.New("exit status 100")})
	if d.UpdateListStatus != "error" || d.UpdateListError != "failed" || d.UpdateCount != 0 || !d.IsLocal {
		t.Errorf("failed list: %+v", d)
	}
	// bash も apt も無い機械（差し替えない実物の経路）。
	d = localUpdatesForTest(t, command.ExecRunner{})
	if d.UpdateListStatus != "error" || d.UpdateListError != "not_found" {
		t.Errorf("no command: status=%q error=%q", d.UpdateListStatus, d.UpdateListError)
	}
	limit := aptListTimeout
	aptListTimeout = 10 * time.Millisecond
	t.Cleanup(func() { aptListTimeout = limit })
	d = localUpdatesForTest(t, hangingAptList{})
	if d.UpdateListStatus != "error" || d.UpdateListError != "timeout" {
		t.Errorf("no answer in time: status=%q error=%q", d.UpdateListStatus, d.UpdateListError)
	}

	const heading = "bash: warning: setlocale: LC_ALL: cannot change locale (xx_XX.UTF-8)\nListing...\n"
	d = localUpdatesForTest(t, fakeAptList{out: heading})
	if d.UpdateListStatus != "ok" || d.UpdateListError != "" || d.UpdateCount != 0 {
		t.Errorf("no updates left: %+v", d)
	}
	d = localUpdatesForTest(t, fakeAptList{out: heading + "alpha/noble-security 1.2 amd64 [upgradable from: 1.1]\nbeta/noble 2.0 amd64 [upgradable from: 1.9]\nGamma_tool/stable 3.0 amd64 [upgradable from: 2.9]\n"})
	if d.UpdateListStatus != "ok" || d.UpdateCount != 3 || d.SecurityCount != 1 {
		t.Errorf("three updates left: %+v", d)
	}
}

// 実物のコマンドの行で、apt の失敗が隠れず、更新の行だけが残ること。
func TestLocalUpgradableListRunsApt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a stub apt through bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct{ name, script, status, reason, list string }{
		{"updates", "echo 'Listing...'; echo 'alpha/noble 1.2 amd64'; echo 'WARNING: unstable CLI' >&2", "ok", "", "alpha/noble 1.2 amd64"},
		{"none", "echo 'Listing...'", "ok", "", ""},
		{"failed", "echo 'E: could not open lock' >&2; exit 100", "error", "failed", ""},
		{"not found", "exit 127", "error", "not_found", ""},
	} {
		if err := os.WriteFile(filepath.Join(dir, "apt"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		list, status, reason := localUpgradableList()
		if status != tc.status || reason != tc.reason || strings.Join(list, "|") != tc.list {
			t.Errorf("%s: list=%q status=%q reason=%q", tc.name, list, status, reason)
		}
	}

	// 固まった apt は、上限時間で止まる（終わるまで待たない）。
	limit := aptListTimeout
	aptListTimeout = 300 * time.Millisecond
	t.Cleanup(func() { aptListTimeout = limit })
	if err := os.WriteFile(filepath.Join(dir, "apt"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, status, reason := localUpgradableList()
	if took := time.Since(start); status != "error" || reason != "timeout" || took > 3*time.Second {
		t.Errorf("hanging apt: status=%q reason=%q after %v", status, reason, took)
	}
}

// 一覧を読めなかったカードは、緑の「0 パッケージ」を出さない。読めた 0 件の出し方は変わらない。
func TestUpdatesCardShowsUnreadableList(t *testing.T) {
	const zero = `<span class="svc-st ok">0 パッケージ</span>`
	for _, local := range []bool{true, false} {
		failed := renderInventoryPreview(t, UpdatesData{UpdateListStatus: "error", UpdateListError: "timeout", IsLocal: local})
		if strings.Contains(failed, "0 パッケージ") || !strings.Contains(failed, "取得できませんでした") {
			t.Errorf("local=%v: an unreadable list looks like no updates", local)
		}
		for _, status := range []string{"ok", ""} {
			read := renderInventoryPreview(t, UpdatesData{UpdateListStatus: status, IsLocal: local})
			if !strings.Contains(read, zero) || strings.Contains(read, "取得できませんでした") {
				t.Errorf("local=%v status=%q: a list without updates changed", local, status)
			}
		}
	}
}
