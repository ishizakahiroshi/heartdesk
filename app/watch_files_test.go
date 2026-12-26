package app_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// [[watch_files]] の書き間違いは、画面と、通知を回す側だけの起動の、どちらも起動の時に断る。
// 断るのは状態を作る前なので、直してからもう一度 New を呼べる。
// runtime は 1 プロセスに 1 つだけなので、子プロセスで確かめる。
func TestBrokenWatchFilesStopTheStart(t *testing.T) {
	const env = "HEARTDESK_TEST_BROKEN_WATCH_FILES"
	if os.Getenv(env) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBrokenWatchFilesStopTheStart$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, schedulerOnly := range []bool{false, true} {
		opts := testOptions(t)
		opts.SchedulerOnly = schedulerOnly
		opts.Config.WatchFiles = []config.WatchFileConfig{{ID: "hourly-export", Path: "/var/lib/watch-stamps/a"}, {ID: "hourly-export", Path: "/var/lib/watch-stamps/b"}}
		rt, err := app.New(opts)
		if err == nil {
			_ = rt.Close()
			t.Fatalf("scheduler only %v: a name used twice was accepted", schedulerOnly)
		}
		if !strings.Contains(err.Error(), `"hourly-export" is used twice`) {
			t.Fatalf("scheduler only %v: %v", schedulerOnly, err)
		}
	}
}
