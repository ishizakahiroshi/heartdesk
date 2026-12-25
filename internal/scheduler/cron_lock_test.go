package scheduler

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/filelock"
)

// TestJobLockDirByOS は、ジョブの鍵の置き場が Linux では /var/lock のまま、
// それ以外の OS では一時フォルダになることを見る。
func TestJobLockDirByOS(t *testing.T) {
	cases := map[string]string{
		"linux":   "/var/lock",
		"windows": os.TempDir(),
		"darwin":  os.TempDir(),
		"freebsd": os.TempDir(),
	}
	for goos, want := range cases {
		if got := jobLockDir(goos); got != want {
			t.Errorf("jobLockDir(%q) = %q, want %q", goos, got, want)
		}
	}
	if got, want := filepath.Dir(jobLockPath("alerts")), jobLockDir(runtime.GOOS); got != want {
		t.Errorf("jobLockPath dir = %q, want %q", got, want)
	}
	if got := filepath.Base(jobLockPath("alerts")); got != "heartdesk-job-alerts.lock" {
		t.Errorf("jobLockPath base = %q, want heartdesk-job-alerts.lock", got)
	}
}

// TestExecuteTakesJobLockOutsideLinux は、Linux 以外で scheduler がジョブを動かすとき
// （RunJob → execute の実際の順序）に、鍵の WARN を出さず、実行中は同じジョブの鍵が
// ほかから取れない（二重起動の防止が効く）ことを見る。
// Linux は本物の /var/lock を使うので、ここでは触らない（置き場の選び方は上のテストで見る）。
func TestExecuteTakesJobLockOutsideLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux の鍵の置き場は /var/lock（このテストは一時フォルダの側を見る）")
	}
	tmp := t.TempDir()
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, tmp)
	}
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	if got := os.TempDir(); got != tmp {
		t.Fatalf("os.TempDir() = %q, want %q (the test could not redirect the temp folder)", got, tmp)
	}

	const id = "lock_dir_test_job"
	t.Cleanup(func() {
		registryMu.Lock()
		delete(jobDefs, id)
		registryMu.Unlock()
	})
	var heldErr error
	RegisterJob(&JobDef{
		ID:       id,
		Category: CategoryDaemon,
		Handler: func(context.Context, *config.SchedulerConfig) error {
			release, err := filelock.TryAcquire(jobLockPath(id))
			if release != nil {
				release()
			}
			heldErr = err
			return nil
		},
	})

	var logs bytes.Buffer
	s := NewScheduler(&config.SchedulerConfig{}, log.New(&logs, "", 0))
	if err := s.RunJob(context.Background(), id); err != nil {
		t.Fatalf("RunJob: %v", err)
	}

	if strings.Contains(logs.String(), "lock acquire failed") {
		t.Errorf("scheduler warned about the job lock: %s", logs.String())
	}
	if !errors.Is(heldErr, filelock.ErrLocked) {
		t.Errorf("while the job runs its lock must be held, TryAcquire returned %v", heldErr)
	}
	if _, err := os.Stat(filepath.Join(tmp, "heartdesk-job-"+id+".lock")); err != nil {
		t.Errorf("lock file not in the temp folder: %v", err)
	}
}
