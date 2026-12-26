package ondemand

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// 画面からの実行で要求の ctx が切れていても（タブを閉じた・プロキシが接続を閉じた）、
// メンテナンスモードの解除は切れていない ctx で、上限時間つきで呼ぶ。
func TestMaintenanceOffRunsAfterRequestContextIsCanceled(t *testing.T) {
	var gotErr error
	var gotDeadline bool
	var gotArgs []string
	orig := runMaintenanceCmd
	runMaintenanceCmd = func(ctx context.Context, _ io.Writer, name string, args ...string) error {
		gotErr = ctx.Err()
		_, gotDeadline = ctx.Deadline()
		gotArgs = append([]string{name}, args...)
		return nil
	}
	t.Cleanup(func() { runMaintenanceCmd = orig })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := maintenanceOff(ctx, io.Discard); err != nil {
		t.Fatal(err)
	}
	if gotErr != nil {
		t.Fatalf("maintenance OFF ran with a canceled context: %v", gotErr)
	}
	if !gotDeadline {
		t.Fatal("maintenance OFF context has no deadline")
	}
	if len(gotArgs) == 0 || gotArgs[len(gotArgs)-1] != "--off" {
		t.Fatalf("unexpected command: %v", gotArgs)
	}
}

func TestMaintenanceOffTimeoutIsBounded(t *testing.T) {
	if maintenanceOffTimeout <= 0 || maintenanceOffTimeout > 10*time.Minute {
		t.Fatalf("maintenanceOffTimeout = %v", maintenanceOffTimeout)
	}
}

// 表示を入れられなかった控えは、後始末でも触らない。
func TestBackupWithoutMaintenanceDoesNotSwitchItOff(t *testing.T) {
	useMaintenanceTestHost(t)
	orig := runMaintenanceCmd
	t.Cleanup(func() { runMaintenanceCmd = orig })
	calls := 0
	runMaintenanceCmd = func(context.Context, io.Writer, string, ...string) error {
		calls++
		return errors.New("synthetic failure")
	}
	holdMaintenance(context.Background(), io.Discard, func(string, string) {})()
	if calls != 1 {
		t.Errorf("occ was called %d times, want 1", calls)
	}
}

// ログを書けなくても、入れた表示は戻す。
func TestBackupSwitchesMaintenanceOffWhenTheLogCannotBeWritten(t *testing.T) {
	useMaintenanceTestHost(t)
	on := false
	orig := runMaintenanceCmd
	t.Cleanup(func() { runMaintenanceCmd = orig })
	runMaintenanceCmd = func(_ context.Context, w io.Writer, name string, args ...string) error {
		_, err := io.WriteString(w, fakeMaintenanceMode(&on, name+" "+strings.Join(args, " ")))
		return err // 本物と同じく、出力を書けなければ失敗を返す
	}
	holdMaintenance(context.Background(), fullDisk{}, func(string, string) {})()
	if on {
		t.Error("Nextcloud stays in maintenance mode")
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("synthetic: no space left") }
