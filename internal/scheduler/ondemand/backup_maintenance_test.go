package ondemand

import (
	"context"
	"io"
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
