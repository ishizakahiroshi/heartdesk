package daemon

import (
	"context"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// CheckPeer は、もう 1 台の中央（[peer]）が動いているかを 1 回見る。
// 判定と知らせの正本は internal/alerts/peer.go。設定は RunAlerts と同じく読み直す。
func CheckPeer(ctx context.Context, _ *config.SchedulerConfig) error {
	appCfg, err := config.LoadAppConfigForTenant(heartdesk.Env("HEARTDESK_TENANT_ID"))
	if err != nil {
		return err
	}
	return alerts.CheckPeer(ctx, appCfg)
}
