package monitor

import (
	"os"
	"path/filepath"
	"strings"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// isKnownAgentTenant は、認証前の入口（agent report / license verify / heartbeat）が
// テナント設定を読む前に、そのテナントを運用者が用意したものかを確かめる。
// 知らないテナントの設定は読まず、キャッシュにも入れない（要求の数でキャッシュが増えないようにする）。
//
// 知っているテナント:
//   - DefaultTenantID と稼働中のテナント（HEARTDESK_TENANT_ID）
//   - tenants.toml に tenant_id があるもの
//   - 設定ディレクトリに tenants/<id>/ が実在するもの
//   - 既定・稼働中テナントの設定（agent / agent_keys / aggregator_agent_keys / agent_allowed_ips）に
//     "<id>-" で始まる agent_id があるもの（集約構成）
//   - 埋め込み側の Options.ConfigLoader がテナントの正本のとき、その loader が読めるもの
//     （読めないテナントはエラーを返す約束。キャッシュの外で読み、失敗はキャッシュに入れない）
//
// tenantID は validateAgentIDTenant を通した値であること。
func isKnownAgentTenant(tenantID string) bool {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return false
	}
	anchors := []string{config.DefaultTenantID}
	if running := config.ResolveTenantID(heartdesk.Env("HEARTDESK_TENANT_ID")); running != config.DefaultTenantID {
		anchors = append(anchors, running)
	}
	for _, a := range anchors {
		if tenantID == a {
			return true
		}
	}
	if routing.GetTenantByID(tenantID) != nil {
		return true
	}
	if fi, err := os.Stat(filepath.Join(heartdesk.ConfigDir(), "tenants", tenantID)); err == nil && fi.IsDir() {
		return true
	}
	prefix := tenantID + "-"
	for _, a := range anchors {
		cfg, err := config.CachedAppConfigForTenant(a)
		if err != nil || cfg == nil {
			continue
		}
		if configHasAgentPrefix(cfg, prefix) {
			return true
		}
	}
	if config.RuntimeLoaderServesTenants() {
		if config.IsAppConfigCached(tenantID) {
			return true
		}
		// キャッシュの書き込みロックを持たずに読む（読めないテナントで他の要求を待たせない）。
		// 読めたら、呼び出し側の CachedAppConfigForTenant が初回だけもう一度読んで保持する。
		cfg, err := config.LoadAppConfigForTenant(tenantID)
		return err == nil && cfg != nil
	}
	return false
}

func configHasAgentPrefix(cfg *config.AppConfig, prefix string) bool {
	for id := range cfg.Agents {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	for id := range cfg.AgentKeys {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	for id := range cfg.AggregatorAgentKeys {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	for id := range cfg.AgentAllowedIPs {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}
