package monitor

import (
	"net/http"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auditdb"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
)

type vendorDashboardRecentEntry struct {
	Ts       string `json:"ts"`
	Action   string `json:"action"`
	TenantID string `json:"tenant_id"`
	AgentID  string `json:"agent_id"`
	Actor    string `json:"actor"`
	Reason   string `json:"reason,omitempty"`
}

type vendorDashboardResp struct {
	TenantCount        int                          `json:"tenant_count"`
	AgentCount         int                          `json:"agent_count"`
	ActiveLicenseCount int                          `json:"active_license_count"`
	RevokedCount       int                          `json:"revoked_count"`
	Audit24hCount      int64                        `json:"audit_24h_count"`
	RecentLedger       []vendorDashboardRecentEntry `json:"recent_ledger"`
}

func GetVendorDashboard(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}

	lst, ok := currentLedgerStore()
	if !ok {
		return map[string]interface{}{"error": "ledger unavailable (DB 未初期化)"}
	}

	entries, err := lst.ListLedgerAcrossTenants(r.Context())
	if err != nil {
		return map[string]interface{}{"error": "ledger: " + err.Error()}
	}

	revokedCount := 0
	for _, e := range entries {
		if e.Action == "revoke" {
			revokedCount++
		}
	}
	activeCount := countActiveLicenses(entries)

	recent := entries
	if len(recent) > 10 {
		recent = recent[:10]
	}
	recentOut := make([]vendorDashboardRecentEntry, 0, len(recent))
	for _, e := range recent {
		recentOut = append(recentOut, vendorDashboardRecentEntry{
			Ts:       e.Timestamp.In(heartdesk.JST()).Format(time.RFC3339),
			Action:   e.Action,
			TenantID: e.TenantID,
			AgentID:  e.AgentID,
			Actor:    ledgerStr(e.Actor),
			Reason:   ledgerStr(e.Reason),
		})
	}

	var audit24h int64
	if auditdb.Enabled() {
		from24h := time.Now().Add(-24 * time.Hour).In(heartdesk.JST()).Format(time.RFC3339)
		res, _ := auditdb.Query(auditdb.QueryParams{From: from24h, Limit: 1})
		audit24h = res.Total
	}

	// テナント数・Agent数は config + agentLastSeen から集計（台帳ではなく実態ベース）
	tenantsResp := buildVendorTenantsResp(appCfg)
	tenantCount := len(tenantsResp.Tenants)
	agentCount := 0
	for _, t := range tenantsResp.Tenants {
		agentCount += len(t.Agents)
	}

	return vendorDashboardResp{
		TenantCount:        tenantCount,
		AgentCount:         agentCount,
		ActiveLicenseCount: activeCount,
		RevokedCount:       revokedCount,
		Audit24hCount:      audit24h,
		RecentLedger:       recentOut,
	}
}

// ledgerActionOfflineIssue はオフライン発行の台帳の種類（通常の発行は "issue"）。
const ledgerActionOfflineIssue = "offline_issue"

// isLedgerIssueAction は、台帳の種類が発行（通常・オフライン）かを返す。
func isLedgerIssueAction(action string) bool {
	return action == "issue" || action == ledgerActionOfflineIssue
}

// countActiveLicenses は agent ごとに最後の発行（issue / offline_issue）か revoke を見て、最後が発行の agent を数える。
// 同じ agent への再発行は同じ鍵になるので 1 本と数え、失効の重複で負にもならない。
// オフライン発行も、その agent の有効なライセンスとして数える。
// 前後は台帳の ID（挿入順）で決める（issued_at は同じ時刻が並ぶことがあるため）。
func countActiveLicenses(entries []store.LedgerEntry) int {
	type last struct {
		id     int64
		action string
	}
	byAgent := make(map[string]last)
	for _, e := range entries {
		if !isLedgerIssueAction(e.Action) && e.Action != "revoke" {
			continue
		}
		key := e.TenantID + "\x00" + e.AgentID
		if cur, ok := byAgent[key]; ok && cur.id > e.ID {
			continue
		}
		byAgent[key] = last{id: e.ID, action: e.Action}
	}
	n := 0
	for _, l := range byAgent {
		if isLedgerIssueAction(l.action) {
			n++
		}
	}
	return n
}
