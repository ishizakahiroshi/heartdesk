package monitor

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// vendorServerHealthRow は Vendor Console 「サーバー健全性」カードの 1 行。
type vendorServerHealthRow struct {
	AgentID        string   `json:"agent_id"`
	TenantID       string   `json:"tenant_id"`
	Label          string   `json:"label"`
	SSLDays        int      `json:"ssl_days"`
	SSLExpiry      string   `json:"ssl_expiry"`
	SSLUnavailable bool     `json:"ssl_unavailable"`
	KernelOutdated bool     `json:"kernel_outdated"`
	KernelCurrent  string   `json:"kernel_current"`
	KernelLatest   string   `json:"kernel_latest"`
	HeldCount      int      `json:"held_count"`
	HeldPackages   []string `json:"held_packages,omitempty"`
	UpdateCount    int      `json:"update_count"`
	HasData        bool     `json:"has_data"`
	HasUpdatesData bool     `json:"has_updates_data"`
	// SecurityCount は更新のうち Ubuntu のセキュリティの修正（*-security）の件数。
	SecurityCount int `json:"security_count"`
	// UpdateListError は Agent が更新の一覧を読めなかったときの理由（読めたときは空）。
	UpdateListError string `json:"update_list_error,omitempty"`
	// UpdateListFailed は一覧を読めなかった（件数の 0 は「更新なし」ではない）。
	UpdateListFailed bool `json:"update_list_failed,omitempty"`
}

type vendorServerHealthResp struct {
	Rows []vendorServerHealthRow `json:"rows"`
}

// vendorVPSAgents は Vendor Console が対象にする台（config に登録済みの VPS）を、
// テナント・agent ID の順に返す。「サーバー健全性」と「CVE で当たる台を調べる」が使う。
func vendorVPSAgents(appCfg *config.AppConfig) []vendorAgentRef {
	var entries []vendorAgentRef
	if appCfg != nil {
		for agentID, cfg := range appCfg.Agents {
			if config.NormalizeAgentType(cfg.AgentType) != "vps" {
				continue
			}
			label := cfg.AgentLabel
			if label == "" {
				label = agentID
			}
			entries = append(entries, vendorAgentRef{agentID: agentID, label: label})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		ti := tenantIDFromAgentIDVendor(entries[i].agentID)
		tj := tenantIDFromAgentIDVendor(entries[j].agentID)
		if ti != tj {
			return ti < tj
		}
		return entries[i].agentID < entries[j].agentID
	})
	return entries
}

// GetVendorCVECheck は Vendor Console 向けに、?cve= の CVE 番号について各台の判定を返す。
func GetVendorCVECheck(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}
	return checkCVEForAgents(r.Context(), r.URL.Query().Get("cve"), vendorVPSAgents(appCfg))
}

// GetVendorServerHealth は Vendor Console 向けに全 VPS エージェントの
// SSL 残日数・カーネル更新状況・apt hold 状態を集約して返す。
func GetVendorServerHealth(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}

	entries := vendorVPSAgents(appCfg)
	rows := make([]vendorServerHealthRow, 0, len(entries))
	for _, e := range entries {
		row := vendorServerHealthRow{
			AgentID:  e.agentID,
			TenantID: tenantIDFromAgentIDVendor(e.agentID),
			Label:    e.label,
		}

		// HasData: agentLastSeen に存在するか
		if seen := GetAgentLastSeenByID(e.agentID); seen != nil {
			row.HasData = true
		}

		// SSL collector データ
		if raw, ok := GetAgentLatestCollector(e.agentID, "ssl"); ok && len(raw) > 0 && string(raw) != "null" {
			var ssl struct {
				SSLExpiry string `json:"ssl_expiry"`
				SSLDays   int    `json:"ssl_days"`
			}
			if err := json.Unmarshal(raw, &ssl); err == nil {
				row.SSLDays = ssl.SSLDays
				row.SSLExpiry = ssl.SSLExpiry
			}
		} else {
			row.SSLUnavailable = true
		}

		// updates collector データ（カーネル・held）
		if raw, ok := GetAgentLatestCollector(e.agentID, "updates"); ok && len(raw) > 0 && string(raw) != "null" {
			if u, ok := updatesDataFromRaw(raw); ok {
				row.HasUpdatesData = true
				row.KernelOutdated = u.KernelOutdated
				row.KernelCurrent = u.KernelCurrent
				row.KernelLatest = u.KernelLatest
				row.HeldCount = u.HeldCount
				row.HeldPackages = u.HeldPackages
				row.UpdateCount = u.UpdateCount
				row.SecurityCount = u.SecurityCount
				if u.UpdateListStatus == "error" {
					row.UpdateListFailed = true
					row.UpdateListError = knownUpdateListError(u.UpdateListError)
				}
			}
		}

		rows = append(rows, row)
	}

	return vendorServerHealthResp{Rows: rows}
}
