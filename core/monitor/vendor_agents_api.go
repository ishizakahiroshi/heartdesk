package monitor

import (
	"net/http"
	"sort"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

type vendorAgentRow struct {
	AgentID    string `json:"agent_id"`
	TenantID   string `json:"tenant_id"`
	Label      string `json:"label"`
	AgentType  string `json:"agent_type"`
	ReceivedAt string `json:"received_at"`
	MinutesAgo int    `json:"minutes_ago"`
	HasData    bool   `json:"has_data"`
	Status     string `json:"status"` // "ok" | "alert" | "unknown"（applyLastSeen）
	// Agent が報告したビルド（agent_build）と、Monitor 自身のビルドとの比べ。
	BuildRevision  string `json:"build_revision"`  // 先頭 12 桁。分からなければ空
	BuildModified  bool   `json:"build_modified"`  // コミットしていない変更を含むビルドか
	BuildHeartpost string `json:"build_heartpost"` // その Agent の heartpost の版
	BuildState     string `json:"build_state"`     // same | different | unknown | monitor_unknown
}

type vendorAgentsResp struct {
	Agents []vendorAgentRow `json:"agents"`
	// MonitorRevision は、この Monitor のバイナリの commit（先頭 12 桁）。分からなければ空。
	MonitorRevision string `json:"monitor_revision"`
	// BuildDifferent・BuildUnknown は、Monitor と版が違う Agent と、版の分からない Agent の ID。
	// 配り漏れの Agent を、表を見なくても上に名指しで出すために使う。
	BuildDifferent []string `json:"build_different"`
	BuildUnknown   []string `json:"build_unknown"`
}

func GetVendorAgents(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}

	agentMap := map[string]vendorAgentRow{}

	if appCfg != nil {
		for agentID, cfg := range appCfg.Agents {
			label := cfg.AgentLabel
			if label == "" {
				label = agentID
			}
			agentMap[agentID] = vendorAgentRow{
				AgentID:   agentID,
				TenantID:  tenantIDFromAgentIDVendor(agentID),
				Label:     label,
				AgentType: cfg.AgentType,
				Status:    "unknown",
			}
		}
	}

	// agentLastSeen にいるが config にないエージェントも追加
	for _, seen := range agentLastSeenSnapshot() {
		if _, exists := agentMap[seen.AgentID]; !exists {
			agentMap[seen.AgentID] = vendorAgentRow{
				AgentID:   seen.AgentID,
				TenantID:  tenantIDFromAgentIDVendor(seen.AgentID),
				Label:     seen.AgentLabel,
				AgentType: seen.AgentType,
			}
		}
	}

	// 最終報告状況を反映
	monitorRev := monitorRevisionFunc()
	agents := make([]vendorAgentRow, 0, len(agentMap))
	for _, row := range agentMap {
		build := agentBuildForAgent(row.AgentID, monitorRev)
		row.BuildRevision = build.Revision
		row.BuildModified = build.Modified
		row.BuildHeartpost = build.Heartpost
		row.BuildState = build.State
		if seen := GetAgentLastSeenByID(row.AgentID); seen != nil {
			cell := vendorTenantsAgentCell{
				AgentID:   row.AgentID,
				Label:     row.Label,
				AgentType: row.AgentType,
			}
			cell = applyLastSeen(cell, seen, appCfg)
			row.ReceivedAt = cell.ReceivedAt
			row.MinutesAgo = cell.MinutesAgo
			row.HasData = cell.HasData
			row.Status = cell.Status
			if cell.Label != "" {
				row.Label = cell.Label
			}
			if cell.AgentType != "" {
				row.AgentType = cell.AgentType
			}
		}
		row.Label = markRevoked(row.AgentID, row.Label)
		agents = append(agents, row)
	}

	sort.Slice(agents, func(i, j int) bool {
		if agents[i].TenantID != agents[j].TenantID {
			return agents[i].TenantID < agents[j].TenantID
		}
		return agents[i].AgentID < agents[j].AgentID
	})

	resp := vendorAgentsResp{Agents: agents, MonitorRevision: shortRevision(monitorRev), BuildDifferent: []string{}, BuildUnknown: []string{}}
	for _, row := range agents {
		switch row.BuildState {
		case agentBuildDifferent:
			resp.BuildDifferent = append(resp.BuildDifferent, row.AgentID)
		case agentBuildUnknown:
			resp.BuildUnknown = append(resp.BuildUnknown, row.AgentID)
		}
	}
	return resp
}
