package monitor

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// Vendor Console の 2 つの表（テナント × Agent・Agent 一覧）は、黙っている台を ok と出さず、
// 「止まった」の線が死活のカードと同じになる。
func TestVendorTablesUseTheReportLine(t *testing.T) {
	isolateAgentMemory(t)
	now := time.Now()
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{}}
	cfg.AgentHealth.RentalAlertMin = 60
	agents := []struct {
		id, typ string
		ago     time.Duration
		status  string
	}{
		{"alpha-vps-fresh", "vps", time.Minute, "ok"},
		{"alpha-vps-within", "vps", 14 * time.Minute, "ok"}, // 線（15 分）の内
		{"alpha-vps-late", "vps", 16 * time.Minute, "alert"},
		{"alpha-vps-gone", "vps", 15 * 24 * time.Hour, "alert"},
		{"beta-rental-within", "rental", 40 * time.Minute, "ok"}, // 種類ごとの線（60 分）の内
		{"beta-rental-late", "rental", 61 * time.Minute, "alert"},
	}
	agentLastSeenMu.Lock()
	for _, a := range agents {
		cfg.Agents[a.id] = config.AgentConfig{AgentID: a.id, AgentType: a.typ}
		agentLastSeen[a.id] = &AgentLastSeen{AgentID: a.id, AgentType: a.typ, ReceivedAt: now.Add(-a.ago).Format(time.RFC3339)}
	}
	// 設定に無い台（集約で届く台）と、時刻の読めない台。
	agentLastSeen["gamma-vps-gone"] = &AgentLastSeen{AgentID: "gamma-vps-gone", AgentType: "vps", ReceivedAt: now.Add(-48 * time.Hour).Format(time.RFC3339)}
	agentLastSeen["gamma-vps-broken"] = &AgentLastSeen{AgentID: "gamma-vps-broken", AgentType: "vps", ReceivedAt: "not-a-time"}
	agentLastSeenMu.Unlock()
	cfg.Agents["beta-vps-never"] = config.AgentConfig{AgentID: "beta-vps-never", AgentType: "vps"}

	type cell struct {
		status  string
		minutes int
	}
	want := map[string]cell{
		"gamma-vps-gone":   {"alert", 48 * 60},
		"gamma-vps-broken": {"unknown", 0},
		"beta-vps-never":   {"unknown", 0},
	}
	for _, a := range agents {
		want[a.id] = cell{a.status, int(a.ago / time.Minute)}
	}

	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	tenants, ok := GetVendorTenantsForRequest(r, cfg).(vendorTenantsResp)
	if !ok {
		t.Fatal("no tenant table")
	}
	list, ok := GetVendorAgents(r, cfg).(vendorAgentsResp)
	if !ok {
		t.Fatal("no agent table")
	}
	gotTenants, gotAgents := map[string]cell{}, map[string]cell{}
	for _, row := range tenants.Tenants {
		for _, c := range row.Agents {
			gotTenants[c.AgentID] = cell{c.Status, c.MinutesAgo}
		}
	}
	for _, row := range list.Agents {
		gotAgents[row.AgentID] = cell{row.Status, row.MinutesAgo}
	}
	alive := map[string]bool{}
	for _, row := range GetAgentStatusForConfig(cfg) {
		alive[row.AgentID] = !row.IsAlert
	}
	for id, w := range want {
		if gotTenants[id] != w {
			t.Errorf("tenant table %s = %+v, want %+v", id, gotTenants[id], w)
		}
		if gotAgents[id] != w {
			t.Errorf("agent table %s = %+v, want %+v", id, gotAgents[id], w)
		}
		if up, listed := alive[id]; listed && up != (gotAgents[id].status == "ok") {
			t.Errorf("%s: the status card says up=%v but the table says %s", id, up, gotAgents[id].status)
		}
	}
}

// 最後の受信は、読むたびに経過分を数える（受け取ったときの 0 分のままにしない）。
func TestAgentLastSeenCountsMinutesWhenRead(t *testing.T) {
	isolateAgentMemory(t)
	const id = "alpha-vps-gone"
	updateAgentLastSeenFields(id, "Host Alpha", "vps", time.Now().Add(-15*24*time.Hour).Format(time.RFC3339), nil)
	const want = 15 * 24 * 60
	if got := GetAgentLastSeenByID(id).MinutesAgo; got != want {
		t.Errorf("minutes = %d, want %d", got, want)
	}
	if rows := agentLastSeenSnapshot(); len(rows) != 1 || rows[0].MinutesAgo != want {
		t.Errorf("snapshot = %+v, want %d minutes", rows, want)
	}
}
