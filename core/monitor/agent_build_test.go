package monitor

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

const fixtureMonitorRev = "0123456789abcdef0123456789abcdef01234567"

func TestAgentBuildFromRawStates(t *testing.T) {
	cases := []struct {
		name, raw, monitor string
		want               agentBuildView
	}{
		{"same full", `{"revision":"0123456789abcdef0123456789abcdef01234567","modified":false,"heartpost_version":"v0.3.6"}`, fixtureMonitorRev,
			agentBuildView{Revision: "0123456789ab", Heartpost: "v0.3.6", State: agentBuildSame}},
		{"same short prefix", `{"revision":"0123456789ab"}`, fixtureMonitorRev,
			agentBuildView{Revision: "0123456789ab", State: agentBuildSame}},
		{"different", `{"revision":"fedcba9876543210fedcba9876543210fedcba98","modified":true,"heartpost_version":"v0.3.0"}`, fixtureMonitorRev,
			agentBuildView{Revision: "fedcba987654", Modified: true, Heartpost: "v0.3.0", State: agentBuildDifferent}},
		{"monitor unknown", `{"revision":"fedcba9876543210fedcba9876543210fedcba98"}`, "",
			agentBuildView{Revision: "fedcba987654", State: agentBuildMonitorUnknown}},
		{"no revision (built without VCS)", `{"revision":"","heartpost_version":"v0.3.6"}`, fixtureMonitorRev,
			agentBuildView{Heartpost: "v0.3.6", State: agentBuildUnknown}},
		{"collector failure", `{"_error":"synthetic"}`, fixtureMonitorRev, agentBuildView{State: agentBuildUnknown}},
		{"null", `null`, fixtureMonitorRev, agentBuildView{State: agentBuildUnknown}},
		{"not json", `{`, fixtureMonitorRev, agentBuildView{State: agentBuildUnknown}},
		{"wrong type", `{"revision":123}`, fixtureMonitorRev, agentBuildView{State: agentBuildUnknown}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := agentBuildFromRaw(json.RawMessage(tc.raw), tc.monitor); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Values from an agent reach the page only when they have the expected shape.
func TestAgentBuildRejectsInjectedValues(t *testing.T) {
	for _, raw := range []string{
		`{"revision":"0123456789ab\n<script>","heartpost_version":"v0.3.6"}`,
		`{"revision":"0123456789AB"}`,
		`{"revision":"0123456789ab x"}`,
	} {
		if got := agentBuildFromRaw(json.RawMessage(raw), fixtureMonitorRev); got.Revision != "" || got.State != agentBuildUnknown {
			t.Fatalf("%s: got %+v, want an unknown state without a revision", raw, got)
		}
	}
	got := agentBuildFromRaw(json.RawMessage(`{"revision":"0123456789ab","heartpost_version":"v0.3.6\"><img src=x>"}`), fixtureMonitorRev)
	if got.Heartpost != "" || got.State != agentBuildSame {
		t.Fatalf("got %+v, want the version dropped and the revision kept", got)
	}
}

func TestVendorAgentsReportsBuildDrift(t *testing.T) {
	ids := []string{"t9-vps-same", "t9-vps-stale", "t9-rental-old", "t9-vps-silent"}
	agentLastSeenMu.Lock()
	saved := map[string]map[string]json.RawMessage{}
	for _, id := range ids {
		if prev, ok := agentLatestCollectors[id]; ok {
			saved[id] = prev
		}
	}
	agentLatestCollectors["t9-vps-same"] = map[string]json.RawMessage{agentBuildCollector: json.RawMessage(`{"revision":"` + fixtureMonitorRev + `","heartpost_version":"v0.3.6"}`)}
	agentLatestCollectors["t9-vps-stale"] = map[string]json.RawMessage{agentBuildCollector: json.RawMessage(`{"revision":"fedcba9876543210fedcba9876543210fedcba98","heartpost_version":"v0.3.0"}`)}
	agentLatestCollectors["t9-rental-old"] = map[string]json.RawMessage{"host": json.RawMessage(`{}`)} // an agent from before agent_build
	agentLastSeenMu.Unlock()
	oldRev := monitorRevisionFunc
	monitorRevisionFunc = func() string { return fixtureMonitorRev }
	t.Cleanup(func() {
		monitorRevisionFunc = oldRev
		agentLastSeenMu.Lock()
		defer agentLastSeenMu.Unlock()
		for _, id := range ids {
			if prev, ok := saved[id]; ok {
				agentLatestCollectors[id] = prev
			} else {
				delete(agentLatestCollectors, id)
			}
		}
	})

	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{}}
	for _, id := range ids {
		cfg.Agents[id] = config.AgentConfig{AgentLabel: id, AgentType: "vps"}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	resp, ok := GetVendorAgents(r, cfg).(vendorAgentsResp)
	if !ok {
		t.Fatalf("unexpected response %#v", GetVendorAgents(r, cfg))
	}
	if resp.MonitorRevision != "0123456789ab" {
		t.Fatalf("monitor revision = %q", resp.MonitorRevision)
	}
	if got := onlyFixtureAgents(resp.BuildDifferent); !reflect.DeepEqual(got, []string{"t9-vps-stale"}) {
		t.Fatalf("different = %v", resp.BuildDifferent)
	}
	if got := onlyFixtureAgents(resp.BuildUnknown); !reflect.DeepEqual(got, []string{"t9-rental-old", "t9-vps-silent"}) {
		t.Fatalf("unknown = %v", resp.BuildUnknown)
	}
	states := map[string]string{}
	for _, row := range resp.Agents {
		if strings.HasPrefix(row.AgentID, "t9-") {
			states[row.AgentID] = row.BuildState
		}
	}
	want := map[string]string{"t9-vps-same": agentBuildSame, "t9-vps-stale": agentBuildDifferent, "t9-rental-old": agentBuildUnknown, "t9-vps-silent": agentBuildUnknown}
	if !reflect.DeepEqual(states, want) {
		t.Fatalf("states = %v, want %v", states, want)
	}

	// Other roles still get nothing.
	r2 := httptest.NewRequest("GET", "/", nil)
	r2 = r2.WithContext(context.WithValue(r2.Context(), middleware.RoleKey, string(auth.RoleTenantAdmin)))
	if _, ok := GetVendorAgents(r2, cfg).(vendorAgentsResp); ok {
		t.Fatal("non-vendor role received the agent list")
	}
}

// onlyFixtureAgents keeps this test independent of agents left in the shared state by other tests.
func onlyFixtureAgents(ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if strings.HasPrefix(id, "t9-") {
			out = append(out, id)
		}
	}
	return out
}
