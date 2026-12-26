package alerts

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// 外へ出た通信のルールを足した版に上げただけでは、何も変わらない。宛先が受け取るルールを選んでいると、
// 新しいルールには知らせ先が無いが、egress を送る端末が無ければ起きないので、「知らせ先が無い」に数えない
// （数えると、2 台目の中央が控えるのをやめて、どの知らせも 2 通ずつ届く）。
func TestEgressRulesNeedADestinationOnlyWhenRecorded(t *testing.T) {
	e := setupPeer(t, "")
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	writeFile(t, e.cfg.Alerts.RulesFile, `{"smtp":{"smtp_host":"mail.example.com","smtp_user":"u","smtp_pass":"synthetic","smtp_from":"m@example.com"},
		"recipients":[{"name":"a","email":"a@example.com","rules":{"access_changed":true,"state_changed_unattended":true,"state_gap":true,"agent_silent":true,"peer_monitor_down":true}}]}`)
	e.run(t)
	if missing, _ := NoDestination(); len(missing) != 0 || !ReadDuty().Destination || EgressRecorded() {
		t.Fatalf("before any egress: missing = %v, duty = %+v", missing, ReadDuty())
	}
	if err := os.MkdirAll(filepath.Join(heartdesk.Path("data/egress_log"), "alpha-vps-one"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	missing, _ := NoDestination()
	want := slices.Sorted(slices.Values(egressRules))
	if !slices.Equal(missing, want) || ReadDuty().Destination {
		t.Fatalf("after the first egress: missing = %v, duty = %+v", missing, ReadDuty())
	}
}

func TestEgressRulesGoToLineByDefault(t *testing.T) {
	for _, id := range egressRules {
		if !slices.Contains(lineDefaultRules, id) || !defaultRules[id].Enabled || !heldForPeer(id) || RuleLabel(id) == id {
			t.Errorf("%s: line %v, on %v, held by the standby %v, label %q", id, slices.Contains(lineDefaultRules, id), defaultRules[id].Enabled, heldForPeer(id), RuleLabel(id))
		}
	}
}
