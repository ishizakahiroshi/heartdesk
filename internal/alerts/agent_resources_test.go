package alerts

import (
	"bytes"
	"log"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func resourceConfig(ids ...string) *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.Alerts.AgentResources = ids
	return cfg
}

// 書けるのは、サーバーの報告から分かる指標だけ。ほかの名前は、ログに 1 行だけ出して無視する。
func TestAgentResourceMetrics(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	names := func(cfg *config.AppConfig) (out []string) {
		for _, def := range AgentResourceMetrics(cfg) {
			out = append(out, def.ID)
		}
		return out
	}
	for range 3 {
		got := names(resourceConfig("disk_high", "self_memory_high", " memory_high ", "disk_high", "no_such_metric"))
		if !slices.Equal(got, []string{"memory_high", "disk_high"}) {
			t.Fatalf("metrics = %v", got)
		}
	}
	for _, id := range []string{"self_memory_high", "no_such_metric"} {
		if n := strings.Count(logged.String(), `"`+id+`"`); n != 1 {
			t.Errorf("%s is in the log %d times:\n%s", id, n, logged.String())
		}
	}
	if got := names(resourceConfig()); got != nil || AgentResourceMetrics(nil) != nil {
		t.Errorf("without the setting: %v", got)
	}
}

// 設定を書かなければ起きないので、「知らせ先が無い」に数えない（数えると、2 台目の中央が控えるのをやめる）。
func TestAgentResourceRuleNeedsADestinationOnlyWhenConfigured(t *testing.T) {
	e := setupPeer(t, "")
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	writeFile(t, e.cfg.Alerts.RulesFile, `{"smtp":{"smtp_host":"mail.example.com","smtp_user":"u","smtp_pass":"synthetic","smtp_from":"m@example.com"},
		"recipients":[{"name":"a","email":"a@example.com","rules":{"access_changed":true,"state_changed_unattended":true,"state_gap":true,"agent_silent":true,"peer_monitor_down":true}}]}`)
	for _, ids := range [][]string{nil, {"no_such_metric"}} {
		e.cfg.Alerts.AgentResources = ids
		e.run(t)
		if missing, _ := NoDestination(); len(missing) != 0 || !ReadDuty().Destination {
			t.Fatalf("agent_resources = %v: missing = %v, duty = %+v", ids, missing, ReadDuty())
		}
	}
	e.cfg.Alerts.AgentResources = []string{"disk_high"}
	e.run(t)
	if missing, _ := NoDestination(); !slices.Equal(missing, []string{RuleAgentResourceHigh}) || ReadDuty().Destination {
		t.Fatalf("configured: missing = %v, duty = %+v", missing, ReadDuty())
	}
}

// LINE の既定に入り、もう 1 台の中央が知らせている間は控え、1 日の数は「調べて回る動き」などと分け合う。
// この中央の機械だけを見る memory_high・disk_high は、今までどおり控えない。
func TestAgentResourceRuleIsWiredLikeTheOthers(t *testing.T) {
	id := RuleAgentResourceHigh
	pace, paced := paceOf(id)
	if !slices.Contains(lineDefaultRules, id) || !defaultRules[id].Enabled || !heldForPeer(id) || RuleLabel(id) == id || !paced || pace.name != "urgent" {
		t.Errorf("line %v, on %v, held %v, label %q, pace %q", slices.Contains(lineDefaultRules, id), defaultRules[id].Enabled, heldForPeer(id), RuleLabel(id), pace.name)
	}
	perDay := 0
	for _, p := range digestPaces {
		perDay += p.perDay
	}
	if perDay != 5 {
		t.Errorf("%d messages a day, want 5", perDay)
	}
	if heldForPeer("memory_high") || heldForPeer("disk_high") {
		t.Error("the alerts about this machine must not be held")
	}
}

// 設定の見本の [line] rules は、書かないときに送るルールと同じ並びにする。見本を写して使う人が、足りない名前の
// せいで「知らせ先が無い」中央を作ると、もう 1 台が控えるのをやめ、どの知らせも 2 通ずつ届く。
func TestExampleListsEveryLineRule(t *testing.T) {
	raw, err := os.ReadFile("../../examples/config/config.toml.example")
	if err != nil {
		t.Fatal(err)
	}
	_, line, _ := strings.Cut(string(raw), "\n# [line]\n# rules = [")
	line, _, _ = strings.Cut(line, "]")
	var listed []string
	for _, id := range strings.Split(line, ",") {
		listed = append(listed, strings.Trim(strings.TrimSpace(id), `"`))
	}
	want := slices.Clone(lineDefaultRules)
	slices.Sort(listed)
	slices.Sort(want)
	if !slices.Equal(listed, want) {
		t.Errorf("the example lists %q\nwant %q", listed, want)
	}
}
