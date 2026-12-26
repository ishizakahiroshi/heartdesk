package alerts

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 家の網のルールも、lan_watch を送るサーバーが無い間は「知らせ先が無い」に数えない（egress_rules_test.go と
// 同じ理由）。egress だけを送っているサーバーがあっても同じ。
func TestLanRulesNeedADestinationOnlyWhenRecorded(t *testing.T) {
	e := setupPeer(t, "")
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	writeFile(t, e.cfg.Alerts.RulesFile, `{"smtp":{"smtp_host":"mail.example.com","smtp_user":"u","smtp_pass":"synthetic","smtp_from":"m@example.com"},
		"recipients":[{"name":"a","email":"a@example.com","rules":{"access_changed":true,"state_changed_unattended":true,"state_gap":true,"agent_silent":true,"peer_monitor_down":true,
		"egress_new_peer":true,"egress_volume":true,"egress_scan":true,"egress_gap":true}}]}`)
	if err := os.MkdirAll(filepath.Join(heartdesk.Path("data/egress_log"), "alpha-vps-one"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	if missing, _ := NoDestination(); len(missing) != 0 || !ReadDuty().Destination || LanRecorded() {
		t.Fatalf("before any lan_watch: missing = %v, duty = %+v", missing, ReadDuty())
	}
	if err := os.MkdirAll(filepath.Join(heartdesk.Path("data/lan_log"), "alpha-vps-one"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	if missing, _ := NoDestination(); !slices.Equal(missing, slices.Sorted(slices.Values(lanRules))) || ReadDuty().Destination {
		t.Fatalf("after the first lan_watch: missing = %v, duty = %+v", missing, ReadDuty())
	}
}

func TestLanRulesGoToLineByDefault(t *testing.T) {
	for _, id := range lanRules {
		if !slices.Contains(lineDefaultRules, id) || !defaultRules[id].Enabled || !heldForPeer(id) || RuleLabel(id) == id {
			t.Errorf("%s: line %v, on %v, held by the standby %v, label %q", id, slices.Contains(lineDefaultRules, id), defaultRules[id].Enabled, heldForPeer(id), RuleLabel(id))
		}
	}
}

// 家の網の知らせは、外へ出た通信の知らせと、1 日の数を分け合う。
func TestLanAlertsShareTheDailyNumbers(t *testing.T) {
	e, add, _ := oneCenter(t)
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	// 静かな組: 全部で 2 通。同じサーバーの次は 12 時間あける。
	add("egress_new_peer", "one egress", "n1")
	step(0, "one egress: n1.")
	add("lan_new_device", "one lan_watch", "n2")
	step(time.Hour, "one lan_watch: n2.")
	add("lan_new_device", "one lan_watch", "n3")
	add("egress_volume", "two egress", "n4")
	step(13 * time.Hour)
	step(20*time.Hour, "one lan_watch: n3 waited.", "two egress: n4 waited.")

	// 急ぐ組: 抜けは、2 種類を合わせて 2 通まで。調べて回る動きに 1 通が残る。
	add("egress_gap", "one egress", "u1")
	step(21*time.Hour, "one egress: u1.")
	add("lan_gap", "one lan_watch", "u2")
	step(22*time.Hour, "one lan_watch: u2.")
	add("lan_gap", "two lan_watch", "u3")
	step(23 * time.Hour)
	add("lan_sweep", "three lan_watch", "u4")
	step(24*time.Hour, "three lan_watch: u4.")
	add("lan_knock", "four lan_watch", "u5") // 4 通目は、次の日
	step(25 * time.Hour)
	step(44*time.Hour, "two lan_watch: u3 waited.", "four lan_watch: u5 waited.")
}

// 調べて回る側も、合わせて 2 通まで。1 台では、種類が違っても 2 通まで。
func TestLanAlertsLeaveRoomForTheOthers(t *testing.T) {
	e, add, _ := oneCenter(t)
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	add("lan_sweep", "one", "u1")
	add("lan_knock", "one", "u2")
	step(0, "one: u1,u2.") // 2 つのルールの 1 通も、片方の側だけ
	add("egress_scan", "two", "u3")
	step(time.Hour, "two: u3.")
	// 「調べて回る動き」だけの通は 2 通まで。ただし、その日まだ 1 通も出していないサーバーの 1 通目は待たせない
	// （家の機器が 2 回騒いだだけで、ほかのサーバーの分を次の日に回させない）。
	add("lan_knock", "one", "u4")
	step(2 * time.Hour)
	add("egress_scan", "three", "u5")
	step(3*time.Hour, "three: u5.")
	add("lan_sweep", "four", "u6")
	step(4 * time.Hour) // 全部で 3 通は、だれの 1 通目でも超えない
	add("lan_gap", "five", "u7")
	step(5 * time.Hour)
	if st := ReadState(StatePath(e.cfg)).DigestPaces["urgent"]; st.Sent != 3 || st.Alone["egress_scan"] != 3 || len(st.Alone) != 1 {
		t.Fatalf("%+v", st)
	}
	step(20*time.Hour, "one: u4 waited.", "four: u6 waited.", "five: u7 waited.")
	// 「抜け」の側は、1 通目でも 2 通まで。
	for i, group := range []string{"six", "seven", "eight"} {
		add("lan_gap", group, fmt.Sprintf("g%d", i))
	}
	step(44*time.Hour, "eight: g2.", "seven: g1.")
	add("lan_sweep", "nine", "u8")
	step(45*time.Hour, "nine: u8.")
	step(68*time.Hour, "six: g0 waited.")
}

// メモリ・ディスクの知らせと「抜け」が続いても、「調べて回る動き」の 1 通目はその日のうちに届く。
func TestResourceAlertsAndGapsLeaveRoomForAScan(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	p, _ := paceOf(RuleAgentResourceHigh)
	for name, first := range map[string][]string{
		"two about resources": {RuleAgentResourceHigh, RuleAgentResourceHigh},
		"one of each":         {RuleAgentResourceHigh, "egress_gap"},
		"the other way":       {"lan_gap", RuleAgentResourceHigh},
	} {
		st := &AlertState{DigestPaces: map[string]*PaceState{}}
		pace := st.pace(p.name)
		for i, rule := range first {
			d := Digest{Group: fmt.Sprintf("g%d", i)}
			if !pace.open(p, d, []string{rule}, now) {
				t.Fatalf("%s: message %d is held back", name, i+1)
			}
			pace.sent(p, d, []string{rule}, now)
		}
		for _, rule := range []string{RuleAgentResourceHigh, "egress_gap", "lan_gap"} {
			if pace.open(p, Digest{Group: "g9"}, []string{rule}, now) {
				t.Errorf("%s: a third message about %s", name, rule)
			}
		}
		for _, rule := range []string{"egress_scan", "lan_sweep", "lan_knock"} {
			if !pace.open(p, Digest{Group: "g9"}, []string{rule}, now) {
				t.Errorf("%s: %s is held back", name, rule)
			}
		}
	}
}

// 1 台で 1 日に 2 通まで、の 1 台は、外へ出た通信と家の網を合わせて数える。乗っ取られた 1 台が、両方で 3 通を
// 使い切れないように。
func TestOneServerHasTwoMessagesForBothKinds(t *testing.T) {
	e, add, _ := oneCenter(t)
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	add("egress_scan", "noisy egress", "u1")
	step(0, "noisy egress: u1.")
	add("lan_gap", "noisy lan_watch", "u2")
	step(time.Hour, "noisy lan_watch: u2.")
	add("lan_sweep", "noisy lan_watch", "u3")
	add("egress_gap", "noisy egress", "u4")
	step(2 * time.Hour)
	add("lan_sweep", "quiet lan_watch", "u5")
	step(3*time.Hour, "quiet lan_watch: u5.")
	if st := ReadState(StatePath(e.cfg)).DigestPaces["urgent"]; st.Groups["noisy"] != 2 || st.Groups["quiet"] != 1 || len(st.Groups) != 2 {
		t.Fatalf("%+v", st.Groups)
	}
	step(20*time.Hour, "noisy egress: u4 waited.", "noisy lan_watch: u3 waited.")
}

// 前の版の状態のファイルでは、1 台の数の名前が「<端末> egress」になっている。上げた日も、数え直しにならない。
func TestPaceReadsTheOldNamesOfTheServers(t *testing.T) {
	e, add, _ := oneCenter(t)
	writeFile(t, StatePath(e.cfg), `{"digest_paces":{"urgent":{"day":"`+paceDay(e.now)+`","sent":1,"groups":{"one egress":1},"alone":{"egress_gap":1},"last":{"one egress":"`+e.now.Add(-time.Hour).Format(time.RFC3339)+`"}}}}`)
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	add("egress_scan", "one egress", "u1")
	step(0, "one egress: u1.")
	add("egress_scan", "one egress", "u2")
	add("lan_sweep", "one lan_watch", "u3")
	step(time.Hour)
	if st := ReadState(StatePath(e.cfg)).DigestPaces["urgent"]; st.Sent != 2 || st.Groups["one"] != 2 || len(st.Groups) != 1 {
		t.Fatalf("%+v", st)
	}
	step(20*time.Hour, "one egress: u2 waited.", "one lan_watch: u3 waited.")
}

// 出どころ（設定の変化・外へ出た通信・家の網）が別でも、長く待った分から送る。先に登録した出どころに毎日新しい分が
// あっても、あとの出どころの分は待ち続けない。上限の無い知らせの順番は変わらない。
func TestTheLongestWaitComesFirstAcrossSources(t *testing.T) {
	for _, rules := range [][2]string{{"egress_new_peer", "lan_new_device"}, {"egress_scan", "lan_sweep"}} {
		t.Run(rules[1], func(t *testing.T) {
			e, _, _ := oneCenter(t)
			items := map[string][]string{} // Group → まだ知らせていない物
			source := func(rule string, groups ...string) registeredDigestSource {
				return registeredDigestSource{rules: []string{rule}, collect: func(_ *config.AppConfig, st DigestStatus) (out []Digest, err error) {
					for _, group := range groups {
						d := Digest{Group: group}
						var names []string
						for _, name := range items[group] {
							if !st.Done(rule, name) {
								d.Items, names = append(d.Items, DigestItem{rule, name}), append(names, name)
							}
						}
						text := group + ": " + strings.Join(names, ",") + "."
						d.Message = func(bool) string { return text }
						out = append(out, d)
					}
					return out, nil
				}}
			}
			sourcesMu.Lock()
			digestSources = []registeredDigestSource{source("access_changed", "z-keys", "a-keys"), source(rules[0], "traffic-1", "traffic-2", "traffic-3"), source(rules[1], "home")}
			sourcesMu.Unlock()
			told := -1
			for day := range 4 {
				e.at(time.Duration(day) * 24 * time.Hour)
				for _, group := range []string{"traffic-1", "traffic-2", "traffic-3", "z-keys", "a-keys"} { // 毎日、新しい分
					items[group] = append(items[group], group+"-"+string(rune('a'+day)))
				}
				if day == 0 {
					items["home"] = []string{"found"}
				}
				e.run(t)
				sent := e.notifier.take()
				if len(sent) < 4 || !strings.Contains(sent[0], "z-keys: ") || !strings.Contains(sent[1], "a-keys: ") {
					t.Fatalf("day %d: the changes of the settings must come first, in their order: %q", day, sent)
				}
				if told < 0 && slices.ContainsFunc(sent, func(m string) bool { return strings.Contains(m, "home: found.") }) {
					told = day
				}
			}
			if told != 1 {
				t.Fatalf("the finding of the home network was told on day %d, want the next day", told)
			}
		})
	}
}
