package monitor

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// [[egress.web_crawlers]] に書いた利用者は、外の Web へ多くつないでも知らせない。ほかの動きは、書いていない時と同じ。
func TestEgressWebCrawlers(t *testing.T) {
	many := func(at time.Time, user string, ports ...int) []egEvent {
		var out []egEvent
		for i := range 40 {
			out = append(out, egNew(at, user, fmt.Sprintf("198.18.%d.5", i), ports[i%len(ports)], ""))
		}
		return out
	}
	at := stateT0.Add(7 * egDay)
	hour := at.Add(-time.Hour)
	scan, news, volume := []string{ruleEgressScan}, []string{ruleEgressNewPeer}, []string{ruleEgressVolume}
	both := []string{ruleEgressScan, ruleEgressNewPeer}
	for _, c := range []struct {
		name          string
		events        []egEvent
		plain, listed []string // 書いていない時・書いた時に出る知らせ
	}{
		{"web only", append(many(at, "bob", 80, 443), egBurst(at, "bob", 140, 139, 2, 0)), news, nil},
		{"a few new web peers", many(at, "bob", 443)[:3], news, nil},
		{"new peers seen only in the totals", []egEvent{egTotal(hour, "bob", "198.18.7.5", 443, 900)}, news, nil},
		{"another user", append(many(at, "carol", 443), egBurst(at, "carol", 45, 45, 1, 0)), news, news},
		{"name lookups", append(many(at, "bob", 53), egBurst(at, "bob", 45, 45, 1, 0)), news, news},
		{"another port", []egEvent{egNew(at, "bob", "198.18.1.5", 22, "")}, news, news},
		{"inside", []egEvent{egNew(at, "bob", "fd00::7:9", 443, "")}, news, news},
		{"many inside", append(many(at, "bob", 443), egBurst(at, "bob", 45, 45, 1, 30)), both, scan},
		{"web and remote logins", append(many(at, "bob", 443, 22), egBurst(at, "bob", 45, 45, 2, 0)), both, both},
		{"ports that are not known", append(many(at, "bob", 443), egBurst(at, "bob", 45, 45, 2, 0)), both, scan},
		{"too many hosts", append(many(at, "bob", 443), egBurst(at, "bob", 900, 501, 1, 0)), both, scan},
		{"a large amount", []egEvent{egTotal(hour, "bob", "198.18.200.5", 443, 200*egMiB)}, volume, volume},
	} {
		for _, listed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", c.name, listed), func(t *testing.T) {
				_, done := egLearned(t, egTotal(stateT0.Add(-2*time.Hour), "bob", "198.18.200.5", 443, 900))
				cfg, want := egConfig(7), c.plain
				if listed {
					cfg.Egress.WebCrawlers = []config.WebCrawlerConfig{{AgentID: stateTestAgent, User: "bob"}}
					want = c.listed
				}
				egSendRaw(t, cfg, at, egRaw(t, at, nil, c.events...))
				if msg, rules := egAlerts(t, at, done); !slices.Equal(rules, want) {
					t.Fatalf("%v, want %v: %s", rules, want, msg)
				}
				if got := egCurrent(t).known(); got < 2 && c.name != "a large amount" { // 知らせなくても、相手は覚える
					t.Fatalf("%d peers are learned", got)
				}
			})
		}
	}
}

// 記録と覚えた相手は、書いても書かなくても同じ。
func TestEgressWebCrawlersKeepTheRecord(t *testing.T) {
	var peers []map[string]*egressPeer
	for _, crawlers := range [][]config.WebCrawlerConfig{nil, {{AgentID: stateTestAgent, User: "bob"}}} {
		at, _ := egLearned(t)
		cfg := egConfig(7)
		cfg.Egress.WebCrawlers = crawlers
		egSendRaw(t, cfg, at, egRaw(t, at, nil, egNew(at, "bob", "198.18.1.5", 443, ""), egBurst(at, "bob", 45, 45, 1, 0)))
		for _, event := range []string{egressEventNew, egressEventBurst} {
			if rows := egLog(t); !slices.ContainsFunc(rows, func(r egressLogRow) bool { return r.Event == event && r.User == "bob" }) {
				t.Fatalf("%s is not in the record: %+v", event, rows)
			}
		}
		peers = append(peers, egCurrent(t).Peers)
	}
	if !reflect.DeepEqual(peers[0], peers[1]) {
		t.Fatalf("%v\n%v", peers[0], peers[1])
	}
}

// 見て回る相手だけで 1 人分の枠を使い切っても、その利用者のほかの動きは名指しで知らせる。
func TestEgressWebCrawlerCannotUseUpTheTable(t *testing.T) {
	at, done := egLearned(t)
	cfg := egConfig(7)
	cfg.Egress.WebCrawlers = []config.WebCrawlerConfig{{AgentID: stateTestAgent, User: "bob"}}
	for r := range 3 {
		var events []egEvent
		for i := range 2000 {
			n := r*2000 + i
			events = append(events, egNew(at, "bob", fmt.Sprintf("2001:db8:%x::5", n+1), 443, ""))
		}
		egSendRaw(t, cfg, at, egRaw(t, at, nil, events...))
	}
	if msg, rules := egAlerts(t, at, done); len(rules) > 0 {
		t.Fatalf("the crawler alone: %v %s", rules, msg)
	}
	if got := egCurrent(t).known(); got > egressMaxPeersPerUser || got < egressMaxPeersPerUser-egressEvict {
		t.Fatalf("%d peers are learned", got)
	}
	egSendRaw(t, cfg, at, egRaw(t, at, nil, egNew(at, "bob", "203.0.113.5", 22, ""), egNew(at, "bob", "fd00::7:9", 22, ""),
		egTotal(at.Add(-time.Hour), "bob", "203.0.113.5", 22, 900*egMiB)))
	msg, rules := egAlerts(t, at, done)
	if !slices.Equal(rules, []string{ruleEgressVolume, ruleEgressNewPeer}) {
		t.Fatalf("%v %s", rules, msg)
	}
	egWant(t, msg, "203.0.113.5", "fd00::7:9")
}
