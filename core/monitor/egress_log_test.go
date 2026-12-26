package monitor

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 外へ出た通信の、覚え方・数え方・置き場。値はどれも作り物。

type egEvent = map[string]any

const (
	egDay = 24 * time.Hour
	egMiB = int64(1) << 20
)

// egSeq は、試験の中で同じ id を 2 回使わないための番号。
var egSeq int

func egID() string { egSeq++; return fmt.Sprintf("%016x", egSeq) }

func egNew(at time.Time, user, ip string, port int, program string) egEvent {
	return egEvent{"id": egID(), "ts": at.Format(time.RFC3339), "event": "egress_new", "user": user, "proto": "tcp", "ip": ip, "port": port, "program": program, "packets": 12, "bytes": 3400}
}

// egTotal は、hour から 1 時間の合計（その 1 時間が終わった時に出る）。
func egTotal(hour time.Time, user, ip string, port int, bytes int64) egEvent {
	return egEvent{"id": egID(), "ts": hour.Add(time.Hour).Format(time.RFC3339), "event": "egress_total", "hour": hour.Format(time.RFC3339), "user": user, "proto": "tcp", "ip": ip, "port": port, "program": "example-agent", "packets": 900, "bytes": bytes}
}

func egBurst(at time.Time, user string, peers, hosts, ports, inside int) egEvent {
	return egEvent{"id": egID(), "ts": at.Format(time.RFC3339), "event": "egress_burst", "user": user, "new_peers": peers, "hosts": hosts, "ports": ports, "inside": inside}
}

func egCounting(at time.Time, reason string) egEvent {
	return egEvent{"id": egID(), "ts": at.Format(time.RFC3339), "event": "egress_counting", "reason": reason}
}

// egRaw は collectors.egress を作る。over で項目を差し替える（nil なら消す）。
func egRaw(t *testing.T, observed time.Time, over map[string]any, events ...egEvent) json.RawMessage {
	t.Helper()
	if events == nil {
		events = []egEvent{}
	}
	body := map[string]any{"schema_version": 1, "observed_at": observed.Format(time.RFC3339), "status": "ok", "counting_since": stateT0.Add(-time.Hour).Format(time.RFC3339), "full": false, "events": events}
	for k, v := range over {
		if body[k] = v; v == nil {
			delete(body, k)
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func egConfig(learnDays int) *config.AppConfig {
	cfg := stateAlertConfig(stateTestAgent, "alpha-vps-silent")
	cfg.Egress.LearnDays = &learnDays
	return cfg
}

func egSendRaw(t *testing.T, cfg *config.AppConfig, received time.Time, raw json.RawMessage) {
	t.Helper()
	if err := saveAgentEgress(cfg, stateRecord(received, map[string]json.RawMessage{egressCollector: raw})); err != nil {
		t.Fatalf("saveAgentEgress: %v", err)
	}
}

// egSend は、見てすぐ届いた報告 1 通を取り込む（覚える期間は 7 日）。
func egSend(t *testing.T, at time.Time, events ...egEvent) {
	t.Helper()
	egSendRaw(t, egConfig(7), at, egRaw(t, at, nil, events...))
}

func egCurrent(t *testing.T) *egressCurrent {
	t.Helper()
	p, err := egressPathsFor(stateTestAgent)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := readEgressCurrent(p, stateTestAgent)
	if err != nil || cur == nil {
		t.Fatalf("current: %v %v", cur, err)
	}
	return cur
}

func egLog(t *testing.T) []egressLogRow {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(egressRoot(), stateTestAgent, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	var out []egressLogRow
	for _, f := range files {
		out = append(out, decodeJSONLines[egressLogRow](readFile(t, f))...)
	}
	return out
}

// egAlerts は、done を知らせ済みとして評価し、出た知らせ（多くて 1 通）の本文とルールを返して、done に足す。
func egAlerts(t *testing.T, now time.Time, done map[string]bool, off ...string) (message string, rules []string) {
	t.Helper()
	old := stateEventsNow
	stateEventsNow = func() time.Time { return now }
	defer func() { stateEventsNow = old }()
	digests, err := EgressAlertDigests(egConfig(7), alerts.DigestStatus{
		Enabled: func(rule string) bool { return !slices.Contains(off, rule) },
		Done:    func(rule, id string) bool { return done[rule+"|"+id] },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(digests) == 0 {
		return "", nil
	}
	if len(digests) > 1 || digests[0].Group == stateTestAgent || !strings.HasPrefix(digests[0].Group, stateTestAgent) {
		t.Fatalf("one server must get one message, counted apart from the settings changes: %+v", digests)
	}
	for _, item := range digests[0].Items {
		rules = appendNew(rules, item.RuleID)
		done[item.RuleID+"|"+item.ID] = true
	}
	return digests[0].Message(false), rules
}

func egWant(t *testing.T, message string, parts ...string) {
	t.Helper()
	if len(parts) == 0 && message != "" {
		t.Fatalf("unexpected message: %s", message)
	}
	for _, part := range parts {
		if !strings.Contains(message, part) {
			t.Fatalf("message lacks %q: %q", part, message)
		}
	}
}

// ---- 覚える ----

func TestEgressPeerUnits(t *testing.T) {
	setupState(t)
	// 172.32.0.9 と 100.128.0.1 は、「中」の範囲のすぐ外（境目の確かめ）。
	for ip, want := range map[string]string{
		"203.0.113.5": "203.0.113.0/24", "10.1.2.3": "10.1.2.3 in", "172.16.0.9": "172.16.0.9 in", "172.32.0.9": "172.32.0.0/24", "192.168.1.5": "192.168.1.5 in", // secrets-scan: allow（「中」の範囲の確かめ。作り物の番地）
		"100.64.0.1": "100.64.0.1 in", "100.128.0.1": "100.128.0.0/24", "169.254.1.1": "169.254.1.1 in", "2001:db8:1:2::5": "2001:db8:1::/48",
		"fd00::7": "fd00::7 in", "fe80::1%eth0": "fe80::1 in", "::ffff:10.1.2.3": "10.1.2.3 in", "::ffff:203.0.113.9": "203.0.113.0/24", // secrets-scan: allow（「中」の範囲の確かめ。作り物の番地）
	} {
		raw, _ := json.Marshal(egNew(min0(0), "root", ip, 443, "p"))
		ev, ok := decodeEgressEvent(raw, min0(0))
		got := ev.peer
		if ev.inside {
			got += " in"
		}
		if !ok || got != want {
			t.Errorf("%s = %q (%v), want %q", ip, got, ok, want)
		}
	}
}

// 覚える期間は知らせず、終わったら 1 回だけ言い、そのあとの初めての相手を 1 回だけ知らせる。
func TestEgressLearnsThenReportsNewPeers(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	for d := 0; d < 6; d++ {
		egSend(t, stateT0.Add(time.Duration(d)*egDay), egNew(stateT0.Add(time.Duration(d)*egDay), "root", fmt.Sprintf("198.18.%d.7", d), 443, "example-agent"))
	}
	if msg, _ := egAlerts(t, stateT0.Add(6*egDay), done); msg != "" {
		t.Fatalf("reported while learning: %s", msg)
	}
	end := stateT0.Add(7 * egDay)
	egSend(t, end.Add(-time.Minute))
	if msg, _ := egAlerts(t, end.Add(-time.Minute), done); msg != "" {
		t.Fatalf("finished early: %s", msg)
	}
	egSend(t, end)
	msg, rules := egAlerts(t, end, done)
	if want := "Host Alphaの、外へ出る通信の相手を覚え終わりました（6 組）。ここからは、初めての相手に通信が出たら知らせます"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressNewPeer}) {
		t.Fatalf("%q %v", msg, rules)
	}

	at := end.Add(time.Hour)
	egSend(t, at, egNew(at, "root", "203.0.113.5", 443, "example-agent"))
	msg, rules = egAlerts(t, at, done)
	if want := "Host Alphaから、初めての相手に通信が出ました: 203.0.113.5 の 443 番（Web）（root・example-agent）。12 回・3 KB。覚えている相手は 7 組です"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressNewPeer}) {
		t.Fatalf("%q %v", msg, rules)
	}

	// 同じ相手・同じ /24 の別の番地・1 時間の合計では、もう知らせない。
	egSend(t, at.Add(time.Minute), egNew(at.Add(time.Minute), "root", "203.0.113.5", 443, ""), egNew(at.Add(time.Minute), "root", "203.0.113.77", 443, ""))
	egSend(t, at.Add(2*time.Hour), egTotal(at, "root", "203.0.113.5", 443, 5000))
	if msg, _ := egAlerts(t, at.Add(2*time.Hour), done); msg != "" {
		t.Fatalf("a known peer was reported: %s", msg)
	}
	// 番号・利用者・種類が違えば、別の組。網の中の相手は 1 台ずつ。
	at = at.Add(3 * time.Hour)
	udp := egNew(at, "root", "203.0.113.5", 8443, "")
	udp["proto"] = "udp"
	egSend(t, at, egNew(at, "root", "203.0.113.5", 22, "ssh"), egNew(at, "bob", "203.0.113.5", 443, ""), udp, egNew(at, "root", "100.64.1.5", 80, ""), egNew(at, "root", "100.64.1.6", 80, ""))
	msg, _ = egAlerts(t, at, done)
	egWant(t, msg, "初めての相手 5 組に通信が出ました", "の 22 番（遠隔操作）（root・ssh、12 回・3 KB）", "443 番（Web）（bob、", "8443 番（UDP）（root、", "100.64.1.6（家や会社の網の中） の 80 番", "覚えている相手は 12 組です")
	if strings.Contains(msg, "ほか") {
		t.Fatalf("all five fit: %s", msg)
	}
}

// 期間の始まりは初めて届いた時刻で、読み直しても・まとめて遅れて届いても変わらない。期間の中か外かは、出来事の時刻で見る。
func TestEgressLearningUsesTheTimeOfTheEvent(t *testing.T) {
	setupState(t)
	egSend(t, stateT0, egNew(stateT0, "root", "198.51.100.7", 443, "a"))
	end := stateT0.Add(7 * egDay)

	// 中央が、終わりの前の日から 3 日止まっていた。古い順に、まとめて届く。
	back := end.Add(2 * egDay)
	inside, outside := end.Add(-3*time.Hour), end.Add(3*time.Hour)
	egSendRaw(t, egConfig(7), back, egRaw(t, inside, nil, egNew(inside, "root", "192.0.2.10", 443, "")))
	if c := egCurrent(t); !c.LearnedAt.IsZero() {
		t.Fatal("learning ended before the reports of the learning days arrived")
	}
	egSendRaw(t, egConfig(7), back, egRaw(t, outside, nil, egNew(outside, "root", "203.0.113.5", 443, "")))
	msg, _ := egAlerts(t, back, map[string]bool{})
	egWant(t, msg, "覚え終わりました（2 組）", "初めての相手に通信が出ました: 203.0.113.5 の 443 番", "この報告はあとから届きました")
	if strings.Contains(msg, "192.0.2.10") {
		t.Fatalf("a peer of the learning days was reported: %s", msg)
	}
	if c := egCurrent(t); !c.FirstAt.Equal(stateT0) {
		t.Fatalf("first = %v", c.FirstAt)
	}

	// 信じられないほど古い時刻を名乗っても、覚える期間の中には入れない。先の時刻も使わない。
	late := stateT0.Add(12 * egDay)
	egSend(t, late, egNew(stateT0.Add(egDay), "root", "198.18.114.5", 443, ""), egNew(late.Add(300*egDay), "root", "198.18.115.5", 443, ""))
	msg, _ = egAlerts(t, late, map[string]bool{})
	egWant(t, msg, "198.18.114.5", "198.18.115.5")
	for _, p := range egCurrent(t).Peers {
		if p.First.After(late) || p.Last.After(late) {
			t.Fatalf("a time in the future was kept: %+v", p)
		}
	}
}

func TestEgressLearnDays(t *testing.T) {
	t.Run("zero means no learning", func(t *testing.T) {
		setupState(t)
		egSendRaw(t, egConfig(0), min0(1), egRaw(t, min0(0), nil, egNew(min0(0), "root", "203.0.113.5", 443, "")))
		msg, _ := egAlerts(t, min0(1), map[string]bool{})
		egWant(t, msg, "初めての相手に通信が出ました: 203.0.113.5")
		if strings.Contains(msg, "覚え終わり") {
			t.Fatalf("nothing was learned: %s", msg)
		}
	})
	t.Run("a longer period resumes the learning", func(t *testing.T) {
		setupState(t)
		egSend(t, stateT0)
		at := stateT0.Add(8 * egDay)
		egSend(t, at)
		done := map[string]bool{}
		if msg, _ := egAlerts(t, at, done); !strings.Contains(msg, "覚え終わりました（0 組）") {
			t.Fatalf("%q", msg)
		}
		egSendRaw(t, egConfig(14), at.Add(time.Hour), egRaw(t, at.Add(time.Hour), nil, egNew(at.Add(time.Hour), "root", "203.0.113.5", 443, "")))
		if msg, _ := egAlerts(t, at.Add(time.Hour), done); msg != "" {
			t.Fatalf("still learning: %s", msg)
		}
		at = stateT0.Add(14 * egDay)
		egSendRaw(t, egConfig(14), at, egRaw(t, at, nil))
		if msg, _ := egAlerts(t, at, done); !strings.Contains(msg, "覚え終わりました（1 組）") {
			t.Fatalf("%q", msg)
		}
	})
	t.Run("cutting it short ends it", func(t *testing.T) {
		setupState(t)
		egSend(t, stateT0, egNew(stateT0, "root", "203.0.113.5", 443, ""))
		egSendRaw(t, egConfig(0), min0(60), egRaw(t, min0(60), nil))
		if msg, _ := egAlerts(t, min0(60), map[string]bool{}); !strings.Contains(msg, "覚え終わりました（1 組）") {
			t.Fatalf("%q", msg)
		}
	})
}

// egLearned は、覚える期間が終わった端末を用意して、そのあとの時刻（ちょうどの時）と、済んだ知らせを返す。
func egLearned(t *testing.T, events ...egEvent) (time.Time, map[string]bool) {
	t.Helper()
	setupState(t)
	egSend(t, stateT0, append([]egEvent{egCounting(stateT0, "first")}, events...)...)
	at := stateT0.Add(7 * egDay)
	egSend(t, at)
	done := map[string]bool{}
	if msg, _ := egAlerts(t, at, done); !strings.Contains(msg, "覚え終わりました") {
		t.Fatalf("setup: %q", msg)
	}
	return at, done
}

// ---- 二重・順番 ----

// 同じ報告が何回届いても、どの順に届いても、覚えた相手の表は同じになる。
func TestEgressOrderAndRepeatsDoNotMatter(t *testing.T) {
	var reports []json.RawMessage
	var arrive []time.Time
	for m := 0; m < 3; m++ {
		hour := stateT0.Add(time.Duration(m) * time.Hour)
		at := hour.Add(20 * time.Minute)
		reports = append(reports, egRaw(t, at, nil, egNew(at, "root", fmt.Sprintf("203.0.113.%d", m+1), 443, fmt.Sprintf("prog%d", m)), egNew(at.Add(-time.Minute), "bob", "100.64.1.9", 22, "")))
		// 同じ 1 時間の合計が、2 つの番地と 2 つの報告に分かれて届く。
		reports = append(reports, egRaw(t, hour.Add(61*time.Minute), nil, egTotal(hour, "root", "203.0.113.1", 443, int64(1000*(m+1))), egTotal(hour, "root", "203.0.113.200", 443, 500)))
		reports = append(reports, egRaw(t, hour.Add(62*time.Minute), nil, egTotal(hour, "root", "203.0.113.3", 443, 7)))
	}
	at := stateT0.Add(6 * time.Hour)
	for range reports {
		arrive = append(arrive, at)
	}
	shape := func() string {
		var out []string
		for key, p := range egCurrent(t).Peers {
			out = append(out, fmt.Sprintf("%s %s %s %s %s %d", key, p.IP, p.Program, p.First.Format(time.RFC3339), p.Last.Format(time.RFC3339), p.max()))
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	send := func(order []int) string {
		setupState(t)
		for _, i := range order {
			egSendRaw(t, egConfig(7), arrive[i], reports[i])
		}
		return shape()
	}
	want := send([]int{0, 1, 2, 3, 4, 5, 6, 7, 8})
	if !strings.Contains(want, "tcp|443|203.0.113.0/24|root") || !strings.Contains(want, " 3507") {
		t.Fatalf("table:\n%s", want)
	}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 12; round++ {
		order := append(rng.Perm(len(reports)), rng.Perm(len(reports))[:5]...)
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		if got := send(order); got != want {
			t.Fatalf("order %v:\n%s\nwant:\n%s", order, got, want)
		}
		seen := map[string]int{}
		for _, row := range egLog(t) {
			if seen[row.ID]++; seen[row.ID] > 1 && row.ID != "" {
				t.Fatalf("event %s was recorded twice", row.ID)
			}
		}
	}
}

// 合計が先に届いても、初めての相手は 1 回だけ知らせる。egress_new が届かなかった相手も、合計で分かる。
func TestEgressTotalBeforeNew(t *testing.T) {
	at, done := egLearned(t)
	seen := at.Add(10 * time.Minute)
	egSend(t, at.Add(61*time.Minute), egTotal(at, "root", "203.0.113.5", 443, 9000))
	if msg, _ := egAlerts(t, at.Add(61*time.Minute), done); !strings.Contains(msg, "初めての相手に通信が出ました: 203.0.113.5") {
		t.Fatalf("%q", msg)
	}
	egSendRaw(t, egConfig(7), at.Add(62*time.Minute), egRaw(t, seen, nil, egNew(seen, "root", "203.0.113.5", 443, "late-name")))
	if msg, _ := egAlerts(t, at.Add(62*time.Minute), done); msg != "" {
		t.Fatalf("reported twice: %s", msg)
	}
	for _, p := range egCurrent(t).Peers {
		if !p.First.Equal(seen) || !p.Last.Equal(at.Add(time.Hour)) || p.Program != "example-agent" {
			t.Fatalf("peer = %+v", p)
		}
	}
}

// 覚える期間の最後の 1 時間の合計は、期間の中のことにしない（期間のあとに出たかもしれない）。
func TestEgressTotalAtTheEndOfLearning(t *testing.T) {
	setupState(t)
	first := stateT0.Add(30 * time.Minute)
	egSend(t, first)
	end := first.Add(7 * egDay) // 3:30
	hour := end.Add(-30 * time.Minute)
	egSend(t, hour.Add(61*time.Minute), egTotal(hour.Add(-time.Hour), "root", "198.51.100.7", 443, 10), egTotal(hour, "root", "203.0.113.5", 443, 10))
	msg, _ := egAlerts(t, hour.Add(61*time.Minute), map[string]bool{})
	egWant(t, msg, "初めての相手に通信が出ました: 203.0.113.5")
}

// ---- 量 ----

func TestEgressVolume(t *testing.T) {
	peer := func(hour time.Time, bytes int64) egEvent { return egTotal(hour, "root", "203.0.113.5", 443, bytes) }
	t.Run("the floor", func(t *testing.T) {
		at, done := egLearned(t, peer(stateT0.Add(-time.Hour), 1000))
		egSend(t, at.Add(61*time.Minute), peer(at, 50*egMiB))
		if msg, _ := egAlerts(t, at.Add(61*time.Minute), done); msg != "" {
			t.Fatalf("exactly 50 MiB: %s", msg)
		}
		egSend(t, at.Add(2*time.Hour), peer(at.Add(time.Hour), 250*egMiB))
		if msg, _ := egAlerts(t, at.Add(2*time.Hour), done); msg != "" {
			t.Fatalf("exactly 5 times: %s", msg)
		}
		egSend(t, at.Add(3*time.Hour), peer(at.Add(2*time.Hour), 1250*egMiB+1))
		msg, rules := egAlerts(t, at.Add(3*time.Hour), done)
		if want := "Host Alphaから、いつもより多い通信が出ました: 203.0.113.5 の 443 番（Web）（root・example-agent）へ 1/1 14:00 からの 1 時間に 1.2 GB（これまでの最大は 250 MB）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressVolume}) {
			t.Fatalf("%q %v", msg, rules)
		}
		// 覚えたあとは、同じ量では知らせない。
		egSend(t, at.Add(4*time.Hour), peer(at.Add(3*time.Hour), 1300*egMiB))
		if msg, _ := egAlerts(t, at.Add(4*time.Hour), done); msg != "" {
			t.Fatalf("the new maximum was not learned: %s", msg)
		}
	})
	t.Run("parts of one hour are added up", func(t *testing.T) {
		at, done := egLearned(t, peer(stateT0.Add(-time.Hour), 1000))
		half := peer(at, 30*egMiB)
		egSend(t, at.Add(61*time.Minute), half, egTotal(at.Add(-time.Hour), "root", "203.0.113.5", 443, 1))
		egSend(t, at.Add(62*time.Minute), half) // 送り直し
		if msg, _ := egAlerts(t, at.Add(62*time.Minute), done); msg != "" {
			t.Fatalf("a repeated part was counted twice: %s", msg)
		}
		egSend(t, at.Add(63*time.Minute), egTotal(at, "root", "203.0.113.99", 443, 21*egMiB))
		if msg, _ := egAlerts(t, at.Add(63*time.Minute), map[string]bool{}, ruleEgressNewPeer); !strings.Contains(msg, "1 時間に 51 MB（これまでの最大は ") {
			t.Fatalf("%q", msg)
		}
		egSend(t, at.Add(64*time.Minute), egTotal(at, "root", "203.0.113.100", 443, 10*egMiB))
		msg, _ := egAlerts(t, at.Add(64*time.Minute), done)
		if strings.Count(msg, "からの 1 時間に") != 1 || !strings.Contains(msg, "1 時間に 61 MB") {
			t.Fatalf("one hour is one item: %q", msg)
		}
	})
	t.Run("the learning days are silent but set the maximum", func(t *testing.T) {
		setupState(t)
		egSend(t, stateT0, peer(stateT0.Add(-2*time.Hour), 10))
		egSend(t, stateT0.Add(time.Hour), peer(stateT0, 100*egMiB))
		if msg, _ := egAlerts(t, stateT0.Add(time.Hour), map[string]bool{}); msg != "" {
			t.Fatalf("while learning: %s", msg)
		}
		at := stateT0.Add(8 * egDay)
		egSend(t, at.Add(time.Hour), peer(at, 400*egMiB))
		if msg, _ := egAlerts(t, at.Add(time.Hour), map[string]bool{}, ruleEgressNewPeer); msg != "" {
			t.Fatalf("4 times the maximum: %s", msg)
		}
	})
	t.Run("hours that arrive out of order", func(t *testing.T) {
		at, done := egLearned(t, peer(stateT0.Add(-time.Hour), 1000))
		egSend(t, at.Add(3*time.Hour), peer(at.Add(2*time.Hour), 2000))
		egSendRaw(t, egConfig(7), at.Add(3*time.Hour), egRaw(t, at.Add(time.Hour), nil, peer(at, 80*egMiB)))
		if msg, _ := egAlerts(t, at.Add(3*time.Hour), done); !strings.Contains(msg, "1/1 12:00 からの 1 時間に 80 MB") {
			t.Fatalf("%q", msg)
		}
		// 覚えておく時間の数を超えても、最大は忘れない。
		for h := 4; h < 12; h++ {
			egSend(t, at.Add(time.Duration(h)*time.Hour), peer(at.Add(time.Duration(h-1)*time.Hour), 3))
		}
		for _, p := range egCurrent(t).Peers {
			if p.max() != 80*egMiB || len(p.Hours) > egressHoursKeep {
				t.Fatalf("peer = %+v", p)
			}
		}
	})
}

// 相手を分けない行は、ふつうに現れるので、初めてでも知らせない。量は比べる（閉じ際に送る形の持ち出しは、ここに出る）。
func TestEgressRowsWithoutAPeer(t *testing.T) {
	at, done := egLearned(t, egNew(stateT0, "root", "203.0.113.5", 443, ""))
	group := func(hour time.Time, name, user string, bytes int64) egEvent {
		ev := egTotal(hour, user, "", 0, bytes)
		ev["program"], ev["proto"], ev["peers"] = name, "udp", 6
		return ev
	}
	now := at.Add(61 * time.Minute)
	egSend(t, now, group(at, "tailscale", "root", 90000), group(at, "overflow", "bob", 1000), group(at, "overflow", "", 1000), group(at, "unowned", "", 50*egMiB))
	if msg, _ := egAlerts(t, now, done); msg != "" {
		t.Fatalf("rows without a peer were reported as new peers: %s", msg)
	}
	if c := egCurrent(t); len(c.Peers) != 5 || c.known() != 1 {
		t.Fatalf("%d rows, %d peers", len(c.Peers), c.known())
	}
	v := egressPeersFor(map[string]string{stateTestAgent: ""}, 10, now)
	shown := map[string]string{}
	for _, p := range v.Peers {
		shown[p.Address] += p.User + ";"
	}
	if want := map[string]string{"203.0.113.5": "root;", "tailscale（相手をまとめた分）": "root;", "数えきれず、相手を分けていない分": shown["数えきれず、相手を分けていない分"], "持ち主の分からない分": "-;"}; !reflect.DeepEqual(shown, want) || v.Agents[0].Peers != 1 {
		t.Fatalf("screen = %v, %d peers", shown, v.Agents[0].Peers)
	}
	if u := shown["数えきれず、相手を分けていない分"]; u != "bob;-;" && u != "-;bob;" {
		t.Fatalf("users = %q", u)
	}

	now = now.Add(time.Hour)
	egSend(t, now, group(at.Add(time.Hour), "unowned", "", 250*egMiB+1), group(at.Add(time.Hour), "overflow", "bob", 60*egMiB))
	msg, rules := egAlerts(t, now, done)
	egWant(t, msg, "Host Alphaから、いつもより多い通信が出ました: 持ち主の分からない分が、1/1 13:00 からの 1 時間に 250 MB（これまでの最大は 50 MB）、数えきれず、相手を分けていない分（bob）が、1/1 13:00 からの 1 時間に 60 MB")
	if !reflect.DeepEqual(rules, []string{ruleEgressVolume}) {
		t.Fatalf("rules = %v", rules)
	}
}

// 何時間分かが 1 件になった量は、1 時間の量と比べず、最大にも入れない。相手は覚え、記録と画面には残す。
func TestEgressTotalOfManyHours(t *testing.T) {
	at, done := egLearned(t, egTotal(stateT0.Add(-time.Hour), "root", "203.0.113.5", 443, 1000))
	span := func(hour time.Time, ip string, hours any, bytes int64) egEvent {
		ev := egTotal(hour, "root", ip, 443, bytes)
		ev["hours"] = hours
		return ev
	}
	now := at.Add(3*time.Hour + time.Minute)
	egSend(t, now, span(at, "203.0.113.5", 3, 900*egMiB), span(at, "198.18.7.5", 2, 900*egMiB))
	msg, rules := egAlerts(t, now, done)
	egWant(t, msg, "初めての相手に通信が出ました: 198.18.7.5 の 443 番")
	if !reflect.DeepEqual(rules, []string{ruleEgressNewPeer}) {
		t.Fatalf("%v %s", rules, msg)
	}
	for _, p := range egCurrent(t).Peers {
		if p.Peer == "203.0.113.0/24" && (p.max() != 1000 || !p.Last.Equal(at.Add(3*time.Hour)) || p.Span == nil || p.Span.Hours != 3 || p.Span.Bytes != 900*egMiB) {
			t.Fatalf("peer = %+v", p)
		}
	}
	rows := egLog(t)
	if !slices.ContainsFunc(rows, func(r egressLogRow) bool { return r.Hours == 3 && r.Bytes == 900*egMiB }) {
		t.Fatal("the record does not say how many hours it covers")
	}
	v := egressPeersFor(map[string]string{stateTestAgent: ""}, 10, now).Peers
	if i := slices.IndexFunc(v, func(p EgressPeerView) bool { return p.Address == "203.0.113.5" }); v[i].MaxDisplay != "1000 バイト" || v[i].SpanDisplay != "1/1 12:00 から 3 時間分をまとめて 900 MB" {
		t.Fatalf("screen = %+v", v[i])
	}

	// 次の 1 時間は、前からの最大（1000 バイト）と比べる。1 時間分と書いてある物は、ふつうの合計。
	now = at.Add(4*time.Hour + time.Minute)
	egSend(t, now, span(at.Add(3*time.Hour), "203.0.113.5", 1, 60*egMiB))
	if msg, _ := egAlerts(t, now, done); !strings.Contains(msg, "1 時間に 60 MB（これまでの最大は 1000 バイト）") {
		t.Fatalf("%q", msg)
	}
	egSend(t, now, span(at, "198.18.8.5", -1, 1), span(at.Add(-9*egDay), "198.18.8.5", 193, 1), span(at.Add(-30*egDay), "198.18.8.5", int64(1)<<62, 1), span(at, "198.18.8.5", "3", 1), span(at, "198.18.8.5", 1.5, 1))
	if msg, _ := egAlerts(t, now, done); !strings.Contains(msg, "3 件が読めませんでした") || strings.Contains(msg, "198.18.8.5") {
		t.Fatalf("%q", msg)
	}
}

// ---- 置き場 ----

// 記録は 90 日で消し、覚えた相手は消さない。報告をやめた端末の記録も消す。
func TestEgressRetention(t *testing.T) {
	setupState(t)
	egSend(t, stateT0, egNew(stateT0, "root", "203.0.113.5", 443, ""))
	silent := filepath.Join(egressRoot(), "alpha-vps-gone")
	if err := os.MkdirAll(silent, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"2026-12-24.jsonl", "2026-12-26.jsonl", "current.json", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(silent, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	egSend(t, stateT0.Add(90*egDay)) // 12/25 の記録は 90 日前の日
	if n := len(egLog(t)); n != 2 {
		t.Fatalf("rows after 90 days = %d", n) // 始まりの status と egress_new
	}
	egSend(t, stateT0.Add(91*egDay))
	if n := len(egLog(t)); n != 0 {
		t.Fatalf("rows after 91 days = %d", n)
	}
	if n := len(egCurrent(t).Peers); n != 1 {
		t.Fatalf("learned peers after 91 days = %d", n)
	}
	left, _ := os.ReadDir(silent)
	var names []string
	for _, f := range left {
		names = append(names, f.Name())
	}
	if !reflect.DeepEqual(names, []string{"2026-12-26.jsonl", "current.json", "notes.txt"}) {
		t.Fatalf("left = %v", names)
	}
}

// 記録へ足したあとに落ちても、送り直しでちょうど 1 回数える。
func TestEgressSurvivesACrash(t *testing.T) {
	at, done := egLearned(t, egTotal(stateT0.Add(-time.Hour), "root", "203.0.113.5", 443, 1000))
	p, _ := egressPathsFor(stateTestAgent)
	saved := readFile(t, p.current)
	raw := egRaw(t, at.Add(61*time.Minute), nil, egTotal(at, "root", "203.0.113.5", 443, 40*egMiB), egNew(at, "root", "198.18.114.5", 443, ""))
	egSendRaw(t, egConfig(7), at.Add(61*time.Minute), raw)
	if err := os.WriteFile(p.current, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		egSendRaw(t, egConfig(7), at.Add(62*time.Minute), raw)
	}
	msg, _ := egAlerts(t, at.Add(62*time.Minute), done)
	egWant(t, msg, "初めての相手に通信が出ました: 198.18.114.5")
	for _, peer := range egCurrent(t).Peers {
		if peer.Peer == "203.0.113.0/24" && peer.max() != 40*egMiB {
			t.Fatalf("counted %d bytes", peer.max())
		}
	}
}

// 覚えた相手の表が壊れたら、報告は受け続け、覚え直すことを知らせる。ほかの台には影響しない。
func TestEgressCorruptTable(t *testing.T) {
	at, done := egLearned(t, egNew(stateT0, "root", "203.0.113.5", 443, ""))
	p, _ := egressPathsFor(stateTestAgent)
	if err := os.WriteFile(p.current, []byte(`{"schema_version":1,"agent_id":"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg, rules := egAlerts(t, at.Add(time.Minute), done); !strings.Contains(msg, "表が読めなくなった") || !reflect.DeepEqual(rules, []string{ruleEgressGap}) {
		t.Fatalf("before the next report: %q", msg)
	}
	if v := egressPeersFor(map[string]string{stateTestAgent: ""}, 10, at); len(v.Unreadable) != 1 {
		t.Fatalf("the screen shows nothing wrong: %+v", v)
	}
	egSend(t, at.Add(2*time.Minute), egNew(at.Add(2*time.Minute), "root", "203.0.113.5", 443, ""))
	if msg, _ := egAlerts(t, at.Add(2*time.Minute), done); msg != "" {
		t.Fatalf("told again on the same day: %s", msg)
	}
	if msg, _ := egAlerts(t, at.Add(2*time.Minute), map[string]bool{}); !strings.Contains(msg, "表が読めなくなった") {
		t.Fatalf("%q", msg)
	}
	c := egCurrent(t)
	if !c.FirstAt.Equal(at.Add(2*time.Minute)) || !c.learning(at.Add(egDay)) || len(c.Peers) != 1 {
		t.Fatalf("learning did not start again: %+v", c)
	}
	if aside, _ := filepath.Glob(p.current + ".corrupt-*"); len(aside) != 1 {
		t.Fatalf("the broken file was not kept: %v", aside)
	}
}

// 署名つきの報告を受け口から入れて、記録と知らせまで通ること。書けないときは 500 を返し、送り直しで取り込むこと。
func TestAgentReportHandlerRecordsEgress(t *testing.T) {
	setupState(t)
	send := setupSignedReports(t)
	now := time.Now().UTC().Truncate(time.Second)
	post := func(collectors map[string]json.RawMessage) int { t.Helper(); return send(now, collectors) }

	// egress の無い報告では、置き場も作らない。
	if code := post(map[string]json.RawMessage{stateCollectorHost: hostState(t, now, "1")}); code != http.StatusOK {
		t.Fatalf("report without egress: %d", code)
	}
	if _, err := os.Stat(egressRoot()); !os.IsNotExist(err) {
		t.Fatalf("a place for the records was made without any record: %v", err)
	}

	raw := egRaw(t, now, nil, egBurst(now, "bob", 512, 254, 3, 500))
	// 置き場をふさぐ。
	if err := os.WriteFile(egressRoot(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := post(map[string]json.RawMessage{egressCollector: raw}); code != http.StatusInternalServerError {
		t.Fatalf("a record that could not be kept was accepted: %d", code)
	}
	if err := os.Remove(egressRoot()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code := post(map[string]json.RawMessage{egressCollector: raw}); code != http.StatusOK {
			t.Fatalf("resent report: %d", code)
		}
	}
	msg, rules := egAlerts(t, now, map[string]bool{})
	egWant(t, msg, "新しい相手 512 組")
	if !reflect.DeepEqual(rules, []string{ruleEgressScan}) || len(egCurrent(t).Notices) != 1 || egCurrent(t).Notices[0].Times != 1 {
		t.Fatalf("%v %+v", rules, egCurrent(t).Notices[0])
	}
	// 壊れた中身で、ほかの collector の取り込みを止めない。
	for i, bad := range []string{`null`, `[]`, `"x"`, `{"schema_version":2}`, `{"_error":"boom"}`, `{"schema_version":1,"events":{}}`} {
		at := now.Add(time.Duration(i-10) * time.Second)
		if code := post(map[string]json.RawMessage{egressCollector: json.RawMessage(bad), stateCollectorHost: hostState(t, at, fmt.Sprint("v", i))}); code != http.StatusOK {
			t.Fatalf("%s: %d", bad, code)
		}
	}
}

// 画面のプロセスが書いている間に、別のプロセス（スケジューラ）が読んでも、書きかけを読まない。
//
// Windows では、読まれている最中のファイルを置き換えられないことがある（読むほうも同じ）。書く側は失敗を返し、
// 端末がもう一度送る。同じ報告を送り直しても、2 回は数えない。
func TestEgressReadsWhileWriting(t *testing.T) {
	setupState(t)
	egSend(t, stateT0)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	end := sync.OnceFunc(func() { close(stop); wg.Wait() })
	t.Cleanup(end) // 途中で落ちても、置き場を片付ける前に読むのをやめる
	reads := 0
	go func() {
		defer wg.Done()
		cfg := egConfig(7)
		for {
			select {
			case <-stop:
				return
			default:
			}
			time.Sleep(time.Millisecond) // 書く側に、置き換えるすきを残す（本物は数分に 1 回しか読まない）
			digests, err := EgressAlertDigests(cfg, alerts.DigestStatus{Enabled: func(string) bool { return true }, Done: func(string, string) bool { return false }})
			if err != nil {
				if runtime.GOOS != "windows" {
					t.Errorf("read: %v", err)
				}
				continue
			}
			reads++
			for _, d := range digests {
				for _, item := range d.Items {
					if strings.Contains(item.ID, egressTableLost) {
						t.Error("read a half-written table")
					}
				}
			}
		}
	}()
	for m := 1; m <= 25; m++ {
		var events []egEvent
		for i := 0; i < 30; i++ {
			events = append(events, egNew(min0(m), "root", fmt.Sprintf("2001:db8:%x::5", m*100+i), 443, "x"))
		}
		rec := stateRecord(min0(m), map[string]json.RawMessage{egressCollector: egRaw(t, min0(m), nil, events...)})
		err := saveAgentEgress(egConfig(7), rec)
		for try := 0; err != nil && runtime.GOOS == "windows" && try < 100; try++ {
			err = saveAgentEgress(egConfig(7), rec)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	end()
	if c := egCurrent(t); len(c.Peers) != 750 || slices.ContainsFunc(c.Notices, func(n *egressNotice) bool { return n.Kind == egressTableLost }) || reads == 0 {
		t.Fatalf("peers = %d, reads = %d", len(c.Peers), reads)
	}
}
