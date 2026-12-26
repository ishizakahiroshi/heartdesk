package monitor

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
)

// 知らせを増やしすぎないための決まり: 外の相手だけの多さは穏やかに言う・上限で待たせた分を落とさない・
// 数えられるようになってから覚え始める・使っていない相手から消す・古すぎる合計は捨てる・分かる言葉で書く。

// ---- 外の相手だけが多い時 ----

func TestEgressManyOutsidePeersAreNotCalledAScan(t *testing.T) {
	news := func(at time.Time, user string, ports ...int) []egEvent {
		var out []egEvent
		for i := range 40 {
			out = append(out, egNew(at, user, fmt.Sprintf("198.18.%d.5", i), ports[i%len(ports)], ""))
		}
		return out
	}
	with := func(ev egEvent, over map[string]any) egEvent {
		for k, v := range over {
			ev[k] = v
		}
		return ev
	}
	at := stateT0.Add(7 * egDay)
	const scan = "調べて回るような動きがあります: bob が 1 分のうちに、新しい相手 "
	for _, c := range []struct {
		name   string
		events []egEvent
		want   string
		scan   bool
	}{
		{"one known port", append(news(at, "bob", 443), egBurst(at, "bob", 45, 45, 1, 0)), "。bob が短い時間に、外の 45 の相手へつなぎました（番号は 443（Web）だけ、1/1 12:00）", false},
		{"two known ports", append(news(at, "bob", 123, 53), egBurst(at, "bob", 45, 45, 2, 0)), "（番号は 53（名前引き）と 123（時刻合わせ）、1/1 12:00）", false},
		{"500 hosts", append(news(at, "bob", 80), egBurst(at, "bob", 900, 500, 1, 0)), "外の 500 の相手へつなぎました（番号は 80（Web）だけ、", false},
		{"501 hosts", append(news(at, "bob", 80), egBurst(at, "bob", 900, 501, 1, 0)), scan + "900 組へ", true},
		{"no number of hosts", append(news(at, "bob", 80), egBurst(at, "bob", 900, 0, 1, 0)), scan + "900 組へ", true},
		{"remote logins outside", append(news(at, "bob", 22), egBurst(at, "bob", 4000, 4000, 1, 0)), scan + "4,000 組へつなごうとしました（違う相手 4,000・番号 1 種類、1/1 12:00）", true},
		{"a few remote logins outside", append(news(at, "bob", 22), egBurst(at, "bob", 45, 45, 1, 0)), scan, true},
		{"web and remote logins", append(news(at, "bob", 443, 22), egBurst(at, "bob", 45, 45, 2, 0)), scan, true},
		{"the ports of someone else", append(news(at, "carol", 443), egBurst(at, "bob", 45, 45, 1, 0)), scan, true},
		{"the ports of another minute", append(news(at.Add(-time.Minute), "bob", 443), egBurst(at, "bob", 45, 45, 1, 0)), scan, true},
		{"not all of the ports", append(news(at, "bob", 443), egBurst(at, "bob", 45, 45, 2, 0)), scan, true},
		{"no ports at all", []egEvent{egBurst(at, "bob", 45, 45, 0, 0)}, scan, true},
		{"several users", []egEvent{with(egBurst(at, "", 60, 55, 1, 0), map[string]any{"users": 3})}, "3 人の利用者を合わせて、1 分のうちに、新しい相手 60 組へ", true},
		{"three times", slices.Concat(news(at, "bob", 443), news(at.Add(time.Minute), "bob", 80), news(at.Add(2*time.Minute), "bob", 443, 53),
			[]egEvent{egBurst(at, "bob", 45, 45, 1, 0), egBurst(at.Add(time.Minute), "bob", 50, 50, 1, 0), egBurst(at.Add(2*time.Minute), "bob", 41, 41, 2, 0)}),
			"bob が短い時間に、3 回くり返して、外の新しい相手、合わせて 136 組へつなぎました（番号は 53（名前引き）と 80（Web）と 443（Web）、", false},
		{"three ports", append(news(at, "bob", 80, 443, 53), egBurst(at, "bob", 45, 45, 3, 0)), scan, true},
		{"one inside", append(news(at, "bob", 443), egBurst(at, "bob", 45, 45, 1, 1)), scan, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, done := egLearned(t)
			egSend(t, at, c.events...)
			msg, rules := egAlerts(t, at, done)
			var want []string
			if c.scan {
				want = append(want, ruleEgressScan)
			}
			if !c.scan || strings.Contains(msg, "初めての相手") {
				want = append(want, ruleEgressNewPeer)
			}
			if egWant(t, msg, c.want); !reflect.DeepEqual(rules, want) || strings.Contains(msg, "調べて回る") != c.scan {
				t.Fatalf("%v %s", rules, msg)
			}
			egSend(t, at.Add(time.Minute), append(news(at.Add(time.Minute), "bob", 443), egBurst(at.Add(time.Minute), "bob", 45, 45, 1, 0))...)
			if msg, rules := egAlerts(t, at.Add(time.Minute), done); c.name == "one known port" && msg != "" {
				t.Fatalf("told again within the hour: %v %s", rules, msg)
			}

			setupState(t) // 覚えている間は、強いほうだけを知らせる
			for _, ev := range c.events {
				ts, err := time.Parse(time.RFC3339, ev["ts"].(string))
				if err != nil {
					t.Fatal(err)
				}
				ev["id"], ev["ts"] = egID(), ts.Add(-7*egDay).Format(time.RFC3339)
			}
			egSend(t, min0(0), c.events...)
			if _, rules := egAlerts(t, min0(0), map[string]bool{}); (len(rules) > 0) != c.scan {
				t.Fatalf("while learning: %v", rules)
			}
		})
	}
}

// ---- 1 日に送る数の上限で待たせている分 ----

// egWaiting は、since から待たせている端末として評価し、出た 1 通を返す（待たせていなければゼロ値）。
func egWaiting(t *testing.T, now, since time.Time, done map[string]bool) (alerts.Digest, bool) {
	t.Helper()
	old := stateEventsNow
	stateEventsNow = func() time.Time { return now }
	defer func() { stateEventsNow = old }()
	digests, err := EgressAlertDigests(egConfig(7), alerts.DigestStatus{
		Enabled: func(string) bool { return true },
		Done:    func(rule, id string) bool { return done[rule+"|"+id] },
		Waiting: func(rule, group string) time.Time {
			if group != stateTestAgent+" egress" || !slices.Contains([]string{ruleEgressNewPeer, ruleEgressVolume}, rule) {
				return time.Time{}
			}
			return since
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(digests) == 0 {
		return alerts.Digest{}, false
	}
	return digests[0], true
}

func TestEgressWaitingAlertsAreNotDropped(t *testing.T) {
	at, done := egLearned(t)
	for h := 0; h < 100; h++ { // 1 時間に 1 組ずつ、4 日あまり
		now := at.Add(time.Duration(h) * time.Hour)
		egSend(t, now, egNew(now, "root", fmt.Sprintf("198.18.%d.5", h), 443, ""))
	}
	egSend(t, at.Add(time.Minute), egCounting(at, "missing"))
	now := at.Add(100 * time.Hour)
	d, ok := egWaiting(t, now, at.Add(5*time.Minute), done)
	if !ok || len(d.Items) != 100 {
		t.Fatalf("%d of 100 are left", len(d.Items))
	}
	msg := d.Message(true)
	egWant(t, msg, "初めての相手 100 組に通信が出ました", "。知らせの数を抑えるため、1/1 12:00 から待たせていた分を含みます")
	if strings.Contains(msg, "抜けがあります") {
		t.Fatalf("a rule that does not wait goes back only a day: %s", msg)
	}
	// 途中から待たせたなら、その時に知らせる対象だった分（24 時間前まで）から。待たせていなければ、今までどおり。
	if d, _ := egWaiting(t, now, at.Add(50*time.Hour), done); len(d.Items) != 73 {
		t.Fatalf("waiting since the 50th hour: %d", len(d.Items))
	}
	if d, _ := egWaiting(t, now, time.Time{}, done); len(d.Items) != 23 {
		t.Fatalf("not waiting: %d", len(d.Items))
	}
	if d, _ := egWaiting(t, now, now.Add(time.Hour), done); len(d.Items) != 23 {
		t.Fatalf("a wait that starts in the future: %d", len(d.Items))
	}
}

// 初めての相手の気づきが多すぎれば、古い物からまとめる。まだ知らせていない分は減らない。
func TestEgressNewsAreFoldedNotLost(t *testing.T) {
	at, done := egLearned(t)
	now := at
	send := func(n int) { // 報告が多いので、ファイルへ書くのは最後の 1 回だけにする
		c := egCurrent(t)
		for range n {
			now = now.Add(time.Minute)
			c.apply(egRaw(t, now, nil, egNew(now, "root", fmt.Sprintf("2001:db8:%x::5", int(now.Sub(at)/time.Minute)), 443, "")), 7, false, now, now)
			c.trim(now)
		}
		if err := c.save(mustEgressPaths(t)); err != nil {
			t.Fatal(err)
		}
	}
	send(200)
	if msg, _ := egAlerts(t, now, done); !strings.Contains(msg, "初めての相手 200 組") {
		t.Fatalf("%q", msg)
	}
	send(egressMaxNews + 30)
	news := 0
	for _, n := range egCurrent(t).Notices {
		if n.Kind == egressNews {
			news++
		}
	}
	if news != egressMaxNews {
		t.Fatalf("%d notices are kept", news)
	}
	msg, _ := egAlerts(t, now, done)
	// 初めの 1 つには、もう知らせた 200 組も入っている。少なく言うことは無い。
	egWant(t, msg, "初めての相手 530 組に通信が出ました", "、ほか 525 組")
}

// ---- 送り先ごとの本文 ----

func TestDigestTextForSomeOfTheRules(t *testing.T) {
	at, done := egLearned(t)
	egSend(t, at, egNew(at, "root", "203.0.113.5", 443, ""), egCounting(at, "missing"))
	d, _ := egWaiting(t, at, time.Time{}, done)
	for rule, want := range map[string]string{
		ruleEgressNewPeer: "Host Alphaから、初めての相手に通信が出ました: 203.0.113.5 の 443 番（Web）（root）。12 回・3 KB。覚えている相手は 1 組です",
		ruleEgressGap:     "Host Alphaの、外へ出た通信の記録に抜けがあります: 端末の、通信を数える表が消えていました（1/1 12:00）",
	} {
		if got := d.MessageFor([]string{rule}, false); got != want {
			t.Errorf("%s: %s", rule, got)
		}
	}
	if d.MessageFor([]string{ruleEgressGap, ruleEgressNewPeer}, true) != d.Message(true) {
		t.Error("all of the rules must give the whole message")
	}

	// 設定の変化の 3 つも同じ。
	setupAttendance(t)
	keys := func(at time.Time, v string) json.RawMessage {
		return stateSnap(t, at, map[string]any{"ssh_keys": okSection(stateItems{"root": v})})
	}
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), stateCollectorAccess: keys(min0(0), "1")})
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(10), "2"), stateCollectorAccess: keys(min0(10), "2")})
	receiveState(t, min0(11), map[string]json.RawMessage{stateCollectorHost: json.RawMessage(`{"_error":"nft"}`)})
	old := stateEventsNow
	stateEventsNow = func() time.Time { return min0(50) }
	defer func() { stateEventsNow = old }()
	digests, err := StateAlertDigests(stateAlertConfig(stateTestAgent), alerts.DigestStatus{Enabled: func(string) bool { return true }, Done: func(string, string) bool { return false }})
	if err != nil || len(digests) != 1 {
		t.Fatalf("%v %v", digests, err)
	}
	var rules []string
	for _, item := range digests[0].Items {
		rules = appendNew(rules, item.RuleID)
	}
	if !reflect.DeepEqual(rules, StateAlertRuleIDs) {
		t.Fatalf("rules = %v", rules)
	}
	marks := map[string]string{ruleAccessChanged: "が変わりました: Host Alpha", ruleStateChangedUnattended: "a.timer", ruleStateGap: "変化の記録に抜けがあります"}
	for rule, mark := range marks {
		text := digests[0].MessageFor([]string{rule}, false)
		if !strings.Contains(text, mark) || !strings.Contains(text, "Host Alpha") {
			t.Errorf("%s: %s", rule, text)
		}
		for _, other := range []string{ruleStateChangedUnattended, ruleStateGap} {
			if other != rule && strings.Contains(text, marks[other]) {
				t.Errorf("%s contains %s: %s", rule, other, text)
			}
		}
	}
	if digests[0].MessageFor(StateAlertRuleIDs, true) != digests[0].Message(true) {
		t.Error("all of the rules must give the whole message")
	}
}

// ---- 覚え始め ----

// 数えられていない間は、覚える期間に数えない。初めて数えられた報告から 7 日。
func TestEgressLearningStartsWhenCountingWorks(t *testing.T) {
	setupState(t)
	done := map[string]bool{ruleEgressGap: true}
	bad := func(at time.Time, events ...egEvent) {
		egSendRaw(t, egConfig(7), at, egRaw(t, at, map[string]any{"status": "error", "error_code": "nft_missing"}, events...))
	}
	bad(stateT0)
	broken := stateT0.Add(10 * egDay)
	bad(broken, egNew(broken, "root", "198.18.1.5", 443, ""))
	if msg, _ := egAlerts(t, broken, done, ruleEgressGap); msg != "" {
		t.Fatalf("nothing has been counted yet: %s", msg)
	}
	if v := egCurrent(t).view("", broken); !v.Learning || v.LearnUntil != "" {
		t.Fatalf("screen = %+v", v)
	}
	ok := broken.Add(time.Hour)
	egSend(t, ok, egNew(ok, "root", "198.18.2.5", 443, ""))
	bad(ok.Add(egDay)) // 途中でまた数えられなくなっても、始まりは変わらない
	last := ok.Add(7*egDay - time.Minute)
	egSend(t, last, egNew(last, "root", "198.18.3.5", 443, ""))
	if msg, _ := egAlerts(t, last, done, ruleEgressGap); msg != "" || !egCurrent(t).view("", last).Learning {
		t.Fatalf("the seventh day: %s", msg)
	}
	if v := egCurrent(t).view("", last); v.LearnUntil != displayStateTime(formatStateTime(ok.Add(7*egDay))) {
		t.Fatalf("until = %s", v.LearnUntil)
	}
	end := ok.Add(7 * egDay)
	egSend(t, end, egNew(end, "root", "203.0.113.5", 443, ""))
	msg, _ := egAlerts(t, end, done, ruleEgressGap)
	egWant(t, msg, "覚え終わりました（3 組）", "初めての相手に通信が出ました: 203.0.113.5")
}

// ---- 上限と古い物 ----

// 上限に当たったら、30 日より長く使っていない相手を、古い順に消して場所を空ける。それでも足りない時だけ知らせる。
func TestEgressForgetsStalePeersOnlyWhenFull(t *testing.T) {
	at, done := egLearned(t)
	fill := func(user string, n int, last time.Time) {
		c := egCurrent(t)
		for i := range n {
			c.Peers[fmt.Sprintf("tcp|1|%s-%d|%s", last.Format(time.RFC3339), i, user)] = &egressPeer{User: user, Proto: "tcp", Port: 1, Peer: fmt.Sprint(i), First: last, Last: last.Add(time.Duration(i) * time.Second)}
		}
		if err := c.save(mustEgressPaths(t)); err != nil {
			t.Fatal(err)
		}
	}
	count := func(user string, older time.Time) (n int) {
		for _, p := range egCurrent(t).Peers {
			if p.User == user && p.Last.Before(older) {
				n++
			}
		}
		return n
	}
	stale, fresh := at.Add(-31*egDay), at.Add(-29*egDay)
	try := func(now time.Time, user, ip string) string {
		egSend(t, now, egNew(now, user, ip, 443, ""))
		msg, _ := egAlerts(t, now, done)
		return msg
	}

	// 1 人の分の上限: その人の古い相手だけを消す。
	fill("bob", 1, stale.Add(-egDay))
	fill("bob", 299, stale)
	fill("bob", egressMaxPeersPerUser-300, fresh)
	fill("carol", 10, stale.Add(-2*egDay))
	if msg := try(at, "root", "198.18.1.5"); !strings.Contains(msg, "198.18.1.5") || count("bob", fresh) != 300 {
		t.Fatalf("nothing is forgotten while there is room: %s", msg)
	}
	if msg := try(at.Add(time.Minute), "bob", "198.18.2.5"); !strings.Contains(msg, "198.18.2.5") || strings.Contains(msg, "いっぱい") {
		t.Fatalf("%s", msg)
	}
	if a, b, c := count("bob", fresh), count("bob", stale), count("carol", fresh); a != 300-egressEvict || b != 0 || c != 10 {
		t.Fatalf("left: bob %d (oldest %d), carol %d", a, b, c)
	}

	// 全体の上限: だれの分でも、古い順。相手を分けない行は消さない。
	group := egTotal(at.Add(-time.Hour), "dave", "", 0, 5)
	group["program"] = "overflow"
	egSend(t, at.Add(2*time.Minute), group)
	c := egCurrent(t)
	for _, p := range c.Peers {
		if p.grouped() {
			p.Last = stale.Add(-10 * egDay)
		}
	}
	if err := c.save(mustEgressPaths(t)); err != nil {
		t.Fatal(err)
	}
	for i := 0; len(egCurrent(t).Peers) < egressMaxPeers; i++ {
		fill(fmt.Sprint("u", i), min(4000, egressMaxPeers-len(egCurrent(t).Peers)), fresh)
	}
	if msg := try(at.Add(3*time.Minute), "root", "198.18.3.5"); !strings.Contains(msg, "198.18.3.5") || strings.Contains(msg, "いっぱい") {
		t.Fatalf("%s", msg)
	}
	if a, b := count("carol", fresh), count("bob", fresh); a != 0 || b != 0 {
		t.Fatalf("left: carol %d, bob %d", a, b)
	}
	if count("dave", fresh) != 1 {
		t.Fatal("a row without an address was forgotten")
	}

	// 消してよい相手が無ければ、いっぱいと知らせる。
	fill("zoe", egressMaxPeers-len(egCurrent(t).Peers), fresh)
	if msg := try(at.Add(4*time.Minute), "root", "198.18.4.5"); !strings.Contains(msg, "いっぱいです。覚えられなかった通信が 1 件") || strings.Contains(msg, "198.18.4.5") {
		t.Fatalf("%s", msg)
	}
	if n := len(egCurrent(t).Peers); n != egressMaxPeers {
		t.Fatalf("%d peers", n)
	}
}

// 8 日より古い合計は、数えずに捨てる。読めない記録とも言わない。
func TestEgressOldTotalsAreDroppedQuietly(t *testing.T) {
	at, done := egLearned(t)
	span := egTotal(at.Add(-9*egDay), "root", "198.18.2.5", 443, 1000)
	span["hours"] = 48
	before := len(egLog(t))
	egSend(t, at, egTotal(at.Add(-egressMaxLate-2*time.Hour), "root", "198.18.3.5", 443, 900*egMiB), egTotal(at.Add(-20*egDay), "root", "198.18.4.5", 443, 1),
		egTotal(at.Add(-egressMaxLate-time.Hour), "root", "198.18.1.5", 443, 1000), span)
	msg, _ := egAlerts(t, at, done)
	if msg != "" || len(egLog(t)) != before+2 {
		t.Fatalf("%d rows: %s", len(egLog(t))-before, msg)
	}
	var kept []string
	for _, p := range egCurrent(t).Peers {
		kept = append(kept, p.IP)
	}
	slices.Sort(kept)
	if !reflect.DeepEqual(kept, []string{"198.18.1.5", "198.18.2.5"}) {
		t.Fatalf("kept = %v", kept)
	}
}

// ---- 言葉 ----

func TestEgressPortWords(t *testing.T) {
	word := func(proto string, port int) string {
		return egressNoticePeer{IP: "203.0.113.5", Proto: proto, Port: port}.address()
	}
	for port, want := range map[int]string{22: "遠隔操作", 25: "メール", 53: "名前引き", 80: "Web", 443: "Web", 445: "ファイル共有", 465: "メール", 587: "メール", 3306: "データベース", 3389: "遠隔画面", 5432: "データベース"} {
		if got := word("tcp", port); got != fmt.Sprintf("203.0.113.5 の %d 番（%s）", port, want) {
			t.Errorf("tcp %d = %s", port, got)
		}
	}
	for port, want := range map[int]string{53: "名前引き", 123: "時刻合わせ", 443: "Web", 5353: "UDP", 22: "UDP"} {
		if got := word("udp", port); got != fmt.Sprintf("203.0.113.5 の %d 番（%s）", port, want) {
			t.Errorf("udp %d = %s", port, got)
		}
	}
	if got := word("tcp", 123); got != "203.0.113.5 の 123 番" {
		t.Error(got)
	}
	at, _ := egLearned(t)
	egSend(t, at, egNew(at, "root", "203.0.113.5", 22, ""), egNew(at, "root", "203.0.113.5", 9999, ""))
	words := map[string]string{}
	for _, p := range egressPeersFor(map[string]string{stateTestAgent: ""}, 10, at).Peers {
		words[p.Port] = p.PortWord
	}
	if !reflect.DeepEqual(words, map[string]string{"22": "遠隔操作", "9999": ""}) {
		t.Fatalf("screen = %v", words)
	}
}

// ---- 2 台の中央 ----

// 2 台には、同じ報告が、数秒ずれて届く。同じことには、どちらの中央も同じ印を付ける。違うと、片方が止まった時に、
// もう片方が「まだ送られていない知らせ」を見分けられず、どちらからも届かない（internal/alerts/digest_pace.go）。
func TestEgressTwoMonitorsUseTheSameMarks(t *testing.T) {
	type report struct {
		at  time.Time // 端末が送った時刻
		raw json.RawMessage
	}
	var reports []report
	send := func(at time.Time, over map[string]any, events ...egEvent) {
		reports = append(reports, report{at, egRaw(t, at, over, events...)})
	}
	other := func(at time.Time) { reports = append(reports, report{at: at}) }

	send(stateT0, map[string]any{"status": "error", "error_code": "nft_missing"})
	first := stateT0.Add(5 * time.Minute)
	send(first, nil, egCounting(first, "first"))
	end := first.Add(7 * egDay)
	for m := -20; m <= 20; m += 10 { // ちょうど 7 日目の報告で終わるかどうかは、中央によって違う
		send(end.Add(time.Duration(m)*time.Minute), nil)
	}
	at := end.Add(time.Hour)
	send(at, nil, egNew(at, "root", "203.0.113.5", 443, ""), egNew(at, "bob", "198.18.1.5", 22, ""), egBurst(at, "bob", 50, 50, 3, 0), egCounting(at, "missing"))
	var hosts []egEvent
	for i := range 25 {
		hosts = append(hosts, egNew(at.Add(time.Hour), "carol", fmt.Sprintf("100.64.7.%d", i+1), 22, ""))
	}
	send(at.Add(time.Hour), map[string]any{"full": true, "omitted_events": 5}, append(hosts, egTotal(at, "root", "203.0.113.5", 443, 90*egMiB))...)
	for m := 120; m <= 160; m += 10 {
		send(at.Add(time.Duration(m)*time.Minute), map[string]any{"status": "error", "error_code": "track_failed", "events": []any{1}})
	}
	send(at.Add(170*time.Minute), nil)
	for m := 180; m <= 300; m += 5 { // egress だけが来ない。60 分ちょうどに気づくかどうかも、中央によって違う
		other(at.Add(time.Duration(m) * time.Minute))
	}
	send(at.Add(310*time.Minute), nil)
	for m := 320; m <= 400; m += 5 { // 2 回目の途切れは、別の印
		other(at.Add(time.Duration(m) * time.Minute))
	}

	marks := func(lag time.Duration, late bool) map[string]bool {
		setupState(t)
		list := slices.Clone(reports)
		if late { // 初めて数えられた報告だけが、あとから届いた
			list[1], list[2] = list[2], list[1]
		}
		out := map[string]bool{}
		for i, r := range list {
			received := reports[i].at.Add(lag)
			rec := stateRecord(received, map[string]json.RawMessage{"resources": json.RawMessage(`{}`)})
			if rec.ReportedAt = r.at.Format(time.RFC3339); r.raw != nil {
				rec.Collectors[egressCollector] = r.raw
			}
			if err := saveAgentEgress(egConfig(7), rec); err != nil {
				t.Fatal(err)
			}
			if d, ok := egWaiting(t, received, time.Time{}, map[string]bool{}); ok {
				for _, item := range d.Items {
					out[item.RuleID+"|"+strings.TrimPrefix(item.ID, stateTestAgent+"\x00")] = true
				}
			}
		}
		return out
	}
	main := marks(0, false)
	kinds := map[string]int{}
	for id := range main {
		kinds[strings.Split(id, "|")[1]]++
	}
	want := map[string]int{egressLearned: 1, egressNews: 2, egressBurst: 1, egressSweep: 1, egressVolume: 1, egressRecount: 1, egressFull: 1, egressOmitted: 1, egressUnreadable: 1, egressBlind: 1, egressAbsent: 2}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("kinds = %v", kinds)
	}
	for _, lag := range []time.Duration{3 * time.Second, 59 * time.Second} {
		if standby := marks(lag, false); !reflect.DeepEqual(standby, main) {
			t.Errorf("%v later: %v, want %v", lag, standby, main)
		}
	}
	if standby := marks(3*time.Second, true); !reflect.DeepEqual(standby, main) {
		t.Errorf("in another order: %v, want %v", standby, main)
	}
}
