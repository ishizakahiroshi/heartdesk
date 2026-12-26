package monitor

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 調べて回る動き・抜け・1 台が中央を食いつぶせないこと・知らせの文。

// ---- 調べて回る動き ----

// 端末がまとめて送った分は、覚えている間も知らせる。続いている間は 1 時間に 1 つ。
func TestEgressBurst(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	first := egBurst(min0(0), "bob", 512, 254, 3, 500)
	egSend(t, min0(0), first)
	msg, rules := egAlerts(t, min0(0), done)
	if want := "Host Alphaで、ほかの機械を調べて回るような動きがあります: bob が 1 分のうちに、新しい相手 512 組へつなごうとしました（うち家や会社の網の中が 500 組、違う相手 254・番号 3 種類、12/25 12:00）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressScan}) {
		t.Fatalf("%q %v", msg, rules)
	}
	for m := 1; m < 60; m++ {
		egSend(t, min0(m), egBurst(min0(m), "bob", 100, 300, 3, 0))
	}
	if msg, _ := egAlerts(t, min0(59), done); msg != "" {
		t.Fatalf("one hour of the same scan was told again: %s", msg)
	}
	if msg, _ := egAlerts(t, min0(59), map[string]bool{}); !strings.Contains(msg, "bob が 60 回くり返して、新しい相手、合わせて 6,412 組へ") || !strings.Contains(msg, "違う相手 300・番号 3 種類") {
		t.Fatalf("%q", msg)
	}
	egSend(t, min0(60), egBurst(min0(60), "bob", 100, 90, 3, 0), egBurst(min0(60), "", 41, 41, 1, 41))
	msg, _ = egAlerts(t, min0(60), done)
	egWant(t, msg, "bob が 1 分のうちに、新しい相手 100 組", "利用者は不明 が 1 分のうちに、新しい相手 41 組")

	// 送り直しは、気づいたことが片付いたあとでも、新しい動きに数えない。
	later := min0(60).Add(egressNoticeKeep + 2*time.Hour)
	egSend(t, later)
	egAlerts(t, later, done) // この間に、覚え終わっている
	if slices.ContainsFunc(egCurrent(t).Notices, func(n *egressNotice) bool { return n.Kind == egressBurst }) {
		t.Fatal("old notices are left")
	}
	egSend(t, later.Add(time.Minute), first)
	if msg, _ := egAlerts(t, later.Add(time.Minute), done); msg != "" {
		t.Fatalf("a resend was taken for a new scan: %s", msg)
	}
}

// 何人もの利用者の分を合わせた 1 件を、「利用者は不明」と書かない。
func TestEgressBurstOfManyUsers(t *testing.T) {
	setupState(t)
	many := func(at time.Time, users any) egEvent {
		ev := egBurst(at, "", 60, 55, 2, 10)
		ev["users"] = users
		return ev
	}
	egSend(t, min0(0), many(min0(0), 3), egBurst(min0(0), "", 41, 41, 1, 1))
	msg, _ := egAlerts(t, min0(0), map[string]bool{})
	egWant(t, msg, "3 人の利用者を合わせて、1 分のうちに、新しい相手 60 組へつなごうとしました（", "利用者は不明 が 1 分のうちに、新しい相手 41 組へ")
	egSend(t, min0(1), many(min0(1), 5))
	msg, _ = egAlerts(t, min0(1), map[string]bool{})
	egWant(t, msg, "5 人の利用者を合わせて、2 回くり返して、新しい相手、合わせて 120 組へ")

	setupState(t)
	named := egBurst(min0(0), "bob", 50, 50, 1, 1)
	named["users"] = 9
	egSend(t, min0(0), named, many(min0(0), -1), many(min0(0), 1<<40), many(min0(0), "3"))
	msg, _ = egAlerts(t, min0(0), map[string]bool{})
	egWant(t, msg, "bob が 1 分のうちに、新しい相手 50 組へ", "3 件が読めませんでした")
	if strings.Contains(msg, "合わせて") {
		t.Fatalf("%s", msg)
	}
}

// 10 分のうちに、1 人の利用者で、網の中の初めての相手が 20 を超えたら知らせる。
func TestEgressSweep(t *testing.T) {
	host := func(i int) string { return fmt.Sprintf("100.64.%d.%d", i/200, i%200+1) }
	scan := func(from, n int, gap time.Duration, user string) []egEvent {
		var out []egEvent
		for i := 0; i < n; i++ {
			out = append(out, egNew(min0(0).Add(time.Duration(i)*gap), user, host(from+i), 22, "nc"))
		}
		return out
	}
	for _, c := range []struct {
		name   string
		events []egEvent
		want   string
	}{
		{"20 hosts", scan(0, 20, 0, "bob"), ""},
		{"21 hosts", scan(0, 21, 0, "bob"), "bob が 10 分のうちに、家や会社の網の中の新しい相手 21 台へつなごうとしました（12/25 12:00 から）"},
		{"21 hosts within exactly 10 minutes", scan(0, 21, 30*time.Second, "bob"), "21 台"},
		{"21 hosts, a little slower", scan(0, 21, 31*time.Second, "bob"), ""},
		{"two users with 15 each", append(scan(0, 15, 0, "bob"), scan(30, 15, 0, "carol")...), ""},
		{"one host on many ports", func() []egEvent {
			out := scan(0, 5, 0, "bob")
			for p := 1; p <= 30; p++ {
				out = append(out, egNew(min0(0), "bob", host(0), p, "nc"))
			}
			return out
		}(), ""},
		{"outside hosts", func() []egEvent {
			var out []egEvent
			for i := 0; i < 30; i++ {
				out = append(out, egNew(min0(0), "bob", fmt.Sprintf("198.18.%d.1", i), 443, "crawler"))
			}
			return out
		}(), ""},
		{"the totals of one hour are not one moment", func() []egEvent {
			var out []egEvent
			for i := 0; i < 30; i++ {
				out = append(out, egTotal(min0(-60), "bob", host(i), 22, 10))
			}
			return out
		}(), ""},
	} {
		for _, order := range []string{"one report", "reversed"} {
			t.Run(c.name+"/"+order, func(t *testing.T) {
				setupState(t)
				events := slices.Clone(c.events)
				if order == "reversed" {
					slices.Reverse(events)
				}
				if order == "one report" {
					egSend(t, min0(15), events...)
				} else {
					for i := 0; i < len(events); i += 8 { // いくつかの報告に分かれて、逆の順に届く
						egSend(t, min0(15).Add(time.Duration(i)*time.Second), events[i:min(i+8, len(events))]...)
					}
				}
				msg, _ := egAlerts(t, min0(16), map[string]bool{})
				if c.want == "" && msg != "" || !strings.Contains(msg, c.want) {
					t.Fatalf("message = %q, want %q", msg, c.want)
				}
			})
		}
	}

	t.Run("known hosts and one alert an hour", func(t *testing.T) {
		at, done := egLearned(t, scan(0, 20, 0, "bob")...)
		move := func(events []egEvent, to time.Time) []egEvent {
			for i := range events {
				events[i]["ts"] = to.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
			}
			return events
		}
		egSend(t, at.Add(time.Minute), move(scan(0, 20, 0, "bob"), at)...) // 26 時間たって、また「初めて」と届いた分
		egSend(t, at.Add(2*time.Minute), move(scan(20, 15, 0, "bob"), at)...)
		if msg, _ := egAlerts(t, at.Add(2*time.Minute), done, ruleEgressNewPeer); msg != "" {
			t.Fatalf("known hosts were counted: %s", msg)
		}
		told := 0
		for m := 0; m < 120; m += 5 { // 1 分に 3 台ずつ、2 時間
			now := at.Add(time.Duration(10+m) * time.Minute)
			egSend(t, now, move(scan(100+3*m, 15, 0, "bob"), now)...)
			if msg, _ := egAlerts(t, now, done, ruleEgressNewPeer); msg != "" {
				told++
			}
		}
		if told != 2 {
			t.Fatalf("a slow scan of two hours was told %d times", told)
		}
		// 端末がもうまとめて送っていれば、同じことを 2 つに分けない。
		egSend(t, at.Add(5*time.Hour), egBurst(at.Add(5*time.Hour), "carol", 41, 41, 1, 41))
		egSend(t, at.Add(5*time.Hour+time.Minute), move(scan(600, 30, 0, "carol"), at.Add(5*time.Hour))...)
		if msg, _ := egAlerts(t, at.Add(5*time.Hour+time.Minute), done, ruleEgressNewPeer); strings.Count(msg, "carol") != 1 {
			t.Fatalf("%q", msg)
		}
	})
}

// ---- 抜け ----

func TestEgressRecounts(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	egSend(t, min0(0), egCounting(min0(0), "first"), egCounting(min0(0), "boot"))
	if msg, _ := egAlerts(t, min0(0), done); msg != "" {
		t.Fatalf("a normal start was reported: %s", msg)
	}
	egSend(t, min0(1), egCounting(min0(1), "missing"))
	msg, rules := egAlerts(t, min0(1), done)
	if want := "Host Alphaの、外へ出た通信の記録に抜けがあります: 端末の、通信を数える表が消えていました（12/25 12:01）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressGap}) {
		t.Fatalf("%q %v", msg, rules)
	}
	for m := 2; m < 30; m++ {
		egSend(t, min0(m), egCounting(min0(m), "missing"))
	}
	if msg, _ := egAlerts(t, min0(30), done); msg != "" {
		t.Fatalf("told every minute: %s", msg)
	}
	// 理由ごとに 1 つ。知らない理由も、黙って捨てない。
	egSend(t, min0(31), egCounting(min0(31), "changed"), egCounting(min0(31), "cleared"))
	msg, _ = egAlerts(t, min0(31), done)
	egWant(t, msg, "表が書き換えられたか、作り直されていました（12/25 12:31）", "数が消されていました（12/25 12:31）")
	egSend(t, min0(32), egCounting(min0(32), "unreadable"), egCounting(min0(32), "surprise"))
	msg, _ = egAlerts(t, min0(32), done)
	egWant(t, msg, "端末が、通信を数える表を続けて読めなかったので、表を作り直しました（12/25 12:32）", "通信の数え直しがありました（12/25 12:32）")
}

func TestEgressFullTable(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	full := func(at, received time.Time, on bool) {
		egSendRaw(t, egConfig(7), received, egRaw(t, at, map[string]any{"full": on}))
	}
	full(min0(0), min0(0), true)
	if msg, _ := egAlerts(t, min0(0), done); !strings.Contains(msg, "端末の数える表がいっぱいになり、一部は相手が分からず、量だけを数えました（12/25 12:00）") {
		t.Fatalf("%q", msg)
	}
	for h := 1; h < 50; h++ { // 続いている間は 1 回だけ。画面には出続ける
		full(min0(60*h), min0(60*h), true)
		if msg, _ := egAlerts(t, min0(60*h), done); msg != "" {
			t.Fatalf("after %d hours: %s", h, msg)
		}
	}
	if v := egCurrent(t).view("", min0(50*60)); len(v.Gaps) != 1 {
		t.Fatalf("gaps on the screen = %v", v.Gaps)
	}
	full(min0(50*60), min0(50*60), false)
	if v := egCurrent(t).view("", min0(50*60)); len(v.Gaps) != 0 {
		t.Fatalf("gaps after it emptied = %v", v.Gaps)
	}
	// あとから届いた古い報告は、今の様子を変えないが、あったことは知らせる。
	full(min0(30*60), min0(51*60), true)
	if c := egCurrent(t); !c.FullSince.IsZero() {
		t.Fatalf("an old report changed the present: %v", c.FullSince)
	}
	if msg, _ := egAlerts(t, min0(51*60), done); !strings.Contains(msg, "いっぱい") {
		t.Fatalf("%q", msg)
	}
}

// full は「前に読んでからの間に、相手を分けられなかった分がある」。1 回だけ届いて、次には消えている。
func TestEgressFullOnce(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	for m, full := range []bool{false, true, false, true, false} {
		egSendRaw(t, egConfig(7), min0(m), egRaw(t, min0(m), map[string]any{"full": full}))
	}
	msg, rules := egAlerts(t, min0(5), done)
	if want := "Host Alphaの、外へ出た通信の記録に抜けがあります: 端末の数える表がいっぱいになり、一部は相手が分からず、量だけを数えました（12/25 12:01）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressGap}) {
		t.Fatalf("%q %v", msg, rules)
	}
	egSendRaw(t, egConfig(7), min0(6), egRaw(t, min0(6), map[string]any{"full": true}))
	if msg, _ := egAlerts(t, min0(6), done); msg != "" {
		t.Fatalf("told twice on one day: %s", msg)
	}
	egSendRaw(t, egConfig(7), min0(7), egRaw(t, min0(7), nil))
	egSendRaw(t, egConfig(7), min0(24*60), egRaw(t, min0(24*60), map[string]any{"full": true}))
	if msg, _ := egAlerts(t, min0(24*60), done); !strings.Contains(msg, "量だけを数えました（12/26 12:00）") {
		t.Fatalf("the next day: %q", msg)
	}
}

// 数えられていないまま 30 分たったら知らせる。egress の無い報告を、数えられているとも、通信が無いとも読まない。
func TestEgressBlind(t *testing.T) {
	bad := func(t *testing.T, at time.Time) json.RawMessage {
		return egRaw(t, at, map[string]any{"status": "error", "error_code": "nft_missing"})
	}
	quiet := egOther
	for name, raw := range map[string]func(t *testing.T, at time.Time) json.RawMessage{
		"status": bad,
		"collector error": func(*testing.T, time.Time) json.RawMessage {
			return json.RawMessage(`{"_error":"nft_missing"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			setupState(t)
			egSend(t, min0(0))
			done := map[string]bool{}
			egSendRaw(t, egConfig(7), min0(10), raw(t, min0(10)))
			for m := 11; m < 40; m++ {
				quiet(t, min0(m))
			}
			if v := egCurrent(t).view("", min0(11)); v.Status == stateStatusOK || v.Reason != "数える道具 nftables がありません" {
				t.Fatalf("the screen does not show it: %+v", v)
			}
			if msg, _ := egAlerts(t, min0(40).Add(-time.Second), done); msg != "" {
				t.Fatalf("before 30 minutes: %s", msg)
			}
			msg, rules := egAlerts(t, min0(40), done)
			if want := "Host Alphaの、外へ出た通信の記録に抜けがあります: 12/25 12:10 から、端末が通信を数えられていません（数える道具 nftables がありません）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressGap}) {
				t.Fatalf("%q %v", msg, rules)
			}
			for m := 50; m < 300; m += 10 {
				egSendRaw(t, egConfig(7), min0(m), raw(t, min0(m)))
				if msg, _ := egAlerts(t, min0(m), done); msg != "" {
					t.Fatalf("told again: %s", msg)
				}
			}
			egSend(t, min0(300))
			if c := egCurrent(t); len(c.ongoing(min0(400))) != 0 {
				t.Fatal("still open after it works again")
			}
			if msg, _ := egAlerts(t, min0(301), done); msg != "" {
				t.Fatalf("told again after it works: %s", msg)
			}
		})
	}
	t.Run("a short failure", func(t *testing.T) {
		setupState(t)
		for m := 0; m < 200; m += 20 {
			egSendRaw(t, egConfig(7), min0(m), bad(t, min0(m)))
			egSend(t, min0(m+10))
			if msg, _ := egAlerts(t, min0(m+19), map[string]bool{}); msg != "" {
				t.Fatalf("minute %d: %s", m, msg)
			}
		}
	})
	t.Run("arrives late, in one go", func(t *testing.T) {
		setupState(t)
		back := min0(600)
		egSendRaw(t, egConfig(7), back, bad(t, min0(0)))
		if msg, _ := egAlerts(t, back, map[string]bool{}); msg != "" {
			t.Fatalf("the next report may say that it works: %s", msg)
		}
		egSendRaw(t, egConfig(7), back, bad(t, min0(35)))
		egSendRaw(t, egConfig(7), back, egRaw(t, min0(45), nil))
		msg, _ := egAlerts(t, back, map[string]bool{})
		egWant(t, msg, "12/25 12:00 から 12/25 12:45 まで、端末が通信を数えられていませんでした（数える道具 nftables がありません）")
	})
	t.Run("an old failure after a newer report", func(t *testing.T) {
		setupState(t)
		egSend(t, min0(60))
		egSendRaw(t, egConfig(7), min0(61), bad(t, min0(10)))
		if msg, _ := egAlerts(t, min0(200), map[string]bool{}); msg != "" || egCurrent(t).Status != stateStatusOK {
			t.Fatalf("an old report changed the present: %q", msg)
		}
	})
	t.Run("nothing but silence", func(t *testing.T) {
		setupState(t)
		egSend(t, min0(0), egNew(min0(0), "root", "203.0.113.5", 443, ""))
		before := readFile(t, mustEgressPaths(t).current)
		quiet(t, min0(600))
		if string(readFile(t, mustEgressPaths(t).current)) != string(before) {
			t.Fatal("a report without egress changed something")
		}
		v := egressPeersFor(map[string]string{stateTestAgent: ""}, 10, min0(600))
		if len(v.Agents) != 1 || !v.Agents[0].Quiet || v.Agents[0].Received == "" {
			t.Fatalf("the screen hides that nothing arrived: %+v", v.Agents)
		}
	})
}

func TestEgressReasons(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range []string{"nft_missing", "nft_failed", "nft_format", "stale_snapshot", "track_failed", "permission_denied"} {
		text := egressReason(code)
		if text == code || seen[text] {
			t.Errorf("%s = %q", code, text)
		}
		seen[text] = true
	}
	// 送る係が答える文は、英語のまま出さない。知らない印だけを、そのまま添える。
	for code, want := range map[string]string{
		"track_failed":               "ディスクがいっぱい",
		"permission_denied":          "権限がありません",
		"unreadable":                 "読めない形",
		"collector_error":            "理由を書かずに",
		"vps.egress_file is not set": "置き場が書いてありません",
		"egress file is not usable: /run/example/egress.json is group or…": "ファイルが無いか、持ち主や権限が違います",
		"egress file is not valid JSON":                                    "ファイルを読めません",
		"egress file: open /run/example/egress.json: no such file":         "ファイルを読めません",
		"a_new_code": "理由は分かりません。端末の答えは a_new_code",
		"bad（）、。x":   "理由は分かりません。端末の答えは bad____x",
	} {
		got := egressReason(code)
		if !strings.Contains(got, want) || (strings.Contains(got, "端末の答えは") != strings.Contains(want, "端末の答えは")) || strings.Contains(got, "egress") {
			t.Errorf("%s = %q", code, got)
		}
	}
}

// egOther は、egress の無い報告（ほかの collector だけ）を受けたことにする。
func egOther(t *testing.T, at time.Time) {
	t.Helper()
	if err := saveAgentEgress(egConfig(7), stateRecord(at, map[string]json.RawMessage{"resources": json.RawMessage(`{}`)})); err != nil {
		t.Fatal(err)
	}
}

// ほかの報告は届いているのに egress だけが 60 分来なければ、1 回の途切れにつき 1 回だけ知らせる。
func TestEgressStopsArriving(t *testing.T) {
	others := func(t *testing.T, from, to, step int) {
		for m := from; m <= to; m += step {
			egOther(t, min0(m))
		}
	}
	t.Run("once per outage", func(t *testing.T) {
		setupState(t)
		done := map[string]bool{}
		for m := 0; m <= 180; m += 5 { // ふだん: 出来事が無くても 10 分に 1 回は届く
			if egOther(t, min0(m)); m%10 == 0 {
				egSend(t, min0(m))
			}
		}
		others(t, 185, 239, 5)
		egOther(t, min0(239))
		if msg, _ := egAlerts(t, min0(239), done); msg != "" {
			t.Fatalf("before 60 minutes: %s", msg)
		}
		egOther(t, min0(240))
		msg, rules := egAlerts(t, min0(240), done)
		if want := "Host Alphaの、外へ出た通信の記録に抜けがあります: 通信の報告だけが、60 分届いていません（端末のほかの報告は届いています。最後に届いたのは 12/25 15:00）"; msg != want || !reflect.DeepEqual(rules, []string{ruleEgressGap}) {
			t.Fatalf("%q %v", msg, rules)
		}
		if v := egCurrent(t).view("", min0(420)); v.Quiet || len(v.Gaps) != 1 || !strings.Contains(v.Gaps[0], "通信の報告だけが、4 時間届いていません") {
			t.Fatalf("screen = %+v", v)
		}

		// 端末の持ち主がやめた時も、1 回で終わり。知らせた印が消えたあとに端末が黙って戻っても、もう知らせない。
		others(t, 250, 600, 10)
		others(t, 3*24*60, 3*24*60+90, 10)
		for _, m := range []int{600, 3 * 24 * 60, 3*24*60 + 90} {
			if msg, _ := egAlerts(t, min0(m), done); msg != "" {
				t.Fatalf("minute %d, told again: %s", m, msg)
			}
		}
		if msg, _ := egAlerts(t, min0(3*24*60+90), map[string]bool{}); msg != "" {
			t.Fatalf("told again after the marks were gone: %s", msg)
		}

		// また届いたら元に戻る。次の途切れは、別の 1 回。
		back := 4 * 24 * 60
		egSend(t, min0(back))
		if v := egCurrent(t).view("", min0(back)); len(v.Gaps) != 0 {
			t.Fatalf("still open: %v", v.Gaps)
		}
		others(t, back+5, back+60, 5)
		if msg, _ := egAlerts(t, min0(back+60), done); !strings.Contains(msg, "通信の報告だけが、60 分届いていません") {
			t.Fatalf("the second outage: %q", msg)
		}
	})
	t.Run("the whole server was silent", func(t *testing.T) {
		setupState(t)
		egSend(t, min0(0))
		others(t, 5, 50, 5)
		if msg, _ := egAlerts(t, min0(300), map[string]bool{}); msg != "" {
			t.Fatalf("a silent server is not our business: %s", msg)
		}
		others(t, 300, 359, 5) // 戻ったばかり
		egOther(t, min0(359))
		if msg, _ := egAlerts(t, min0(359), map[string]bool{}); msg != "" {
			t.Fatalf("it has just come back: %s", msg)
		}
		egOther(t, min0(360))
		if msg, _ := egAlerts(t, min0(360), map[string]bool{}); !strings.Contains(msg, "通信の報告だけが、6 時間届いていません") {
			t.Fatalf("back for an hour without it: %q", msg)
		}
	})
	t.Run("it comes back before the evaluation", func(t *testing.T) {
		setupState(t)
		egSend(t, min0(0))
		others(t, 5, 65, 5)
		egSend(t, min0(66))
		msg, _ := egAlerts(t, min0(67), map[string]bool{})
		egWant(t, msg, "12/25 12:00 から 12/25 13:06 まで、端末から通信の報告だけが届いていませんでした")
	})
	t.Run("a failing collector still arrives", func(t *testing.T) {
		setupState(t)
		for m := 0; m <= 90; m += 10 {
			egSendRaw(t, egConfig(7), min0(m), json.RawMessage(`{"_error":"nft_failed"}`))
			egOther(t, min0(m+5))
		}
		msg, _ := egAlerts(t, min0(95), map[string]bool{})
		if !strings.Contains(msg, "端末が通信を数えられていません（数える表を読めません") || strings.Contains(msg, "だけが") {
			t.Fatalf("%q", msg)
		}
	})
	t.Run("a broken file of times starts again", func(t *testing.T) {
		setupState(t)
		egSend(t, min0(0))
		if err := os.WriteFile(mustEgressPaths(t).arrivals, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		others(t, 10, 65, 5)
		if msg, _ := egAlerts(t, min0(65), map[string]bool{}); msg != "" {
			t.Fatalf("%q", msg)
		}
		egOther(t, min0(70))
		if msg, _ := egAlerts(t, min0(70), map[string]bool{}); !strings.Contains(msg, "70 分届いていません") {
			t.Fatalf("%q", msg)
		}
	})
	t.Run("a server that never sent it", func(t *testing.T) {
		setupState(t)
		others(t, 0, 120, 5)
		if err := egressWatch.noteOther(stateTestAgent, 15*time.Minute, min0(125)); err != nil {
			t.Fatalf("it was tried to be written: %v", err)
		}
		if _, err := os.Stat(egressRoot()); !os.IsNotExist(err) {
			t.Fatalf("something was written: %v", err)
		}
	})
}

// 持ち主の無い udp とつなぎ始めは、利用者が空・番号 0 で届く。相手は分かっているので、ふつうの相手と同じに覚えて、量も見る。
func TestEgressPeerWithoutOwner(t *testing.T) {
	at, done := egLearned(t)
	first := egNew(at, "", "203.0.113.5", 0, "")
	first["proto"] = "udp"
	egSend(t, at, first)
	msg, _ := egAlerts(t, at, done)
	if want := "Host Alphaから、初めての相手に通信が出ました: 203.0.113.5 の番号が分からない口（利用者は不明）。12 回・3 KB。覚えている相手は 1 組です"; msg != want {
		t.Fatalf("%q", msg)
	}
	total := func(hour time.Time, bytes int64) egEvent {
		ev := egTotal(hour, "", "203.0.113.5", 0, bytes)
		ev["proto"], ev["program"] = "udp", ""
		return ev
	}
	egSend(t, at.Add(61*time.Minute), total(at, 1000))
	if msg, _ := egAlerts(t, at.Add(61*time.Minute), done); msg != "" {
		t.Fatalf("a known peer: %s", msg)
	}
	egSend(t, at.Add(121*time.Minute), total(at.Add(time.Hour), 60*egMiB))
	if msg, _ := egAlerts(t, at.Add(121*time.Minute), done); !strings.Contains(msg, "203.0.113.5 の番号が分からない口（利用者は不明）へ 1/1 13:00 からの 1 時間に 60 MB（これまでの最大は 1000 バイト）") {
		t.Fatalf("%q", msg)
	}
	if c := egCurrent(t); c.known() != 1 || len(c.Peers) != 1 {
		t.Fatalf("%d rows, %d peers", len(c.Peers), c.known())
	}
}

func mustEgressPaths(t *testing.T) egressPaths {
	t.Helper()
	p, err := egressPathsFor(stateTestAgent)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// 端末が捨てた数は合計で届く。同じ合計が何回届いても、増えた時だけ知らせる。
func TestEgressOmittedEvents(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	send := func(at time.Time, n any) (msg string) {
		egSendRaw(t, egConfig(7), at, egRaw(t, at, map[string]any{"omitted_events": n}))
		msg, _ = egAlerts(t, at, done)
		return msg
	}
	if msg := send(min0(0), 0); msg != "" {
		t.Fatal(msg)
	}
	if msg := send(min0(10), 7); !strings.Contains(msg, "端末が、多すぎて送れなかった記録を捨てました（合わせて 7 件）") {
		t.Fatalf("%q", msg)
	}
	for h := 1; h < 72; h++ {
		if msg := send(min0(60*h), 7); msg != "" {
			t.Fatalf("the same total after %d hours: %s", h, msg)
		}
	}
	egSendRaw(t, egConfig(7), min0(72*60), json.RawMessage(`{"_error":"timeout"}`))
	if msg := send(min0(72*60+10), 7); msg != "" {
		t.Fatalf("the same total after a failure: %s", msg)
	}
	if msg := send(min0(73*60), 9); !strings.Contains(msg, "9 件") {
		t.Fatalf("a larger total: %q", msg)
	}
	if msg := send(min0(100*60), 2); !strings.Contains(msg, "2 件") {
		t.Fatalf("the agent started to count again: %q", msg)
	}
}

// ---- 信じられない値 ----

// 壊れた 1 件は飛ばし、ほかの件は取り込む。飛ばしたことは知らせる。
func TestEgressBrokenItemsAreSkipped(t *testing.T) {
	at, done := egLearned(t)
	with := func(over map[string]any) egEvent {
		ev := egNew(at, "root", "198.51.100.9", 443, "bad")
		for k, v := range over {
			ev[k] = v
		}
		return ev
	}
	total := func(over map[string]any) egEvent {
		ev := egTotal(at.Add(-time.Hour), "root", "198.51.100.9", 443, 10)
		for k, v := range over {
			ev[k] = v
		}
		return ev
	}
	bad := []any{
		nil, 1, "x", []any{}, map[string]any{},
		with(map[string]any{"id": ""}), with(map[string]any{"id": "../../../etc"}), with(map[string]any{"id": strings.Repeat("a", 65)}), with(map[string]any{"id": 5}),
		with(map[string]any{"ts": "yesterday"}), with(map[string]any{"ts": nil}), with(map[string]any{"event": "egress_surprise"}),
		with(map[string]any{"ip": "example.com"}), with(map[string]any{"ip": "203.0.113.5; rm -rf /"}), with(map[string]any{"ip": "", "program": ""}),
		with(map[string]any{"port": -1}), with(map[string]any{"port": 65536}), with(map[string]any{"port": "443"}),
		with(map[string]any{"proto": "sctp"}), with(map[string]any{"proto": "tcp\n"}), with(map[string]any{"proto": "proto-1000"}),
		with(map[string]any{"bytes": -1}), with(map[string]any{"packets": int64(1) << 60}), with(map[string]any{"bytes": 1e300}),
		total(map[string]any{"hour": "x"}), total(map[string]any{"bytes": int64(egressMaxAmount) + 1}),
		egBurst(at, "bob", 0, 1, 1, 0), egBurst(at, "bob", -5, 1, 1, 0), egBurst(at, "bob", 1<<40, 1, 1, 0),
	}
	good := egNew(at, "root", "203.0.113.5", 443, "example-agent")
	raw := egRaw(t, at, map[string]any{"events": append(slices.Clone(bad), good)})
	for range 2 {
		egSendRaw(t, egConfig(7), at, raw)
	}
	msg, _ := egAlerts(t, at, done)
	egWant(t, msg, "初めての相手に通信が出ました: 203.0.113.5 の 443 番", fmt.Sprintf("端末から届いた記録のうち、%d 件が読めませんでした", len(bad)))
	if n := len(egCurrent(t).Peers); n != 1 {
		t.Fatalf("%d peers were learned from broken items", n)
	}

	// 送る側が口の持ち主を見つけられなかった組は、壊れていない。
	at = at.Add(3 * time.Hour)
	egSend(t, at, egNew(at, "", "198.18.114.5", 0, ""), with(map[string]any{"proto": "icmp", "ip": "198.18.115.5", "port": 8, "id": egID()}), with(map[string]any{"proto": "proto-47", "ip": "198.18.116.5", "id": egID()}),
		egEvent{"id": egID(), "ts": at.Format(time.RFC3339), "event": "egress_total", "hour": at.Add(-2 * time.Hour).Format(time.RFC3339), "user": "root", "proto": "udp", "ip": "", "port": 0, "program": "tailscale", "peers": 6, "packets": 100, "bytes": 90000})
	msg, _ = egAlerts(t, at, done)
	egWant(t, msg, "初めての相手 3 組", "198.18.114.5 の番号が分からない口（利用者は不明、", "198.18.115.5 への ping など（root・bad、", "198.18.116.5（proto-47）")
	if strings.Contains(msg, "読めませんでした") {
		t.Fatalf("a valid item was refused: %s", msg)
	}
}

// 何が届いても、取り込みは失敗せず、次の報告を受けられる。
func TestEgressSurvivesAnyShape(t *testing.T) {
	setupState(t)
	rng := rand.New(rand.NewSource(7))
	junk := []any{nil, true, -1, 1e308, int64(1) << 62, "", "ok", "\u202e", strings.Repeat("長", 5000), []any{1, []any{}}, map[string]any{"a": 1}, stateT0.Format(time.RFC3339), "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "203.0.113.5", "::"}
	pick := func() any { return junk[rng.Intn(len(junk))] }
	for i := 0; i < 300; i++ {
		var events []any
		for range rng.Intn(6) {
			ev := []egEvent{egNew(min0(i), "root", "203.0.113.5", 443, "x"), egTotal(min0(i), "bob", "100.65.0.1", 22, 5), egBurst(min0(i), "bob", 50, 1, 1, 0), egCounting(min0(i), "missing")}[rng.Intn(4)]
			for k := range ev {
				if rng.Intn(4) == 0 {
					ev[k] = pick()
				}
			}
			events = append(events, ev)
		}
		over := map[string]any{"events": events}
		for _, k := range []string{"observed_at", "status", "counting_since", "full", "omitted_events", "schema_version", "events", "error_code"} {
			if rng.Intn(8) == 0 {
				over[k] = pick()
			}
		}
		egSendRaw(t, egConfig(rng.Intn(3)), min0(i), egRaw(t, min0(i), over))
		if msg, _ := egAlerts(t, min0(i), map[string]bool{}); utf8.RuneCountInString(msg) > 1000 {
			t.Fatalf("%d characters: %s", utf8.RuneCountInString(msg), msg)
		}
	}
	if v := egressPeersFor(map[string]string{stateTestAgent: ""}, 1000, min0(300)); len(v.Unreadable) != 0 {
		t.Fatal("the table became unreadable")
	}
}

// 名前で、別の知らせに見える文を作れない。長すぎる名前は、別の名前と取り違えない形で短くする。
func TestEgressNamesCannotForgeTheMessage(t *testing.T) {
	at, done := egLearned(t)
	bad := "x）。異常はありません（\u202e\n「y」、"
	long := strings.Repeat("長", 100)
	egSend(t, at, egNew(at, "uid:1000", "203.0.113.5", 443, bad), egNew(at, long+"1", "198.18.114.5", 443, ""), egNew(at, long+"2", "198.18.114.5", 443, ""))
	msg, _ := egAlerts(t, at, done)
	egWant(t, msg, "初めての相手 3 組", "（uid:1000・x__異常はありません_?__y__、12 回")
	raw, _ := json.Marshal(egressPeersFor(map[string]string{stateTestAgent: ""}, 10, at))
	for _, text := range []string{msg, string(raw)} {
		for _, r := range text {
			if invisibleRune(r) || r == '\n' {
				t.Fatalf("%U got through: %s", r, text)
			}
		}
	}
	for _, p := range egCurrent(t).Peers {
		if len(p.User) > egressMaxNameBytes || len(p.Program) > egressMaxNameBytes || !utf8.ValidString(p.User) {
			t.Fatalf("name = %q %q", p.User, p.Program)
		}
	}
}

// ---- 上限 ----

// 覚えられる数を超えたら、黙って忘れずに知らせる。1 人の利用者で埋めても、ほかの利用者の初めての相手は分かる。
func TestEgressTableLimits(t *testing.T) {
	at, done := egLearned(t)
	c := egCurrent(t)
	fill := func(user string, n int) {
		for i := 0; i < n; i++ {
			c.Peers[fmt.Sprintf("tcp|443|%s-%d", user, i)] = &egressPeer{User: user, Proto: "tcp", Port: 443, Peer: fmt.Sprint(i), First: stateT0, Last: stateT0}
		}
		if err := c.save(mustEgressPaths(t)); err != nil {
			t.Fatal(err)
		}
	}
	groups := func(n int) []egEvent {
		var out []egEvent
		for i := range n {
			ev := egTotal(at.Add(-time.Hour), "bob", "", 0, int64(i))
			if ev["program"] = "overflow"; i > 0 {
				ev["user"] = fmt.Sprint("u", i)
			}
			out = append(out, ev)
		}
		return out
	}
	fill("bob", egressMaxPeersPerUser-1)
	egSend(t, at, egNew(at, "bob", "203.0.113.5", 443, ""))
	if msg, _ := egAlerts(t, at, done); !strings.Contains(msg, "203.0.113.5") || strings.Contains(msg, "いっぱい") {
		t.Fatalf("the last free place: %q", msg)
	}
	egSend(t, at.Add(time.Minute), egNew(at, "bob", "198.18.114.5", 443, ""), egNew(at, "bob", "198.18.115.5", 443, ""), egNew(at, "root", "198.18.116.5", 443, ""))
	msg, rules := egAlerts(t, at.Add(time.Minute), done)
	egWant(t, msg, "初めての相手に通信が出ました: 198.18.116.5 の 443 番（Web）（root）", "覚えられる相手の数がいっぱいです。覚えられなかった通信が 2 件あり")
	if !slices.Contains(rules, ruleEgressGap) {
		t.Fatalf("rules = %v", rules)
	}
	c = egCurrent(t)
	fill("carol", egressMaxPeers-len(c.Peers))
	egSend(t, at.Add(egDay), egNew(at.Add(egDay), "root", "198.18.117.5", 443, ""))
	if msg, _ := egAlerts(t, at.Add(egDay), done); !strings.Contains(msg, "いっぱいです") || strings.Contains(msg, "198.18.117.5") {
		t.Fatalf("%q", msg)
	}
	if n := len(egCurrent(t).Peers); n != egressMaxPeers {
		t.Fatalf("%d peers", n)
	}
	// 表が埋まっていても、数えきれなかった分の量は見る。その行にも上限がある。
	big := groups(1)[0]
	big["bytes"] = 60 * egMiB
	egSend(t, at.Add(egDay+time.Minute), big)
	if msg, _ := egAlerts(t, at.Add(egDay+time.Minute), done); !strings.Contains(msg, "数えきれず、相手を分けていない分（bob）が、") {
		t.Fatalf("%q", msg)
	}
	egSend(t, at.Add(egDay+2*time.Minute), groups(egressMaxGroups+50)...)
	if n := len(egCurrent(t).Peers); n != egressMaxPeers+egressMaxGroups {
		t.Fatalf("%d rows", n)
	}
}

// 1 台が 1 日に足せる記録の量・覚えておく id と気づきの数・1 通の報告から読む数には上限がある。
func TestEgressStorageLimits(t *testing.T) {
	setupState(t)
	p := mustEgressPaths(t)
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := p.day("2026-12-25")
	if err := os.WriteFile(log, []byte(strings.Repeat("\n", egressMaxLogBytesPerDay-300)), 0o600); err != nil {
		t.Fatal(err)
	}
	egSend(t, min0(0), egNew(min0(0), "root", "203.0.113.5", 443, ""), egNew(min0(0), "root", "198.18.114.5", 443, ""))
	if size := fileSize(t, log); size > egressMaxLogBytesPerDay {
		t.Fatalf("log = %d bytes", size)
	}
	if msg, _ := egAlerts(t, min0(0), map[string]bool{}); !strings.Contains(msg, "記録が 1 日の上限（10 MB）を超えたので、3 件を残していません") {
		t.Fatalf("%q", msg)
	}
	if n := len(egCurrent(t).Peers); n != 2 {
		t.Fatalf("the table must go on without the log: %d", n)
	}
	egSend(t, stateT0.Add(egDay), egNew(stateT0.Add(egDay), "root", "198.18.115.5", 443, ""))
	if n := len(egLog(t)); n != 1 {
		t.Fatalf("recording did not resume the next day: %d rows", n)
	}

	c := egCurrent(t)
	for i := range egressSeenKeep {
		c.Seen = append(c.Seen, fmt.Sprintf("seen%012d", i))
	}
	for i := range egressMaxNotices {
		c.Notices = append(c.Notices, &egressNotice{ID: fmt.Sprint("x", i), Kind: egressVolume, At: stateT0.Add(egDay)})
	}
	if err := c.save(p); err != nil {
		t.Fatal(err)
	}
	var events []egEvent
	at := stateT0.Add(egDay + time.Hour)
	for i := range egressMaxEvents + 5 {
		events = append(events, egNew(at, "root", fmt.Sprintf("100.65.%d.%d", i/250, i%250), 443, ""))
	}
	events[1], events[0] = egBurst(at, "bob", 99, 1, 1, 1), egCounting(at, "missing")
	egSend(t, at, events...)
	c = egCurrent(t)
	if len(c.Seen) != egressSeenKeep || len(c.Fresh) != egressFreshKeep || len(c.Peers) != egressMaxEvents-2+3 {
		t.Fatalf("seen %d, fresh %d, peers %d", len(c.Seen), len(c.Fresh), len(c.Peers))
	}
	kinds := map[string]int64{}
	for _, n := range c.Notices {
		kinds[n.Kind] += max(n.Count, n.Times)
	}
	// あふれていても、抜け（表が消えていた）は残る。残せなかった 2 つ（burst と sweep）は数が残る。
	if kinds[egressRecount] != 1 || kinds[egressTooMany] != 2 || kinds[egressUnreadable] != 5 || kinds[egressBurst] != 0 {
		t.Fatalf("kinds = %v", kinds)
	}
}

// ---- 文 ----

// 1 通に並べる相手は 5 つまで。残りは件数。いちばん長い名前でも、LINE の 1 通に収まる。
func TestEgressMessageStaysShort(t *testing.T) {
	at, done := egLearned(t)
	var events []egEvent
	for i := 0; i < 8; i++ {
		ev := egNew(at, "root", fmt.Sprintf("198.18.%d.5", i), 443, "example-agent")
		ev["bytes"] = 1000 * (i + 1)
		events = append(events, ev)
	}
	inside := egNew(at, "root", "100.64.1.5", 22, "")
	inside["bytes"] = 999999
	egSend(t, at, append(slices.Clone(events[:4]), inside)...) // 2 つの報告に分かれて届いても、1 通の中で並べ直す
	egSend(t, at, events[4:]...)
	msg, _ := egAlerts(t, at, done)
	egWant(t, msg, "初めての相手 9 組に通信が出ました: 198.18.7.5 の 443 番（Web）（root・example-agent、12 回・7 KB）、198.18.6.5", "198.18.3.5", "、ほか 4 組。覚えている相手は 9 組です")
	if strings.Contains(msg, "198.18.2.5") || strings.Contains(msg, "100.64.1.5") {
		t.Fatalf("more than five, or not the largest outside ones: %s", msg)
	}

	// 全部がいちどに起きた、いちばん長い 1 通。
	name := strings.Repeat("長", 21)
	at = at.Add(time.Hour)
	events = nil
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("2001:db8:%x:ffff:ffff:ffff:ffff:ffff", 0xf000+i)
		ev := egTotal(at.Add(-time.Hour), name, ip, 65535, int64(900+i)<<20)
		ev["program"], ev["packets"], ev["proto"] = name, 999999999, "udp"
		events = append(events, ev, egNew(at, name+"n", fmt.Sprintf("100.64.7.%d", i+1), 65535, name), egBurst(at, fmt.Sprintf("%s%d", name, i), 1<<30, 1<<30, 65535, 1<<30))
	}
	for _, reason := range []string{"missing", "changed", "cleared", "else"} {
		events = append(events, egCounting(at, reason))
	}
	egSendRaw(t, egConfig(7), at, egRaw(t, at, map[string]any{"full": true, "omitted_events": 123456}, events...))
	msg, rules := egAlerts(t, at, done)
	if n := utf8.RuneCountInString(msg); n > egressMessageRunes || !reflect.DeepEqual(rules, EgressAlertRuleIDs) {
		t.Fatalf("%d characters, rules %v: %s", n, rules, msg)
	}
	egWant(t, msg, "調べて回るような動き", "いつもより多い通信", "初めての相手 60 組", "記録に抜けがあります", "ほか ")
	if n := strings.Count(msg, "2001:db8:") + strings.Count(msg, "100.64.7."); n < 2 || n > egressNotifyPeers {
		t.Fatalf("%d peers are listed: %s", n, msg)
	}
}

func TestEgressNumbers(t *testing.T) {
	for n, want := range map[int64]string{0: "0 バイト", 1023: "1023 バイト", 3400: "3 KB", 50 << 20: "50 MB", 1<<30 - 1: "1023 MB", 3 << 29: "1.5 GB", 5000 << 40: "5,000 TB"} {
		if got := egressSize(n); got != want {
			t.Errorf("%d = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1000: "-1,000", -100: "-100"} {
		if got := egressNumber(n); got != want {
			t.Errorf("%d = %q, want %q", n, got, want)
		}
	}
}

type egTestNotifier struct {
	fail bool
	sent []string
}

func (n *egTestNotifier) Prepare(*config.AppConfig) {}
func (n *egTestNotifier) Notify(ruleID, message string) alerts.DeliveryResult {
	if !n.fail {
		n.sent = append(n.sent, ruleID+"|"+message)
	}
	return alerts.DeliveryResult{Attempted: true, Delivered: !n.fail}
}

// 評価から届け先まで通すと、届くまでは試し続け、届いたら、評価をやり直しても 2 回目は送らない。
func TestEgressAlertIsSentOnce(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_EGRESS_RUN") != "1" { // 出どころの登録は、そのプロセスでずっと残る
		cmd := exec.Command(os.Args[0], "-test.run=^TestEgressAlertIsSentOnce$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_EGRESS_RUN=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	setupState(t)
	n := &egTestNotifier{fail: true}
	alerts.RegisterNotifier(n)
	alerts.RegisterDigestSource(EgressAlertDigests, EgressAlertRuleIDs...)
	cfg, now := egConfig(0), time.Now().UTC().Truncate(time.Second)
	run := func() []string {
		t.Helper()
		if _, err := alerts.Run(cfg); err != nil {
			t.Fatal(err)
		}
		sent := n.sent
		n.sent = nil
		return sent
	}
	egSendRaw(t, cfg, now, egRaw(t, now, nil, egNew(now, "root", "203.0.113.5", 443, "example-agent")))
	if sent := run(); len(sent) != 0 {
		t.Fatalf("sent %q", sent)
	}
	n.fail = false
	want := "egress_new_peer|Host Alphaから、初めての相手に通信が出ました: 203.0.113.5 の 443 番（Web）（root・example-agent）。12 回・3 KB。覚えている相手は 1 組です"
	if sent := run(); len(sent) != 1 || sent[0] != want {
		t.Fatalf("sent %q", sent)
	}
	if sent := run(); len(sent) != 0 {
		t.Fatalf("sent again: %q", sent)
	}
	egSendRaw(t, cfg, now, egRaw(t, now, nil, egNew(now, "bob", "203.0.113.5", 443, ""), egBurst(now, "bob", 50, 50, 3, 0)))
	// 調べて回る動きはすぐ。初めての相手は、前の 1 通から 12 時間あけるので、まだ送らない。
	if sent := run(); len(sent) != 1 || !strings.HasPrefix(sent[0], "egress_scan|Host Alphaで、") || strings.Contains(sent[0], "初めての相手に") {
		t.Fatalf("sent %q", sent)
	}
	if st := alerts.ReadState(alerts.StatePath(cfg)); st.DigestPaces["quiet"].Waiting[stateTestAgent+" egress"].Since.IsZero() {
		t.Fatalf("the new peer is not waiting: %+v", st.DigestPaces["quiet"])
	}
}

// 切ったルールの分は出さず、もう出さない古い気づきも出さない。送っていない端末では何も起きない。
func TestEgressDigestFollowsTheRules(t *testing.T) {
	at, _ := egLearned(t)
	egSend(t, at, egNew(at, "root", "203.0.113.5", 443, ""), egBurst(at, "bob", 50, 50, 3, 0), egCounting(at, "missing"), egTotal(at.Add(-time.Hour), "root", "198.18.114.5", 443, 60*egMiB))
	for off, gone := range map[string]string{ruleEgressNewPeer: "初めての相手", ruleEgressScan: "調べて回る", ruleEgressGap: "抜けがあります", ruleEgressVolume: "いつもより多い"} {
		msg, rules := egAlerts(t, at, map[string]bool{}, off)
		if len(rules) != 3 || slices.Contains(rules, off) || strings.Contains(msg, gone) {
			t.Errorf("without %s: %v %s", off, rules, msg)
		}
	}
	if msg, _ := egAlerts(t, at.Add(stateNotifyLookback), map[string]bool{}); msg != "" {
		t.Fatalf("old notices: %s", msg)
	}
	digests, err := EgressAlertDigests(stateAlertConfig("alpha-vps-silent"), alerts.DigestStatus{Enabled: func(string) bool { return true }, Done: func(string, string) bool { return false }})
	if err != nil || len(digests) != 0 {
		t.Fatalf("a server that sends no egress: %v %v", digests, err)
	}
}
