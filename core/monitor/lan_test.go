package monitor

import (
	"encoding/json"
	"fmt"
	"html/template"
	"maps"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// 家の網の見張り。置き場・取り込む順番・抜けの見つけ方は外へ出た通信と同じ物を使うので（egress_*_test.go）、
// ここでは、家の網だけの所と、同じ物につながっていることを確かめる。値はどれも作り物。

func lanEvent(at time.Time, event string, over map[string]any) egEvent {
	ev := egEvent{"id": egID(), "ts": at.Format(time.RFC3339), "event": event}
	maps.Copy(ev, over)
	return ev
}

func lanSweep(at time.Time, device string, hosts int) egEvent {
	return lanEvent(at, "lan_sweep", egEvent{"device": device, "kind": "appliance", "hosts": hosts, "minutes": 15})
}

func lanKnock(at time.Time, device string, ports ...int) egEvent {
	return lanEvent(at, "lan_knock", egEvent{"device": device, "kind": "phone", "ports": ports, "port_count": len(ports)})
}

func lanNew(at time.Time, device string, random bool) egEvent {
	return lanEvent(at, "lan_new_device", egEvent{"device": device, "random": random})
}

func lanCounting(at time.Time, reason string) egEvent {
	return lanEvent(at, "lan_counting", egEvent{"reason": reason})
}

func lanRaw(t *testing.T, observed time.Time, over map[string]any, events ...egEvent) json.RawMessage {
	t.Helper()
	body := map[string]any{"listed": 38}
	maps.Copy(body, over)
	return egRaw(t, observed, body, events...)
}

func lanConfig(learnDays int) *config.AppConfig {
	cfg := stateAlertConfig(stateTestAgent, "alpha-vps-silent")
	cfg.LanWatch.LearnDays = &learnDays
	return cfg
}

func lanSendRaw(t *testing.T, cfg *config.AppConfig, received time.Time, raw json.RawMessage) {
	t.Helper()
	if err := saveAgentLan(cfg, stateRecord(received, map[string]json.RawMessage{lanCollector: raw})); err != nil {
		t.Fatalf("saveAgentLan: %v", err)
	}
}

func lanSend(t *testing.T, at time.Time, events ...egEvent) {
	t.Helper()
	lanSendRaw(t, lanConfig(7), at, lanRaw(t, at, nil, events...))
}

// lanLearned は、覚え終わったサーバーを作り、終わった時刻と、もう知らせた分を返す。
func lanLearned(t *testing.T, events ...egEvent) (time.Time, map[string]bool) {
	t.Helper()
	setupState(t)
	lanSend(t, stateT0, events...)
	at, done := stateT0.Add(7*egDay), map[string]bool{}
	lanSend(t, at)
	if msg, _ := lanAlerts(t, at, done); !strings.Contains(msg, "覚え終わりました") {
		t.Fatalf("the end of the learning: %q", msg)
	}
	return at, done
}

func lanPathsFor(t *testing.T) watchPaths {
	t.Helper()
	p, err := lanWatch.paths(stateTestAgent)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func lanTable(t *testing.T) *lanCurrent {
	t.Helper()
	cur, err := readWatchTable[lanCurrent, lanLogRow](lanPathsFor(t), stateTestAgent)
	if err != nil || cur == nil {
		t.Fatalf("current: %v %v", cur, err)
	}
	return cur
}

func lanRows(t *testing.T) []lanLogRow {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(lanPathsFor(t).dir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	var out []lanLogRow
	for _, f := range files {
		out = append(out, decodeJSONLines[lanLogRow](readFile(t, f))...)
	}
	return out
}

func lanDigests(t *testing.T, now time.Time, done map[string]bool, off ...string) []alerts.Digest {
	t.Helper()
	old := stateEventsNow
	stateEventsNow = func() time.Time { return now }
	defer func() { stateEventsNow = old }()
	digests, err := LanAlertDigests(lanConfig(7), alerts.DigestStatus{
		Enabled: func(rule string) bool { return !slices.Contains(off, rule) },
		Done:    func(rule, id string) bool { return done[rule+"|"+id] },
	})
	if err != nil {
		t.Fatal(err)
	}
	return digests
}

// lanAlerts は、出た知らせ（多くて 1 通）の本文とルールを返して、done に足す。
func lanAlerts(t *testing.T, now time.Time, done map[string]bool, off ...string) (message string, rules []string) {
	t.Helper()
	digests := lanDigests(t, now, done, off...)
	if len(digests) == 0 {
		return "", nil
	}
	if len(digests) > 1 || digests[0].Group != stateTestAgent+" lan_watch" {
		t.Fatalf("one server must get one message, counted apart from its other messages: %+v", digests)
	}
	for _, item := range digests[0].Items {
		rules = appendNew(rules, item.RuleID)
		done[item.RuleID+"|"+item.ID] = true
	}
	return digests[0].Message(false), rules
}

func lanWant(t *testing.T, msg string, rules []string, want string, wantRules ...string) {
	t.Helper()
	if msg != want || !slices.Equal(rules, wantRules) {
		t.Fatalf("got %v\n%s\nwant %v\n%s", rules, msg, wantRules, want)
	}
}

// ---- 知らせ ----

// 調べて回る動きは、覚えている間もすぐ知らせる。同じ機器は、1 通の中で 1 つにまとめる。
func TestLanSweepIsReportedAtOnce(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	lanSend(t, min0(0), lanSweep(min0(0), "dev-0012", 60))
	msg, rules := lanAlerts(t, min0(0), done)
	lanWant(t, msg, rules, "Host Alphaの家の網で、ほかの機器を調べて回るような動きがあります: 家電 dev-0012 が、15 分のうちに、家の網の 60 の番地を探しました（12/25 12:00）", ruleLanSweep)
	if msg, _ := lanAlerts(t, min0(1), done); msg != "" {
		t.Fatalf("told twice: %s", msg)
	}
	for minutes, want := range map[int]string{15: "15 分のうちに", 1440: "1 日のうちに", 30: "30 分のうちに", 0: "短い間に"} {
		ev := lanSweep(min0(0), "dev-0012", 60)
		ev["minutes"] = minutes
		raw, _ := json.Marshal(ev)
		row, _ := decodeLanEvent(raw, min0(0))
		n := row.notice()
		if got := lanNoticeText(&n); got != "家電 dev-0012 が、"+want+"、家の網の 60 の番地を探しました（12/25 12:00）" {
			t.Errorf("%d minutes: %s", minutes, got)
		}
	}
	lanSend(t, min0(70), lanSweep(min0(60), "dev-0012", 250), lanSweep(min0(70), "dev-0012", 130), lanSweep(min0(70), "unknown-3fa9c1", 20))
	msg, rules = lanAlerts(t, min0(70), done)
	lanWant(t, msg, rules, "Host Alphaの家の網で、ほかの機器を調べて回るような動きがあります: 家電 dev-0012 が、多い時は15 分のうちに、家の網の 250 の番地を探しました（12/25 13:00 から 2 回）、台帳に無い機器 unknown-3fa9c1 が、15 分のうちに、家の網の 20 の番地を探しました（12/25 13:10）", ruleLanSweep)
}

// たたかれた番号が、乗っ取りに使われやすい物か、3 つ以上の時だけ知らせる。ほかは記録と画面だけ。
func TestLanKnockIsReportedOnlyWhenItMatters(t *testing.T) {
	setupState(t)
	for i, c := range []struct {
		ports []int
		count int
		told  bool
	}{
		{[]int{23, 3389}, 2, true}, {[]int{8080}, 1, false}, {[]int{8080, 9000}, 2, false}, {[]int{8080, 9000, 9001}, 3, true}, {[]int{8080}, 3, true},
		{[]int{8080, 445}, 2, true}, {[]int{24, 21}, 2, false}, {[]int{22}, 1, true}, {[]int{135}, 1, true}, {[]int{139}, 1, true}, {[]int{1433}, 1, true}, {[]int{2323}, 1, true}, {[]int{3306}, 1, true},
		{[]int{5432}, 1, true}, {[]int{5555}, 1, true}, {[]int{5900}, 1, true}, {[]int{5985}, 1, true}, {[]int{6379}, 1, true}, {[]int{7547}, 1, true},
	} {
		at := min0(i)
		ev := lanKnock(at, "dev-0031", c.ports...)
		ev["port_count"] = c.count
		done := map[string]bool{}
		lanAlerts(t, at, done)
		lanSend(t, at, ev)
		if msg, _ := lanAlerts(t, at, done); (msg != "") != c.told {
			t.Errorf("%v of %d: %q", c.ports, c.count, msg)
		}
	}
	events := lanWatchFor(map[string]string{stateTestAgent: "A"}, 100, min0(30)).Events
	if len(events) != 19 || events[17].Text != "スマホ dev-0031 が、8080 番へつなごうとしました（12/25 12:01）" {
		t.Fatalf("on the screen: %d %+v", len(events), events)
	}

	setupState(t)
	lanSend(t, min0(0), lanKnock(min0(0), "dev-0031", 3389, 23))
	msg, rules := lanAlerts(t, min0(0), map[string]bool{})
	lanWant(t, msg, rules, "Host Alphaの、使っていない入り口をたたいた機器があります: スマホ dev-0031 が、23 番（古い遠隔操作）・3389 番（遠隔画面）へつなごうとしました（12/25 12:00）", ruleLanKnock)
	many := lanKnock(min0(5), "dev-0031", 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
	many["port_count"] = 1200
	lanSend(t, min0(5), many)
	msg, _ = lanAlerts(t, min0(5), map[string]bool{})
	egWant(t, msg, "スマホ dev-0031 が、1 番・2 番・3 番・4 番・5 番・ほか 1,195 個の番号へ")
}

// 台帳に無い機器は、覚える期間のあとだけ知らせる。覚え終わったことは 1 回だけ。
func TestLanNewDevicesAreReportedAfterTheLearning(t *testing.T) {
	setupState(t)
	done := map[string]bool{}
	lanSend(t, min0(0), lanNew(min0(0), "unknown-000001", false), lanNew(min0(0), "unknown-000002", true), lanSweep(min0(0), "dev-0012", 60))
	if msg, rules := lanAlerts(t, min0(0), done); !slices.Equal(rules, []string{ruleLanSweep}) || strings.Contains(msg, "台帳に無い") {
		t.Fatalf("during the learning: %v %s", rules, msg)
	}
	end := stateT0.Add(7 * egDay)
	lanSend(t, end.Add(-time.Minute), lanNew(end.Add(-time.Minute), "unknown-000003", false))
	if msg, _ := lanAlerts(t, end.Add(-time.Minute), done); msg != "" {
		t.Fatalf("a minute before the end: %s", msg)
	}
	lanSend(t, end)
	msg, rules := lanAlerts(t, end, done)
	lanWant(t, msg, rules, "Host Alphaの、家の網の機器を覚え終わりました（台帳 38 台・台帳に無い 3 台）。ここからは、台帳に無い機器がつながったら知らせます", ruleLanNewDevice)
	lanSend(t, end.Add(time.Minute))
	if msg, _ := lanAlerts(t, end.Add(time.Minute), done); msg != "" {
		t.Fatalf("the end was told twice: %s", msg)
	}

	at := end.Add(time.Hour)
	lanSend(t, at, lanNew(at, "unknown-3fa9c1", true))
	msg, rules = lanAlerts(t, at, done)
	lanWant(t, msg, rules, "Host Alphaの家の網に、台帳に無い機器がつながりました: unknown-3fa9c1（1/1 13:00）。スマホが番号を変えただけのことがあります", ruleLanNewDevice)

	// 期間の中に起きたことが、終わってから届いた。
	at = at.Add(time.Hour)
	lanSend(t, at, lanNew(end.Add(-time.Hour), "unknown-000004", false))
	if msg, _ := lanAlerts(t, at, done); msg != "" {
		t.Fatalf("an event of the learning: %s", msg)
	}
	// 多すぎる時は、名前は 5 つまで。残りと、台数だけが届いた分は、台数にする。
	at = at.Add(time.Hour)
	var events []egEvent
	for i := range 20 {
		events = append(events, lanNew(at, fmt.Sprintf("unknown-1000%02d", i), false))
	}
	lanSend(t, at, append(events, lanEvent(at, "lan_new_device", egEvent{"count": 1100}), lanNew(at, "unknown-100000", false))...)
	msg, _ = lanAlerts(t, at, done)
	lanWant(t, msg, nil, "Host Alphaの家の網に、台帳に無い機器が 1,120 台つながりました: unknown-100000、unknown-100001、unknown-100002、unknown-100003、unknown-100004、ほか 1,115 台（1/1 15:00）")
	if a := lanWatchFor(map[string]string{stateTestAgent: ""}, 10, at).Agents[0]; a.Listed != 38 || a.Unlisted != 1100+4+1+20 || a.Learning {
		t.Fatalf("%+v", a)
	}
}

func TestLanWithoutLearning(t *testing.T) {
	setupState(t)
	lanSendRaw(t, lanConfig(0), min0(0), lanRaw(t, min0(0), nil, lanNew(min0(0), "unknown-000001", false)))
	msg, rules := lanAlerts(t, min0(0), map[string]bool{})
	lanWant(t, msg, rules, "Host Alphaの家の網に、台帳に無い機器がつながりました: unknown-000001（12/25 12:00）", ruleLanNewDevice)

	// 数えられていない間は、覚える期間が進まない。
	setupState(t)
	lanSendRaw(t, lanConfig(7), min0(0), lanRaw(t, min0(0), map[string]any{"status": "error", "error_code": "nft_missing"}))
	at := stateT0.Add(8 * egDay)
	lanSend(t, at, lanNew(at, "unknown-000001", false))
	if msg, _ := lanAlerts(t, at, map[string]bool{}, ruleLanGap); msg != "" {
		t.Fatalf("the learning passed without counting: %s", msg)
	}
}

// 抜けの見つけ方は、外へ出た通信と同じ。文は、家の網の言葉になる。
func TestLanGaps(t *testing.T) {
	const head = "Host Alphaの、家の網の見張りに抜けがあります: "
	one := func(over map[string]any, events ...egEvent) string {
		t.Helper()
		setupState(t)
		lanSendRaw(t, lanConfig(7), min0(0), lanRaw(t, min0(0), over, events...))
		msg, rules := lanAlerts(t, min0(0), map[string]bool{})
		if msg != "" && !slices.Equal(rules, []string{ruleLanGap}) {
			t.Fatalf("%v %s", rules, msg)
		}
		return msg
	}
	for reason, want := range map[string]string{
		"first": "", "boot": "",
		"missing":    head + "端末の、家の網の動きを数える表が消えていました（12/25 12:00）",
		"changed":    head + "端末の、家の網の動きを数える表が書き換えられたか、作り直されていました（12/25 12:00）",
		"unreadable": head + "端末が、家の網の動きを数える表を続けて読めなかったので、表を作り直しました（12/25 12:00）",
		"interface":  head + "家の網につながる口が変わったので、家の網の動きを初めから数え直しています（12/25 12:00）",
		"full":       head + "数えきれなかった分があります。その間の動きは、一部が見えていません（12/25 12:00）",
		"surprise":   head + "家の網の動きの数え直しがありました（12/25 12:00）",
	} {
		if msg := one(nil, lanCounting(min0(0), reason)); msg != want {
			t.Errorf("%s: %q", reason, msg)
		}
	}
	for want, over := range map[string]map[string]any{
		head + "数えきれなかった分があります。その間の動きは、一部が見えていません（12/25 12:00）": {"full": true},
		head + "端末が、多すぎて送れなかった記録を捨てました（合わせて 7 件）":               {"omitted_events": 7},
		head + "端末から届いた記録のうち、1 件が読めませんでした":                      {"listed": -1},
	} {
		if msg := one(over); msg != want {
			t.Errorf("%v: %q", over, msg)
		}
	}
	for _, listed := range []any{nil, "38", 1.5, lanMaxCount + 1} {
		if msg := one(map[string]any{"listed": listed}); !strings.Contains(msg, "1 件が読めませんでした") {
			t.Errorf("listed %v: %q", listed, msg)
		}
	}

	// 数えきれなかったことは、報告の印でも出来事でも、続いている間は 1 回、1 行で言う。
	setupState(t)
	const full = "数えきれなかった分があります。その間の動きは、一部が見えていません（12/25 "
	done := map[string]bool{}
	lanSendRaw(t, lanConfig(7), min0(2), lanRaw(t, min0(2), map[string]any{"full": true}, lanCounting(min0(0), "full")))
	if msg, _ := lanAlerts(t, min0(2), done); msg != head+full+"12:00）" {
		t.Fatalf("%q", msg)
	}
	for m := 15; m <= 90; m += 15 {
		lanSendRaw(t, lanConfig(7), min0(m), lanRaw(t, min0(m), map[string]any{"full": m%2 == 0}, lanCounting(min0(m), "full")))
		if msg, _ := lanAlerts(t, min0(m), done); msg != "" {
			t.Fatalf("%d minutes: %q", m, msg)
		}
	}
	night := time.Date(2026, 12, 25, 14, 55, 0, 0, time.UTC) // 23:55
	lanSend(t, night.Add(20*time.Minute), lanCounting(night, "full"), lanCounting(night.Add(20*time.Minute), "full"))
	if msg, _ := lanAlerts(t, night.Add(20*time.Minute), map[string]bool{}); msg != head+full+"12:00）" {
		t.Fatalf("over midnight: %q", msg)
	}

	// 数えられないまま 30 分。台帳の数は、前に数えられた時のまま。
	setupState(t)
	done = map[string]bool{}
	lanSend(t, min0(0))
	for m := 10; m <= 40; m += 10 {
		lanSendRaw(t, lanConfig(7), min0(m), lanRaw(t, min0(m), map[string]any{"status": "error", "error_code": "devices_failed", "listed": 0}))
		msg, _ := lanAlerts(t, min0(m), done)
		if want := head + "12/25 12:10 から、端末が家の網の動きを数えられていません（機器の台帳を読めないので、どの機器の動きも知らせられません）"; (m < 40 && msg != "") || (m == 40 && msg != want) {
			t.Fatalf("%d minutes: %q", m, msg)
		}
	}
	if n := lanTable(t).Listed; n != 38 {
		t.Fatalf("listed = %d", n)
	}
	for code, want := range map[string]string{
		"no_interface": "家の網につながる口が見つかりません", "stale_snapshot": "数える係が止まっているかもしれません", "nft_missing": "nftables がありません",
		"nft_format": "読み取れない形", "nft_failed": "権限が足りない", "vps.lan_file is not set": "置き場が書いてありません",
		"LAN file is not usable: open /x: denied": "持ち主や権限が違います", "LAN file has a wrong form": "ファイルを読めません", "zz（）": "理由は分かりません。端末の答えは zz__",
	} {
		if got := lanReason(code); !strings.Contains(got, want) {
			t.Errorf("%s: %s", code, got)
		}
	}

	// ほかの報告は届いているのに、これだけが 60 分来ない。
	setupState(t)
	lanSend(t, min0(0))
	done = map[string]bool{}
	for m := 5; m <= 60; m += 5 {
		if err := saveAgentLan(lanConfig(7), stateRecord(min0(m), map[string]json.RawMessage{"resources": json.RawMessage(`{}`)})); err != nil {
			t.Fatal(err)
		}
		msg, _ := lanAlerts(t, min0(m), done)
		if want := head + "家の網の報告だけが、60 分届いていません（端末のほかの報告は届いています。最後に届いたのは 12/25 12:00）"; (m < 60 && msg != "") || (m == 60 && msg != want) {
			t.Fatalf("%d minutes: %q", m, msg)
		}
	}

	// 覚えた表が壊れた。
	if err := os.WriteFile(lanPathsFor(t).current, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg, _ := lanAlerts(t, min0(70), map[string]bool{}); !strings.Contains(msg, "家の網の記録が読めなくなったので、初めから覚え直します") {
		t.Fatalf("before the next report: %q", msg)
	}
	lanSend(t, min0(75))
	if msg, _ := lanAlerts(t, min0(75), map[string]bool{}); !strings.Contains(msg, "家の網の記録が読めなくなったので、初めから覚え直します") {
		t.Fatalf("after the next report: %q", msg)
	}
}

// 切ったルールの分は出さない。全部が起きても、1 通に収まる。
func TestLanMessageFollowsTheRulesAndStaysShort(t *testing.T) {
	at, _ := lanLearned(t)
	var events []egEvent
	for i := range 30 {
		device := fmt.Sprintf("device-%02d-%s", i, strings.Repeat("W", 22))
		sweep, knock := lanSweep(at, device, 1<<24), lanKnock(at, device, 22, 23, 135, 139, 445, 1433, 2323)
		sweep["kind"], knock["kind"], knock["port_count"] = strings.Repeat("w", 16), strings.Repeat("w", 16), 65535
		events = append(events, sweep, knock, lanNew(at, fmt.Sprintf("unknown-%024d", i), true))
	}
	events = append(events, lanCounting(at, "missing"), lanCounting(at, "changed"), lanCounting(at, "unreadable"), lanCounting(at, "other"))
	lanSendRaw(t, lanConfig(7), at, lanRaw(t, at, map[string]any{"full": true, "omitted_events": 5}, events...))
	msg, rules := lanAlerts(t, at, map[string]bool{})
	if !slices.Equal(rules, LanAlertRuleIDs) || utf8.RuneCountInString(msg) > watchMessageRunes {
		t.Fatalf("%v, %d letters: %s", rules, utf8.RuneCountInString(msg), msg)
	}
	egWant(t, msg, "調べて回るような動き", "ほか 2", "使っていない入り口", "覚え終わりました", "台帳に無い機器が 30 台", "抜けがあります: ", "ほか 5 件")
	for off, gone := range map[string]string{ruleLanSweep: "調べて回る", ruleLanKnock: "使っていない入り口", ruleLanNewDevice: "台帳に無い機器が", ruleLanGap: "抜けがあります"} {
		msg, rules := lanAlerts(t, at, map[string]bool{}, off)
		if len(rules) != 3 || slices.Contains(rules, off) || strings.Contains(msg, gone) {
			t.Errorf("without %s: %v %s", off, rules, msg)
		}
	}
	if msg, _ := lanAlerts(t, at.Add(stateNotifyLookback), map[string]bool{}); strings.Contains(msg, "調べて回る") {
		t.Fatalf("old notices: %s", msg)
	}
}

// ---- 届く値 ----

// 形や範囲の外れた出来事は、残さず、抜けとして数を知らせる。同じ報告の、ほかの出来事は取り込む。
func TestLanEventsAreChecked(t *testing.T) {
	at := min0(0)
	with := func(ev egEvent, over map[string]any) egEvent {
		for k, v := range over {
			if ev[k] = v; v == nil {
				delete(ev, k)
			}
		}
		return ev
	}
	sweep := func(over map[string]any) egEvent { return with(lanSweep(at, "dev-0012", 60), over) }
	knock := func(over map[string]any) egEvent { return with(lanKnock(at, "dev-0012", 22, 23), over) }
	news := func(over map[string]any) egEvent { return with(lanNew(at, "unknown-3fa9c1", true), over) }
	var seventeen []int
	for i := range 17 {
		seventeen = append(seventeen, i+1)
	}
	bad := []any{
		nil, 1, "x", []int{1}, egEvent{},
		sweep(egEvent{"id": "short"}), sweep(egEvent{"id": nil}), sweep(egEvent{"ts": "yesterday"}), sweep(egEvent{"event": "lan_other"}), sweep(egEvent{"event": "status"}),
		sweep(egEvent{"device": nil}), sweep(egEvent{"device": strings.Repeat("a", 33)}), sweep(egEvent{"device": "台所"}), sweep(egEvent{"device": "a b"}), sweep(egEvent{"device": "a\nb"}), sweep(egEvent{"device": 12}),
		// 機器の固有番号の形をした名前
		sweep(egEvent{"device": "02:00:5e:00:53:0a"}), sweep(egEvent{"device": "02-00-5E-00-53-0A"}), sweep(egEvent{"device": "02005e00530a"}), knock(egEvent{"device": "02_00_5e_00_53_0a"}), news(egEvent{"device": "02005E-00530A"}),
		sweep(egEvent{"kind": "Phone"}), sweep(egEvent{"kind": strings.Repeat("a", 17)}), sweep(egEvent{"kind": "家電"}), sweep(egEvent{"kind": 1}),
		sweep(egEvent{"hosts": 0}), sweep(egEvent{"hosts": nil}), sweep(egEvent{"hosts": -1}), sweep(egEvent{"hosts": lanMaxHosts + 1}), sweep(egEvent{"hosts": "60"}), sweep(egEvent{"hosts": 1.5}), sweep(egEvent{"minutes": -1}), sweep(egEvent{"minutes": 1441}),
		knock(egEvent{"ports": []int{}}), knock(egEvent{"ports": nil}), knock(egEvent{"ports": seventeen, "port_count": 17}), knock(egEvent{"ports": []int{-1, 22}}), knock(egEvent{"ports": []int{22, 65536}}), knock(egEvent{"ports": "22"}),
		knock(egEvent{"port_count": 1}), knock(egEvent{"port_count": nil}), knock(egEvent{"port_count": -5}), knock(egEvent{"port_count": 65536}),
		news(egEvent{"device": nil}), news(egEvent{"device": nil, "count": 0}), news(egEvent{"device": nil, "count": -3}), news(egEvent{"device": nil, "count": lanMaxCount + 1}), news(egEvent{"random": "yes"}),
	}
	for i, ev := range bad {
		setupState(t)
		lanSendRaw(t, lanConfig(0), at, lanRaw(t, at, map[string]any{"events": []any{lanSweep(at, "good-1", 20), ev, lanKnock(at, "good-2", 22)}}))
		cur, rows := lanTable(t), lanRows(t)
		if len(cur.Devices) != 2 || cur.Devices["good-1"] == nil || cur.Devices["good-2"] == nil || cur.Grouped != 0 || len(rows) != 3 { // 3 行目は、数えられるようになったこと
			t.Errorf("%d %v: devices %v, %d rows", i, ev, cur.Devices, len(rows))
		}
		if msg, _ := lanAlerts(t, at, map[string]bool{}); !strings.Contains(msg, "端末から届いた記録のうち、1 件が読めませんでした") || !strings.Contains(msg, "good-1") || !strings.Contains(msg, "good-2") {
			t.Errorf("%d %v: %q", i, ev, msg)
		}
	}
	good := []egEvent{
		sweep(egEvent{"device": "ahead", "ts": at.Add(48 * time.Hour).Format(time.RFC3339)}), // 先の時刻は、届いた時刻にする
		sweep(egEvent{"device": strings.Repeat("a", 32), "kind": strings.Repeat("a", 16), "hosts": lanMaxHosts, "minutes": 1440}), sweep(egEvent{"device": "A-z_9", "kind": nil, "hosts": 1, "minutes": nil}),
		knock(egEvent{"ports": seventeen[:16], "port_count": 65535}), knock(egEvent{"ports": []int{65535, 1, 1}, "port_count": 2}),
		// 0 番も一緒にたたいて、ほかの番号ごと「読めない記録」にさせない。
		knock(egEvent{"ports": []int{0, 22}, "port_count": 2}), news(egEvent{"device": "deadbeef"}), news(egEvent{"random": nil}), news(egEvent{"device": nil, "count": lanMaxCount}),
	}
	setupState(t)
	lanSend(t, at, good...)
	rows := lanRows(t)
	if msg, _ := lanAlerts(t, at, map[string]bool{}); strings.Contains(msg, "読めません") || len(rows) != len(good)+1 || slices.ContainsFunc(rows, func(r lanLogRow) bool { return !r.TS.Equal(at) }) {
		t.Fatalf("%d rows, %s", len(rows), msg)
	}
}

// 形に無い項目は、報告に入っていても、どのファイルにも残さない（機器の固有番号・家にいた時刻）。
func TestLanKeepsOnlyWhatIsNeeded(t *testing.T) {
	setupState(t)
	at := min0(0)
	extra := map[string]any{"mac": "02:00:5e:00:53:0a", "ip": "203.0.113.77", "last_seen": "2026-12-24T22:11:33Z", "seen": []string{"2026-12-24T22:11:33Z"}, "name": "secret-name"}
	var events []egEvent
	for _, ev := range []egEvent{lanSweep(at, "dev-0012", 60), lanKnock(at, "dev-0031", 22), lanNew(at, "unknown-3fa9c1", true), lanCounting(at, "missing")} {
		maps.Copy(ev, extra)
		events = append(events, ev)
	}
	over := map[string]any{"devices": []any{extra}}
	maps.Copy(over, extra)
	lanSendRaw(t, lanConfig(0), at, lanRaw(t, at, over, events...))
	lanSend(t, min0(5), lanSweep(min0(5), "dev-0012", 60))
	files, _ := filepath.Glob(filepath.Join(lanPathsFor(t).dir, "*"))
	if len(files) != 3 {
		t.Fatalf("files = %v", files)
	}
	for _, f := range files {
		raw := string(readFile(t, f))
		for _, gone := range []string{"00:53", "203.0.113", "22:11", "secret-name", "last_seen", "mac"} {
			if strings.Contains(raw, gone) {
				t.Errorf("%s holds %q", filepath.Base(f), gone)
			}
		}
	}
	// 機器ごとに残すのは、初めて出来事があった日と、種類ごとの数だけ。
	got, _ := json.Marshal(lanTable(t).Devices)
	if want := `{"dev-0012":{"kind":"appliance","first":"2026-12-25","sweeps":2},"dev-0031":{"kind":"phone","first":"2026-12-25","knocks":1},"unknown-3fa9c1":{"first":"2026-12-25","news":1}}`; string(got) != want {
		t.Fatalf("devices = %s", got)
	}
}

// 覚える機器には上限がある。台帳に無い機器を古い順に忘れて空ける。空けられなければ、抜けとして知らせる。
func TestLanDeviceLimit(t *testing.T) {
	fill := func(name string) {
		t.Helper()
		setupState(t)
		lanSend(t, min0(0))
		cur := lanTable(t)
		for i := range lanMaxDevices {
			cur.Devices[fmt.Sprintf(name, i)] = &lanDevice{First: stateDay(stateT0.AddDate(0, 0, -i))}
		}
		if err := saveWatchTable(lanPathsFor(t), cur); err != nil {
			t.Fatal(err)
		}
	}
	fill("unknown-%06d")
	lanSend(t, min0(5), lanSweep(min0(5), "dev-0012", 60), lanSweep(min0(5), "unknown-000000", 60))
	cur := lanTable(t)
	if n := len(cur.Devices); n != lanMaxDevices-lanEvict+1 || cur.Devices["dev-0012"] == nil || cur.Devices["unknown-000000"].Sweeps != 1 ||
		cur.Devices[fmt.Sprintf("unknown-%06d", lanMaxDevices-lanEvict-1)] == nil || cur.Devices[fmt.Sprintf("unknown-%06d", lanMaxDevices-lanEvict)] != nil {
		t.Fatalf("%d devices", n)
	}
	if msg, _ := lanAlerts(t, min0(5), map[string]bool{}, ruleLanSweep); msg != "" {
		t.Fatalf("%s", msg)
	}

	fill("dev-%06d")
	lanSend(t, min0(5), lanSweep(min0(5), "unknown-3fa9c1", 60), lanSweep(min0(5), "dev-000000", 60))
	if cur := lanTable(t); len(cur.Devices) != lanMaxDevices || cur.Devices["unknown-3fa9c1"] != nil || cur.Devices["dev-000000"].Sweeps != 1 {
		t.Fatalf("%d devices", len(cur.Devices))
	}
	// 数に入れられない機器の動きも、知らせる。
	msg, _ := lanAlerts(t, min0(5), map[string]bool{})
	egWant(t, msg, "unknown-3fa9c1", "覚えられる機器の数がいっぱいです。機器ごとの数に入れられなかった出来事が 1 件あります")
	if got := lanWatchFor(map[string]string{stateTestAgent: ""}, 10, min0(5)); got.DevicesTotal != lanMaxDevices || len(got.Devices) != lanDevicesShown {
		t.Fatalf("on the screen: %d of %d", len(got.Devices), got.DevicesTotal)
	}
}

// ---- 届く順番・2 台の中央 ----

// 届く順番が入れ替わっても、二重に届いても、まとめて届いても、覚えることと知らせることは同じ。
func TestLanOrderAndRepeatsDoNotMatter(t *testing.T) {
	var reports []json.RawMessage
	last := stateT0.Add(7*egDay + 6*time.Hour)
	add := func(at time.Time, over map[string]any, events ...egEvent) {
		reports = append(reports, lanRaw(t, at, over, events...))
	}
	add(stateT0.Add(time.Hour), map[string]any{"listed": 30}, lanCounting(stateT0.Add(time.Hour), "first"), lanNew(stateT0.Add(time.Hour), "unknown-000001", false), lanSweep(stateT0.Add(time.Hour), "dev-0012", 30))
	for h := range 6 {
		at := stateT0.Add(7*egDay + time.Duration(h)*time.Hour)
		add(at, map[string]any{"full": h == 2}, lanSweep(at, "dev-0012", 20+h), lanKnock(at, "dev-0031", 22+h), lanNew(at, fmt.Sprintf("unknown-10000%d", h), h%2 == 0), lanEvent(at, "lan_new_device", egEvent{"count": h + 1}))
	}
	add(last, map[string]any{"listed": 41}, lanCounting(last, "missing"), lanSweep(last, "dev-0012", 99))

	type outcome struct {
		Listed, Grouped int64
		Devices         map[string]*lanDevice
		Marks           []string
	}
	run := func(order []int) outcome {
		setupState(t)
		lanSendRaw(t, lanConfig(7), stateT0, lanRaw(t, stateT0, nil))
		for _, i := range order { // 全部が、中央が止まっていたあとにまとめて届く
			lanSendRaw(t, lanConfig(7), last.Add(time.Hour), reports[i])
		}
		cur := lanTable(t)
		var marks []string
		for _, d := range lanDigests(t, last.Add(time.Hour), nil) {
			for _, item := range d.Items {
				marks = append(marks, item.RuleID+"|"+item.ID)
			}
		}
		slices.Sort(marks)
		return outcome{cur.Listed, cur.Grouped, cur.Devices, marks}
	}
	all := []int{0, 1, 2, 3, 4, 5, 6, 7}
	want := run(all)
	// sweep 8・危ない番号の knock 2（22・23。ほかは 24〜27）・新しい機器 6・台数 6・覚え終わり・表が消えた・いっぱい
	if len(want.Marks) != 8+2+6+6+1+1+1 || want.Listed != 41 || want.Grouped != 21 || want.Devices["dev-0012"].Sweeps != 8 || want.Devices["dev-0012"].First != "2026-12-25" {
		t.Fatalf("%+v", want)
	}
	r := rand.New(rand.NewSource(1))
	for range 12 {
		order := append(slices.Clone(all), r.Intn(8), r.Intn(8), r.Intn(8))
		r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		if got := run(order); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v:\n%+v\nwant\n%+v", order, got, want)
		}
	}
}

// 2 台の中央では、同じ報告が何秒か違う時刻に届く。知らせの印は、どちらでも同じでないと、控えた分と比べられない。
func TestLanTwoMonitorsUseTheSameMarks(t *testing.T) {
	type report struct {
		at  time.Time
		raw json.RawMessage
	}
	var reports []report
	send := func(at time.Time, over map[string]any, events ...egEvent) {
		reports = append(reports, report{at, lanRaw(t, at, over, events...)})
	}
	first := stateT0.Add(5 * time.Minute)
	send(stateT0, map[string]any{"status": "error", "error_code": "no_interface"})
	send(first, nil, lanCounting(first, "first"))
	end := first.Add(7 * egDay)
	for m := -20; m <= 20; m += 10 {
		send(end.Add(time.Duration(m)*time.Minute), nil)
	}
	at := end.Add(time.Hour)
	send(at, map[string]any{"full": true, "omitted_events": 5}, lanSweep(at, "dev-0012", 60), lanKnock(at, "dev-0031", 22), lanNew(at, "unknown-3fa9c1", true), lanEvent(at, "lan_new_device", egEvent{"count": 9}), lanCounting(at, "missing"), lanCounting(at, "full"))
	for m := 10; m <= 50; m += 10 {
		send(at.Add(time.Duration(m)*time.Minute), map[string]any{"status": "error", "error_code": "devices_failed", "events": []any{1}})
	}
	send(at.Add(time.Hour), nil)
	for m := 65; m <= 180; m += 5 { // lan_watch だけが来ない
		reports = append(reports, report{at: at.Add(time.Duration(m) * time.Minute)})
	}
	marks := func(lag time.Duration) map[string]bool {
		setupState(t)
		out := map[string]bool{}
		for _, r := range reports {
			received := r.at.Add(lag)
			rec := stateRecord(received, map[string]json.RawMessage{"resources": json.RawMessage(`{}`)})
			if rec.ReportedAt = r.at.Format(time.RFC3339); r.raw != nil {
				rec.Collectors[lanCollector] = r.raw
			}
			if err := saveAgentLan(lanConfig(7), rec); err != nil {
				t.Fatal(err)
			}
			for _, d := range lanDigests(t, received, nil) {
				for _, item := range d.Items {
					out[item.RuleID+"|"+strings.TrimPrefix(item.ID, stateTestAgent+"\x00")] = true
				}
			}
		}
		return out
	}
	main := marks(0)
	kinds := map[string]int{}
	for id := range main {
		kinds[strings.Split(id, "|")[1]]++
	}
	want := map[string]int{watchLearned: 1, lanEventSweep: 1, lanEventKnock: 1, lanEventNewDevice: 2, watchRecount: 1, watchFull: 1, watchOmitted: 1, watchUnreadable: 1, watchBlind: 1, watchAbsent: 1}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("kinds = %v", kinds)
	}
	for _, lag := range []time.Duration{3 * time.Second, 59 * time.Second} {
		if standby := marks(lag); !reflect.DeepEqual(standby, main) {
			t.Errorf("%v later: %v, want %v", lag, standby, main)
		}
	}
}

// ---- 画面と入口 ----

// 送っていないサーバーの画面と、送るサーバーが 1 台も無い間の通知設定は、足す前と同じ。egress とは別々に見る。
func TestLanIsHiddenUntilSomethingArrives(t *testing.T) {
	setupState(t)
	see := func(agentID string) (out string) {
		cards, modules := serverCards(agentID, lanConfig(7))
		if len(cards) < 10 || len(modules) < 5 {
			t.Fatalf("other cards are gone: %d cards, %d scripts", len(cards), len(modules))
		}
		for _, c := range cards {
			if c.ID == navmeta.CardSecEgress || c.ID == navmeta.CardSecLanWatch {
				out += c.ID + " "
			}
		}
		for _, m := range modules {
			if m == "cards/egress.js" || m == "cards/lan_watch.js" {
				out += m + " "
			}
		}
		for _, id := range GetNotificationRulesCardData(lanConfig(7)).DefOrder {
			if strings.HasPrefix(id, "egress_") || strings.HasPrefix(id, "lan_") {
				out += id + " "
			}
		}
		return out
	}
	const (
		lanRulesShown = "lan_sweep lan_knock lan_new_device lan_gap "
		egressShown   = "egress_new_peer egress_volume egress_scan egress_gap "
	)
	if got := see(stateTestAgent); got != "" {
		t.Fatalf("before the first report: %s", got)
	}
	egSend(t, min0(0))
	if got := see(stateTestAgent); got != "sec-egress cards/egress.js "+egressShown {
		t.Fatalf("only egress: %s", got)
	}
	// lan_watch の無い報告は、何も置かない。
	if err := saveAgentLan(lanConfig(7), stateRecord(min0(0), map[string]json.RawMessage{"resources": json.RawMessage(`{}`)})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lanWatch.root()); !os.IsNotExist(err) || len(lanDigests(t, min0(0), nil)) != 0 {
		t.Fatalf("something was written: %v", err)
	}
	lanSend(t, min0(0))
	if got := see(stateTestAgent); got != "sec-egress sec-lan-watch cards/egress.js cards/lan_watch.js "+egressShown+lanRulesShown {
		t.Fatalf("both: %s", got)
	}
	if got := see("alpha-vps-silent"); got != egressShown+lanRulesShown {
		t.Fatalf("a server that sends nothing: %s", got)
	}
}

func saveLanFor(t *testing.T, agentID string, at time.Time, events ...egEvent) {
	t.Helper()
	ts := at.Format(time.RFC3339)
	rec := agentReportRecord{AgentID: agentID, AgentLabel: "Label " + agentID, AgentType: "vps", ReceivedAt: ts, ReportedAt: ts, Collectors: map[string]json.RawMessage{lanCollector: lanRaw(t, at, nil, events...)}}
	updateAgentLastSeen(rec, nil)
	if err := saveAgentLan(lanConfig(7), rec); err != nil {
		t.Fatal(err)
	}
}

// 家の網の一覧も、ログイン・カードの権限・agent_id の形・テナントの境界を、外へ出た通信と同じ所で確かめる。
func TestLanAPIRequiresCardAndTenantScope(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_LAN_AUTH") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLanAPIRequiresCardAndTenantScope$", "-test.timeout=300s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_LAN_AUTH=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	root := t.TempDir()
	heartdesk.ConfigureEnvironment(map[string]string{"HEARTDESK_BASE_DIR": root, "HEARTDESK_CONFIG_DIR": root, "HEARTDESK_USERS_TOML": filepath.Join(root, "users.toml")})
	for user, role := range map[string]string{"reader": "tenant_user", "vendor": "vendor_staff"} {
		if err := auth.DefaultStore().AddUser(user, "Synthetic "+user, role, "synthetic-password"); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"alpha-vps-one", "alpha-vps-two", "beta-vps-one"} {
		saveLanFor(t, id, min0(i), lanSweep(min0(i), "dev-of-"+id, 60))
	}
	protected := middleware.RequireScreen(auth.ScreenMonitor)(NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, &config.AppConfig{}))
	get := func(user, mode, method, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://example.com/monitor/?api=lan_watch"+query, nil)
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("User-Agent", "synthetic-client")
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		if user != "" {
			u, _ := auth.DefaultStore().GetUser(user)
			u.AccessScreens = []string{"monitor"}
			s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full", Defaults: map[string]string{navmeta.CardSecLanWatch: mode}}, "alpha")
			if err != nil {
				t.Fatal(err)
			}
			defer auth.DefaultSessionManager().Delete(s.ID)
			r.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: s.ID})
		}
		w := httptest.NewRecorder()
		protected.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		user, mode, agent string
		want              int
	}{
		{"reader", "full", "alpha-vps-one", 200}, {"reader", "full", "beta-vps-one", 403}, {"reader", "hidden", "alpha-vps-one", 403},
		{"reader", "full", "../fixture", 400}, {"", "", "alpha-vps-one", 401}, {"vendor", "full", "beta-vps-one", 200},
	} {
		if w := get(tc.user, tc.mode, http.MethodGet, "&agent="+tc.agent); w.Code != tc.want {
			t.Errorf("%+v: got %d %s", tc, w.Code, w.Body.String())
		}
	}
	if w := get("reader", "full", http.MethodDelete, ""); w.Code == 200 {
		t.Errorf("DELETE was served: %d", w.Code)
	}
	for _, c := range []struct{ user, query, want string }{
		{"reader", "", "alpha-vps-two alpha-vps-one"}, {"reader", "&agent=alpha-vps-one", "alpha-vps-one"}, {"vendor", "&limit=1", "beta-vps-one"},
	} {
		w := get(c.user, "full", http.MethodGet, c.query)
		var resp LanWatchResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
			t.Fatalf("%+v: %d %s", c, w.Code, w.Body.String())
		}
		var ids []string
		for _, ev := range resp.Events {
			ids = append(ids, ev.AgentID)
		}
		if got := strings.Join(ids, " "); got != c.want || (c.user == "reader" && strings.Contains(w.Body.String(), "beta-vps-one")) {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestLanAPIServesOnlyReads(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		w := httptest.NewRecorder()
		(&Handler{}).serveLanAPI(w, httptest.NewRequest(method, "http://example.com/monitor/?api=lan_watch", nil), "")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s = %d", method, w.Code)
		}
	}
	for _, ext := range []Extensions{ // 拡張は、この名前を使えない
		{Cards: []CardExtension{{Meta: navmeta.MonitorCardMeta{ID: "sec-lan-watch", Key: "X", API: "x"}}}},
		{Cards: []CardExtension{{Meta: navmeta.MonitorCardMeta{ID: "x", Key: "X", API: "lan_watch"}}}},
	} {
		if err := ValidateExtensions(ext); err == nil {
			t.Errorf("a taken name was accepted: %+v", ext)
		}
	}
}

// 画面には、起きたことの新しい順と、機器ごとの数が出る。
func TestLanScreen(t *testing.T) {
	setupState(t)
	saveLanFor(t, "alpha-vps-one", min0(0), lanSweep(min0(0), "dev-0012", 60), lanNew(min0(1), "unknown-3fa9c1", true), lanCounting(min0(0), "missing"))
	saveLanFor(t, "alpha-vps-one", min0(0), lanSweep(min0(0), "dev-0012", 60))
	saveLanFor(t, "alpha-vps-two", min0(5), lanKnock(min0(5), "dev-0031", 8080))
	labels := map[string]string{"alpha-vps-one": "Host One", "alpha-vps-two": "", "alpha-vps-none": "Silent"}
	got := lanWatchFor(labels, 10, min0(10))
	if len(got.Agents) != 2 || len(got.Events) != 4 || got.DevicesTotal != 3 || len(got.Unreadable) != 0 {
		t.Fatalf("%+v", got)
	}
	if e := got.Events[0]; e.AgentLabel != "alpha-vps-two" || e.TSDisplay != "2026-12-25(金) 12:05:00" || e.Text != "スマホ dev-0031 が、8080 番へつなごうとしました（12/25 12:05）" {
		t.Fatalf("%+v", e)
	}
	if e := got.Events[1]; e.AgentLabel != "Host One" || !strings.HasPrefix(e.Text, "台帳に無い機器がつながりました: unknown-3fa9c1") {
		t.Fatalf("%+v", e)
	}
	if d := got.Devices[0]; !d.Unlisted || d.Device != "unknown-3fa9c1" || d.Kind != "台帳に無い機器" || d.First != "2026-12-25" {
		t.Fatalf("%+v", d)
	}
	if d := got.Devices[1]; d.Unlisted || d.Device != "dev-0012" || d.Kind != "家電" || d.Sweeps != 2 {
		t.Fatalf("%+v", d)
	}
	if a := got.Agents[0]; !a.Learning || a.LearnUntil != "2027-01-01(金) 12:00:00" || a.Listed != 38 || a.Unlisted != 1 || a.Status != "ok" || len(a.Notices) != 3 || a.Quiet {
		t.Fatalf("%+v", a)
	}
	if few := lanWatchFor(labels, 2, min0(10)); len(few.Events) != 2 || few.Events[0].AgentID != "alpha-vps-two" {
		t.Fatalf("%+v", few.Events)
	}
	if err := os.WriteFile(filepath.Join(lanWatch.root(), "alpha-vps-two", "current.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := lanWatchFor(labels, 10, min0(10)); !slices.Equal(got.Unreadable, []string{"alpha-vps-two"}) || len(got.Agents) != 1 {
		t.Fatalf("a damaged table looks like silence: %+v", got)
	}
}

// 本物の入口から: 残せなかった報告は受け取ったと答えず、壊れた中身でほかの collector を止めない。
func TestAgentReportHandlerRecordsLan(t *testing.T) {
	setupState(t)
	send := setupSignedReports(t)
	now := time.Now().UTC().Truncate(time.Second)
	raw := lanRaw(t, now, nil, lanSweep(now, "dev-0012", 60))
	if err := os.MkdirAll(filepath.Dir(lanWatch.root()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lanWatch.root(), []byte("x"), 0o600); err != nil { // 置き場をふさぐ
		t.Fatal(err)
	}
	if code := send(now, map[string]json.RawMessage{lanCollector: raw}); code != http.StatusInternalServerError {
		t.Fatalf("a record that could not be kept was accepted: %d", code)
	}
	if err := os.Remove(lanWatch.root()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code := send(now, map[string]json.RawMessage{lanCollector: raw}); code != http.StatusOK {
			t.Fatalf("resent report: %d", code)
		}
	}
	if n := lanTable(t).Devices["dev-0012"].Sweeps; n != 1 {
		t.Fatalf("counted %d times", n)
	}
	for i, bad := range []string{`null`, `[]`, `"x"`, `{"schema_version":2}`, `{"_error":"boom"}`, `{"schema_version":1,"events":{}}`} {
		at := now.Add(time.Duration(i-10) * time.Second)
		if code := send(at, map[string]json.RawMessage{lanCollector: json.RawMessage(bad), stateCollectorHost: hostState(t, at, fmt.Sprint("v", i))}); code != http.StatusOK {
			t.Fatalf("%s: %d", bad, code)
		}
	}
}
