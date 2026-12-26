package alerts

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 送り先ごとの書き分け（どの送り先も、選んだルールの分だけを受け取る）と、1 日に送る数の上限。

// pacedItem は、端末 1 台で起きたこと 1 つ。seen は、中央ごとの「届いた時刻」。
type pacedItem struct {
	rule, group, name string
	seen              map[string]time.Time
}

// useItems は、items を、端末ごとに 1 通にまとめて出す出どころを登録する。本文は「端末: 名前,名前」。
// center は、いまどの中央として見ているか。broken なら、読めなかったと答える。
func useItems(t *testing.T, items *[]pacedItem, center *string, broken *bool) {
	t.Helper()
	useDigests(t, nil)
	digestSources[0].rules = nil
	digestSources[0].collect = func(_ *config.AppConfig, st DigestStatus) ([]Digest, error) {
		byGroup := map[string][]pacedItem{}
		var groups []string
		for _, rule := range []string{"access_changed", "state_gap", "egress_scan", "egress_volume", "egress_new_peer", "egress_gap", "lan_sweep", "lan_knock", "lan_new_device", "lan_gap"} {
			arrived := slices.Clone(*items)
			slices.SortStableFunc(arrived, func(a, b pacedItem) int { return a.seen[*center].Compare(b.seen[*center]) })
			for _, item := range arrived {
				if at := item.seen[*center]; item.rule != rule || at.IsZero() || at.After(nowFn()) || st.Done(item.rule, item.name) {
					continue
				}
				if !slices.Contains(groups, item.group) {
					groups = append(groups, item.group)
				}
				byGroup[item.group] = append(byGroup[item.group], item)
			}
		}
		if broken != nil && *broken {
			return nil, errors.New("synthetic failure")
		}
		slices.Sort(groups)
		var out []Digest
		for _, group := range groups {
			text := func(ruleIDs []string, waited bool) string {
				var names []string
				for _, item := range byGroup[group] {
					if slices.Contains(ruleIDs, item.rule) {
						names = append(names, item.name)
					}
				}
				tail := ""
				if waited {
					tail = " waited"
				}
				return group + ": " + strings.Join(names, ",") + tail + "."
			}
			d := Digest{Group: group, Server: strings.Fields(group)[0], MessageFor: text} // 「端末 種類」の形
			for _, item := range byGroup[group] {
				d.Items = append(d.Items, DigestItem{item.rule, item.name})
			}
			d.Message = func(waited bool) string { return text(digestRules(d.Items), waited) }
			out = append(out, d)
		}
		return out, nil
	}
}

func oneCenter(t *testing.T) (e *peerEnv, add func(rule, group, name string), broken *bool) {
	t.Helper()
	e = setupPeer(t, "")
	center := "a"
	var items []pacedItem
	broken = new(bool)
	useItems(t, &items, &center, broken)
	return e, func(rule, group, name string) {
		items = append(items, pacedItem{rule, group, name, map[string]time.Time{center: e.now}})
	}, broken
}

// 「初めての相手」と「いつもより多い量」: 最初の 1 通はすぐ。同じ端末の次は 12 時間あけ、その間の分を 1 通に。
// 全部の端末を合わせて 1 日 2 通まで（日が変わるのは朝 8 時）。待った分は、長く待った端末から送る。
func TestQuietAlertsAreSpacedAndLimitedPerDay(t *testing.T) {
	e, add, _ := oneCenter(t) // 始まりは日本の時刻で 12:00
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	add("egress_new_peer", "one", "n1")
	step(0, "egress_new_peer|one: n1.")
	add("egress_new_peer", "one", "n2")
	add("egress_volume", "one", "v1")
	step(5 * time.Minute)
	add("egress_new_peer", "one", "n3")
	step(11*time.Hour + 55*time.Minute)                       // 23:55
	step(12*time.Hour - time.Second)                          // 23:59:59
	step(12*time.Hour, "egress_volume|one: v1,n2,n3 waited.") // この日の 2 通目

	add("egress_new_peer", "three", "n4")
	step(12*time.Hour + 10*time.Minute)
	add("egress_new_peer", "two", "n5")
	step(13 * time.Hour)
	add("egress_new_peer", "four", "n6")
	step(14 * time.Hour)
	step(20*time.Hour - time.Second) // 07:59:59
	// 朝 8 時に日が変わると 2 通だけ。名前の順ではなく、長く待った順。
	step(20*time.Hour, "|three: n4 waited.", "|two: n5 waited.")
	add("egress_new_peer", "one", "n7")
	add("egress_new_peer", "two", "n8")
	step(21 * time.Hour)
	step(44*time.Hour, "|four: n6 waited.", "|one: n7 waited.")
	step(56 * time.Hour)
	step(68*time.Hour, "|two: n8 waited.")
	step(100 * time.Hour)
	if st := ReadState(StatePath(e.cfg)); len(st.DigestPaces["quiet"].Waiting) != 0 || len(st.DigestPaces["quiet"].Last) != 0 {
		t.Fatalf("state was not cleaned: %+v", st.DigestPaces["quiet"])
	}
}

// 「調べて回る動き」と「抜け」: すぐ送る。全部の端末を合わせて 1 日 3 通、1 台では 2 通まで。
// 鍵や設定の変化は、どちらの上限も受けない。
func TestUrgentAlertsAreLimitedPerDay(t *testing.T) {
	e, add, _ := oneCenter(t)
	var sent []string
	for i := 0; i < 6; i++ {
		e.at(time.Duration(i) * 5 * time.Minute)
		add([]string{"egress_scan", "egress_gap"}[i%2], "one", fmt.Sprintf("u%d", i))
		add("egress_new_peer", fmt.Sprintf("group-%d", i), fmt.Sprintf("n%d", i))
		add("access_changed", "key-one", fmt.Sprintf("k%d", i))
		e.run(t)
		sent = append(sent, e.notifier.take()...)
	}
	count := func(rule string) (n int) {
		for _, m := range sent {
			if strings.HasPrefix(m, rule+"|") {
				n++
			}
		}
		return n
	}
	if count("access_changed") != 6 || count("egress_new_peer") != 2 || count("egress_scan") != 1 || count("egress_gap") != 1 {
		t.Fatalf("%q", sent)
	}
	e.at(20*time.Hour - time.Second)
	e.run(t)
	mustContain(t, "the same day", e.notifier.take())
	e.at(20 * time.Hour)
	e.run(t)
	mustContain(t, "the next day", e.notifier.take(), "|group-2: n2 waited.", "egress_scan|one: u2,u4,u3,u5 waited.", "|group-3: n3 waited.")
}

// 1 台が騒ぎ続けても、その日の 1 通は、ほかの端末のために残る。待たせた分は、次の日の 1 通に全部入る。
func TestOneNoisyServerLeavesRoomForTheOthers(t *testing.T) {
	e, add, _ := oneCenter(t)
	step := func(d time.Duration, want ...string) {
		t.Helper()
		e.at(d)
		e.run(t)
		mustContain(t, d.String(), e.notifier.take(), want...)
	}
	for i := range 10 {
		e.at(time.Duration(i) * 5 * time.Minute)
		add([]string{"egress_scan", "egress_gap"}[i%2], "noisy", fmt.Sprintf("u%d", i))
		e.run(t)
	}
	mustContain(t, "the noisy one", e.notifier.take(), "noisy: u0.", "noisy: u1.")
	add("egress_scan", "quiet", "q0")
	step(3*time.Hour, "quiet: q0.") // ほかの端末の分は、すぐ
	add("egress_gap", "quiet", "q1")
	step(4 * time.Hour)
	step(20*time.Hour - time.Second)
	step(20*time.Hour, "noisy: u2,u4,u6,u8,u3,u5,u7,u9 waited.", "quiet: q1 waited.")
	// 1 台の数は、日が変わると数え直す。
	add("egress_gap", "noisy", "z0")
	add("egress_scan", "noisy", "z1")
	step(44*time.Hour, "noisy: z1,z0")
	add("egress_scan", "noisy", "z2")
	step(45*time.Hour, "noisy: z2.")
	add("egress_scan", "noisy", "z3")
	step(46 * time.Hour)
}

// 片方の種類だけでは 1 日 2 通まで。もう片方に、必ず 1 通残る。
func TestOneKindOfAlertLeavesRoomForTheOther(t *testing.T) {
	for _, c := range [][2]string{{"egress_gap", "egress_scan"}} { // 逆の向きは TestLanAlertsLeaveRoomForTheOthers
		t.Run(c[0], func(t *testing.T) {
			e, add, _ := oneCenter(t)
			step := func(d time.Duration, want ...string) {
				t.Helper()
				e.at(d)
				e.run(t)
				mustContain(t, d.String(), e.notifier.take(), want...)
			}
			for i, group := range []string{"one", "two", "three", "four"} {
				add(c[0], group, fmt.Sprintf("a%d", i))
			}
			step(0, "four: a3.", "one: a0.")
			step(time.Hour)
			// もう片方が起きた端末では、待たせていた分も同じ 1 通に入る。
			add(c[1], "two", "b0")
			step(2*time.Hour, "two: ")
			add(c[1], "five", "b1")
			step(3 * time.Hour)
			if st := ReadState(StatePath(e.cfg)).DigestPaces["urgent"]; st.Sent != 3 || st.Alone[c[0]] != 2 || st.Alone[c[1]] != 0 || len(st.Waiting) != 2 {
				t.Fatalf("%+v", st)
			}
			step(20*time.Hour, "three: a2 waited.", "five: b1 waited.")
			// 両方が入った 1 通は、どちらの「片方だけ」にも数えない。
			add(c[0], "six", "a4")
			add(c[1], "six", "b2")
			step(44*time.Hour, "six: ")
			add(c[0], "one", "a5")
			step(45*time.Hour, "one: a5.")
			add(c[0], "two", "a6")
			step(46*time.Hour, "two: a6.")
		})
	}
}

// 1 通に両方の組が入る時は、どちらも 1 通ずつ数える。片方だけが上限なら、その分だけを待たせる。
func TestOneMessageCountsForBothPaces(t *testing.T) {
	e, add, _ := oneCenter(t)
	add("egress_scan", "one", "u1")
	add("egress_new_peer", "one", "n1")
	e.run(t)
	mustContain(t, "both", e.notifier.take(), "egress_scan|one: u1,n1.")
	e.at(time.Hour)
	add("egress_gap", "one", "u2")
	add("egress_new_peer", "one", "n2")
	add("state_gap", "one", "s1")
	e.run(t)
	mustContain(t, "only what is open", e.notifier.take(), "state_gap|one: s1,u2.")
	if st := ReadState(StatePath(e.cfg)); st.DigestPaces["quiet"].Sent != 1 || st.DigestPaces["urgent"].Sent != 2 || !st.waitingSince("egress_new_peer", "one").Equal(e.now) {
		t.Fatalf("%+v %+v", st.DigestPaces["quiet"], st.DigestPaces["urgent"])
	}
}

// 届かなかった 1 通は、数えない。出どころを読めなかった回に、待たせている記録を消さない。
func TestPaceCountsOnlyWhatArrived(t *testing.T) {
	e, add, broken := oneCenter(t)
	e.notifier.fail = true
	for i := 0; i < 5; i++ {
		add("egress_gap", "one", fmt.Sprintf("u%d", i))
		e.at(time.Duration(i) * time.Minute)
		e.run(t)
	}
	e.notifier.fail = false
	e.run(t)
	mustContain(t, "after the failures", e.notifier.take(), "one: u0,u1,u2,u3,u4.")
	for i := 0; i < 2; i++ {
		add("egress_gap", "one", fmt.Sprintf("x%d", i))
		e.at(time.Hour + time.Duration(i)*time.Minute)
		e.run(t)
	}
	mustContain(t, "one more", e.notifier.take(), "x0")
	*broken = true
	if _, err := Run(e.cfg); err == nil {
		t.Fatal("a broken source must be reported")
	}
	if st := ReadState(StatePath(e.cfg)); st.waitingSince("egress_gap", "one").IsZero() {
		t.Fatal("the waiting mark is gone")
	}
	*broken = false
	e.at(20 * time.Hour)
	e.run(t)
	mustContain(t, "the next day", e.notifier.take(), "one: x1 waited.")
}

// 待たせている端末がどれだけ多くても、役の答えは、相手が読む量に収まる。長く待った物から載せる。
func TestWaitingMarksFitIntoTheAnswer(t *testing.T) {
	e, add, _ := oneCenter(t)
	for i := range 80 {
		for j := range 9 {
			add("egress_new_peer", fmt.Sprintf("group-%02d", i), fmt.Sprintf("n%d-%d", i, j))
			add("egress_volume", fmt.Sprintf("group-%02d", i), fmt.Sprintf("v%d-%d", i, j))
		}
	}
	e.run(t)
	e.at(time.Hour)
	add("egress_gap", "one", "g")
	e.run(t)
	d := ReadDuty()
	raw, err := json.Marshal(d)
	if err != nil || len(d.Waiting) != paceTagsMax || len(raw) > peerBodyLimit/2 {
		t.Fatalf("%d marks, %d bytes, %v", len(d.Waiting), len(raw), err)
	}
	if strings.Contains(string(raw), "group-") || strings.Contains(string(raw), "egress") {
		t.Fatalf("the answer names something: %s", raw)
	}
	for i := 2; i < 80; i++ {
		if first := digestTag(DigestItem{"egress_volume", fmt.Sprintf("v%d-0", i)}); !slices.Contains(d.Waiting, first) {
			t.Fatalf("group-%02d waits but is not in the list", i)
		}
	}
	if n := len(ReadState(StatePath(e.cfg)).DigestPaces["quiet"].Waiting["group-02"].Tags); n != 2*paceTagsPerRule {
		t.Fatalf("%d marks for one server", n)
	}
}

// 記録の無い日・時計が戻った時にも、いつまでも待たせない。
func TestPaceSurvivesAClockThatWentBack(t *testing.T) {
	e, add, _ := oneCenter(t)
	e.at(300 * 24 * time.Hour)
	add("egress_new_peer", "one", "n1")
	e.run(t)
	e.at(time.Hour)
	add("egress_new_peer", "one", "n2")
	items := e.notifier.take()
	e.run(t)
	mustContain(t, "before", items, "n1")
	mustContain(t, "after the clock went back", e.notifier.take(), "n2")
}

// ---- 送り先ごとの書き分け ----

// pickyNotifier は、選んだルールだけを受け取る経路（LINE と同じ形）。
type pickyNotifier struct {
	peerNotifier
	rules []string
}

func (n *pickyNotifier) HasDestination(ruleID string) bool { return slices.Contains(n.rules, ruleID) }

func usePicky(t *testing.T, rules ...[]string) []*pickyNotifier {
	t.Helper()
	var out []*pickyNotifier
	notifiersMu.Lock()
	defer notifiersMu.Unlock()
	notifiers = nil
	for _, r := range rules {
		n := &pickyNotifier{rules: r}
		out = append(out, n)
		notifiers = append(notifiers, n)
	}
	return out
}

// 1 通の先頭のルールに送り先が無くても、選んだルールの分は届く。届くのは、選んだ分だけ。
func TestEachDestinationGetsOnlyItsRules(t *testing.T) {
	e, add, _ := oneCenter(t)
	gap, news := []string{"state_gap", "egress_gap"}, []string{"egress_new_peer"}
	n := usePicky(t, gap, news)
	add("access_changed", "one", "k1")
	add("state_gap", "one", "s1")
	add("egress_scan", "one egress", "u1")
	add("egress_new_peer", "one egress", "n1")
	add("egress_gap", "one egress", "g1")
	e.run(t)
	mustContain(t, "the gaps", n[0].take(), "state_gap|one: s1.", "egress_gap|one egress: g1.")
	mustContain(t, "the news", n[1].take(), "egress_new_peer|one egress: n1.")
	for i := 1; i < 10; i++ { // 送り先の無い k1・u1 が残り続けても、ほかを止めず、数にも入らない
		e.at(time.Duration(i) * time.Minute)
		add("state_gap", "one", fmt.Sprintf("s%d", i+1))
		e.run(t)
	}
	if got := n[0].take(); len(got) != digestPerHour-1 {
		t.Fatalf("%q", got)
	}
	// 送り先ができたら、残っていた分が届く。
	n[1].rules = []string{"egress_scan", "access_changed"}
	e.at(2 * time.Hour)
	e.run(t)
	mustContain(t, "a destination was added", n[1].take(), "access_changed|one: k1", "egress_scan|one egress: u1.")
}

// 1 つの送り先が落ちていても、ほかの送り先のルールは届き、落ちた分だけが次に回る。2 台目以降の端末も止まらない。
func TestAFailingDestinationHoldsBackOnlyItsRules(t *testing.T) {
	e, add, _ := oneCenter(t)
	n := usePicky(t, []string{"access_changed"}, []string{"state_gap", "state_changed_unattended", "inventory_changed"})
	n[0].fail = true
	for _, group := range []string{"one", "two", "three"} {
		add("access_changed", group, "k-"+group)
		add("state_gap", group, "s-"+group)
	}
	e.run(t)
	mustContain(t, "the working one", n[1].take(), "one: s-one.", "three: s-three.", "two: s-two.")
	if d := ReadDuty(); d.Destination {
		t.Fatal("the monitor on duty must not claim that its alerts arrive")
	}
	n[0].fail = false
	e.at(5 * time.Minute)
	e.run(t)
	mustContain(t, "retried", n[0].take(), "one: k-one.", "three: k-three.", "two: k-two.")
	mustContain(t, "not sent twice", n[1].take())
	if d := ReadDuty(); !d.Destination {
		t.Fatal("everything has arrived now")
	}
}

// ---- 2 台の中央 ----

// pair は、同じ報告を受ける 2 台の中央。main がいつも知らせる側、standby が控える側（どちらも手元の置き場）。
type pair struct {
	*peerEnv
	center        string
	items         []pacedItem
	main, standby *pickyNotifier
	base          map[string]string
	mainCfg       *config.AppConfig
}

func newPair(t *testing.T) *pair {
	t.Helper()
	all := append([]string{RulePeerMonitorDown, "access_changed", "state_changed_unattended", "state_gap", "inventory_changed"}, egressRules...)
	p := &pair{peerEnv: setupPeer(t, notifyPeerDown), standby: &pickyNotifier{rules: all}, main: &pickyNotifier{rules: all}}
	p.cfg.Peer.FailAfter = 1
	p.dutyIdle = true
	p.base = map[string]string{"standby": os.Getenv("HEARTDESK_BASE_DIR"), "main": t.TempDir()}
	if err := os.MkdirAll(filepath.Join(p.base["main"], "data", "json"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.mainCfg = &config.AppConfig{}
	p.mainCfg.Alerts.RulesFile = p.cfg.Alerts.RulesFile
	useItems(t, &p.items, &p.center, nil)
	p.as("standby")
	return p
}

func (p *pair) as(center string) {
	p.center = center
	os.Setenv("HEARTDESK_BASE_DIR", p.base[center]) // 元の値は setupPeer が戻す
	n := map[string]*pickyNotifier{"main": p.main, "standby": p.standby}[center]
	notifiersMu.Lock()
	notifiers = []Notifier{n}
	notifiersMu.Unlock()
}

// runMain は、いつも知らせる側を 1 回評価し、その役の答えを、控える側に見える所へ置く。
func (p *pair) runMain(t *testing.T) {
	t.Helper()
	p.as("main")
	if _, err := Run(p.mainCfg); err != nil {
		t.Fatal(err)
	}
	duty := ReadDuty()
	duty.Instance = "the-other-monitor"
	p.answer(func(d *Duty) { *d = duty })
	p.as("standby")
}

// standbyLag は、控える側に報告が届くのと、評価するのが、いつも知らせる側より遅れる長さ。
const standbyLag = 7 * time.Second

// runStandby は、控える側が相手を確かめてから評価する。
func (p *pair) runStandby(t *testing.T) {
	t.Helper()
	p.at(p.now.Sub(peerT0) + standbyLag)
	p.check(t)
	p.run(t)
}

func (p *pair) both(rule, group, name string) {
	p.items = append(p.items, pacedItem{rule, group, name, map[string]time.Time{"main": p.now, "standby": p.now.Add(standbyLag)}})
}

// egressOnly は、相手が止まった知らせを除く。
func egressOnly(sent []string) []string {
	return slices.DeleteFunc(sent, func(m string) bool { return strings.HasPrefix(m, RulePeerMonitorDown+"|") })
}

// 2 台が同じ順に見ていれば、控えた側も同じ数だけ数える。相手が送った分は 2 通目が出ず、上限で待たせていた分は、
// 相手が止まっても、次の日に控えた側から 1 回だけ届く。
func TestStandbyCountsTheSameAndTakesOver(t *testing.T) {
	p := newPair(t)
	for i, group := range []string{"one", "two", "three", "four"} {
		p.at(time.Duration(i) * 20 * time.Minute)
		p.both("egress_new_peer", group, "n-"+group)
		p.runMain(t)
		p.runStandby(t)
	}
	mustContain(t, "main", p.main.take(), "one: n-one.", "two: n-two.")
	mustContain(t, "standby", p.standby.take())
	p.at(3 * time.Hour)
	p.down.Store(true)
	p.runStandby(t)
	mustContain(t, "what the other one had time to send is not sent again", egressOnly(p.standby.take()))
	p.at(12 * time.Hour)
	p.runStandby(t)
	mustContain(t, "midnight", egressOnly(p.standby.take()))
	p.at(20 * time.Hour)
	p.runStandby(t)
	mustContain(t, "the next day", egressOnly(p.standby.take()), "three: n-three waited.", "four: n-four waited.")
	p.at(50 * time.Hour)
	p.runStandby(t)
	mustContain(t, "nothing twice", egressOnly(p.standby.take()))
}

// 評価の時刻がずれると、相手が 2 つに分けて見た分を、控える側は 1 つに見る。相手が 2 つ目を待たせたまま止まったら、
// 控える側がそれを送る。相手がもう送った分は、送らない。
func TestStandbyKnowsWhatTheOtherHasNotSent(t *testing.T) {
	p := newPair(t)
	p.both("egress_new_peer", "two", "sent-by-main")
	p.runMain(t)
	p.runStandby(t)
	p.at(30 * time.Minute)
	p.both("egress_new_peer", "one", "n1")
	p.runMain(t)
	p.both("egress_new_peer", "one", "n2") // main は、12 時間あける決まりで待たせる
	p.at(31 * time.Minute)
	p.runStandby(t) // n1 と n2 を 1 通として控える
	for m := 35; m <= 180; m += 5 {
		p.at(time.Duration(m) * time.Minute)
		p.runMain(t)
		p.runStandby(t)
	}
	mustContain(t, "main", p.main.take(), "two: sent-by-main.", "one: n1.")
	mustContain(t, "standby", p.standby.take())
	if len(ReadPeerState(p.cfg).Waiting) != 1 || len(loadHeld()) != 1 {
		t.Fatalf("waiting = %v, held = %d", ReadPeerState(p.cfg).Waiting, len(loadHeld()))
	}
	p.down.Store(true)
	p.at(181 * time.Minute)
	p.runStandby(t)
	mustContain(t, "taken over", egressOnly(p.standby.take()), "one: n1,n2.")
	p.at(40 * time.Hour)
	p.runStandby(t)
	mustContain(t, "once", egressOnly(p.standby.take()))
	if len(loadHeld()) != 0 {
		t.Fatal("something is still held")
	}
}

// 2 台に届く順番が入れ替わっていても、見分けられる。
func TestStandbyKnowsWhatIsUnsentWhenTheOrderDiffers(t *testing.T) {
	p := newPair(t)
	for i := range 2 { // main は、この端末のこの日の 2 通を使い切っている
		p.at(time.Duration(i) * time.Minute)
		p.items = append(p.items, pacedItem{"egress_scan", "one", fmt.Sprintf("u%d", i), map[string]time.Time{"main": p.now}})
		p.runMain(t)
	}
	p.main.take()
	at := func(m int) time.Time { return peerT0.Add(time.Duration(m) * time.Minute) }
	p.items = append(p.items, pacedItem{"egress_gap", "one", "x", map[string]time.Time{"main": at(10), "standby": at(16)}},
		pacedItem{"egress_gap", "one", "y", map[string]time.Time{"main": at(11), "standby": at(10)}})
	for m := 10; m <= 60; m += 5 {
		p.at(time.Duration(m) * time.Minute)
		p.runMain(t)
		p.at(time.Duration(m)*time.Minute + 90*time.Second)
		p.runStandby(t)
	}
	mustContain(t, "main", p.main.take())
	mustContain(t, "standby", p.standby.take())
	p.down.Store(true)
	p.at(62 * time.Minute)
	p.runStandby(t)
	mustContain(t, "taken over", egressOnly(p.standby.take()), "one: y.", "one: x.")
}

// 相手が待たせていた分を送り終えたら、控えは捨てる。そのあとで止まっても、2 通目は出ない。
func TestStandbyForgetsWhatTheOtherSentLater(t *testing.T) {
	p := newPair(t)
	p.both("egress_new_peer", "one", "n1")
	p.runMain(t)
	p.at(time.Minute)
	p.both("egress_new_peer", "one", "n2")
	p.runStandby(t)
	for h := 0; h <= 13; h++ {
		p.at(time.Duration(h)*time.Hour + 2*time.Minute)
		p.runMain(t)
		p.runStandby(t)
	}
	mustContain(t, "main", p.main.take(), "one: n1.", "one: n2 waited.")
	p.down.Store(true)
	p.at(14 * time.Hour)
	p.runStandby(t)
	mustContain(t, "standby", egressOnly(p.standby.take()))
}

// どんな順番で見ても、相手がいつ止まっても、どちらからも届かない分は無い。相手が動いている間は、控える側は
// 黙っている。どちらも、1 日の上限と、1 台の上限を守る。
func TestTwoMonitorsNeverLoseAnAlert(t *testing.T) {
	pace := map[string]string{"egress_new_peer": "quiet", "egress_volume": "quiet", "egress_scan": "urgent", "egress_gap": "urgent"}
	limit := map[string]int{"quiet": 2, "urgent": 3, "quiet of one": 2, "urgent of one": 2, "quiet of one rule": 2, "urgent of one rule": 2}
	for seed := int64(1); seed <= 4; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			p := newPair(t)
			stop := time.Duration(6+r.Intn(20)) * time.Hour
			ticks := map[time.Duration]bool{}
			rules := []string{"egress_new_peer", "egress_volume", "egress_scan", "egress_gap"}
			for c := 0; c < 7; c++ { // 出来事は、7 つの時間帯にかたまって起きる
				from := time.Duration(r.Int63n(int64(stop))).Truncate(5 * time.Minute)
				for i := 0; i < 1+r.Intn(4); i++ {
					at := peerT0.Add(from + time.Duration(r.Intn(600))*time.Second)
					if at.After(peerT0.Add(stop)) {
						continue
					}
					p.items = append(p.items, pacedItem{rules[r.Intn(len(rules))], fmt.Sprintf("group-%d", max(r.Intn(6)-2, 0)), fmt.Sprintf("<%d-%d>", c, i),
						map[string]time.Time{"main": at.Add(time.Duration(r.Intn(90)) * time.Second), "standby": at.Add(time.Duration(r.Intn(90)) * time.Second)}})
				}
				for m := time.Duration(0); m <= 30; m += 5 {
					ticks[from+m*time.Minute] = true
				}
			}
			for h := time.Duration(0); h <= stop+72*time.Hour; h += 6 * time.Hour {
				ticks[h] = true
			}
			var order []time.Duration
			for d := range ticks {
				order = append(order, d)
			}
			slices.Sort(order)
			offset := time.Duration(1+r.Intn(4)) * time.Minute
			told := map[string]int{}
			perDay := map[string]int{}
			note := func(center string, sent []string) {
				for _, m := range egressOnly(sent) {
					used := map[string]string{} // 数える枠と、その上限の名前
					kinds := map[string][]string{}
					for _, item := range p.items {
						if !strings.Contains(m, item.name) {
							continue
						}
						told[item.name]++
						name := pace[item.rule]
						used[name], used[name+" of one "+item.group] = name, name+" of one"
						if !slices.Contains(kinds[name], item.rule) {
							kinds[name] = append(kinds[name], item.rule)
						}
					}
					for name, rules := range kinds {
						if len(rules) == 1 && rules[0] != "egress_scan" { // 調べて回る動きは、サーバーが違えば 2 通を超えてよい
							used["only "+rules[0]] = name + " of one rule"
						}
					}
					if strings.Contains(m, "こちらから送ります") {
						continue
					}
					for slot, name := range used {
						key := center + paceDay(p.now) + slot
						if perDay[key]++; perDay[key] > limit[name] {
							t.Errorf("%s sent more than %d (%s) on one day", center, limit[name], slot)
						}
					}
				}
			}
			for _, d := range order {
				if d <= stop {
					p.at(d)
					p.runMain(t)
					note("main", p.main.take())
				} else {
					p.down.Store(true)
				}
				p.at(d + offset)
				p.runStandby(t)
				if sent := p.standby.take(); d <= stop && len(sent) > 0 {
					t.Fatalf("the standby spoke while the other one was on duty: %q", sent)
				} else {
					note("standby", sent)
				}
			}
			for _, item := range p.items {
				if told[item.name] == 0 {
					t.Errorf("nobody told %s of %s (%s, main %s, standby %s)", item.name, item.group, item.rule, item.seen["main"].Format(time.DateTime), item.seen["standby"].Format(time.DateTime))
				}
			}
		})
	}
}
