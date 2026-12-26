package alerts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// ---- 両方が黙る道が無いこと ----

// 自分の機械のことだけを見るルールは、相手が知らせていても控えない（相手には見えない）。
func TestLocalRulesAreSentWhileThePeerIsOnDuty(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	e.cfg.Scheduler.ResourceLogPath = filepath.Join(t.TempDir(), "resource_log.csv")
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"disk_high":{"enabled":true,"threshold":90}}}`)
	writeFile(t, e.cfg.Scheduler.ResourceLogPath, "")
	for m := 0; m <= 10; m += 5 {
		e.at(time.Duration(m) * time.Minute)
		appendFile(t, e.cfg.Scheduler.ResourceLogPath, fmt.Sprintf("%s,10,20,99\n", e.now.Format("2006-01-02 15:04:05")))
		e.check(t)
		e.run(t)
	}
	if !HoldForPeer(e.cfg, e.now) {
		t.Fatal("this test needs a peer on duty")
	}
	if sent := e.notifier.take(); len(sent) != 1 || !strings.HasPrefix(sent[0], "disk_high|") {
		t.Fatalf("the full disk of this machine was not reported: %q", sent)
	}
}

func TestOnlyObservationsOfAgentsAreHeld(t *testing.T) {
	for _, id := range []string{"memory_high", "disk_high", "service_down_nginx", "service_down_mariadb", "threat_score_critical", "account_lockout",
		RuleAgentSilent, RulePeerMonitorDown, ruleNCMassAccess, ruleNCMassDelete} {
		if heldForPeer(id) {
			t.Errorf("%s would be held although the other monitor cannot see it", id)
		}
	}
	for _, id := range []string{"access_changed", "state_changed_unattended", "state_gap", "egress_new_peer", "egress_volume", "egress_scan", "egress_gap", "lan_sweep", "lan_knock", "lan_new_device", "lan_gap", "inventory_changed", "security_updates_pending", ruleNCUserCreated, ruleIntegrationHTTPError} {
		if !heldForPeer(id) {
			t.Errorf("%s would be sent twice", id)
		}
	}
}

// 相手が応答していても、知らせる役をしていると確かめられなければ控えない。
func TestAlertsAreSentWhenThePeerIsNotOnDuty(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(e *peerEnv)
		hold bool
	}{
		"on duty":        {set: func(*peerEnv) {}, hold: true},
		"also a standby": {set: func(e *peerEnv) { e.answer(func(d *Duty) { d.Duty = notifyPeerDown }) }},
		"no destination": {set: func(e *peerEnv) { e.answer(func(d *Duty) { d.Destination = false }) }},
		"stopped evaluating": {set: func(e *peerEnv) {
			e.answer(func(d *Duty) { d.EvaluatedAt = peerT0.Add(-16 * time.Minute) })
			e.dutyIdle = true
		}},
		"our own address":     {set: func(e *peerEnv) { e.answer(func(d *Duty) { d.Instance = localInstance() }) }},
		"no instance mark":    {set: func(e *peerEnv) { e.answer(func(d *Duty) { d.Instance = "" }) }},
		"plain /healthz":      {set: func(e *peerEnv) { e.cfg.Peer.HealthzURL = strings.TrimSuffix(e.cfg.Peer.HealthzURL, "/duty") }},
		"our mark is missing": {set: func(*peerEnv) { _ = os.Remove(instancePath()) }},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupPeer(t, notifyPeerDown)
			c.set(e)
			events := sourceEvents(t)
			e.check(t)
			*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
			e.run(t)
			if sent := len(e.notifier.take()); (sent == 0) != c.hold {
				t.Fatalf("sent = %d, hold = %v", sent, c.hold)
			}
			if st := ReadPeerState(e.cfg); st.Status != peerUp || (st.NotHolding == "") != c.hold {
				t.Fatalf("state = %+v", st)
			}
		})
	}
}

// 相手の評価だけが止まったら、最後に成功した評価のあとの分を落とさずに送る。
func TestHeldAlertsAreReleasedWhenThePeerStopsEvaluating(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	events := sourceEvents(t)
	for m := 0; m <= 21; m++ {
		if m == 1 {
			e.dutyIdle = true // 0 分の評価が最後
		}
		e.at(time.Duration(m) * time.Minute)
		e.check(t)
		if m == 2 || m == 14 {
			*events = append(*events, Event{ID: fmt.Sprint(m), RuleID: "inventory_changed", Message: fmt.Sprintf("change at %d.", m)})
			e.run(t)
			mustContain(t, "still within 15 minutes", e.notifier.take())
		}
		if m == 15 {
			mustContain(t, "15 minutes is still fresh", e.notifier.take())
		}
	}
	mustContain(t, "after the evaluation stopped", e.notifier.take(), "change at 2.", "change at 14.")
	if st := ReadPeerState(e.cfg); st.Status != peerUp {
		t.Fatalf("the peer itself still answers: %+v", st)
	}
}

// ---- 役の答え ----

func TestDutyIsWrittenByASuccessfulEvaluation(t *testing.T) {
	e := setupPeer(t, "")
	mails := 0
	prev := mailSendFn
	mailSendFn = func(map[string]string, string, string, string) error { mails++; return nil }
	t.Cleanup(func() { mailSendFn = prev })
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	const smtp = `"smtp":{"smtp_host":"mail.example.com","smtp_user":"u","smtp_pass":"synthetic","smtp_from":"m@example.com"}`

	if d := ReadDuty(); d.Status != "ok" || d.Duty != "" || !d.EvaluatedAt.IsZero() || d.Destination || d.Instance == "" {
		t.Fatalf("before the first evaluation: %+v", d)
	}
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"inventory_changed":{"enabled":true}},"recipients":[{"name":"a","email":"a@example.com"}],`+smtp+`}`)
	e.run(t)
	if d := ReadDuty(); d.Duty != notifyAlways || !d.EvaluatedAt.Equal(e.now) || !d.Destination {
		t.Fatalf("after an evaluation: %+v", d)
	}
	raw, _ := json.Marshal(ReadDuty())
	for _, secret := range []string{"example.com", "synthetic", "monitor-b"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the answer contains %q: %s", secret, raw)
		}
	}

	// 受け取るルールを選んだ宛先だけだと、新しいルールは誰にも届かない。
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"inventory_changed":{"enabled":true}},"recipients":[{"name":"a","email":"a@example.com","rules":{"inventory_changed":true}}],`+smtp+`}`)
	e.run(t)
	missing, _ := NoDestination()
	if ReadDuty().Destination || len(missing) != 5 || missing[0] != "access_changed" {
		t.Fatalf("destination = %v, rules without a destination = %v", ReadDuty().Destination, missing)
	}

	// 評価に失敗したら、時刻を進めない。
	last := ReadDuty().EvaluatedAt
	e.at(time.Hour)
	writeFile(t, e.cfg.Alerts.RulesFile, `{`)
	if _, err := Run(e.cfg); err == nil {
		t.Fatal("broken rules must fail")
	}
	if got := ReadDuty().EvaluatedAt; !got.Equal(last) {
		t.Fatalf("a failed evaluation moved evaluated_at to %v", got)
	}

	// 副の役もそのまま答える。
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{}}`)
	e.cfg.Alerts.NotifyWhen = notifyPeerDown
	e.run(t)
	if got := ReadDuty().Duty; got != notifyPeerDown {
		t.Fatalf("duty = %q", got)
	}
}

// answeringNotifier は送り先の有無を答えられる通知経路。
type answeringNotifier struct {
	peerNotifier
	has bool
}

func (n *answeringNotifier) HasDestination(string) bool { return n.has }

func TestDutyDestinationOfNotifiers(t *testing.T) {
	events := func(e *peerEnv, t *testing.T, id string) {
		list := sourceEvents(t)
		*list = []Event{{ID: id, RuleID: "inventory_changed", Message: "change."}}
		e.run(t)
	}
	t.Run("one that cannot answer is trusted after a delivery", func(t *testing.T) {
		e := setupPeer(t, "")
		e.run(t)
		if ReadDuty().Destination {
			t.Fatal("nothing has ever been delivered")
		}
		events(e, t, "a")
		if !ReadDuty().Destination {
			t.Fatal("the last alert was delivered")
		}
		e.at(time.Minute)
		e.notifier.fail = true
		events(e, t, "b")
		if ReadDuty().Destination {
			t.Fatal("the last alert was not delivered")
		}
		e.at(2 * time.Minute)
		e.notifier.fail = false
		events(e, t, "b")
		if !ReadDuty().Destination {
			t.Fatal("delivery works again")
		}
	})
	t.Run("one that answers", func(t *testing.T) {
		e := setupPeer(t, "")
		n := &answeringNotifier{}
		notifiersMu.Lock()
		notifiers = []Notifier{n}
		notifiersMu.Unlock()
		e.run(t)
		if ReadDuty().Destination {
			t.Fatal("the notifier says that it has no destination")
		}
		n.has = true
		e.run(t)
		if !ReadDuty().Destination {
			t.Fatal("the notifier says that it has a destination")
		}
	})
}

// ---- 知らせ先が無いとき ----

// 「もう 1 台の中央が止まった」を受け取る人がいなければ、知らせ済みにしない。受け取る人ができたら送る。
func TestPeerNoticeWithoutRecipientStaysPending(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	var mails []string
	prev := mailSendFn
	mailSendFn = func(_ map[string]string, to, _, body string) error { mails = append(mails, to+"|"+body); return nil }
	t.Cleanup(func() { mailSendFn = prev })
	rules := func(selected string) string {
		return `{"rules":{"agent_silent":{"enabled":true}},"recipients":[{"name":"a","email":"a@example.com","enabled":true,"rules":{"agent_silent":true` + selected + `}}],"smtp":{"smtp_host":"mail.example.com"}}`
	}
	writeFile(t, e.cfg.Alerts.RulesFile, rules(""))
	e.down.Store(true)
	e.check(t)
	if got := ReadPeerState(e.cfg).Notified; got != "" || len(mails) != 0 {
		t.Fatalf("notified = %q, mails = %v", got, mails)
	}
	writeFile(t, e.cfg.Alerts.RulesFile, rules(`,"peer_monitor_down":true`))
	e.check(t)
	e.check(t)
	mustContain(t, "after a recipient was added", mails, "止まりました")
}

// ---- 控えの重さ ----

// 1 回の評価でたくさん控えても、1 件ごとに全体を書き直さない。秒数で見ると、混んだ機械で
// 結果が変わるので、書き直した回数で見る。
func TestHoldingManyAlertsRewritesOnce(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	events := sourceEvents(t)
	e.check(t)
	for i := 0; i < 600; i++ {
		*events = append(*events, Event{ID: fmt.Sprint(i), RuleID: "inventory_changed", Message: strings.Repeat("m", 600)})
	}
	rewrites, write := 0, writeHeld
	writeHeld = func(items []heldAlert) error { rewrites++; return write(items) }
	defer func() { writeHeld = write }()
	e.run(t)
	if rewrites > 2 {
		t.Errorf("600 alerts rewrote the file %d times", rewrites)
	}
	if held := loadHeld(); len(held) != 600 {
		t.Fatalf("held = %d", len(held))
	}
}

// 控えを送るとき、届かない送り先へ同じ回に何度も試さない（1 件ごとの待ち時間を積み重ねない）。残りは次の回に送る。
func TestReleaseStopsAfterAFailure(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	e.cfg.Peer.FailAfter = 1
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"inventory_changed":{"enabled":true},"peer_monitor_down":{"enabled":false}}}`)
	events := sourceEvents(t)
	e.check(t)
	for i := 0; i < 5; i++ {
		*events = append(*events, Event{ID: fmt.Sprint(i), RuleID: "inventory_changed", Message: fmt.Sprintf("change %d.", i)})
	}
	e.run(t)
	tries := 0
	fail := true
	notifiersMu.Lock()
	notifiers = []Notifier{&eventDeliveryNotifier{resultFor: func(string) DeliveryResult { tries++; return DeliveryResult{Attempted: true, Delivered: !fail} }}}
	notifiersMu.Unlock()
	e.down.Store(true)
	e.at(time.Minute)
	e.check(t)
	if tries != 1 || len(loadHeld()) != 5 {
		t.Fatalf("tries = %d, held = %d", tries, len(loadHeld()))
	}
	fail = false
	e.at(2 * time.Minute)
	e.check(t)
	if tries != 6 || len(loadHeld()) != 0 {
		t.Fatalf("tries = %d, held = %d", tries, len(loadHeld()))
	}
}

// 書きかけの行が残っていても、前後の控えは失わない。
func TestHeldAlertsSurviveATornLine(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	e.cfg.Peer.FailAfter = 1
	events := sourceEvents(t)
	e.check(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
	e.run(t)
	appendFile(t, heldPath(), `{"at":"2026-12-25T03:00:00Z","rule_i`)
	*events = append(*events, Event{ID: "b", RuleID: "inventory_changed", Message: "change b."})
	e.run(t)
	e.down.Store(true)
	e.at(time.Minute)
	e.check(t)
	mustContain(t, "released", e.notifier.take(), "止まりました", "change a.", "change b.")
}

// ---- まとめて送る観測 ----

func useDigests(t *testing.T, collect func(DigestStatus) []Digest) {
	t.Helper()
	sourcesMu.Lock()
	orig := digestSources
	digestSources = []registeredDigestSource{{rules: []string{"access_changed", "state_gap"},
		collect: func(_ *config.AppConfig, st DigestStatus) ([]Digest, error) { return collect(st), nil }}}
	sourcesMu.Unlock()
	t.Cleanup(func() {
		sourcesMu.Lock()
		digestSources = orig
		sourcesMu.Unlock()
	})
}

// 1 台が 1 時間に送れる数には上限があり、超えた分は捨てずに次の 1 通へ入る。別の台は影響を受けない。
func TestDigestsAreLimitedPerHour(t *testing.T) {
	e := setupPeer(t, "")
	n := 0
	useDigests(t, func(st DigestStatus) []Digest {
		var out []Digest
		for _, group := range []string{"alpha-vps-noisy", "alpha-vps-quiet"} {
			var items []DigestItem
			for i := 1; i <= n; i++ {
				id := fmt.Sprintf("%s-%d", group, i)
				if !st.Done("access_changed", id) && (group != "alpha-vps-quiet" || i == 1 || i == 9) {
					items = append(items, DigestItem{"access_changed", id})
				}
			}
			out = append(out, Digest{Group: group, Items: items, Message: func(waited bool) string {
				return fmt.Sprintf("%s: %d changes, waited=%v.", group, len(items), waited)
			}})
		}
		return out
	})
	for n = 1; n <= 9; n++ {
		e.at(time.Duration(n) * 5 * time.Minute)
		e.run(t)
	}
	n = 9
	sent := e.notifier.take()
	noisy, quiet := 0, 0
	for _, m := range sent {
		if strings.Contains(m, "alpha-vps-noisy: 1 changes, waited=false") {
			noisy++
		}
		if strings.Contains(m, "alpha-vps-quiet: 1 changes") {
			quiet++
		}
	}
	if noisy != digestPerHour || quiet != 2 || len(sent) != digestPerHour+2 {
		t.Fatalf("noisy = %d, quiet = %d, all = %q", noisy, quiet, sent)
	}
	e.at(66 * time.Minute) // 最初の 1 通から 1 時間たった
	e.run(t)
	mustContain(t, "the next slot", e.notifier.take(), "alpha-vps-noisy: 3 changes, waited=true.")
	e.at(120 * time.Minute)
	e.run(t)
	mustContain(t, "nothing new", e.notifier.take())
}

func TestDigestIsRetriedAndSentOnce(t *testing.T) {
	e := setupPeer(t, "")
	calls := 0
	useDigests(t, func(st DigestStatus) []Digest {
		var out []Digest
		for _, group := range []string{"alpha-vps-one", "alpha-vps-two"} {
			if !st.Done("access_changed", group) {
				out = append(out, Digest{Group: group, Items: []DigestItem{{"access_changed", group}, {"state_gap", group}},
					Message: func(bool) string { calls++; return group + "." }})
			}
		}
		return out
	})
	e.notifier.fail = true
	e.run(t)
	if calls != 1 {
		t.Fatalf("after one failure the same destination was tried again: %d", calls)
	}
	e.notifier.fail = false
	e.run(t)
	e.run(t)
	mustContain(t, "retry", e.notifier.take(), "access_changed|alpha-vps-one.", "access_changed|alpha-vps-two.")
	st := ReadState(StatePath(e.cfg))
	if len(st.DigestReceipts) != 4 {
		t.Fatalf("receipts = %v", st.DigestReceipts)
	}
	// 出どころが並べなくなった印は、いつまでも残さない。
	useDigests(t, func(DigestStatus) []Digest { return nil })
	e.at(digestReceiptKeep + time.Minute)
	e.run(t)
	if st := ReadState(StatePath(e.cfg)); len(st.DigestReceipts) != 0 || len(st.DigestSent) != 0 {
		t.Fatalf("state was not cleaned: %v %v", st.DigestReceipts, st.DigestSent)
	}
}

// いくつかのルールにまたがる 1 通は、どれか 1 つのルールを受け取る宛先へ 1 通ずつ届く。題名と本文は、
// その宛先が受け取るルールの分だけになる。
func TestDigestReachesRecipientsOfAnyOfItsRules(t *testing.T) {
	e := setupPeer(t, "")
	notifiersMu.Lock()
	notifiers = nil
	notifiersMu.Unlock()
	var mails []string
	prev := mailSendFn
	mailSendFn = func(_ map[string]string, to, subject, body string) error {
		mails = append(mails, to+" "+subject+" "+body)
		return nil
	}
	t.Cleanup(func() { mailSendFn = prev })
	writeFile(t, e.cfg.Alerts.RulesFile, `{"smtp":{"smtp_host":"mail.example.com"},"recipients":[
		{"name":"all","email":"all@example.com"},
		{"name":"gap","email":"gap@example.com","rules":{"state_gap":true}},
		{"name":"other","email":"other@example.com","rules":{"agent_silent":true}}]}`)
	useDigests(t, func(st DigestStatus) []Digest {
		return []Digest{{Group: "g", Items: []DigestItem{{"access_changed", "a"}, {"state_gap", "b"}}, Message: func(bool) string { return "m" },
			MessageFor: func(ruleIDs []string, _ bool) string { return strings.Join(ruleIDs, "+") + "." }}}
	})
	e.run(t)
	mustContain(t, "mails", mails, "all@example.com 【アラート】access_changed access_changed+state_gap.", "gap@example.com 【アラート】state_gap state_gap.")
}
