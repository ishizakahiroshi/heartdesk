package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// peerNotifier は送られた知らせを覚えるだけの経路（外へは送らない）。
type peerNotifier struct {
	sent []string
	fail bool
}

func (*peerNotifier) Prepare(*config.AppConfig) {}
func (n *peerNotifier) Notify(ruleID, message string) DeliveryResult {
	if n.fail {
		return DeliveryResult{Attempted: true}
	}
	n.sent = append(n.sent, ruleID+"|"+message)
	return DeliveryResult{Attempted: true, Delivered: true}
}

// take は、これまでに送られた知らせを返して空にする。
func (n *peerNotifier) take() []string {
	out := n.sent
	n.sent = nil
	return out
}

type peerEnv struct {
	cfg      *config.AppConfig
	notifier *peerNotifier
	down     atomic.Bool
	hits     atomic.Int32
	now      time.Time

	mu       sync.Mutex
	duty     Duty // 相手の /healthz/duty の返事。EvaluatedAt は at を進めるたびに今にする
	dutyIdle bool // 相手の評価が止まっている（EvaluatedAt を進めない）
}

// answer は、相手の返事を変える。
func (e *peerEnv) answer(mod func(*Duty)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	mod(&e.duty)
}

var peerT0 = time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

func (e *peerEnv) at(d time.Duration) {
	e.now = peerT0.Add(d)
	nowFn = fixedNow(e.now)
	e.answer(func(duty *Duty) {
		if !e.dutyIdle {
			duty.EvaluatedAt = e.now
		}
	})
}

// setupPeer は、合成の相手（手元の HTTP サーバー）と、送った知らせを覚える経路を用意する。
func setupPeer(t *testing.T, notifyWhen string) *peerEnv {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	e := &peerEnv{notifier: &peerNotifier{}, cfg: &config.AppConfig{}}
	e.duty = Duty{Status: "ok", Duty: notifyAlways, Destination: true, WallDestination: true, Instance: "the-other-monitor"}
	StartInstance()
	delivery.Lock()
	delivery.delivered, delivery.failed = time.Time{}, time.Time{} // 前の試験で届いたことを持ち越さない
	delivery.Unlock()
	useEventDelivery(t, peerT0, e.notifier)
	e.at(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		if e.down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
			return
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		_ = json.NewEncoder(w).Encode(e.duty)
	}))
	t.Cleanup(srv.Close)
	e.cfg.Peer = config.PeerConfig{Name: "monitor-b", HealthzURL: srv.URL + "/healthz/duty"}
	e.cfg.Alerts.NotifyWhen = notifyWhen
	e.cfg.Alerts.RulesFile = filepath.Join(base, "alert_rules.json")
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"inventory_changed":{"enabled":true},"account_lockout":{"enabled":true,"cooldown_sec":3600}}}`)
	if err := os.MkdirAll(filepath.Join(base, "data", "json"), 0o755); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *peerEnv) check(t *testing.T) {
	t.Helper()
	if err := CheckPeer(context.Background(), e.cfg); err != nil {
		t.Fatalf("CheckPeer: %v", err)
	}
}

// sourceEvents はテストの間だけ、観測の出どころを差し替える。
func sourceEvents(t *testing.T) *[]Event {
	t.Helper()
	events := &[]Event{}
	sourcesMu.Lock()
	orig := eventSources
	eventSources = []registeredEventSource{{collect: func(*config.AppConfig) ([]Event, error) { return *events, nil }}}
	sourcesMu.Unlock()
	t.Cleanup(func() {
		sourcesMu.Lock()
		eventSources = orig
		sourcesMu.Unlock()
	})
	return events
}

func (e *peerEnv) run(t *testing.T) {
	t.Helper()
	if _, err := Run(e.cfg); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func mustContain(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: sent %d %q, want %d %q", what, len(got), got, len(want), want)
	}
	for i, w := range want {
		if !strings.Contains(got[i], w) {
			t.Fatalf("%s: message %d = %q, want it to contain %q", what, i, got[i], w)
		}
	}
}

// ---- 相手の確認 ----

func TestProbePeerAcceptsOnlyHealthz(t *testing.T) {
	var followed atomic.Int32
	mux := http.NewServeMux()
	body := func(status int, text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(text)) }
	}
	mux.HandleFunc("/ok", body(200, `{"status":"ok"}`+"\n"))
	mux.HandleFunc("/error", body(503, `{"status":"ok"}`))
	mux.HandleFunc("/no-content", body(204, ``))
	mux.HandleFunc("/login-page", body(200, `<html>login</html>`))
	mux.HandleFunc("/other-status", body(200, `{"status":"starting"}`))
	mux.HandleFunc("/large", body(200, `{"status":"ok","pad":"`+strings.Repeat("x", peerBodyLimit)+`"}`))
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/target", http.StatusFound) })
	mux.HandleFunc("/target", func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	release := make(chan struct{})
	mux.HandleFunc("/slow-body", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":`))
		w.(http.Flusher).Flush()
		<-release
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(release)
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	if peerHTTPClient.Timeout != peerProbeTimeout || peerProbeTimeout > 15*time.Second {
		t.Fatalf("the probe has no usable time limit: %v", peerHTTPClient.Timeout)
	}
	orig := peerHTTPClient.Timeout
	peerHTTPClient.Timeout = 300 * time.Millisecond
	defer func() { peerHTTPClient.Timeout = orig }()

	for url, want := range map[string]string{
		srv.URL + "/ok": "", srv.URL + "/error": "http_503", srv.URL + "/no-content": "http_204", srv.URL + "/login-page": "unexpected_body",
		srv.URL + "/other-status": "unexpected_body", srv.URL + "/large": "too_large", srv.URL + "/moved": "http_302",
		srv.URL + "/slow-body": "read_failed", closedURL: "unreachable",
	} {
		if _, got := probePeer(context.Background(), url); got != want {
			t.Errorf("%s = %q, want %q", url, got, want)
		}
	}
	if followed.Load() != 0 {
		t.Error("a redirect was followed")
	}
}

func TestValidatePeerURL(t *testing.T) {
	for _, ok := range []string{"https://monitor-b.example.com/healthz", "http://203.0.113.5:8765/healthz"} {
		if err := ValidatePeerURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"file:///etc/hostname", "ftp://example.com/healthz", "example.com/healthz", "https:///healthz", "gopher://example.com", "https://user@example.com/healthz", "::"} {
		if err := ValidatePeerURL(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
		cfg := &config.AppConfig{Peer: config.PeerConfig{HealthzURL: bad}}
		cfg.Alerts.NotifyWhen = notifyPeerDown
		t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
		if err := CheckPeer(context.Background(), cfg); err == nil {
			t.Errorf("CheckPeer accepted %s", bad)
		}
		if HoldForPeer(cfg, time.Now()) {
			t.Errorf("%s: a wrong setting must not silence the alerts", bad)
		}
	}
}

// 止まったら 1 回、戻ったら 1 回。役に関係なく、どちらの側も知らせる。
func TestPeerDownAndRecoveryAreNotifiedOnce(t *testing.T) {
	for _, when := range []string{"", notifyAlways, notifyPeerDown} {
		t.Run("notify_when="+when, func(t *testing.T) {
			e := setupPeer(t, when)
			minute := 0
			step := func() { minute++; e.at(time.Duration(minute) * time.Minute); e.check(t) }
			step()
			step()
			mustContain(t, "peer is up", e.notifier.take())

			e.down.Store(true)
			step()
			step()
			if st := ReadPeerState(e.cfg); st.Status != peerUp || st.FailCount != 2 || st.LastError != "http_502" {
				t.Fatalf("after 2 failures: %+v", st)
			}
			mustContain(t, "2 failures", e.notifier.take())
			step()
			mustContain(t, "3 failures", e.notifier.take(), "もう 1 台の中央（monitor-b）が止まりました")
			st := ReadPeerState(e.cfg)
			if st.Status != peerDown || !st.DownSince.Equal(e.now) || !st.LastOKAt.Equal(peerT0.Add(2*time.Minute)) {
				t.Fatalf("state after going down: %+v", st)
			}
			step()
			step()
			mustContain(t, "still down", e.notifier.take())

			e.down.Store(false)
			step()
			mustContain(t, "back", e.notifier.take(), "もう 1 台の中央（monitor-b）が戻りました")
			step()
			mustContain(t, "still up", e.notifier.take())

			// 1 回だけの失敗では何も起きない。次に止まったら、また 1 回知らせる。
			e.down.Store(true)
			step()
			e.down.Store(false)
			step()
			e.down.Store(true)
			step()
			step()
			mustContain(t, "short failure", e.notifier.take())
			step()
			mustContain(t, "down again", e.notifier.take(), "止まりました")
		})
	}
}

func TestPeerFailAfterIsConfigurable(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	e.down.Store(true)
	e.check(t)
	mustContain(t, "fail_after = 1", e.notifier.take(), "1 度も応答がありません")
}

func TestPeerNoticeIsRetriedUntilDelivered(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	e.down.Store(true)
	e.notifier.fail = true
	e.check(t)
	e.check(t)
	e.notifier.fail = false
	e.check(t)
	e.check(t)
	mustContain(t, "retry", e.notifier.take(), "止まりました")
}

func TestPeerNoticeFollowsItsRule(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"peer_monitor_down":{"enabled":false}}}`)
	e.down.Store(true)
	e.check(t)
	mustContain(t, "rule off", e.notifier.take())
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"peer_monitor_down":{"enabled":true,"notify_recovery":false}}}`)
	e.check(t)
	mustContain(t, "rule on while down", e.notifier.take(), "止まりました")
	e.down.Store(false)
	e.check(t)
	mustContain(t, "recovery notice off", e.notifier.take())
	e.down.Store(true)
	e.check(t)
	mustContain(t, "down again", e.notifier.take(), "止まりました")
}

// こちらのプロセスが終わるところで切れた確認を、相手の失敗に数えない。
func TestPeerCheckInterruptedByShutdownIsNotAFailure(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CheckPeer(ctx, e.cfg); err == nil {
		t.Fatal("an interrupted check must be reported")
	}
	if st := ReadPeerState(e.cfg); st.Status != "" || st.FailCount != 0 {
		t.Fatalf("state = %+v", st)
	}
	mustContain(t, "interrupted", e.notifier.take())
}

// 画面の「発報中」は、相手が止まっている間だけ。ルールを切ったら消える。
func TestPeerDownIsShownAsActive(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer.FailAfter = 1
	active := func() (bool, bool) {
		e.run(t)
		on, have := ReadState(StatePath(e.cfg)).Active[RulePeerMonitorDown]
		return on, have
	}
	e.check(t)
	if _, have := active(); have {
		t.Fatal("a peer that never stopped left a mark")
	}
	e.down.Store(true)
	e.check(t)
	if on, _ := active(); !on {
		t.Fatal("not active while the peer is down")
	}
	saved, err := os.ReadFile(e.cfg.Alerts.RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"peer_monitor_down":{"enabled":false}}}`)
	if on, _ := active(); on {
		t.Fatal("still active after the rule was turned off")
	}
	writeFile(t, e.cfg.Alerts.RulesFile, string(saved))
	if on, _ := active(); !on {
		t.Fatal("not active again")
	}
	e.down.Store(false)
	e.check(t)
	if on, _ := active(); on {
		t.Fatal("still active after the peer came back")
	}
}

// ---- 役 ----

// [peer] も notify_when も書かなければ、見に行かず、ファイルも作らず、知らせはそのまま送る。
func TestWithoutPeerNothingChanges(t *testing.T) {
	e := setupPeer(t, "")
	e.cfg.Peer = config.PeerConfig{}
	events := sourceEvents(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a"}}
	e.check(t)
	e.run(t)
	mustContain(t, "no peer", e.notifier.take(), "change a")
	if e.hits.Load() != 0 {
		t.Fatal("a peer that is not configured was probed")
	}
	for _, path := range []string{peerStatePath(), heldPath()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s was created: %v", path, err)
		}
	}
	raw, err := os.ReadFile(StatePath(e.cfg))
	if err != nil || strings.Contains(string(raw), RulePeerMonitorDown) {
		t.Fatalf("alert state mentions the peer (%v): %s", err, raw)
	}
}

func TestHoldForPeerFailsOpen(t *testing.T) {
	now := peerT0
	up := func(mod func(*PeerState)) *PeerState {
		st := &PeerState{Status: peerUp, LastCheckedAt: now, LastOKAt: now, Duty: notifyAlways, EvaluatedAt: now, Destination: true, Other: true}
		if mod != nil {
			mod(st)
		}
		return st
	}
	for _, c := range []struct {
		name, when string
		state      *PeerState
		noPeer     bool
		otherPeer  bool
		want       bool
	}{
		{name: "peer is up", when: notifyPeerDown, state: up(nil), want: true},
		{name: "written in another case", when: " Peer_Down ", state: up(nil), want: true},
		{name: "always", when: notifyAlways, state: up(nil)},
		{name: "not written", when: "", state: up(nil)},
		{name: "unknown word", when: "never", state: up(nil)},
		{name: "peer_down without [peer]", when: notifyPeerDown, state: up(nil), noPeer: true},
		{name: "never checked", when: notifyPeerDown},
		{name: "peer is down", when: notifyPeerDown, state: up(func(s *PeerState) { s.Status = peerDown })},
		{name: "not known yet", when: notifyPeerDown, state: up(func(s *PeerState) { s.Status = "" })},
		{name: "checked 10 minutes ago", when: notifyPeerDown, state: up(func(s *PeerState) { s.LastCheckedAt = now.Add(-peerStateFresh) }), want: true},
		{name: "the check has stopped", when: notifyPeerDown, state: up(func(s *PeerState) { s.LastCheckedAt = now.Add(-peerStateFresh - time.Second) })},
		{name: "result of another peer", when: notifyPeerDown, state: up(nil), otherPeer: true},
		{name: "the peer is also a standby", when: notifyPeerDown, state: up(func(s *PeerState) { s.Duty = notifyPeerDown })},
		{name: "a plain /healthz says nothing about duty", when: notifyPeerDown, state: up(func(s *PeerState) { s.Duty = "" })},
		{name: "the answer may be our own", when: notifyPeerDown, state: up(func(s *PeerState) { s.Other = false })},
		{name: "the peer has no destination", when: notifyPeerDown, state: up(func(s *PeerState) { s.Destination = false })},
		{name: "the peer evaluated 15 minutes ago", when: notifyPeerDown, state: up(func(s *PeerState) { s.EvaluatedAt = now.Add(-dutyFresh) }), want: true},
		{name: "the peer stopped evaluating", when: notifyPeerDown, state: up(func(s *PeerState) { s.EvaluatedAt = now.Add(-dutyFresh - time.Second) })},
		{name: "the peer has never evaluated", when: notifyPeerDown, state: up(func(s *PeerState) { s.EvaluatedAt = time.Time{} })},
		{name: "the peer's clock is far ahead", when: notifyPeerDown, state: up(func(s *PeerState) { s.EvaluatedAt = now.Add(dutyFuture + time.Second) })},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setupPeer(t, c.when)
			if c.state != nil {
				c.state.Target = peerTarget(e.cfg.Peer)
				if c.otherPeer {
					c.state.Target = peerTarget(config.PeerConfig{HealthzURL: "https://old.example.com/healthz"})
				}
				if err := savePeerState(*c.state); err != nil {
					t.Fatal(err)
				}
			}
			if c.noPeer {
				e.cfg.Peer = config.PeerConfig{}
			}
			if got := HoldForPeer(e.cfg, now); got != c.want {
				t.Fatalf("hold = %v, want %v", got, c.want)
			}
		})
	}
	t.Run("broken state file", func(t *testing.T) {
		e := setupPeer(t, notifyPeerDown)
		writeFile(t, peerStatePath(), `{"status":"up"`)
		if HoldForPeer(e.cfg, now) {
			t.Fatal("an unreadable state must not silence the alerts")
		}
	})
}

// 知らせない側でも、評価の状態（発報中・cooldown・送信済み・止まった Agent）は、送る側とまったく同じに進む。
func TestHoldingSideAdvancesAlertStateLikeTheSendingSide(t *testing.T) {
	scenario := func(t *testing.T, when string) (states []string, sent []string) {
		e := setupPeer(t, when)
		events := sourceEvents(t)
		agents := stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: peerT0, Threshold: silentTestThreshold})
		lockouts := lockoutLogPath(e.cfg)
		snapshot := func(d time.Duration) {
			e.at(d)
			e.check(t)
			e.run(t)
			raw, err := os.ReadFile(StatePath(e.cfg))
			if err != nil {
				t.Fatal(err)
			}
			// ファイルの場所は試験ごとに違うので、キーからそろえて比べる。
			quoted, _ := json.Marshal(os.Getenv("HEARTDESK_BASE_DIR"))
			states = append(states, strings.ReplaceAll(string(raw), strings.Trim(string(quoted), `"`), "BASE"))
		}
		*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a"}}
		writeFile(t, lockouts, `{"timestamp":"2026-12-25T03:00:00Z","user_id":"sample","username":"sample","ip":"192.0.2.7"}`+"\n")
		snapshot(time.Minute)
		appendFile(t, lockouts, `{"timestamp":"2026-12-25T03:04:00Z","user_id":"sample","username":"sample","ip":"192.0.2.7"}`+"\n") // cooldown の中
		snapshot(5 * time.Minute)
		(*agents)[0].LastSeen = peerT0.Add(-time.Hour) // 止まった
		snapshot(10 * time.Minute)
		(*agents)[0].LastSeen = peerT0.Add(15 * time.Minute) // 戻った
		*events = append(*events, Event{ID: "b", RuleID: "inventory_changed", Message: "change b"})
		snapshot(15 * time.Minute)
		return states, e.notifier.take()
	}
	sendStates, sent := scenario(t, notifyAlways)
	holdStates, held := scenario(t, notifyPeerDown)
	mustContain(t, "sending side", sent, "sample", "change a", "止まっています: alpha-vps", "change b", "戻りました: alpha-vps")
	// 両方の中央から見える観測（change a・b）だけを控える。自分の画面のロックと、報告が止まったことは送る。
	mustContain(t, "holding side", held, "sample", "止まっています: alpha-vps", "戻りました: alpha-vps")
	if !reflect.DeepEqual(sendStates, holdStates) {
		for i := range sendStates {
			if sendStates[i] != holdStates[i] {
				t.Fatalf("state differs at step %d:\nsending: %s\nholding: %s", i, sendStates[i], holdStates[i])
			}
		}
	}
}

// 相手が止まったら、直近 10 分の分だけを 1 回送る。古い物を一気に送らない。
func TestHeldAlertsAreReleasedWhenThePeerStops(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	events := sourceEvents(t)
	happen := func(d time.Duration, id string) {
		e.at(d)
		*events = append(*events, Event{ID: id, RuleID: "inventory_changed", Message: "change " + id + "."})
		e.run(t)
	}
	check := func(d time.Duration) { e.at(d); e.check(t) }

	// 止まったと分かるのは 23 分。その 10 分前（13 分）より前の分は、相手がもう送っている。
	ids := map[int]string{4: "old", 12: "before-window", 14: "in-window", 20: "just-before"}
	for i := 0; i <= 20; i++ {
		check(time.Duration(i) * time.Minute)
		if id, ok := ids[i]; ok {
			happen(time.Duration(i)*time.Minute+30*time.Second, id)
		}
	}
	e.down.Store(true) // 相手が止まる
	check(21 * time.Minute)
	happen(21*time.Minute+30*time.Second, "after-stop")
	check(22 * time.Minute)
	mustContain(t, "until the peer is judged down", e.notifier.take())
	check(23 * time.Minute)
	mustContain(t, "released", e.notifier.take(), "止まりました", "change in-window.", "change just-before.", "change after-stop.")

	check(24 * time.Minute)
	happen(25*time.Minute, "direct")
	got := e.notifier.take()
	mustContain(t, "while the peer is down", got, "change direct.")
	if strings.Contains(got[0], "こちらから送ります") {
		t.Fatalf("a direct alert must look as usual: %q", got[0])
	}
	if _, err := os.Stat(heldPath()); !os.IsNotExist(err) {
		t.Fatalf("held file was left behind: %v", err)
	}

	// 相手が戻ったら、また控える。
	e.down.Store(false)
	check(26 * time.Minute)
	mustContain(t, "peer is back", e.notifier.take(), "戻りました")
	happen(27*time.Minute, "held-again")
	mustContain(t, "after the peer returned", e.notifier.take())
}

// 控えたあとで切ったルールの分は、相手が止まっても送らない。
func TestHeldAlertsFollowRulesTurnedOffLater(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	e.cfg.Peer.FailAfter = 1
	events := sourceEvents(t)
	e.check(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
	e.run(t)
	writeFile(t, e.cfg.Alerts.RulesFile, `{"rules":{"inventory_changed":{"enabled":false}}}`)
	e.down.Store(true)
	e.at(time.Minute)
	e.check(t)
	mustContain(t, "rule turned off", e.notifier.take(), "止まりました")
	if held := loadHeld(); len(held) != 0 {
		t.Fatalf("held = %+v", held)
	}
}

// 止まったとみなすまでの回数を多くしても、最後に応答があったあとの分は落とさない。
func TestHeldAlertsCoverALongJudgement(t *testing.T) {
	for failAfter, want := range map[int][]string{
		13: {"止まりました", "change at 1.", "change at 6.", "change at 11."},
		// 止まったとみなす前に、相手の評価が 15 分より古くなる。そこからは控えずに送る。
		20: {"change at 1.", "change at 6.", "change at 11.", "change at 16.", "止まりました"},
	} {
		e := setupPeer(t, notifyPeerDown)
		e.cfg.Peer.FailAfter = failAfter
		events := sourceEvents(t)
		e.check(t)
		e.down.Store(true)
		for i := 1; i <= failAfter; i++ {
			e.at(time.Duration(i) * time.Minute)
			if i%5 == 1 {
				*events = append(*events, Event{ID: fmt.Sprint(i), RuleID: "inventory_changed", Message: fmt.Sprintf("change at %d.", i)})
				e.run(t)
			}
			e.check(t)
		}
		mustContain(t, fmt.Sprintf("fail_after = %d", failAfter), e.notifier.take(), want...)
	}
}

// 控えから送ろうとして届かなかった分は、相手が戻ったあとでも送り直す（向こうは送っていない）。
func TestReleasedAlertsAreRetried(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	e.cfg.Peer.FailAfter = 1
	events := sourceEvents(t)
	e.check(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
	e.run(t)
	e.down.Store(true)
	e.notifier.fail = true
	e.at(time.Minute)
	e.check(t)
	e.down.Store(false)
	e.at(2 * time.Minute)
	e.check(t)
	*events = append(*events, Event{ID: "b", RuleID: "inventory_changed", Message: "change b."})
	e.run(t)
	e.notifier.fail = false
	e.at(30 * time.Minute)
	e.check(t)
	mustContain(t, "retried", e.notifier.take(), "change a.")
}

// 相手を見る係が止まったら、控えずに送る。控えてあった分も、落とさずに送る。
func TestAlertsResumeWhenTheCheckStops(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	events := sourceEvents(t)
	e.check(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
	e.at(5 * time.Minute)
	e.run(t)
	mustContain(t, "held", e.notifier.take())
	*events = append(*events, Event{ID: "b", RuleID: "inventory_changed", Message: "change b."})
	e.at(11 * time.Minute)
	e.run(t)
	mustContain(t, "check stopped", e.notifier.take(), "change a.", "change b.")
}

// 控えを書けないときは「届かなかった」とし、次の評価でもう一度決まる。
func TestAlertThatCannotBeHeldIsNotLost(t *testing.T) {
	e := setupPeer(t, notifyPeerDown)
	events := sourceEvents(t)
	e.check(t)
	*events = []Event{{ID: "a", RuleID: "inventory_changed", Message: "change a."}}
	if err := os.MkdirAll(filepath.Join(heldPath(), "blocked"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	if st := ReadState(StatePath(e.cfg)); len(st.EventReceipts) != 0 {
		t.Fatal("an alert that was neither sent nor held was marked as sent")
	}
	if err := os.RemoveAll(heldPath()); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	if held := loadHeld(); len(held) != 1 || !strings.Contains(held[0].Message, "change a.") {
		t.Fatalf("held = %+v", held)
	}
}
