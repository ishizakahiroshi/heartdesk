package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 監視ボードの ntfy も、もう 1 台の中央が動いている間は送らずに控える。送信済みの印は同じだけ進み、
// 相手が止まったら直近 10 分の分だけを 1 回送る。
func TestWallNtfyIsHeldWhileThePeerIsUp(t *testing.T) {
	var peerIsDown, noWall atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if peerIsDown.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","duty":"always","wall_destination":` + fmt.Sprint(!noWall.Load()) + `,"instance":"the-other-monitor"}`))
	}))
	defer srv.Close()

	var sent []string
	fail := false
	origSend, origNow := wallNtfySendOverride, wallAlertNowFn
	wallNtfySendOverride = func(_ WallSettings, title, message, _, _ string) error {
		if fail {
			return errors.New("synthetic failure")
		}
		sent = append(sent, title+"|"+message)
		return nil
	}
	t.Cleanup(func() { wallNtfySendOverride, wallAlertNowFn = origSend, origNow })

	// 相手の確認（CheckPeer）は実際の時計で動くので、いまを基準にする。
	base := time.Now().Truncate(time.Second)
	run := func(t *testing.T, notifyWhen string, peer bool, step func(cfg *config.AppConfig, report func(ago time.Duration, host string))) wallAlertState {
		t.Helper()
		t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
		sent, fail = nil, false
		peerIsDown.Store(false)
		s := DefaultWallSettings()
		s.NtfyEnabled, s.NtfyURL, s.NtfyTopic, s.NotifySudo = true, "http://127.0.0.1:2586", "watch-demo", true
		if err := SaveWallSettings(s); err != nil {
			t.Fatal(err)
		}
		cfg := &config.AppConfig{}
		cfg.Alerts.NotifyWhen = notifyWhen
		if peer {
			alerts.StartInstance()
			cfg.Peer = config.PeerConfig{HealthzURL: srv.URL, FailAfter: 1}
			if err := alerts.CheckPeer(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
		}
		step(cfg, func(ago time.Duration, host string) {
			at := base.Add(-ago)
			wallAlertNowFn = func() time.Time { return at }
			ts := at.In(heartdesk.JST()).Format(time.RFC3339)
			raw, _ := json.Marshal(map[string]any{"events": []map[string]any{
				{"ts": ts, "event": "ssh_login", "user": "ops", "ip": "192.0.2.55", "host": host},
				{"ts": ts, "event": "sudo", "user": "ops", "command": "/usr/bin/id"},
			}})
			EvaluateWallAlertsOnReport(cfg, agentReportRecord{AgentID: "alpha-vps-host1", AgentLabel: "Host Alpha", AgentType: "vps", ReceivedAt: ts,
				Collectors: map[string]json.RawMessage{"activity": raw}})
		})
		return loadWallAlertStateUnlocked()
	}
	two := func(_ *config.AppConfig, report func(time.Duration, string)) {
		report(8*time.Minute, "box-a")
		report(2*time.Minute, "box-b")
	}

	plain := run(t, "", false, two)
	if len(sent) != 4 || len(plain.Held) != 0 {
		t.Fatalf("without a peer: sent %d, held %d", len(sent), len(plain.Held))
	}
	if always := run(t, "always", true, two); len(sent) != 4 || !reflect.DeepEqual(always, plain) {
		t.Fatalf("always: sent %d, state %+v", len(sent), always)
	}
	held := run(t, "peer_down", true, two)
	if len(sent) != 0 || len(held.Held) != 4 {
		t.Fatalf("peer_down with the peer up: sent %d, held %d", len(sent), len(held.Held))
	}
	if !reflect.DeepEqual(held.SentEventKeys, plain.SentEventKeys) {
		t.Fatalf("the sent marks must advance in both roles: %v / %v", held.SentEventKeys, plain.SentEventKeys)
	}

	// CPU などのしきい値の知らせも、同じ役に従う（2 台から 2 通届かない）。
	hot := func(cfg *config.AppConfig, _ func(time.Duration, string)) {
		for _, ago := range []time.Duration{20 * time.Minute, time.Minute} {
			at := base.Add(-ago)
			wallAlertNowFn = func() time.Time { return at }
			EvaluateWallAlertsOnReport(cfg, resourceReportRecord("alpha-vps-host1", 95, 50, 50))
		}
	}
	if st := run(t, "peer_down", true, hot); len(sent) != 0 || len(st.Held) != 1 {
		t.Fatalf("a CPU alert with the peer up: sent %d, held %d", len(sent), len(st.Held))
	}
	if st := run(t, "always", true, hot); len(sent) != 1 || len(st.Held) != 0 {
		t.Fatalf("a CPU alert on the primary: sent %d, held %d", len(sent), len(st.Held))
	}

	// 相手に ntfy の送り先が無ければ、控えずに送る。
	noWall.Store(true)
	if open := run(t, "peer_down", true, two); len(sent) != 4 || len(open.Held) != 0 {
		t.Fatalf("the peer has no ntfy destination: sent %d, held %d", len(sent), len(open.Held))
	}
	noWall.Store(false)

	after := run(t, "peer_down", true, func(cfg *config.AppConfig, report func(time.Duration, string)) {
		report(9*time.Minute, "box-old")
		report(5*time.Minute, "box-new")
		if n := len(loadWallAlertStateUnlocked().Held); n != 4 {
			t.Fatalf("held %d", n)
		}
		// 相手が 0 分に止まる。止まったとみなした時から 10 分より前の分を作るため、控えの時刻を古くする。
		st := loadWallAlertStateUnlocked()
		st.Held[0].At, st.Held[1].At = base.Add(-11*time.Minute), base.Add(-11*time.Minute)
		if err := saveWallAlertStateUnlocked(st); err != nil {
			t.Fatal(err)
		}
		peerIsDown.Store(true)
		if err := alerts.CheckPeer(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		fail = true
		report(0, "box-after")
		if len(sent) != 0 {
			t.Fatalf("sent %v", sent)
		}
		fail = false
		report(-time.Minute, "box-later")
	})
	if len(after.Held) != 0 || len(after.Queue) != 0 {
		t.Fatalf("notices left: held %+v, queue %+v", after.Held, after.Queue)
	}
	joined := strings.Join(sent, "\n")
	// 届かなかった box-after の分も、次の報告のときに届く。
	if len(sent) != 6 || strings.Contains(joined, "box-old") || strings.Count(joined, "box-new") != 1 || strings.Count(joined, "box-after") != 1 || strings.Count(joined, "box-later") != 1 ||
		strings.Count(joined, "こちらから送ります") != 2 {
		t.Fatalf("released notices:\n%s", joined)
	}
}
