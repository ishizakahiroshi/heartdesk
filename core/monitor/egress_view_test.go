package monitor

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

func saveEgressFor(t *testing.T, agentID string, at time.Time, events ...egEvent) {
	t.Helper()
	ts := at.Format(time.RFC3339)
	rec := agentReportRecord{AgentID: agentID, AgentLabel: "Label " + agentID, AgentType: "vps", ReceivedAt: ts, ReportedAt: ts,
		Collectors: map[string]json.RawMessage{egressCollector: egRaw(t, at, nil, events...)}}
	updateAgentLastSeen(rec, nil)
	if err := saveAgentEgress(egConfig(7), rec); err != nil {
		t.Fatal(err)
	}
}

// 外へ出た通信の一覧も、ログイン・カードの権限・agent_id の形・テナントの境界を、変化の一覧と同じ所で確かめる。
func TestEgressAPIRequiresCardAndTenantScope(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_EGRESS_AUTH") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEgressAPIRequiresCardAndTenantScope$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_EGRESS_AUTH=1")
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
		saveEgressFor(t, id, min0(i), egNew(min0(i), "root", fmt.Sprintf("203.0.113.%d", i), 443, "p"))
	}
	h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, &config.AppConfig{})
	protected := middleware.RequireScreen(auth.ScreenMonitor)(h)
	get := func(user, mode, method, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://example.com/monitor/?api=egress_peers"+query, nil)
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("User-Agent", "synthetic-client")
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		if user != "" {
			u, _ := auth.DefaultStore().GetUser(user)
			u.AccessScreens = []string{"monitor"}
			s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full", Defaults: map[string]string{navmeta.CardSecEgress: mode}}, "alpha")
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
	peersIn := func(user, query string) string {
		w := get(user, "full", http.MethodGet, query)
		var resp EgressPeersResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
			t.Fatalf("%s %s: %d %s", user, query, w.Code, w.Body.String())
		}
		var ids []string
		for _, p := range resp.Peers {
			ids = append(ids, p.AgentID+":"+p.Address)
		}
		return strings.Join(ids, " ")
	}
	// ?agent= が無い一覧も、自分のテナントの台だけ。初めて見た時刻の新しい順。
	if got, want := peersIn("reader", ""), "alpha-vps-two:203.0.113.1 alpha-vps-one:203.0.113.0"; got != want {
		t.Errorf("tenant list = %s", got)
	}
	if got := peersIn("reader", "&agent=alpha-vps-one"); got != "alpha-vps-one:203.0.113.0" {
		t.Errorf("one agent = %s", got)
	}
	if got := peersIn("vendor", "&limit=1"); got != "beta-vps-one:203.0.113.2" {
		t.Errorf("vendor newest = %s", got)
	}
}

func TestEgressPeersList(t *testing.T) {
	setupState(t)
	saveEgressFor(t, "alpha-vps-one", min0(0), egNew(min0(0), "root", "203.0.113.5", 443, "example-agent"), egTotal(min0(-60), "root", "203.0.113.5", 443, 3<<20), egNew(min0(0), "bob", "100.64.1.5", 0, ""))
	saveEgressFor(t, "alpha-vps-two", min0(5), egEvent{"id": egID(), "ts": min0(5).Format(time.RFC3339), "event": "egress_new", "user": "root", "proto": "udp", "ip": "", "port": 0, "program": "tailscale", "packets": 1, "bytes": 1})
	labels := map[string]string{"alpha-vps-one": "Host One", "alpha-vps-two": "", "alpha-vps-none": "Silent"}
	got := egressPeersFor(labels, 10, min0(10))
	if len(got.Peers) != 3 || got.Total != 3 || got.Limited || len(got.Agents) != 2 || len(got.Unreadable) != 0 {
		t.Fatalf("%+v", got)
	}
	if p := got.Peers[0]; p.AgentLabel != "alpha-vps-two" || p.Address != "tailscale（相手をまとめた分）" || p.Port != "-" || p.Program != "" || p.MaxDisplay != "" {
		t.Fatalf("grouped peer = %+v", p)
	}
	i := slices.IndexFunc(got.Peers, func(p EgressPeerView) bool { return p.Address == "203.0.113.5" })
	if p := got.Peers[i]; p.AgentLabel != "Host One" || p.Peer != "203.0.113.0/24" || p.Inside || p.Port != "443" || p.User != "root" || p.Program != "example-agent" ||
		p.FirstDisplay != "2026-12-25(金) 12:00:00" || p.LastDisplay != "2026-12-25(金) 12:00:00" || p.MaxDisplay != "3 MB" {
		t.Fatalf("peer = %+v", p)
	}
	i = slices.IndexFunc(got.Peers, func(p EgressPeerView) bool { return p.Address == "100.64.1.5" })
	if p := got.Peers[i]; !p.Inside || p.Peer != "" || p.Port != "-" || p.Program != "" {
		t.Fatalf("inside peer = %+v", p)
	}
	if a := got.Agents[0]; !a.Learning || a.LearnUntil != "2027-01-01(金) 12:00:00" || a.Peers != 2 || a.Status != "ok" || a.Quiet || len(a.Notices) != 0 {
		t.Fatalf("agent = %+v", a)
	}
	if few := egressPeersFor(labels, 2, min0(10)); !few.Limited || len(few.Peers) != 2 || few.Total != 3 || few.Peers[0].AgentID != "alpha-vps-two" {
		t.Fatalf("limited list = %+v", few)
	}
	// 気づいたことは新しい順。いま続いている抜けは、別の所に 1 回だけ出す。
	saveEgressFor(t, "alpha-vps-one", min0(20), egCounting(min0(20), "missing"))
	saveEgressFor(t, "alpha-vps-one", min0(21), egBurst(min0(21), "bob", 41, 1, 41, 0))
	a := egressPeersFor(labels, 10, min0(22)).Agents[0]
	if len(a.Notices) != 2 || !strings.HasPrefix(a.Notices[0], "12/25 12:21 bob が") || !strings.Contains(a.Notices[1], "消えていました") {
		t.Fatalf("notices = %q", a.Notices)
	}
	if a := egressPeersFor(labels, 10, min0(21).Add(25*time.Hour)).Agents[0]; len(a.Notices) != 0 || !a.Quiet {
		t.Fatalf("a day later: %+v", a)
	}
}

// 送っていない台の画面と、送る台が 1 台も無い間の通知設定は、カードとルールを足す前と同じ。
func TestEgressIsHiddenUntilSomethingArrives(t *testing.T) {
	setupState(t)
	cfg := egConfig(7)
	cfg.Alerts.AgentResources = []string{"disk_high"} // agent_resource_high は、書かなければ出ない（resource_events_test.go）
	see := func(agentID string) (card, script bool) {
		cards, modules := serverCards(agentID, cfg)
		if len(cards) < 10 || len(modules) < 5 || !slices.ContainsFunc(cards, func(c navmeta.MonitorCardMeta) bool { return c.ID == navmeta.CardSecStateChanges }) {
			t.Fatalf("other cards are gone: %d cards, %d scripts", len(cards), len(modules))
		}
		return slices.ContainsFunc(cards, func(c navmeta.MonitorCardMeta) bool { return c.ID == navmeta.CardSecEgress }), slices.Contains(modules, "cards/egress.js")
	}
	rules := func() (n int) {
		for _, id := range GetNotificationRulesCardData(cfg).DefOrder {
			if strings.HasPrefix(id, "egress_") {
				n++
			}
		}
		return n
	}
	card, script := see(stateTestAgent)
	if card || script || rules() != 0 || len(GetNotificationRulesCardData(cfg).DefOrder) != len(AlertRuleDefOrder)-8 {
		t.Fatalf("before the first report: card %v, script %v, rules %d", card, script, rules())
	}
	egSend(t, min0(0))
	card, script = see(stateTestAgent)
	if !card || !script || rules() != 4 {
		t.Fatalf("after the first report: card %v, script %v, rules %d", card, script, rules())
	}
	if card, script := see("alpha-vps-silent"); card || script {
		t.Fatal("the card appeared on a server that sends nothing")
	}
}

func TestEgressAPIServesOnlyReads(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		w := httptest.NewRecorder()
		(&Handler{}).serveEgressAPI(w, httptest.NewRequest(method, "http://example.com/monitor/?api=egress_peers", nil), "")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s = %d", method, w.Code)
		}
	}
	// 拡張は、この名前を使えない。
	for _, ext := range []Extensions{
		{Cards: []CardExtension{{Meta: navmeta.MonitorCardMeta{ID: "sec-egress", Key: "X", API: "x"}}}},
		{Cards: []CardExtension{{Meta: navmeta.MonitorCardMeta{ID: "x", Key: "X", API: "egress_peers"}}}},
	} {
		if err := ValidateExtensions(ext); err == nil {
			t.Errorf("a taken name was accepted: %+v", ext)
		}
	}
}
