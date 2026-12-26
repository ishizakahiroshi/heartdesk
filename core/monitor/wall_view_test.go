package monitor

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
	"github.com/ishizakahiroshi/heartdesk/web"
)

func TestMatchesKnownDevice(t *testing.T) {
	devices := []WallKnownDevice{
		{ID: "dev-1", Label: "Workstation", Icon: "💻", Color: "blue", MatchHost: "workstation-1"},
		{ID: "dev-1-admin", Label: "Workstation Admin", Icon: "🔧", Color: "green", MatchHost: "workstation-1", MatchUser: "ops"},
		{ID: "dev-2", Label: "Subnet", MatchIP: "203.0.113.0/24"},
		{ID: "dev-3", Label: "Phone", Icon: "📱", Color: "amber", MatchIP: "198.51.100.7"},
		{ID: "dev-4", Label: "External AI", Icon: "🤖", Color: "purple", MatchUser: "ai-worker"},
	}

	if d, ok := MatchesKnownDevice(devices, "workstation-1.example.ts.net.", "", "alice"); !ok || d.Label != "Workstation" || d.Icon != "💻" {
		t.Errorf("expected FQDN host match, got (%+v, %v)", d, ok)
	}
	if d, ok := MatchesKnownDevice(devices, "workstation-1", "", "ops"); !ok || d.Label != "Workstation Admin" || d.Icon != "🔧" {
		t.Errorf("expected device+user specific match, got (%+v, %v)", d, ok)
	}
	if d, ok := MatchesKnownDevice(devices, "", "203.0.113.42", "alice"); !ok || d.Label != "Subnet" {
		t.Errorf("expected CIDR match, got (%+v, %v)", d, ok)
	}
	if d, ok := MatchesKnownDevice(devices, "", "198.51.100.7", "alice"); !ok || d.Label != "Phone" || d.Icon != "📱" {
		t.Errorf("expected exact IP match, got (%+v, %v)", d, ok)
	}
	if d, ok := MatchesKnownDevice(devices, "cloud-node", "192.0.2.88", "ai-worker"); !ok || d.Label != "External AI" || d.Color != "purple" {
		t.Errorf("expected user-only match, got (%+v, %v)", d, ok)
	}
	if _, ok := MatchesKnownDevice(devices, "", "127.0.0.1", "alice"); !ok {
		t.Errorf("expected loopback to be known")
	}
	if _, ok := MatchesKnownDevice(devices, "stranger-node", "192.0.2.99", "stranger"); ok {
		t.Errorf("expected stranger device not to match")
	}
}

func TestWallSettingsPersistenceAndTokenMasking(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", tmp)

	s := DefaultWallSettings()
	s.NtfyEnabled = true
	s.NtfyURL = "http://127.0.0.1:2586"
	s.NtfyTopic = "alerts-demo"
	s.NtfyToken = "tk_synthetic_demo_token_0001"
	if err := SaveWallSettings(s); err != nil {
		t.Fatalf("SaveWallSettings: %v", err)
	}

	loaded := LoadWallSettings()
	if loaded.ResolveNtfyToken() != "tk_synthetic_demo_token_0001" {
		t.Fatalf("unexpected resolved token: %q", loaded.ResolveNtfyToken())
	}

	view := loaded.ToView()
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "tk_synthetic_demo_token_0001") {
		t.Fatalf("raw ntfy token leaked into frontend view JSON: %s", string(raw))
	}
	if !view.HasNtfyToken {
		t.Errorf("expected HasNtfyToken=true")
	}

	dev, err := AddWallKnownDevice("Laptop", "💻", "blue", "laptop-1", "203.0.113.15", "")
	if err != nil {
		t.Fatalf("AddWallKnownDevice: %v", err)
	}
	updated, err := UpdateWallKnownDevice(dev.ID, "My Laptop", "🔧", "green", "laptop-1", "203.0.113.15", "ops")
	if err != nil {
		t.Fatalf("UpdateWallKnownDevice: %v", err)
	}
	if updated.Icon != "🔧" || updated.Color != "green" || updated.MatchUser != "ops" {
		t.Errorf("unexpected updated device: %+v", updated)
	}
	if err := DeleteWallKnownDevice(dev.ID); err != nil {
		t.Fatalf("DeleteWallKnownDevice: %v", err)
	}
	if len(LoadWallSettings().KnownDevices) != 0 {
		t.Errorf("expected known devices empty after delete")
	}
}

func TestEvaluateWallAlertsUnknownSSHAndDedupe(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", tmp)

	s := DefaultWallSettings()
	s.NtfyEnabled = true
	s.NtfyURL = "http://127.0.0.1:2586"
	s.NtfyTopic = "watch-demo"
	s.KnownDevices = []WallKnownDevice{
		{ID: "dev-known", Label: "Trusted PC", MatchHost: "workstation-1", MatchIP: "203.0.113.10"},
	}
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}

	type sentMsg struct{ title, body, prio string }
	var sent []sentMsg
	origSend := wallNtfySendOverride
	wallNtfySendOverride = func(_ WallSettings, title, message, priority, _ string) error {
		sent = append(sent, sentMsg{title: title, body: message, prio: priority})
		return nil
	}
	t.Cleanup(func() { wallNtfySendOverride = origSend })

	now := time.Now().In(heartdesk.JST()).Format(time.RFC3339)
	actPayload, _ := json.Marshal(map[string]interface{}{
		"collected_at": now,
		"events": []map[string]interface{}{
			{"ts": now, "event": "ssh_login", "user": "ops", "ip": "203.0.113.10", "host": "workstation-1"},
			{"ts": now, "event": "ssh_login", "user": "ops", "ip": "192.0.2.55", "host": "unknown-box"},
		},
	})
	rec := agentReportRecord{
		ReceivedAt: now,
		AgentID:    "alpha-vps-host1",
		AgentLabel: "Host Alpha",
		AgentType:  "vps",
		Collectors: map[string]json.RawMessage{"activity": actPayload},
	}

	cfg := &config.AppConfig{}
	EvaluateWallAlertsOnReport(cfg, rec)
	EvaluateWallAlertsOnReport(cfg, rec) // duplicate must be suppressed

	if len(sent) != 1 {
		t.Fatalf("expected 1 alert (unknown only, deduplicated), got %d: %+v", len(sent), sent)
	}
	if !strings.Contains(sent[0].title, "見覚えのない入室") || !strings.Contains(sent[0].body, "unknown-box") {
		t.Errorf("unexpected alert payload: %+v", sent[0])
	}
}

func TestWallSummaryDetailAndTemplate(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", tmp)

	// Isolate in-memory last seen state for this test.
	agentLastSeenMu.Lock()
	origSeen := agentLastSeen
	origLatest := agentLatestCollectors
	agentLastSeen = map[string]*AgentLastSeen{}
	agentLatestCollectors = map[string]map[string]json.RawMessage{}
	agentLastSeenMu.Unlock()
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		agentLastSeen = origSeen
		agentLatestCollectors = origLatest
		agentLastSeenMu.Unlock()
	})

	s := DefaultWallSettings()
	s.KnownDevices = []WallKnownDevice{
		{ID: "dev-1", Label: "Home PC", MatchHost: "workstation-1", MatchIP: "203.0.113.10"},
	}
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}

	now := time.Now().In(heartdesk.JST())
	sysRaw, _ := json.Marshal(map[string]interface{}{
		"cpu":    map[string]interface{}{"usage_percent": 24.5},
		"memory": map[string]interface{}{"usage_percent": 89.0},
		"disk":   []map[string]interface{}{{"mount_point": "/", "usage_percent": 42.0}},
	})
	actRaw, _ := json.Marshal(map[string]interface{}{
		"collected_at": now.Format(time.RFC3339),
		"sessions": []map[string]interface{}{
			{
				"id": "ts-101", "kind": "tailscale_ssh", "pid": 101,
				"local_user": "ops", "remote_ip": "203.0.113.10", "remote_host": "workstation-1",
				"elapsed_sec": 300, "commands": []string{"claude --status"},
			},
		},
		"ai_processes": []map[string]interface{}{
			{"pid": 202, "name": "claude", "user": "ops", "elapsed_sec": 1500, "cpu_percent": 12.0, "summary": "claude review"},
		},
		"events": []map[string]interface{}{
			{"ts": now.Format(time.RFC3339), "event": "ssh_login", "user": "ops", "ip": "203.0.113.10", "host": "workstation-1"},
			{"ts": now.Format(time.RFC3339), "event": "sudo", "user": "ops", "command": "/usr/bin/systemctl status demo"},
		},
		"summary": map[string]interface{}{"active_ssh_sessions": 1, "active_ai_processes": 1, "longest_ai_sec": 1500, "sudo_today": 1},
	})

	rec := agentReportRecord{
		ReceivedAt: now.Format(time.RFC3339),
		AgentID:    "alpha-vps-host1",
		AgentLabel: "Host Alpha",
		AgentType:  "vps",
		ReportedAt: now.Format(time.RFC3339),
		Collectors: map[string]json.RawMessage{
			"system":   sysRaw,
			"activity": actRaw,
		},
	}
	if err := saveAgentReport(rec, 1); err != nil {
		t.Fatal(err)
	}
	updateAgentLastSeen(rec, &config.AppConfig{})
	if err := saveAgentEventStreams(rec); err != nil {
		t.Fatal(err)
	}

	tmpl, err := template.ParseFS(web.Templates(), "wall.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	h := NewHandler(tmpl, routing.Current(), config.SystemInfoData{AssetVersion: "test"}, &config.AppConfig{})

	_ = auth.DefaultStore().AddUser("walltest", "walltest", "vendor_staff", "synthetic-password")
	u, _ := auth.DefaultStore().GetUser("walltest")
	sess, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full"}, "alpha")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	t.Cleanup(func() { auth.DefaultSessionManager().Delete(sess.ID) })

	req := httptest.NewRequest(http.MethodGet, "/monitor/?api=wall_summary", nil)
	req.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: sess.ID})
	ctx := context.WithValue(req.Context(), middleware.UserKey, "walltest")
	ctx = context.WithValue(ctx, middleware.RoleKey, string(auth.RoleVendorStaff))
	req = req.WithContext(ctx)

	summary := h.GetWallSummary(req)
	if len(summary.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(summary.Servers))
	}
	srv := summary.Servers[0]
	if srv.Status != "warn" || !strings.Contains(srv.StatusReason, "メモリ") {
		t.Errorf("expected warn for 89%% memory, got status=%s reason=%s", srv.Status, srv.StatusReason)
	}
	if srv.ActiveSSHCount != 1 || srv.ActiveAICount != 1 || srv.SudoToday != 1 {
		t.Errorf("unexpected activity counts: ssh=%d ai=%d sudo=%d", srv.ActiveSSHCount, srv.ActiveAICount, srv.SudoToday)
	}

	if summary.Counts != (WallCounts{Warn: 1}) {
		t.Errorf("counts: %+v", summary.Counts)
	}

	// A machine that is switched off is counted apart from the healthy ones.
	off := rec
	off.AgentID, off.ReceivedAt = "alpha-vps-pc", now.Add(-time.Hour).Format(time.RFC3339)
	off.Collectors = map[string]json.RawMessage{"system": sysRaw}
	if err := saveAgentReport(off, 1); err != nil {
		t.Fatal(err)
	}
	updateAgentLastSeen(off, &config.AppConfig{})
	h.appCfg.Agents = map[string]config.AgentConfig{
		rec.AgentID: {AgentID: rec.AgentID},
		off.AgentID: {AgentID: off.AgentID, Intermittent: true},
	}
	if got := h.GetWallSummary(req).Counts; got != (WallCounts{Warn: 1, Stopped: 1}) {
		t.Errorf("counts with a stopped machine: %+v", got)
	}

	detail, code := h.GetWallDetail(req, "alpha-vps-host1")
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	if len(detail.Sessions) != 1 || !detail.Sessions[0].KnownDevice {
		t.Errorf("expected 1 known SSH session, got %+v", detail.Sessions)
	}

	w := httptest.NewRecorder()
	wallReq := httptest.NewRequest(http.MethodGet, "/monitor/?view=wall&compact=1", nil).WithContext(ctx)
	h.renderWallView(w, wallReq)
	if w.Code != http.StatusOK {
		t.Fatalf("renderWallView status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "is-compact") || !strings.Contains(w.Body.String(), "wall.js") {
		t.Errorf("unexpected wall HTML output")
	}
	// Server detail opens as a sheet over the overview.
	for _, want := range []string{`class="wall-sheet"`, `role="dialog"`, `aria-modal="true"`, "wall-detail-close"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("wall HTML missing modal markup %q", want)
		}
	}
}

func TestWallAIStateClassification(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.FixedZone("JST", 9*3600))
	settings := DefaultWallSettings()
	cfg := &config.AppConfig{}

	// 1. Bridge-only long-running process must keep status "ok".
	recBridge := agentReportRecord{
		AgentID:    "alpha-vps-bridge",
		AgentLabel: "Bridge Host",
		AgentType:  "vps",
		ReceivedAt: now.Format(time.RFC3339),
		Collectors: map[string]json.RawMessage{
			"system": json.RawMessage(`{"cpu":{"usage_percent":5},"memory":{"usage_percent":30}}`),
			"activity": json.RawMessage(`{
				"ai_processes": [{
					"pid": 701, "name": "claude", "user": "ops",
					"elapsed_sec": 36000, "rss_mb": 60, "total_rss_mb": 260,
					"state": "bridge", "role": "bridge", "origin": "tmux:rc", "child_count": 2
				}]
			}`),
		},
	}
	if err := saveAgentReport(recBridge, 1); err != nil {
		t.Fatal(err)
	}
	bridgeOnly := buildWallServerSummary(cfg, AgentOverviewItem{
		AgentID:    "alpha-vps-bridge",
		AgentLabel: "Bridge Host",
		AgentType:  "vps",
		ReceivedAt: now.Format(time.RFC3339),
	}, settings, now)
	if bridgeOnly.Status != "ok" || bridgeOnly.BridgeAICount != 1 || bridgeOnly.TotalAIRSSMB != 260 {
		t.Errorf("bridge-only server should stay ok, got status=%s reason=%s bridge=%d rss=%.1f",
			bridgeOnly.Status, bridgeOnly.StatusReason, bridgeOnly.BridgeAICount, bridgeOnly.TotalAIRSSMB)
	}

	// 2. Stale idle interactive AI should show clear "AI 放置" warn with MB.
	recIdle := agentReportRecord{
		AgentID:    "alpha-vps-idle",
		AgentLabel: "Idle Host",
		AgentType:  "vps",
		ReceivedAt: now.Format(time.RFC3339),
		Collectors: map[string]json.RawMessage{
			"system": json.RawMessage(`{"cpu":{"usage_percent":5},"memory":{"usage_percent":30}}`),
			"activity": json.RawMessage(`{
				"ai_processes": [
					{"pid": 601, "name": "claude", "user": "alice", "elapsed_sec": 10000, "rss_mb": 185, "total_rss_mb": 185, "idle_sec": 2400, "state": "stale_idle", "role": "interactive", "origin": "tty:pts/2"},
					{"pid": 701, "name": "claude", "user": "ops", "elapsed_sec": 36000, "rss_mb": 60, "total_rss_mb": 260, "state": "bridge", "role": "bridge", "origin": "tmux:rc", "child_count": 2}
				]
			}`),
		},
	}
	if err := saveAgentReport(recIdle, 1); err != nil {
		t.Fatal(err)
	}
	staleHost := buildWallServerSummary(cfg, AgentOverviewItem{
		AgentID:    "alpha-vps-idle",
		AgentLabel: "Idle Host",
		AgentType:  "vps",
		ReceivedAt: now.Format(time.RFC3339),
	}, settings, now)
	if staleHost.Status != "warn" || !strings.Contains(staleHost.StatusReason, "AI 放置") || !strings.Contains(staleHost.StatusReason, "185MB") {
		t.Errorf("expected stale idle warn with 185MB, got status=%s reason=%s", staleHost.Status, staleHost.StatusReason)
	}
	if staleHost.StaleIdleAICount != 1 || staleHost.BridgeAICount != 1 || staleHost.TotalAIRSSMB != 445 {
		t.Errorf("unexpected counts: stale=%d bridge=%d rss=%.1f", staleHost.StaleIdleAICount, staleHost.BridgeAICount, staleHost.TotalAIRSSMB)
	}
}

func TestMatchesKnownDeviceRoles(t *testing.T) {
	devices := []WallKnownDevice{
		{ID: "dev-pc", Label: "Workstation", Icon: "💻", Color: "blue", Role: "actor", MatchHost: "workstation-1", MatchIP: "203.0.113.10"},
		{ID: "dev-sync", Label: "Backup Sync", Icon: "🔄", Color: "green", Role: "machine", MatchHost: "hub-node", MatchIP: "198.51.100.20", MatchUser: "sync-bot"},
		{ID: "dev-legacy", Label: "Legacy User", Icon: "⚠️", Color: "amber", Role: "inactive", MatchUser: "legacy-ops"},
	}

	if d, ok := MatchesKnownDevice(devices, "hub-node", "198.51.100.20", "sync-bot"); !ok || d.Role != "machine" || d.Label != "Backup Sync" {
		t.Fatalf("expected machine match, got (%+v, %v)", d, ok)
	}
	// Inactive rule must fail closed (known=false) even when source device matches an active host rule.
	if d, ok := MatchesKnownDevice(devices, "workstation-1", "203.0.113.10", "legacy-ops"); ok || d.Role != "inactive" || d.Label != "Legacy User" {
		t.Fatalf("expected inactive fail-closed override, got (%+v, %v)", d, ok)
	}
}

func TestWallMachineSyncHiddenAndInactiveRedAlert(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", tmp)

	s := DefaultWallSettings()
	s.NtfyEnabled = true
	s.NtfyURL = "http://127.0.0.1:2586"
	s.NtfyTopic = "watch-demo"
	s.NotifyAllSSH = true
	s.NotifyUnknownSSH = true
	s.KnownDevices = []WallKnownDevice{
		{ID: "ledger-ops", Label: "Admin PC", Icon: "💻", Color: "blue", Role: "actor", MatchHost: "workstation-1", MatchIP: "203.0.113.10", MatchUser: "ops"},
		{ID: "ledger-sync", Label: "Backup Sync", Icon: "🔄", Color: "green", Role: "machine", MatchHost: "hub-node", MatchIP: "198.51.100.20", MatchUser: "sync-bot"},
		{ID: "ledger-legacy", Label: "Legacy Path", Icon: "⚠️", Color: "amber", Role: "inactive", MatchUser: "legacy-ops"},
	}
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}

	var sent []struct{ title, body string }
	origSend := wallNtfySendOverride
	wallNtfySendOverride = func(_ WallSettings, title, message, _, _ string) error {
		sent = append(sent, struct{ title, body string }{title: title, body: message})
		return nil
	}
	t.Cleanup(func() { wallNtfySendOverride = origSend })

	jst := heartdesk.JST()
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, jst)
	events := make([]map[string]interface{}, 0, 125)
	// Earlier normal actor login
	events = append(events, map[string]interface{}{
		"ts": base.Add(-4 * time.Hour).Format(time.RFC3339), "event": "ssh_login",
		"user": "ops", "ip": "203.0.113.10", "host": "workstation-1",
	})
	// 120 frequent machine sync logins + logouts that would otherwise crowd out the 100-event timeline cap
	for i := 0; i < 120; i++ {
		ts := base.Add(-time.Duration(120-i) * time.Minute).Format(time.RFC3339)
		events = append(events,
			map[string]interface{}{"ts": ts, "event": "ssh_login", "user": "sync-bot", "ip": "198.51.100.20", "host": "hub-node"},
			map[string]interface{}{"ts": ts, "event": "ssh_logout", "user": "sync-bot", "ip": "198.51.100.20", "host": "hub-node"},
		)
	}

	actPayload, _ := json.Marshal(map[string]interface{}{
		"collected_at": base.Format(time.RFC3339),
		"sessions": []map[string]interface{}{
			{"id": "s-machine", "kind": "sshd", "pid": 900, "local_user": "sync-bot", "remote_ip": "198.51.100.20", "remote_host": "hub-node", "elapsed_sec": 3},
		},
		"events": events,
	})
	rec := agentReportRecord{
		ReceivedAt: base.Format(time.RFC3339),
		AgentID:    "alpha-vps-machine-test",
		AgentLabel: "Target Node",
		AgentType:  "vps",
		Collectors: map[string]json.RawMessage{
			"system":   json.RawMessage(`{"cpu":{"usage_percent":10},"memory":{"usage_percent":20}}`),
			"activity": actPayload,
		},
	}
	if err := saveAgentReport(rec, 1); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentEventStreams(rec); err != nil {
		t.Fatal(err)
	}

	// 1. Machine sync must be hidden from live sessions & timeline, aggregated into MachineSyncs,
	//    and must not push the earlier normal actor login out of TodayEvents.
	srv := buildWallServerSummary(&config.AppConfig{}, AgentOverviewItem{
		AgentID:    rec.AgentID,
		AgentLabel: rec.AgentLabel,
		AgentType:  "vps",
		ReceivedAt: rec.ReceivedAt,
	}, s, base)
	if srv.Status != "ok" || srv.ActiveSSHCount != 0 || srv.UnknownSSHCount != 0 {
		t.Fatalf("expected ok with 0 visible live ssh and 0 unknown, got status=%s ssh=%d unknown=%d", srv.Status, srv.ActiveSSHCount, srv.UnknownSSHCount)
	}
	if len(srv.MachineSyncs) != 1 || srv.MachineSyncs[0].Label != "Backup Sync" || srv.MachineSyncs[0].CountToday != 120 || srv.MachineSyncs[0].LastTimeDisplay != "11:59" {
		t.Fatalf("unexpected machine sync summary: %+v", srv.MachineSyncs)
	}
	if len(srv.TodayEvents) != 1 || srv.TodayEvents[0].User != "ops" {
		t.Fatalf("expected only the 1 normal actor event in TodayEvents, got %+v", srv.TodayEvents)
	}

	// 2. Machine sync must NOT send ntfy even with NotifyAllSSH=true, while ops sends 1 notification.
	EvaluateWallAlertsOnReport(&config.AppConfig{}, rec)
	if len(sent) != 1 || !strings.Contains(sent[0].body, "ops") {
		t.Fatalf("expected only 1 ntfy for ops (0 for machine sync), got %+v", sent)
	}

	// 3. Inactive path login must turn server status bad with "休止経路" and trigger high alert.
	inactiveAct, _ := json.Marshal(map[string]interface{}{
		"collected_at": base.Add(time.Minute).Format(time.RFC3339),
		"events": []map[string]interface{}{
			{"ts": base.Add(time.Minute).Format(time.RFC3339), "event": "ssh_login", "user": "legacy-ops", "ip": "203.0.113.10", "host": "workstation-1"},
		},
	})
	recInactive := agentReportRecord{
		ReceivedAt: base.Add(time.Minute).Format(time.RFC3339),
		AgentID:    "alpha-vps-inactive-test",
		AgentLabel: "Legacy Target",
		AgentType:  "vps",
		Collectors: map[string]json.RawMessage{
			"system":   json.RawMessage(`{"cpu":{"usage_percent":10},"memory":{"usage_percent":20}}`),
			"activity": inactiveAct,
		},
	}
	if err := saveAgentReport(recInactive, 1); err != nil {
		t.Fatal(err)
	}
	srvInactive := buildWallServerSummary(&config.AppConfig{}, AgentOverviewItem{
		AgentID:    recInactive.AgentID,
		AgentLabel: recInactive.AgentLabel,
		AgentType:  "vps",
		ReceivedAt: recInactive.ReceivedAt,
	}, s, base.Add(time.Minute))
	if srvInactive.Status != "bad" || srvInactive.StatusReason != "休止経路から入室" || srvInactive.LatestUnknownSSH == nil || srvInactive.LatestUnknownSSH.DeviceRole != "inactive" {
		t.Fatalf("expected bad status for inactive path, got status=%s reason=%s latest=%+v", srvInactive.Status, srvInactive.StatusReason, srvInactive.LatestUnknownSSH)
	}

	sent = nil
	EvaluateWallAlertsOnReport(&config.AppConfig{}, recInactive)
	if len(sent) != 1 || !strings.Contains(sent[0].title, "休止経路から入室") || !strings.Contains(sent[0].body, "Legacy Path") {
		t.Fatalf("expected inactive path ntfy alert, got %+v", sent)
	}
}
