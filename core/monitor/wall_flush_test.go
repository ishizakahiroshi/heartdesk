package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func wallLoginReport(agentID string, at time.Time, n int) agentReportRecord {
	var events []map[string]any
	for i := 0; i < n; i++ {
		events = append(events, map[string]any{"ts": at.Add(time.Duration(i) * time.Second).Format(time.RFC3339), "event": "ssh_login", "user": "ops", "ip": "192.0.2.55"})
	}
	raw, _ := json.Marshal(map[string]any{"events": events})
	return agentReportRecord{AgentID: agentID, AgentType: "vps", ReceivedAt: at.Format(time.RFC3339), Collectors: map[string]json.RawMessage{"activity": raw}}
}

func setupWall(t *testing.T, ntfyURL string) {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	s := DefaultWallSettings()
	s.NtfyEnabled, s.NtfyURL, s.NtfyTopic = true, ntfyURL, "watch-demo"
	if err := SaveWallSettings(s); err != nil {
		t.Fatal(err)
	}
}

// waitWallIdle は、裏で送る係が止まるまで待つ。
func waitWallIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !wallFlush.again.Load() && wallFlush.mu.TryLock() {
			wallFlush.mu.Unlock()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the background sender did not finish")
}

// ntfy が応答しなくても、どの Agent の報告も待たされない。
func TestReportsDoNotWaitForNtfy(t *testing.T) {
	stop := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(stop) }) }
	var tries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { tries.Add(1); <-stop }))
	defer srv.Close()
	defer release()
	setupWall(t, srv.URL)
	orig := wallNtfyHTTPClient
	// 送り先が黙っている時間（30 秒）と、待たされたとみなす時間（10 秒）を離しておく。
	// 近いと、混んだ機械で結果が変わる。
	wallNtfyHTTPClient = &http.Client{Timeout: 30 * time.Second}
	const waited = 10 * time.Second
	defer func() { wallNtfyHTTPClient = orig }()
	defer waitWallIdle(t)

	now := time.Now().UTC().Truncate(time.Second)
	for i, agent := range []string{"alpha-vps-one", "beta-vps-other", "alpha-vps-one"} {
		start := time.Now()
		if !queueWallAlertsOnReport(&config.AppConfig{}, wallLoginReport(agent, now.Add(time.Duration(i)*time.Minute), 20)) {
			t.Fatal("nothing was queued")
		}
		kickWallFlush()
		if took := time.Since(start); took > waited {
			t.Fatalf("report %d waited %v for ntfy", i, took)
		}
		time.Sleep(50 * time.Millisecond) // 送る係が、応答しない相手につかまる
	}
	if tries.Load() != 1 {
		t.Fatalf("%d senders are running", tries.Load())
	}
	// 報告の受け口そのものも、送り先を待たずに返事をする。
	send := setupSignedReports(t)
	start := time.Now()
	code := send(now, wallLoginReport(stateTestAgent, now.Add(time.Hour), 3).Collectors)
	if took := time.Since(start); code != http.StatusOK || took > waited {
		t.Fatalf("the report handler answered %d after %v", code, took)
	}
	if n := len(loadWallAlertStateUnlocked().Queue); n < 60 {
		t.Fatalf("queue = %d", n)
	}
	release()
	waitWallIdle(t)
}

// 1 回失敗したら、その回は打ち切る。残りは次の報告のときに、古い順に 1 回ずつ届く。
func TestWallNoticesAreRetriedOnTheNextReport(t *testing.T) {
	setupWall(t, "http://127.0.0.1:2586")
	fail, tries := true, 0
	var sent []string
	orig := wallNtfySendOverride
	wallNtfySendOverride = func(_ WallSettings, _, message, _, _ string) error {
		tries++
		if fail || len(sent) == 3 {
			return errors.New("synthetic failure")
		}
		sent = append(sent, message)
		return nil
	}
	defer func() { wallNtfySendOverride = orig }()
	now := time.Now().UTC().Truncate(time.Second)
	report := wallLoginReport("alpha-vps-one", now, 5)
	EvaluateWallAlertsOnReport(&config.AppConfig{}, report)
	if tries != 1 || len(loadWallAlertStateUnlocked().Queue) != 5 {
		t.Fatalf("tries = %d, queue = %d", tries, len(loadWallAlertStateUnlocked().Queue))
	}
	fail = false
	EvaluateWallAlertsOnReport(&config.AppConfig{}, report) // 同じ報告の送り直しでも、知らせは増えない
	if len(sent) != 3 || len(loadWallAlertStateUnlocked().Queue) != 2 {
		t.Fatalf("sent = %d, queue = %d", len(sent), len(loadWallAlertStateUnlocked().Queue))
	}
	wallNtfySendOverride = func(_ WallSettings, _, message, _, _ string) error { sent = append(sent, message); return nil }
	EvaluateWallAlertsOnReport(&config.AppConfig{}, agentReportRecord{AgentID: "beta-vps-other"})
	if len(sent) != 5 || len(loadWallAlertStateUnlocked().Queue) != 0 {
		t.Fatalf("sent = %d", len(sent))
	}
	for i, message := range sent {
		if ts := now.Add(time.Duration(i) * time.Second).In(heartdesk.JST()).Format(time.RFC3339); !strings.Contains(message, ts) {
			t.Errorf("notice %d is out of order: %s", i, message)
		}
	}
}

// 1 通の報告で知らせがあふれても、送る列には上限があり、省いた数だけを知らせる。
func TestWallQueueIsCapped(t *testing.T) {
	setupWall(t, "http://127.0.0.1:2586")
	var sent []string
	orig := wallNtfySendOverride
	wallNtfySendOverride = func(_ WallSettings, title, message, _, _ string) error {
		sent = append(sent, title+"|"+message)
		return nil
	}
	defer func() { wallNtfySendOverride = orig }()
	EvaluateWallAlertsOnReport(&config.AppConfig{}, wallLoginReport("alpha-vps-one", time.Now().UTC().Truncate(time.Second), 1000))
	if len(sent) != wallQueueMax+1 || !strings.Contains(sent[0], fmt.Sprintf("古いほうから %d 件を送っていません", 1000-wallQueueMax)) {
		t.Fatalf("sent %d, first = %s", len(sent), sent[0])
	}
	if st := loadWallAlertStateUnlocked(); st.Skipped != 0 || len(st.Queue) != 0 {
		t.Fatalf("left: %d skipped, %d queued", st.Skipped, len(st.Queue))
	}
}

// GET /healthz/duty は、役・評価の時刻・知らせ先の有無・起動ごとの印だけを返す。/healthz は変えない。
func TestDutyHandler(t *testing.T) {
	setupWall(t, "https://ntfy.example.com")
	alerts.StartInstance()
	get := func(method string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		DutyHandler(w, httptest.NewRequest(method, "http://example.com/healthz/duty", nil))
		return w
	}
	fields := func() map[string]any {
		var out map[string]any
		if w := get(http.MethodGet); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return out
	}
	before := fields()
	if before["duty"] != "" || before["wall_destination"] != true || before["destination"] != false || before["evaluated_at"] != nil {
		t.Fatalf("before the first evaluation: %v", before)
	}
	cfg := &config.AppConfig{}
	cfg.Alerts.NotifyWhen = "always"
	cfg.Peer = config.PeerConfig{Name: "monitor-b", HealthzURL: "https://monitor-b.example.com/healthz/duty"}
	if _, err := alerts.Run(cfg); err != nil {
		t.Fatal(err)
	}
	after := fields()
	if after["duty"] != "always" || after["evaluated_at"] == nil || after["instance"] != before["instance"] || after["instance"] == "" {
		t.Fatalf("after an evaluation: %v", after)
	}
	for key := range after {
		switch key {
		case "status", "duty", "evaluated_at", "destination", "wall_destination", "instance":
		default:
			t.Errorf("unexpected field %q", key)
		}
	}
	alerts.StartInstance()
	if again := fields(); again["instance"] == after["instance"] {
		t.Fatal("the mark must change at every start")
	}
	if w := get(http.MethodPost); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	w := httptest.NewRecorder()
	HealthzHandler(w, httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil))
	if w.Body.String() != `{"status":"ok"}`+"\n" {
		t.Fatalf("/healthz changed: %q", w.Body.String())
	}
}

// 知らせ先が無いルールがあれば、通知設定のカードと変化のカードに出す。
func TestScreensShowMissingDestinations(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", dir)
	cfg := &config.AppConfig{}
	cfg.Alerts.RulesFile = filepath.Join(dir, "alert_rules.json")
	write := func(body string) {
		if err := os.WriteFile(cfg.Alerts.RulesFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := alerts.Run(cfg); err != nil {
			t.Fatal(err)
		}
	}
	const smtp = `"smtp":{"smtp_host":"mail.example.com","smtp_user":"u","smtp_pass":"synthetic","smtp_from":"m@example.com"}`
	write(`{"rules":{},"recipients":[{"name":"a","email":"a@example.com","enabled":true,"rules":{"agent_silent":true}}],` + smtp + `}`)
	data := GetNotificationRulesCardData(cfg)
	if got := strings.Join(data.NoDestination, "|"); got != "鍵・入れる人の変化|だれもいない時の変化|変化の記録の抜け" || data.NoDestinationAt == "" {
		t.Fatalf("missing = %q at %q", got, data.NoDestinationAt)
	}
	if got := stateChangesFor(nil, 1).NoDestination; len(got) != 3 {
		t.Fatalf("change card = %v", got)
	}
	tpl := template.Must(template.New("t").Parse(`{{if .NoDestination}}知らせ先がありません{{end}}`))
	var b strings.Builder
	if err := tpl.Execute(&b, data); err != nil || b.String() == "" {
		t.Fatalf("template: %q %v", b.String(), err)
	}
	write(`{"rules":{},"recipients":[{"name":"a","email":"a@example.com","enabled":true}],` + smtp + `}`)
	if data := GetNotificationRulesCardData(cfg); len(data.NoDestination) != 0 {
		t.Fatalf("missing = %v", data.NoDestination)
	}
}
