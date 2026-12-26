package monitor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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

func saveStateFor(t *testing.T, agentID string, observed time.Time, v string) {
	t.Helper()
	at := observed.Format(time.RFC3339)
	rec := agentReportRecord{AgentID: agentID, AgentLabel: "Label " + agentID, AgentType: "vps", ReceivedAt: at, ReportedAt: at,
		Collectors: map[string]json.RawMessage{stateCollectorHost: hostState(t, observed, v)}}
	updateAgentLastSeen(rec, nil)
	if err := saveAgentState(rec); err != nil {
		t.Fatal(err)
	}
}

// 変化の一覧と今の状態は、ログイン・カードの権限・agent_id の形・テナントの境界を、inventory と同じ所で確かめる。
func TestStateAPIRequiresCardAndTenantScope(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_STATE_AUTH") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStateAPIRequiresCardAndTenantScope$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_STATE_AUTH=1")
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
		saveStateFor(t, id, min0(i), "1")
		saveStateFor(t, id, min0(10+i), "2")
	}
	h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, &config.AppConfig{})
	protected := middleware.RequireScreen(auth.ScreenMonitor)(h)

	get := func(user, mode, method, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://example.com/monitor/?"+query, nil)
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("User-Agent", "synthetic-client")
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		if user != "" {
			u, _ := auth.DefaultStore().GetUser(user)
			u.AccessScreens = []string{"monitor"}
			s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full", Defaults: map[string]string{navmeta.CardSecStateChanges: mode}}, "alpha")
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
	for _, api := range []string{"state_changes", "state_current"} {
		for _, tc := range []struct {
			user, mode, agent string
			want              int
		}{
			{"reader", "full", "alpha-vps-one", 200}, {"reader", "full", "beta-vps-one", 403}, {"reader", "hidden", "alpha-vps-one", 403},
			{"reader", "full", "../fixture", 400}, {"", "", "alpha-vps-one", 401}, {"vendor", "full", "beta-vps-one", 200},
		} {
			if w := get(tc.user, tc.mode, http.MethodGet, "api="+api+"&agent="+tc.agent); w.Code != tc.want {
				t.Errorf("%s %+v: got %d %s", api, tc, w.Code, w.Body.String())
			}
		}
	}
	if w := get("reader", "full", http.MethodGet, "api=state_current"); w.Code != 400 {
		t.Errorf("state_current without an agent: %d", w.Code)
	}
	if w := get("reader", "full", http.MethodDelete, "api=state_changes"); w.Code == 200 {
		t.Errorf("DELETE was served: %d", w.Code)
	}

	agentsIn := func(user, query string) string {
		w := get(user, "full", http.MethodGet, "api=state_changes"+query)
		var resp StateChangesResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
			t.Fatalf("%s %s: %d %s", user, query, w.Code, w.Body.String())
		}
		var ids []string
		for _, c := range resp.Changes {
			ids = append(ids, c.AgentID+":"+c.Kind)
		}
		return strings.Join(ids, " ")
	}
	// ?agent= が無い一覧も、自分のテナントの台だけ。新しい順。
	if got, want := agentsIn("reader", ""), "alpha-vps-two:changed alpha-vps-one:changed alpha-vps-two:first_seen alpha-vps-one:first_seen"; got != want {
		t.Errorf("tenant list = %s", got)
	}
	if got, want := agentsIn("reader", "&agent=alpha-vps-one"), "alpha-vps-one:changed alpha-vps-one:first_seen"; got != want {
		t.Errorf("one agent = %s", got)
	}
	if got := agentsIn("vendor", "&limit=1"); got != "beta-vps-one:changed" {
		t.Errorf("vendor newest = %s", got)
	}

	// 件数の上限より多くは返さない。
	some, many := stateItems{}, stateItems{}
	for i := 0; i < stateChangesMaxLimit+1; i++ {
		many[fmt.Sprintf("n%04d", i)] = "1"
		if i < 600 {
			some[fmt.Sprintf("n%04d", i)] = "1"
		}
	}
	for i, items := range []stateItems{{}, some, many} {
		at := min0(30 + i).Format(time.RFC3339)
		rec := agentReportRecord{AgentID: "beta-vps-many", AgentType: "vps", ReceivedAt: at, ReportedAt: at,
			Collectors: map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(30+i), map[string]any{"units": okSection(items)})}}
		updateAgentLastSeen(rec, nil)
		if err := saveAgentState(rec); err != nil {
			t.Fatal(err)
		}
	}
	for limit, want := range map[string]int{"1000": stateChangesMaxLimit, "100000": stateChangesDefaultLimit, "-1": stateChangesDefaultLimit} {
		if got := len(strings.Fields(agentsIn("vendor", "&agent=beta-vps-many&limit="+limit))); got != want {
			t.Errorf("limit=%s returned %d changes, want %d", limit, got, want)
		}
	}

	var cur StateCurrentResponse
	w := get("reader", "full", http.MethodGet, "api=state_current&agent=alpha-vps-one")
	if err := json.Unmarshal(w.Body.Bytes(), &cur); err != nil || cur.Status != "ok" || len(cur.Sections) != 1 || cur.Sections[0].Items["a.timer"] != "2" || cur.AgentLabel != "Label alpha-vps-one" {
		t.Errorf("current = %+v (%v)", cur, err)
	}
}

func TestStateChangesListNewestFirstWithLimit(t *testing.T) {
	setupState(t)
	for i := 0; i < 12; i++ {
		sendState(t, min0(i), min0(i), map[string]any{"units": okSection(stateItems{"n": fmt.Sprint(i)})})
	}
	// あとから届いた古い写しの変化は、届いた順ではなく、見た時刻の所に並ぶ。
	sendState(t, min0(3).Add(30*time.Second), min0(20), map[string]any{"units": okSection(stateItems{"n": "x"})})

	all := stateChangesFor(map[string]string{stateTestAgent: "Host Alpha"}, 100)
	if all.Limited || len(all.Changes) != 13 {
		t.Fatalf("changes = %d limited=%v", len(all.Changes), all.Limited)
	}
	for i := 1; i < len(all.Changes); i++ {
		if parseStateTime(all.Changes[i].ObservedAt).After(parseStateTime(all.Changes[i-1].ObservedAt)) {
			t.Fatalf("row %d is newer than the row above it", i)
		}
	}
	if c := all.Changes[0]; c.After != "11" || c.AgentLabel != "Host Alpha" || c.SectionLabel == "" || c.KindLabel != "変わった" || c.AttendanceLabel != "分からない" || c.WindowDisplay == "" {
		t.Fatalf("newest = %+v", c)
	}
	few := stateChangesFor(map[string]string{stateTestAgent: ""}, 5)
	if !few.Limited || len(few.Changes) != 5 || few.Changes[0].AgentLabel != stateTestAgent {
		t.Fatalf("limited list = %d limited=%v", len(few.Changes), few.Limited)
	}
	if none := stateChangesFor(map[string]string{"alpha-vps-none": ""}, 5); none.Limited || len(none.Changes) != 0 || len(none.Unreadable) != 0 {
		t.Fatalf("agent without a record = %+v", none)
	}
}

// 何台かを合わせて上限を超えたときも、続きがあることを言う。読めない台を「変化なし」に見せない。
func TestStateChangesListAcrossAgents(t *testing.T) {
	setupState(t)
	saveStateFor(t, "alpha-vps-one", min0(0), "1")
	saveStateFor(t, "alpha-vps-two", min0(1), "1")
	labels := map[string]string{"alpha-vps-one": "", "alpha-vps-two": ""}
	if got := stateChangesFor(labels, 2); got.Limited || len(got.Changes) != 2 {
		t.Fatalf("exactly the limit: limited=%v changes=%d", got.Limited, len(got.Changes))
	}
	if got := stateChangesFor(labels, 1); !got.Limited || len(got.Changes) != 1 || got.Changes[0].AgentID != "alpha-vps-two" {
		t.Fatalf("over the limit: %+v", got)
	}
	p, err := statePathsFor("alpha-vps-one")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p.log, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := stateChangesFor(labels, 10); len(got.Unreadable) != 1 || got.Unreadable[0] != "alpha-vps-one" || len(got.Changes) != 1 {
		t.Fatalf("an unreadable record looked like no changes: %+v", got)
	}
}

func TestStateAPIServesOnlyReads(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		w := httptest.NewRecorder()
		(&Handler{}).serveStateAPI(w, httptest.NewRequest(method, "http://example.com/monitor/?api=state_changes", nil), "state_changes", "")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s = %d", method, w.Code)
		}
	}
}

func TestStateCurrentShowsReadabilityAndGaps(t *testing.T) {
	setupState(t)
	if got := stateCurrentFor(nil, stateTestAgent, "", min0(0)); got.Status != "none" {
		t.Fatalf("status before the first snapshot = %s", got.Status)
	}
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"a": "1"})})
	sendState(t, min0(10), min0(10), map[string]any{"units": map[string]any{"status": "partial", "error_code": "permission_denied", "items": stateItems{}}})
	sendSignal(t, min0(11), min0(11), signal(t, "sha256:other", min0(11), 2, 0))
	got := stateCurrentFor(nil, stateTestAgent, "", min0(50))
	if len(got.Sections) != 1 || got.Sections[0].Status != "partial" || got.Sections[0].StatusLabel == "" || got.Sections[0].ErrorCode != "permission_denied" ||
		got.Sections[0].Items["a"] != "1" || got.Sections[0].ObservedAt != formatStateTime(min0(0)) || got.Pending != 2 {
		t.Fatalf("section = %+v", got.Sections)
	}
	if len(got.Gaps) != 2 || !strings.Contains(got.Gaps[0], "取れていない節があります: 常駐と定時の仕事（一部しか取れていない: permission_denied") || !strings.Contains(got.Gaps[1], "違ったまま") {
		t.Fatalf("gaps = %v", got.Gaps)
	}
	if err := os.WriteFile(stateTestPaths(t).current, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := stateCurrentFor(nil, stateTestAgent, "", min0(50)); got.Status != "error" {
		t.Fatalf("an unreadable state must not look empty: %s", got.Status)
	}
}

// setupSignedReports は受け口の設定と鍵を用意し、署名つきの報告を 1 通送って返事の番号を返す関数を返す。
func setupSignedReports(t *testing.T) func(reported time.Time, collectors map[string]json.RawMessage) int {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", dir)
	config.ReloadConfigCache()
	t.Cleanup(config.ReloadConfigCache)
	const key = "test-local-state"
	for name, body := range map[string]string{
		"config.toml":                "[agent_report]\nstrict_license = false\n[agent.\"" + stateTestAgent + "\"]\nagent_type = \"vps\"\n[agent_allowed_ips]\n\"" + stateTestAgent + "\" = [\"192.0.2.10\"]\n",
		"tenants/alpha/secrets.toml": "[agent_keys]\n\"" + stateTestAgent + "\" = \"" + key + "\"\n",
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return func(reported time.Time, collectors map[string]json.RawMessage) int {
		t.Helper()
		body, err := json.Marshal(AgentReport{AgentID: stateTestAgent, AgentType: "vps", ReportedAt: reported.Format(time.RFC3339), Collectors: collectors})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/agent/report", bytes.NewReader(body))
		req.RemoteAddr = "192.0.2.10:1234"
		req.Header = signedAgentHeaders(stateTestAgent, key, body, time.Now().Unix())
		req.Header.Set("X-Agent-Id", stateTestAgent)
		res := httptest.NewRecorder()
		AgentReportHandler(res, req)
		return res.Code
	}
}

// 署名つきの報告を受け口から入れて、記録・画面・通知の材料まで通ること。
// 記録を書けないときは 500 を返し、Agent の送り直しで 1 回だけ取り込むこと。
func TestAgentReportHandlerRecordsStateChanges(t *testing.T) {
	setupState(t)
	send := setupSignedReports(t)
	now := time.Now().Truncate(time.Second)
	post := func(observed time.Time, v string) int {
		t.Helper()
		return send(now, map[string]json.RawMessage{stateCollectorHost: hostState(t, observed, v), "activity": activityRaw(t, observed, nil)})
	}
	if code := post(now.Add(-10*time.Minute), "1"); code != http.StatusOK {
		t.Fatalf("first report: %d", code)
	}
	// 記録のファイルの場所をふさいで、書けなくする。
	p := stateTestPaths(t)
	saved, err := os.ReadFile(p.log)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p.log, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := post(now.Add(-5*time.Minute), "2"); code != http.StatusInternalServerError {
		t.Fatalf("a change that could not be recorded was accepted: %d", code)
	}
	if err := os.Remove(p.log); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.log, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code := post(now.Add(-5*time.Minute), "2"); code != http.StatusOK {
			t.Fatalf("resent report: %d", code)
		}
	}
	rows := stateRows(t)
	if len(rows) != 2 || rows[1].Kind != stateKindChanged || rows[1].Attendance != attendanceUnattended {
		t.Fatalf("rows = %+v", rows)
	}
}
