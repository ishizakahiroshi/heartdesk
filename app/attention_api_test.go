package app_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartpost/agentsig"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

const attentionPath = "/monitor/?api=attention"

type attentionAnswer struct {
	GeneratedAt string `json:"generated_at"`
	Headline    struct {
		Kind     string `json:"kind"`
		Text     string `json:"text"`
		AllClear bool   `json:"all_clear"`
	} `json:"headline"`
	Items []struct {
		State    string `json:"state"`
		Machines []struct {
			ID string `json:"id"`
		} `json:"machines"`
	} `json:"items"`
	Scope struct {
		HiddenChecks int  `json:"hidden_checks"`
		Unlisted     *int `json:"unlisted"`
	} `json:"scope"`
	Machines []struct {
		ID string `json:"id"`
	} `json:"machines"`
}

func (a attentionAnswer) ids() []string {
	out := []string{}
	for _, m := range a.Machines {
		out = append(out, m.ID)
	}
	slices.Sort(out)
	return out
}

func attentionOf(t *testing.T, w *httptest.ResponseRecorder) attentionAnswer {
	t.Helper()
	var a attentionAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatalf("%v: %.300s", err, w.Body.String())
	}
	return a
}

func writeSiteFiles(t *testing.T, baseDir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(baseDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// appendReport は、at に届いた報告を、報告の記録に足す。
func appendReport(t *testing.T, baseDir, id string, at time.Time, collectors string) {
	t.Helper()
	at = at.In(heartdesk.JST())
	path := filepath.Join(baseDir, "data", "json", "agent_reports", "report_"+id+"_"+at.Format("200601")+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(`{"agent_id":"` + id + `","agent_type":"vps","received_at":"` + at.Format(time.RFC3339) + `","collectors":` + collectors + "}\n"); err != nil {
		t.Fatal(err)
	}
}

// aWeekBefore は、起動する前の 7 日も報告があったことにする。ディスクの空きが無くなる日は、それを裏で読んで決める。
func aWeekBefore(t *testing.T, baseDir string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		for days := 7; days > 0; days-- {
			appendReport(t, baseDir, id, time.Now().AddDate(0, 0, -days), `{"system":{"disk":[{"mount_point":"/","usage_percent":33,"total_kb":1000,"used_kb":330,"available_kb":670}]}}`)
		}
	}
}

// fineSchedule は、スケジューラが動いていて、知らせるかどうかの判定も続いていることにする。
func fineSchedule(t *testing.T, baseDir string) {
	t.Helper()
	now := time.Now().Format(time.RFC3339)
	writeSiteFiles(t, baseDir, map[string]string{
		"data/json/scheduler_state.json": `{"alerts":{"job_id":"alerts","last_started":"` + now + `","last_finished":"` + now + `","last_error":"","plan":{"label":"alerts","every_ns":300000000000,"planned_at":"` + now + `"}}}`,
		"data/json/alert_duty.json":      `{"duty":"always","evaluated_at":"` + now + `","destination":true}`,
	})
}

// waitForPastReports は、起動のあとの読み取りが、n 台分終わるのを待つ。
func waitForPastReports(t *testing.T, baseDir string, n int) {
	t.Helper()
	for range 200 {
		raw, _ := os.ReadFile(filepath.Join(baseDir, "data", "json", "attention_track.json"))
		if strings.Count(string(raw), `"past_read":true`) == n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the past reports were not read")
}

// report は、値がどれも正常な報告を送る。
func (h *webHarness) report(id, key string) *httptest.ResponseRecorder {
	return h.reportServices(id, key, `{"services":{"nginx":{"status":"active"}},"order":["nginx"]}`)
}

func (h *webHarness) reportServices(id, key, services string) *httptest.ResponseRecorder {
	now := time.Now().In(heartdesk.JST()).Add(-time.Hour).Format(time.DateTime)
	body := `{"agent_id":"` + id + `","agent_type":"vps","collectors":{"services":` + services + `,
		"system":{"cpu":{"usage_percent":24},"memory":{"usage_percent":41,"total_kb":1000},"disk":[{"mount_point":"/","usage_percent":33,"total_kb":1000,"used_kb":330,"available_kb":670}]},
		"updates":{"update_count":0,"update_list":[],"update_list_status":"ok","update_list_last":"` + now + `","kernel_current":"6.8.0-1","kernel_latest":"6.8.0-1"},
		"ssl":{"ssl_expiry":"2099-01-01","ssl_days":9999},"backup":{"backup_files":[{"date":"` + now + `"}],"nc_backup_files":null}}}`
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := httptest.NewRequest(http.MethodPost, "http://example.com/api/agent/report", strings.NewReader(body))
	r.Header.Set("X-Agent-Id", id)
	r.Header.Set("X-Agent-Timestamp", ts)
	r.Header.Set("X-Agent-Signature", agentsig.Compute(key, ts, []byte(body)))
	return h.do(r)
}

// 集約している見張り（alpha）と、ほかの会社（beta）。会社の境界・役割・隠したカード・ログイン・メソッド。
func TestAttentionAPIWithTenants(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	opts.Config = nil
	writeSiteFiles(t, opts.BaseDir, map[string]string{
		"config/tenants.toml": "[[tenants]]\ntenant_id = \"alpha\"\nname = \"Alpha Works\"\n\n[[tenants]]\ntenant_id = \"beta\"\nname = \"Beta Works\"\n",
		"config/config.toml": `
[cards]
default_mode = "full"
[agent_report]
strict_license = false
[agent."alpha-vps-main"]
agent_type = "vps"
is_primary = true
[agent."alpha-vps-silent"]
agent_type = "vps"
[agent."beta-vps-1"]
agent_type = "vps"
short_name = "beta one"
[agent_allowed_ips]
"alpha-vps-main" = ["192.0.2.1"]
"beta-vps-1" = ["192.0.2.1"]
`,
		"config/tenants/alpha/secrets.toml":    "[agent_keys]\n\"alpha-vps-main\" = \"synthetic-main\"\n[aggregator_agent_keys]\n\"beta-vps-1\" = \"synthetic-beta\"\n\"beta-vps-gone\" = \"synthetic-gone\"\n",
		"config/cards_user.toml":               "[users.dave]\nhide_cards = [\"sec-agent-status\"]\n",
		"data/json/agent_latest/unrelated.txt": "",
	})
	aWeekBefore(t, opts.BaseDir, "alpha-vps-main", "beta-vps-1")
	appendReport(t, opts.BaseDir, "alpha-vps-silent", time.Now().Add(-3*time.Hour), "{}")
	fineSchedule(t, opts.BaseDir)
	h := newWebHarness(t, opts)
	waitForPastReports(t, opts.BaseDir, 3)
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	h.addUser("alice", "tenant_admin", "alpha", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_admin", "beta", "synthetic-password", "monitor")
	h.addUser("dave", "tenant_user", "alpha", "synthetic-password", "monitor")
	h.addUser("erin", "tenant_admin", "beta", "synthetic-password", "vendor")
	for id, key := range map[string]string{"alpha-vps-main": "synthetic-main", "beta-vps-1": "synthetic-beta"} {
		wantStatus(t, h.report(id, key), http.StatusOK, "report of "+id)
	}
	session := map[string]string{}
	for _, user := range []string{"boss", "alice", "bob", "dave", "erin"} {
		session[user], _ = h.login(user, "synthetic-password")
	}

	for user, want := range map[string]struct {
		ids            []string
		kind, notShown string
		unlisted       bool
	}{
		"boss":  {[]string{"alpha-vps-main", "alpha-vps-silent", "beta-vps-1"}, "stopped", "", true},
		"alice": {[]string{"alpha-vps-main", "alpha-vps-silent"}, "stopped", "beta", false},
		"bob":   {[]string{"beta-vps-1"}, "quiet", "alpha", false},
		"dave":  {[]string{"alpha-vps-main", "alpha-vps-silent"}, "quiet_unknown", "beta", false},
	} {
		w := h.get(session[user], attentionPath)
		wantStatus(t, w, http.StatusOK, user)
		a := attentionOf(t, w)
		if !slices.Equal(a.ids(), want.ids) || a.Headline.Kind != want.kind || (a.Scope.Unlisted != nil) != want.unlisted {
			t.Errorf("%s: %s", user, w.Body.String())
		}
		if want.notShown != "" && strings.Contains(strings.ToLower(w.Body.String()), want.notShown) {
			t.Errorf("%s sees another company: %s", user, w.Body.String())
		}
		if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("%s: Cache-Control = %q", user, got)
		}
		if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("%s: Content-Type = %q", user, got)
		}
		if at, err := time.Parse(time.RFC3339, a.GeneratedAt); err != nil || time.Since(at) > time.Minute {
			t.Errorf("%s: generated_at = %q", user, a.GeneratedAt)
		}
	}
	// 集約した台の名前・会社の名前は、設定の物。
	if body := h.get(session["boss"], attentionPath).Body.String(); !strings.Contains(body, `"name":"beta one","company":{"id":"beta","name":"Beta Works"}`) {
		t.Errorf("boss: %s", body)
	}
	dave := attentionOf(t, h.get(session["dave"], attentionPath))
	if dave.Headline.Text != "見えている範囲では、手を打つことはありません。分からない所が 1 台あります" || dave.Headline.AllClear || dave.Scope.HiddenChecks != 1 || len(dave.Items) != 0 {
		t.Errorf("dave (the report card is hidden) = %+v", dave)
	}

	// Monitor の画面を開けない人・ログインの切れた人・GET と HEAD のほか。
	wantStatus(t, h.get(session["erin"], attentionPath), http.StatusForbidden, "no monitor screen")
	if w := h.get("expired", attentionPath); w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Errorf("logged out = %d %s", w.Code, w.Header().Get("Location"))
	}
	r := httptest.NewRequest(http.MethodGet, "http://example.com"+attentionPath, nil)
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	if w := h.do(r); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "alpha") {
		t.Errorf("logged out, XHR = %d %s", w.Code, w.Body.String())
	}
	if w := h.postForm(session["boss"], attentionPath, nil); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "alpha-vps") {
		t.Errorf("POST = %d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest(http.MethodHead, "http://example.com"+attentionPath, nil)
	r.AddCookie(&http.Cookie{Name: "example_session", Value: session["boss"]})
	wantStatus(t, h.do(r), http.StatusOK, "HEAD")
	r = httptest.NewRequest(http.MethodOptions, "http://example.com"+attentionPath, nil)
	r.AddCookie(&http.Cookie{Name: "example_session", Value: session["boss"]})
	if w := h.do(r); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("OPTIONS = %d, Allow %q", w.Code, w.Header().Get("Allow"))
	}
}

// 見張り自身の会社を決めていない（tenants.toml に無い）構成。自分の設定にある台は、どの会社の台でも、カードと同じに見る。
func TestAttentionAPIWithoutAnOwnTenant(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	opts.Config, opts.TenantID, opts.DefaultTenantID = nil, "", ""
	writeSiteFiles(t, opts.BaseDir, map[string]string{
		"config/tenants.toml": "[[tenants]]\ntenant_id = \"alpha\"\nname = \"Alpha Works\"\n\n[[tenants]]\ntenant_id = \"beta\"\nname = \"Beta Works\"\n",
		"config/config.toml": `
[cards]
default_mode = "full"
[agent_report]
strict_license = false
[agent."alpha-vps-main"]
agent_type = "vps"
is_primary = true
[agent."beta-vps-1"]
agent_type = "vps"
[agent."beta-vps-2"]
agent_type = "vps"
[agent_allowed_ips]
"beta-vps-1" = ["192.0.2.1"]
`,
		"config/secrets.toml": "[agent_keys]\n\"beta-vps-1\" = \"synthetic-1\"\n",
	})
	silent := time.Now().Add(-3 * time.Hour)
	writeSiteFiles(t, opts.BaseDir, map[string]string{
		"data/json/agent_reports/report_alpha-vps-main_" + silent.Format("200601") + ".jsonl": `{"agent_id":"alpha-vps-main","agent_type":"vps","received_at":"` + silent.Format(time.RFC3339) + `","collectors":{}}` + "\n",
	})
	h := newWebHarness(t, opts)
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	h.addUser("bob", "tenant_admin", "beta", "synthetic-password", "monitor")
	wantStatus(t, h.report("beta-vps-1", "synthetic-1"), http.StatusOK, "report")
	for user, want := range map[string]struct {
		ids     []string
		items   []string // 見張りの本体の台は、報告係だけが止まっているので「手を打つ」。1 度も届いていない台も同じ
		foreign string
	}{
		"boss": {[]string{"alpha-vps-main", "beta-vps-1", "beta-vps-2"}, []string{"alpha-vps-main act", "beta-vps-2 act"}, ""},
		"bob":  {[]string{"beta-vps-1", "beta-vps-2"}, []string{"beta-vps-2 act"}, "alpha"},
	} {
		session, _ := h.login(user, "synthetic-password")
		w := h.get(session, attentionPath)
		wantStatus(t, w, http.StatusOK, user)
		a := attentionOf(t, w)
		items := []string{}
		for _, item := range a.Items {
			items = append(items, item.Machines[0].ID+" "+item.State)
		}
		slices.Sort(items)
		if !slices.Equal(a.ids(), want.ids) || !slices.Equal(items, want.items) || a.Headline.Kind != "act" || a.Headline.AllClear {
			t.Errorf("%s: %s", user, w.Body.String())
		}
		if want.foreign != "" && strings.Contains(strings.ToLower(w.Body.String()), want.foreign) {
			t.Errorf("%s sees another company: %s", user, w.Body.String())
		}
	}
}

// tenants.toml の無い構成（個人の監視）では、死活のカードと同じ台が、どの役割の人にも出る。
func TestAttentionAPIWithoutTenantsFile(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	opts.Config = nil
	writeSiteFiles(t, opts.BaseDir, map[string]string{
		"config/config.toml":  "[cards]\ndefault_mode = \"full\"\n[agent_report]\nstrict_license = false\n[agent.\"alpha-vps-1\"]\nagent_type = \"vps\"\n[agent.\"alpha-pc\"]\nintermittent = true\n[agent_allowed_ips]\n\"alpha-vps-1\" = [\"192.0.2.1\"]\n",
		"config/secrets.toml": "[agent_keys]\n\"alpha-vps-1\" = \"synthetic-1\"\n",
	})
	for id, at := range map[string]time.Time{"alpha-pc": time.Now().Add(-9 * time.Hour), "alpha-vps-1": time.Now().Add(-10 * time.Minute)} {
		aWeekBefore(t, opts.BaseDir, id)
		appendReport(t, opts.BaseDir, id, at, "{}")
	}
	fineSchedule(t, opts.BaseDir)
	h := newWebHarness(t, opts)
	waitForPastReports(t, opts.BaseDir, 2)
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	h.addUser("alice", "tenant_user", "", "synthetic-password", "monitor")
	// 起動した直後で、まだ 1 台も届いていない間は、いまの状態は分からない。
	session, _ := h.login("boss", "synthetic-password")
	if a := attentionOf(t, h.get(session, attentionPath)); a.Headline.Kind != "stale" || a.Headline.AllClear {
		t.Errorf("just started = %+v", a.Headline)
	}
	wantStatus(t, h.report("alpha-vps-1", "synthetic-1"), http.StatusOK, "report")
	for _, user := range []string{"boss", "alice"} {
		session, _ := h.login(user, "synthetic-password")
		var card []app.AgentReport
		if err := json.Unmarshal(h.get(session, "/monitor/?api=agent_status").Body.Bytes(), &card); err != nil {
			t.Fatal(err)
		}
		want := []string{}
		for _, row := range card {
			want = append(want, row.AgentID)
		}
		slices.Sort(want)
		a := attentionOf(t, h.get(session, attentionPath))
		if len(want) != 2 || !slices.Equal(a.ids(), want) {
			t.Errorf("%s: %v, the card shows %v", user, a.ids(), want)
		}
		if a.Headline.Text != "手を打つことはありません" || !a.Headline.AllClear {
			t.Errorf("%s: a server that reports and a PC that is off = %+v", user, a.Headline)
		}
	}
	// 止まったサービスは、1 回目は確かめ中。前の回の記録があれば、続きとして数える。
	down := `{"services":{"nginx":{"status":"failed"}},"order":["nginx"]}`
	wantStatus(t, h.reportServices("alpha-vps-1", "synthetic-1", down), http.StatusOK, "nginx is down")
	if a := attentionOf(t, h.get(session, attentionPath)); a.Headline.Kind != "quiet_unknown" || a.Headline.AllClear {
		t.Errorf("nginx is down, seen once = %+v", a.Headline)
	}
	if raw, err := os.ReadFile(filepath.Join(opts.BaseDir, "data", "json", "attention_track.json")); err != nil || !strings.Contains(string(raw), "services|nginx") {
		t.Errorf("the record = %s %v", raw, err)
	}
}

// 前の回に止まったと分かったサービスは、見張りを起動し直したあとも、最初の返事から件に出る。
func TestAttentionAPIAfterARestart(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := testOptions(t)
	opts.Config = nil
	now := time.Now().In(heartdesk.JST())
	atTime := now.Add(-2 * time.Minute)
	at := atTime.Format(time.RFC3339)
	since := now.Add(-3 * time.Hour).Format(time.RFC3339)
	services := `{"services":{"nginx":{"status":"failed"}},"order":["nginx"]}`
	writeSiteFiles(t, opts.BaseDir, map[string]string{
		"config/config.toml": "[cards]\ndefault_mode = \"full\"\n[agent.\"alpha-vps-1\"]\nagent_type = \"vps\"\n",
		"data/json/agent_reports/report_alpha-vps-1_" + atTime.Format("200601") + ".jsonl": `{"agent_id":"alpha-vps-1","agent_type":"vps","received_at":"` + at + `","reported_at":"` + at + `","collectors":{"services":` + services + `}}` + "\n",
		"data/json/attention_track.json": `{"version":1,"agents":{"alpha-vps-1":{"tracks":{"services|nginx":{"since":"` + since + `","measured_at":"` + since + `","count":2}}}}}`,
		"data/json/monitor_alive.json":   `{"alive_at":"` + at + `"}`,
	})
	h := newWebHarness(t, opts)
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor")
	session, _ := h.login("boss", "synthetic-password")
	w := h.get(session, attentionPath)
	if a := attentionOf(t, w); len(a.Items) != 1 || a.Items[0].State != "stopped" || a.Headline.AllClear || !strings.Contains(w.Body.String(), since) {
		t.Errorf("after a restart = %s", w.Body.String())
	}
}
