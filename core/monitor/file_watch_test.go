package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// [[watch_files]]: ファイルの新しさで見る相手。

// setUptime は、中央の機械が起動してからの長さを差し替える。0 より小さければ「分からない」。
func setUptime(t *testing.T, up time.Duration) {
	t.Helper()
	orig := fileWatchUptime
	fileWatchUptime = func() (time.Duration, bool) { return up, up >= 0 }
	t.Cleanup(func() { fileWatchUptime = orig })
}

func writeStamp(t *testing.T, at time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret-place")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckWatchFile(t *testing.T) {
	now := time.Date(2026, 12, 25, 6, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	for _, c := range []struct {
		name    string
		age     time.Duration
		minutes int
		up      time.Duration
		want    string
	}{
		{"new", 12 * time.Minute, 0, day, fileWatchOK},
		{"exactly at the limit", 180 * time.Minute, 0, day, fileWatchOK},
		{"past the limit", 180*time.Minute + time.Second, 0, day, fileWatchStale},
		{"a shorter limit", 61 * time.Minute, 60, day, fileWatchStale},
		{"a clock that is a little ahead", -2 * time.Minute, 0, day, fileWatchOK},
		{"a time in the future", -2*time.Minute - time.Second, 0, day, fileWatchUnreadable},
		{"the uptime is unknown", 5 * time.Hour, 0, -1, fileWatchStale},
		// 起動してからの待ちは、止まったとみなす長さの半分（30 分から 90 分）。
		{"just started", 5 * time.Hour, 0, 89 * time.Minute, fileWatchStarting},
		{"started long enough ago", 5 * time.Hour, 0, 90 * time.Minute, fileWatchStale},
		{"short limit, just started", 5 * time.Hour, 20, 29 * time.Minute, fileWatchStarting},
		{"short limit, started long enough ago", 5 * time.Hour, 20, 30 * time.Minute, fileWatchStale},
		{"long limit, started long enough ago", 50 * time.Hour, 2880, 90 * time.Minute, fileWatchStale},
		{"new right after the start", time.Minute, 0, 5 * time.Minute, fileWatchOK},
	} {
		setUptime(t, c.up)
		at := now.Add(-c.age)
		status, last, problem := checkWatchFile(config.WatchFileConfig{ID: "x", Path: writeStamp(t, at), StaleAfterMinutes: c.minutes}, now)
		if status != c.want || (status != fileWatchUnreadable && !last.Equal(at)) || (problem != "") != last.IsZero() {
			t.Errorf("%s: %s %v %q, want %s", c.name, status, last, problem, c.want)
		}
	}
	missing := config.WatchFileConfig{ID: "x", Path: filepath.Join(t.TempDir(), "nothing")}
	for up, want := range map[time.Duration]string{day: fileWatchUnreadable, time.Minute: fileWatchStarting} {
		setUptime(t, up)
		if status, last, problem := checkWatchFile(missing, now); status != want || !last.IsZero() || problem == "" {
			t.Errorf("missing, up for %v: %s %v, want %s", up, status, last, want)
		}
	}
}

// 知らせの材料は、画面と同じ判定から作る。起動したばかりの間と、書いていない時は、何も判定させない。
func TestWatchFilesReachTheAlerts(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	setUptime(t, 24*time.Hour)
	cfg := &config.AppConfig{}
	if live, err := AgentLivenessForAlerts(cfg); err != nil || len(live) != 0 {
		t.Fatalf("nothing is configured: %+v %v", live, err)
	}
	at := time.Now().Add(-5 * time.Hour).Truncate(time.Second)
	cfg.WatchFiles = []config.WatchFileConfig{
		{ID: "hourly-export", Label: "hourly export", Path: writeStamp(t, at), Hint: " a hint "},
		{ID: "gone", Path: filepath.Join(t.TempDir(), "gone"), StaleAfterMinutes: 60},
	}
	live, err := AgentLivenessForAlerts(cfg)
	if err != nil || len(live) != 2 {
		t.Fatalf("%+v %v", live, err)
	}
	if a := live[0]; a.AgentID != "file:hourly-export" || isValidAgentID(a.AgentID) || a.Label != "hourly export" || !a.LastSeen.Equal(at) || a.Threshold != 3*time.Hour || !a.File || a.Hint != "a hint" {
		t.Errorf("%+v", a)
	}
	if a := live[1]; a.Label != "gone" || !a.LastSeen.IsZero() || a.Threshold != time.Hour {
		t.Errorf("%+v", a)
	}
	setUptime(t, time.Minute)
	if live, _ := AgentLivenessForAlerts(cfg); live[0].Threshold != 0 || live[1].Threshold != 0 {
		t.Errorf("just started: %+v", live)
	}
	// 動いている間に設定を書き間違えたら、エラーで返す（知らせ済みの印を消させない）。サーバーの分は続ける。
	cfg.Agents = map[string]config.AgentConfig{"alpha-vps": {AgentID: "alpha-vps"}}
	cfg.WatchFiles[1].ID = "hourly-export"
	if live, err := AgentLivenessForAlerts(cfg); err == nil || len(live) != 1 || live[0].AgentID != "alpha-vps" {
		t.Errorf("a broken setting: %+v %v", live, err)
	}
}

// 読めない理由は、変わった時だけログに残す（画面のプロセスからは読めて、スケジューラからは読めない時に
// 気づけるように）。場所は書かない。
func TestUnreadableWatchFileIsLogged(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	setUptime(t, 24*time.Hour)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	path := filepath.Join(t.TempDir(), "secret-place")
	cfg := &config.AppConfig{WatchFiles: []config.WatchFileConfig{{ID: "log-gone", Path: path}, {ID: "log-ok", Path: writeStamp(t, time.Now())}}}
	lines := func(rounds int) string {
		t.Helper()
		logged.Reset()
		for range rounds {
			if _, err := AgentLivenessForAlerts(cfg); err != nil {
				t.Fatal(err)
			}
		}
		if strings.Contains(logged.String(), "secret-place") || strings.Contains(logged.String(), "log-ok") {
			t.Errorf("log = %s", logged.String())
		}
		return logged.String()
	}
	if got := lines(3); strings.Count(got, "\n") != 1 || !strings.Contains(got, `"log-gone"`) || !strings.Contains(got, "does not exist") {
		t.Errorf("missing: %q", got)
	}
	for age, want := range map[time.Duration]string{-time.Hour: "in the future", 0: ""} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		if got := lines(3); (want == "") != (got == "") || !strings.Contains(got, want) || strings.Count(got, "\n") > 1 {
			t.Errorf("age %v: %q", age, got)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if got := lines(3); strings.Count(got, "\n") != 1 {
			t.Errorf("missing again: %q", got)
		}
	}
}

// 監視ボード: 止まった・読めない物は、異常の数と上の帯に入る。場所は出さない。書かなければ、欄も出ない。
func TestWallShowsWatchFiles(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	setUptime(t, 24*time.Hour)
	_ = auth.DefaultStore().AddUser("filetest", "filetest", string(auth.RoleVendorStaff), "synthetic-password")
	u, _ := auth.DefaultStore().GetUser("filetest")
	sess, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full"}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.DefaultSessionManager().Delete(sess.ID) })
	req := httptest.NewRequest(http.MethodGet, "/monitor/?api=wall_summary", nil)
	req.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: sess.ID})
	ctx := context.WithValue(req.Context(), middleware.UserKey, "filetest")
	req = req.WithContext(context.WithValue(ctx, middleware.RoleKey, string(auth.RoleVendorStaff)))
	summary := func(files ...config.WatchFileConfig) (WallSummaryResponse, string) {
		t.Helper()
		resp := (&Handler{appCfg: &config.AppConfig{WatchFiles: files}}).GetWallSummary(req)
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(raw)
	}

	resp, raw := summary()
	if strings.Contains(raw, "file_watches") || resp.Counts != (WallCounts{}) || len(resp.Alerts) != 0 {
		t.Fatalf("nothing is configured: %s", raw)
	}
	now := time.Now()
	resp, raw = summary(
		config.WatchFileConfig{ID: "fresh", Label: "fresh one", Path: writeStamp(t, now.Add(-12*time.Minute))},
		config.WatchFileConfig{ID: "old", Label: "old one", Path: writeStamp(t, now.Add(-5*time.Hour-time.Minute))},
		config.WatchFileConfig{ID: "gone", Path: filepath.Join(t.TempDir(), "secret-place")},
	)
	if strings.Contains(raw, "secret-place") {
		t.Errorf("the place of a file is in the answer: %s", raw)
	}
	stopped := "止まっています（最後の書き出しは " + now.Add(-5*time.Hour-time.Minute).In(heartdesk.JST()).Format("01/02 15:04") + "・5 時間前）"
	want := []WallFileWatch{
		{ID: "fresh", Label: "fresh one", Status: "ok", Text: "12 分前に更新"},
		{ID: "old", Label: "old one", Status: "stale", Text: stopped},
		{ID: "gone", Label: "gone", Status: "unreadable", Text: "記録を読めません"},
	}
	if len(resp.FileWatches) != len(want) {
		t.Fatalf("%+v", resp.FileWatches)
	}
	for i := range want {
		if resp.FileWatches[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, resp.FileWatches[i], want[i])
		}
	}
	if resp.Counts.Bad != 2 || resp.Counts.OK != 0 {
		t.Errorf("counts = %+v", resp.Counts)
	}
	if len(resp.Alerts) != 2 || resp.Alerts[0].Kind != "file_stale" || resp.Alerts[0].AgentID != "" || resp.Alerts[0].Message != "old one: "+stopped || resp.Alerts[1].Message != "gone: 記録を読めません" {
		t.Errorf("alerts = %+v", resp.Alerts)
	}
	setUptime(t, time.Minute)
	if resp, _ := summary(config.WatchFileConfig{ID: "old", Path: writeStamp(t, now.Add(-5*time.Hour))}); resp.Counts.Bad != 0 || len(resp.Alerts) != 0 || resp.FileWatches[0].Status != "starting" {
		t.Errorf("just started: %+v", resp)
	}
}

// 画面の描き方: 1 件 1 行。サーバーが 0 台でも出し、書いていなければ隠す。名前は文字として出す。
func TestWallScriptRendersWatchFiles(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for the render test")
	}
	program := `
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const wall=fs.readFileSync(process.argv[1],'utf8');
const pick=n=>{const m=wall.match(new RegExp('  function '+n+'\\([^)]*\\) \\{[\\s\\S]*?\\n  \\}'));assert(m,'missing '+n);return m[0]};
const node=()=>({hidden:false,innerHTML:'',textContent:'',dataset:{}});
const c={el:{},state:{}};
for(const k of ['netBanner','updated','title','alertBanners','servers','fileWatches','siblingsCard','siblings','siblingsMeta','timelineLanes','recent'])c.el[k]=node();
c.esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
vm.createContext(c);
vm.runInContext(['isFileWatchBad','renderFileWatches','renderSiblings','renderHeadline','renderOverview'].map(pick).join('\n'),c);
const files=[{label:'<b>fresh</b>',status:'ok',text:'12 分前に更新'},{label:'old',status:'stale',text:'止まっています'},{label:'gone',status:'unreadable',text:'記録を読めません'},{label:'new',status:'starting',text:'まだ判定していません'}];
c.renderOverview({counts:{ok:0,warn:0,bad:2},banner_enabled:true,servers:[],file_watches:files,
  alerts:[{kind:'file_stale',agent_id:'',message:'old: 止まっています'},{kind:'offline',agent_id:'alpha-vps',message:'x'}]});
const rows=c.el.fileWatches.innerHTML.split('<div ').slice(1);
assert.strictEqual(c.el.fileWatches.hidden,false);
assert.strictEqual(rows.length,4);
assert(rows[0].includes('&lt;b>fresh')&&!rows[0].includes('<b>')&&rows[0].includes('● 12 分前に更新')&&rows[0].includes('wall-file-watch ok'),rows[0]);
assert(rows[1].includes('✕ 止まっています')&&rows[1].includes('wall-file-watch bad'),rows[1]);
assert(rows[2].includes('✕ 記録を読めません')&&rows[2].includes('wall-file-watch bad'),rows[2]);
assert(rows[3].includes('● まだ')&&rows[3].includes('starting'),rows[3]);
const bars=c.el.alertBanners.innerHTML.split('class="wall-alert-bar"').slice(1);
assert.strictEqual(bars.length,2);
assert(!bars[0].includes('data-open-agent'),bars[0]);
assert(bars[1].includes('data-open-agent="alpha-vps"'),bars[1]);
assert.strictEqual(c.el.title.innerHTML,'異常 2 件');
c.renderOverview({counts:{ok:0,warn:0,bad:1},servers:[],alerts:[]});
assert.strictEqual(c.el.fileWatches.hidden,true);
assert.strictEqual(c.el.fileWatches.innerHTML,'');
assert.strictEqual(c.el.title.innerHTML,'異常 1 台');
`
	if out, err := exec.Command(node, "-e", program, filepath.Join("..", "..", "web", "static", "js", "wall.js")).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "web", "templates", "wall.html"))
	if err != nil {
		t.Fatal(err)
	}
	servers, files, today := strings.Index(string(page), `id="wall-servers"`), strings.Index(string(page), `id="wall-file-watches"`), strings.Index(string(page), `id="wall-today-h"`)
	if servers < 0 || files < servers || today < files {
		t.Errorf("the lines must come right after the servers: %d %d %d", servers, files, today)
	}
}
