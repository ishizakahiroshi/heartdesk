package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// isolateAgentMemory はテストの間だけ、受信の状態（メモリ）を空にする。
func isolateAgentMemory(t *testing.T) {
	t.Helper()
	agentLastSeenMu.Lock()
	seen, cols, stamps := agentLastSeen, agentLatestCollectors, agentLatestStamps
	agentLastSeenMu.Unlock()
	clearAgentMemory()
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		agentLastSeen, agentLatestCollectors, agentLatestStamps = seen, cols, stamps
		agentLastSeenMu.Unlock()
	})
}

// clearAgentMemory はプロセスの再起動を模して、メモリの値を捨てる。
func clearAgentMemory() {
	agentLastSeenMu.Lock()
	defer agentLastSeenMu.Unlock()
	agentLastSeen = map[string]*AgentLastSeen{}
	agentLatestCollectors = map[string]map[string]json.RawMessage{}
	agentLatestStamps = map[string]map[string]collectorStamp{}
}

// receiveForTest は AgentReportHandler と同じ順（保存 → 受信の状態 → 入室の記録）で 1 通を受ける。
func receiveForTest(t *testing.T, agentID string, receivedAt, reportedAt time.Time, collectors map[string]string) agentReportRecord {
	t.Helper()
	rec := agentReportRecord{
		ReceivedAt: receivedAt.In(heartdesk.JST()).Format(time.RFC3339),
		ReportedAt: reportedAt.In(heartdesk.JST()).Format(time.RFC3339),
		AgentID:    agentID, AgentLabel: "Host Alpha", AgentType: "vps",
		Collectors: map[string]json.RawMessage{},
	}
	for name, raw := range collectors {
		rec.Collectors[name] = json.RawMessage(raw)
	}
	if err := saveAgentReport(rec, 0); err != nil {
		t.Fatal(err)
	}
	updateAgentLastSeen(rec, &config.AppConfig{})
	if err := saveAgentEventStreams(rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

const (
	partialSystem  = `{"cpu":{"usage_percent":24.5},"memory":{"usage_percent":41,"total_kb":1048576},"disk":[{"mount_point":"/","usage_percent":42,"total_kb":1048576,"used_kb":440402,"available_kb":608174}]}`
	partialUpdates = `{"update_count":2,"update_list":["alpha/noble-security 1.2 amd64 [upgradable from: 1.1]","beta/noble 2.0 amd64 [upgradable from: 1.9]"],"update_list_status":"ok"}`
)

func partialActivity(at time.Time) string {
	return fmt.Sprintf(`{"collected_at":%q,"sessions":[{"id":"ts-1","kind":"tailscale_ssh","pid":1,"local_user":"ops","remote_ip":"203.0.113.10","remote_host":"workstation-1","elapsed_sec":60}],
		"events":[{"ts":%q,"event":"ssh_login","user":"ops","ip":"203.0.113.10","host":"workstation-1"}],
		"routine":[{"user":"sync-bot","event":"ssh_login","count":12,"since":%q,"until":%q}]}`,
		at.Format(time.RFC3339), at.Format(time.RFC3339), at.Add(-time.Hour).Format(time.RFC3339), at.Format(time.RFC3339))
}

// 1 通ごとに別の collector だけが届いても、壁の画面・一覧・更新のカードから値が消えないこと。
// 再起動（メモリを空にして復元）のあとも同じ。
func TestPartialReportsKeepEveryCollectorOnScreen(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-partial"
	now := time.Now().Truncate(time.Second)

	receiveForTest(t, id, now.Add(-4*time.Minute), now.Add(-4*time.Minute), map[string]string{"updates": partialUpdates})
	receiveForTest(t, id, now.Add(-3*time.Minute), now.Add(-3*time.Minute), map[string]string{"activity": partialActivity(now.Add(-3 * time.Minute))})
	receiveForTest(t, id, now.Add(-2*time.Minute), now.Add(-2*time.Minute), map[string]string{"system": partialSystem})
	receiveForTest(t, id, now, now, map[string]string{"agent_schedule": `{"schema_version":1,"states":{},"backlog":{"pending":0,"dropped":0}}`})

	check := func(t *testing.T) {
		t.Helper()
		rows := getAgentOverviewForConfig(&config.AppConfig{}, "vendor_staff", "")
		if len(rows) != 1 || !rows[0].HasData || rows[0].CPUPct != 24.5 || rows[0].DiskPct != "42%" {
			t.Fatalf("overview lost the metrics: %+v", rows)
		}
		if rows[0].MinutesAgo != 0 || rows[0].IsAlert {
			t.Fatalf("a signal-only report must still prove that the agent is alive: %+v", rows[0])
		}
		s := buildWallServerSummary(&config.AppConfig{}, rows[0], DefaultWallSettings(), time.Now().In(heartdesk.JST()))
		if s.CPUPercent == nil || *s.CPUPercent != 24.5 || s.MemPercent == nil || *s.MemPercent != 41 {
			t.Fatalf("wall lost the metrics: cpu=%v mem=%v", s.CPUPercent, s.MemPercent)
		}
		if s.ActiveSSHCount != 1 || s.ActiveSSHSessions[0].LocalUser != "ops" {
			t.Fatalf("wall lost the live session: %+v", s.ActiveSSHSessions)
		}
		if s.MetricsNote != "" || s.ActivityNote != "" {
			t.Fatalf("recent values must not be marked as old: %q %q", s.MetricsNote, s.ActivityNote)
		}
		if u := updatesDataFromAgentReport(id); u.Unavailable || u.UpdateCount != 2 || u.SecurityCount != 1 {
			t.Fatalf("updates card lost the list: %+v", u)
		}
		if raw := loadCollectorRaw(id, "system"); !strings.Contains(string(raw), "24.5") {
			t.Fatalf("loadCollectorRaw = %s", raw)
		}
	}
	t.Run("running", check)

	clearAgentMemory()
	RestoreAgentLastSeen()
	t.Run("after a restart", check)
}

// 1 日 1 回の collector のあとに、報告の記録の末尾（復元で読む行数）を超える報告が続いても、
// 再起動のあとに値が残ること。
func TestDailyCollectorSurvivesRestartBeyondHistoryTail(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-daily"
	now := time.Now().Truncate(time.Second)

	receiveForTest(t, id, now.Add(-20*time.Hour), now.Add(-20*time.Hour), map[string]string{"updates": partialUpdates})
	for i := 0; i < 230; i++ { // 復元が読む 200 行より多い
		at := now.Add(-time.Duration(230-i) * time.Minute)
		rec := agentReportRecord{AgentID: id, AgentType: "vps", ReceivedAt: at.Format(time.RFC3339), ReportedAt: at.Format(time.RFC3339),
			Collectors: map[string]json.RawMessage{"system": json.RawMessage(partialSystem)}}
		if err := saveAgentReport(rec, 0); err != nil {
			t.Fatal(err)
		}
	}
	clearAgentMemory()
	RestoreAgentLastSeen()
	if u := updatesDataFromAgentReport(id); u.Unavailable || u.UpdateCount != 2 {
		t.Fatalf("the daily collector did not survive a restart: %+v", u)
	}
	// この仕組みを入れる前に届いた値（ファイルに無い値）は、復元のときにファイルへ移す。
	f, ok := loadAgentLatestFile(id)
	if !ok || len(f.Collectors["system"].Value) == 0 || len(f.Collectors["updates"].Value) == 0 {
		t.Fatalf("restore did not seed the file: ok=%v %v", ok, f.Collectors)
	}
}

// あとから届いた古い報告は、新しい値を上書きしない。生存の時刻だけは進む。
func TestLateReportDoesNotReplaceNewerCollectorValue(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-late"
	now := time.Now().Truncate(time.Second)
	older := strings.Replace(partialSystem, "24.5", "99", 1)

	receiveForTest(t, id, now.Add(-10*time.Minute), now.Add(-10*time.Minute), map[string]string{"system": partialSystem})
	receiveForTest(t, id, now, now.Add(-3*time.Hour), map[string]string{"system": older, "updates": partialUpdates})

	assert := func(t *testing.T) {
		t.Helper()
		if raw := loadCollectorRaw(id, "system"); !strings.Contains(string(raw), "24.5") {
			t.Fatalf("a late report replaced the newer value: %s", raw)
		}
		if seen := GetAgentLastSeenByID(id); seen == nil || seen.ReceivedAt != now.In(heartdesk.JST()).Format(time.RFC3339) {
			t.Fatalf("last_seen must move forward with any report: %+v", seen)
		}
		// 古い報告でしか届いていない値は、受け取った時刻ではなく測った時刻で出す。
		at, ok := collectorShownAt(id, "updates")
		if !ok || !at.Equal(now.Add(-3*time.Hour)) {
			t.Fatalf("shown time = %v (%v), want the measured time", at, ok)
		}
		if note := staleValueNote(id, now, "updates"); note != "3 時間前の値" {
			t.Fatalf("note = %q", note)
		}
	}
	t.Run("running", assert)
	clearAgentMemory()
	RestoreAgentLastSeen()
	t.Run("after a restart", assert)
}

// 端末の時計が進んでいたときの値が、そのあとの正しい時刻の値より新しいとみなされて居座らないこと。
func TestFutureReportDoesNotBlockLaterValues(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-clock"
	now := time.Now().Truncate(time.Second)
	receiveForTest(t, id, now.Add(-10*time.Minute), now.Add(24*time.Hour), map[string]string{"system": strings.Replace(partialSystem, "24.5", "99", 1)})
	receiveForTest(t, id, now, now, map[string]string{"system": partialSystem})
	for _, restart := range []bool{false, true} {
		if restart {
			clearAgentMemory()
			RestoreAgentLastSeen()
		}
		if raw := loadCollectorRaw(id, "system"); !strings.Contains(string(raw), "24.5") {
			t.Fatalf("restart=%v: the value with a future time stayed: %s", restart, raw)
		}
	}
}

// 値が最後の報告より古いときは、壁の画面と一覧に「いつの値か」が出ること。
// 更新の時刻も、最後の報告ではなくその値の時刻にする。
func TestOldCollectorValueIsMarkedWithItsAge(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-aged"
	now := time.Now().Truncate(time.Second)
	receiveForTest(t, id, now.Add(-2*time.Hour), now.Add(-2*time.Hour), map[string]string{"system": partialSystem, "activity": partialActivity(now.Add(-2 * time.Hour))})
	receiveForTest(t, id, now, now, map[string]string{"agent_schedule": `{}`})

	rows := getAgentOverviewForConfig(&config.AppConfig{}, "vendor_staff", "")
	if len(rows) != 1 || rows[0].MetricsNote != "2 時間前の値" {
		t.Fatalf("overview note: %+v", rows)
	}
	s := buildWallServerSummary(&config.AppConfig{}, rows[0], DefaultWallSettings(), now.In(heartdesk.JST()))
	if s.MetricsNote != "2 時間前の値" || s.ActivityNote != "2 時間前の値" {
		t.Fatalf("wall notes: metrics=%q activity=%q", s.MetricsNote, s.ActivityNote)
	}
	d, ok := resourcesFromSystemReport(id)
	if want := heartdesk.FormatDatetime(now.Add(-2 * time.Hour).In(heartdesk.JST())); !ok || d.UpdatedAt != want {
		t.Fatalf("resources updated_at = %q, want %q", d.UpdatedAt, want)
	}
}

// 報告を受けないプロセス（スケジューラ）でも、保存した値から最新の updates を読めること。
func TestSchedulerReadsLatestCollectorWithoutMemory(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-sched"
	now := time.Now().Truncate(time.Second)
	receiveForTest(t, id, now.Add(-time.Hour), now.Add(-time.Hour), map[string]string{"updates": partialUpdates})
	receiveForTest(t, id, now, now.Add(-5*time.Hour), map[string]string{"updates": `{"update_count":0,"update_list":[],"update_list_status":"ok"}`})
	receiveForTest(t, id, now, now, map[string]string{"system": partialSystem})
	clearAgentMemory()

	d, found, err := latestUpdatesFromHistory(id)
	if err != nil || !found || d.UpdateCount != 2 {
		t.Fatalf("latest updates = %+v found=%v err=%v, want the newest measured value", d, found, err)
	}
	if raw := loadCollectorRaw(id, "system"); len(raw) == 0 {
		t.Fatal("system must be readable without the in-memory state")
	}
	// 受け取った時刻だけを知っているとき（値はメモリに無い）も、一覧は保存した値を出す。
	updateAgentLastSeenFields(id, "Host Alpha", "vps", now.Format(time.RFC3339), nil)
	receiveOnDisk := agentReportRecord{ReceivedAt: now.Format(time.RFC3339), AgentID: id, AgentType: "vps", Collectors: map[string]json.RawMessage{"agent_schedule": json.RawMessage(`{}`)}}
	if err := saveAgentReport(receiveOnDisk, 0); err != nil {
		t.Fatal(err)
	}
	if rows := getAgentOverviewForConfig(&config.AppConfig{}, "vendor_staff", ""); len(rows) != 1 || !rows[0].HasData || rows[0].CPUPct != 24.5 {
		t.Fatalf("overview without the in-memory values = %+v", rows)
	}
	clearAgentMemory()
	rec, _ := loadMergedAgentRecord(id)
	if rec == nil || rec.AgentLabel != "Host Alpha" || len(rec.Collectors) != 2 {
		t.Fatalf("merged record = %+v", rec)
	}

	// ファイルが壊れていても落ちず、報告の記録へ戻る。
	path, err := agentLatestFilePath(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"agent_id":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := latestUpdatesFromHistory(id); err != nil || !found {
		t.Fatalf("broken file: found=%v err=%v, want the history fallback", found, err)
	}
}

// 同じ Agent の別々の collector の報告が同時に来ても、どの値も失わないこと。
func TestAgentLatestFileKeepsConcurrentReports(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-parallel"
	at := time.Now().Format(time.RFC3339)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			updateAgentLastSeen(agentReportRecord{AgentID: id, ReceivedAt: at, ReportedAt: at,
				Collectors: map[string]json.RawMessage{fmt.Sprintf("part_%02d", i): json.RawMessage(`{"n":1}`)}}, nil)
		}(i)
	}
	wg.Wait()
	f, ok := loadAgentLatestFile(id)
	if !ok || len(f.Collectors) != 24 {
		t.Fatalf("collectors kept = %d, want 24", len(f.Collectors))
	}
	left, err := filepath.Glob(filepath.Join(filepath.Dir(heartdesk.Path("data/json/agent_latest/x")), "*.tmp"))
	if err != nil || len(left) != 0 {
		t.Fatalf("temporary files left behind: %v %v", left, err)
	}
}

// 形の合わない agent_id ではファイルを作らず、collector の種類の数にも上限があること。
func TestAgentLatestFileBounds(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	for _, id := range []string{"", "../x", "alpha", "alpha-vps/../../x"} {
		if err := saveAgentLatest(agentReportRecord{AgentID: id, Collectors: map[string]json.RawMessage{"system": json.RawMessage(`{}`)}}); err == nil {
			t.Errorf("agent_id %q was accepted", id)
		}
	}
	const id = "alpha-vps-many"
	at := time.Now().Format(time.RFC3339)
	many := map[string]json.RawMessage{}
	for i := 0; i < agentLatestMaxCollectors*2; i++ {
		many[fmt.Sprintf("c%04d", i)] = json.RawMessage(`1`)
	}
	updateAgentLastSeen(agentReportRecord{AgentID: id, ReceivedAt: at, ReportedAt: at, Collectors: many}, nil)
	if f, ok := loadAgentLatestFile(id); !ok || len(f.Collectors) != agentLatestMaxCollectors {
		t.Fatalf("file holds %d collectors, want the cap %d", len(f.Collectors), agentLatestMaxCollectors)
	}
}
