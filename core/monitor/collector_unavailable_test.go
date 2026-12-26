package monitor

// 「取れていない」を 0% や正常に見せないことのテスト。
//   - 失敗の報告（_error）・null・欄の欠けは、CPU・メモリ・負荷・証明書の値にならない
//   - 測った 0 は 0 のまま出る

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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/web"
)

const diskOnlySystem = `{"disk":[{"mount_point":"/","usage_percent":42,"total_kb":1048576}]}`

// collectorsForTest は、id の最新の値を collectors だけにする（保存した報告は無い）。
func collectorsForTest(t *testing.T, id string, collectors map[string]string) agentReportRecord {
	t.Helper()
	rec := agentReportRecord{AgentID: id, Collectors: map[string]json.RawMessage{}}
	for name, raw := range collectors {
		rec.Collectors[name] = json.RawMessage(raw)
	}
	agentLastSeenMu.Lock()
	agentLatestCollectors[id] = rec.Collectors
	agentLastSeenMu.Unlock()
	return rec
}

// CPU・メモリ・ディスクのどれも取れていない報告は、0% ではなく「値が無い」になる。
func TestFailedSystemReportHasNoUsage(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-failed"
	for _, tc := range []struct {
		name       string
		collectors map[string]string
	}{
		{"error", map[string]string{"system": `{"_error":"synthetic failure"}`}},
		{"null", map[string]string{"system": `null`}},
		{"empty", map[string]string{"system": `{}`}},
		{"not an object", map[string]string{"system": `[]`}},
		{"null fields", map[string]string{"system": `{"cpu":null,"memory":{"usage_percent":null},"disk":null,"load":{}}`}},
		{"shared hosting", map[string]string{"cpu": `{"_error":"x"}`, "memory": `{"_error":"x"}`, "loadavg": `null`, "disk": `{"_error":"x"}`, "network": `{"_error":"x"}`, "host": `null`}},
		{"shared hosting, wrong types", map[string]string{"cpu": `{"usage_percent":"bad"}`, "memory": `{}`, "loadavg": `{"load1":1}`, "disk": `[]`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := collectorsForTest(t, id, tc.collectors)
			if m := extractAgentOverviewMetrics(&rec); m.HasData || !m.CPUUnavailable || !m.MemUnavailable {
				t.Errorf("overview shows values that were not collected: %+v", m)
			}
			// 一時的な失敗なので、「このサーバーでは取得できません」（Unavailable）にもしない。
			if d := GetResources(id); d.Unavailable || !d.CPUUnavailable || !d.MemUnavailable || !d.LoadUnavailable || d.DiskPct != "" {
				t.Errorf("resources card shows values that were not collected: %+v", d)
			}
			if v := agentResourceValues(rec); len(v) != 0 {
				t.Errorf("alerts got values that were not collected: %v", v)
			}
			s := buildWallServerSummary(&config.AppConfig{}, AgentOverviewItem{AgentID: id}, DefaultWallSettings(), time.Now().In(heartdesk.JST()))
			if s.CPUPercent != nil || s.MemPercent != nil || (s.Metrics != nil && s.Metrics.Load1 != nil) {
				t.Errorf("wall shows values that were not collected: cpu=%v mem=%v metrics=%+v", s.CPUPercent, s.MemPercent, s.Metrics)
			}
		})
	}
	// 値を 1 度も送っていない台は、今までどおり Unavailable。
	collectorsForTest(t, id, map[string]string{"ssl": `{}`})
	if d := GetResources(id); !d.Unavailable {
		t.Errorf("an agent without these collectors has a resources card: %+v", d)
	}
}

// 欄が欠けた報告は、ある値だけを出し、欠けた値に印を付ける。
func TestMissingUsageFieldsAreMarked(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-partial"

	rec := collectorsForTest(t, id, map[string]string{"system": diskOnlySystem})
	if m := extractAgentOverviewMetrics(&rec); !m.HasData || m.DiskPct != "42%" || !m.CPUUnavailable || !m.MemUnavailable {
		t.Errorf("overview: %+v", m)
	}
	if d := GetResources(id); d.Unavailable || d.DiskPct != "42%" || !d.CPUUnavailable || !d.MemUnavailable || !d.LoadUnavailable {
		t.Errorf("resources: %+v", d)
	}
	if v := agentResourceValues(rec); !reflect.DeepEqual(v, map[string]float64{"disk_percent": 42}) {
		t.Errorf("alert values = %v, want only the disk", v)
	}
	// コア数だけがあって負荷の無い報告から、負荷 0 を作らない。
	rec = collectorsForTest(t, id, map[string]string{"system": `{"cpu":{"usage_percent":5},"host":{"cpu_cores":4}}`})
	if v := agentResourceValues(rec); !reflect.DeepEqual(v, map[string]float64{"cpu_percent": 5}) {
		t.Errorf("alert values = %v, want only the CPU", v)
	}

	// レンタルの報告には、メモリの総量だけがあって使用率は無い。
	rec = collectorsForTest(t, id, map[string]string{"cpu": `{"usage_percent":12.5}`, "memory": `{"phys_mem_bytes":1073741824}`, "loadavg": `{"load1":1,"load5":2,"load15":3}`})
	if m := extractAgentOverviewMetrics(&rec); !m.HasData || m.CPUPct != 12.5 || m.CPUUnavailable || !m.MemUnavailable || m.MemTotal == "" {
		t.Errorf("shared hosting overview: %+v", m)
	}
	if d := GetResources(id); d.Unavailable || d.CPUPct != 12.5 || d.Load5 != 2 || d.CPUUnavailable || d.LoadUnavailable || !d.MemUnavailable || d.MemTotal != 1073741824 {
		t.Errorf("shared hosting resources: %+v", d)
	}
}

// 測った 0 は「取れていない」にしない。
func TestMeasuredZeroUsageIsKept(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-idle"
	rec := collectorsForTest(t, id, map[string]string{"system": `{"cpu":{"usage_percent":0},"memory":{"usage_percent":0},"load":{"load1":0,"load5":0,"load15":0},"host":{"cpu_cores":2}}`})
	if m := extractAgentOverviewMetrics(&rec); !m.HasData || m.CPUUnavailable || m.MemUnavailable {
		t.Errorf("overview: %+v", m)
	}
	if d := GetResources(id); d.Unavailable || d.CPUUnavailable || d.MemUnavailable || d.LoadUnavailable {
		t.Errorf("resources: %+v", d)
	}
	if v := agentResourceValues(rec); !reflect.DeepEqual(v, map[string]float64{"cpu_percent": 0, "memory_percent": 0, "load_ratio": 0}) {
		t.Errorf("alert values = %v", v)
	}
	// 古い形の報告（平らな欄）は、今までどおり読む。
	rec = collectorsForTest(t, id, map[string]string{"system": `{"cpu":12,"cpu_pct":12,"mem_pct":34,"disk_pct":"56%"}`})
	if m := extractAgentOverviewMetrics(&rec); !m.HasData || m.CPUPct != 12 || m.MemPct != 34 || m.DiskPct != "56%" || m.CPUUnavailable || m.MemUnavailable {
		t.Errorf("legacy overview: %+v", m)
	}
}

// 収集に失敗した報告で、超えたままの CPU を「戻った」と知らせない。
func TestFailedReportIsNotARecovery(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	sent := resourceBench(t, &now)
	hot := resourceReportRecord("host-1", 95, 50, 50)
	EvaluateWallAlertsOnReport(&config.AppConfig{}, hot)
	now = now.Add(16 * time.Minute)
	EvaluateWallAlertsOnReport(&config.AppConfig{}, hot)
	if len(*sent) != 1 {
		t.Fatalf("expected the CPU alert, got %v", *sent)
	}
	for _, raw := range []string{`{"_error":"synthetic failure"}`, `null`, diskOnlySystem} {
		failed := hot
		failed.Collectors = map[string]json.RawMessage{"system": json.RawMessage(raw)}
		EvaluateWallAlertsOnReport(&config.AppConfig{}, failed)
		if len(*sent) != 1 {
			t.Fatalf("%s was announced as a recovery: %v", raw, *sent)
		}
	}
}

// 測れなかった間を「続いている」に数えない。1 回目と、測れるようになった 1 回目の 2 点だけで
// 「3 日前から継続」と知らせない。測れるようになってから決めた時間だけ続けば、知らせる。
func TestUnmeasuredTimeDoesNotCountAsSustained(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
	sent := resourceBench(t, &now)
	hot := resourceReportRecord("host-1", 95, 50, 50)
	report := func(raw string) {
		rec := hot
		if raw != "" {
			rec.Collectors = map[string]json.RawMessage{"system": json.RawMessage(raw)}
		}
		EvaluateWallAlertsOnReport(&config.AppConfig{}, rec)
	}
	for _, raw := range []string{`{"_error":"synthetic failure"}`, diskOnlySystem} {
		report("")
		now = now.Add(5 * time.Minute)
		report(raw)
		now = now.Add(72 * time.Hour)
		report("")
		if len(*sent) != 0 {
			t.Fatalf("%s: time without a measurement was counted: %v", raw, *sent)
		}
		EvaluateWallAlertsOnReport(&config.AppConfig{}, resourceReportRecord("host-1", 5, 50, 50))
	}
	report("")
	// system の入っていない報告（短い合図など）は、失敗ではないので数え直さない。
	now = now.Add(10 * time.Minute)
	quiet := hot
	quiet.Collectors = map[string]json.RawMessage{"services": json.RawMessage(`{}`)}
	EvaluateWallAlertsOnReport(&config.AppConfig{}, quiet)
	now = now.Add(6 * time.Minute)
	report("")
	if len(*sent) != 1 {
		t.Fatalf("the CPU stayed high for 16 minutes, but sent %v", *sent)
	}
}

// ときどき収集に失敗する機械でも、超えたままなら知らせる。1 回の失敗で数え直すと、いつまでも出ない。
func TestShortReadingFailuresDoNotHoldBackAnAlert(t *testing.T) {
	const (
		high   = `{"cpu":{"usage_percent":95},"memory":{"usage_percent":95},"load":{"load1":9,"load5":9,"load15":9},"host":{"cpu_cores":2}}`
		failed = `{"_error":"synthetic failure"}`
	)
	for _, failures := range []int{1, 4} { // 5 分おき: 高・失敗（1 回か 4 回）・高 …
		now := time.Date(2026, 12, 17, 0, 0, 0, 0, heartdesk.JST())
		sent := resourceBench(t, &now)
		rec := resourceReportRecord("host-1", 0, 0, 0)
		for i := range 7 {
			raw := failed
			if i%(failures+1) == 0 {
				raw = high
			}
			rec.Collectors = map[string]json.RawMessage{"system": json.RawMessage(raw)}
			EvaluateWallAlertsOnReport(&config.AppConfig{}, rec)
			now = now.Add(5 * time.Minute)
		}
		if got := strings.Join(*sent, " "); !strings.Contains(got, "CPU") || !strings.Contains(got, "load") || !strings.Contains(got, "メモリ") {
			t.Errorf("above the limits for 30 minutes with %d failed readings in a row, but sent %v", failures, *sent)
		}
	}
}

// Monitor の載った台も、読めない間は 0% と出さない。CPU は 2 回目の読み取りで初めて分かる。
func TestLocalResourcesMarkWhatWasNotRead(t *testing.T) {
	old := rtSampler
	t.Cleanup(func() { rtSampler = old })
	getResourceSample() // 周期の読み取りは、ここで元の入れ物に付く
	for _, tc := range []struct {
		name           string
		sample         resourceSample
		cpu, mem, load bool // 取れていない
	}{
		{"nothing read", resourceSample{}, true, true, true},
		{"first reading", resourceSample{Memory: MemStat{Total: 1024}, LoadOK: true}, true, false, false},
		{"measured zero", resourceSample{CPUOK: true, Memory: MemStat{Total: 1024}, LoadOK: true}, false, false, false},
	} {
		rtSampler = &resourceSampler{sample: tc.sample}
		if d := GetResources(); d.CPUUnavailable != tc.cpu || d.MemUnavailable != tc.mem || d.LoadUnavailable != tc.load {
			t.Errorf("%s: cpu=%v mem=%v load=%v, want %v/%v/%v", tc.name, d.CPUUnavailable, d.MemUnavailable, d.LoadUnavailable, tc.cpu, tc.mem, tc.load)
		}
	}
	if _, err := os.Stat("/proc/stat"); err != nil {
		return
	}
	s := &resourceSampler{}
	s.updateOnce()
	if first := s.get(); first.CPUOK || !first.LoadOK {
		t.Errorf("first reading: CPUOK=%v LoadOK=%v, want false/true", first.CPUOK, first.LoadOK)
	}
	s.updateOnce()
	if !s.get().CPUOK {
		t.Error("the second reading must give a measured CPU usage")
	}
}

// 履歴のグラフも、失敗した回と欄の無い回を 0 の点にしない。
func TestGraphsSkipUsageThatWasNotCollected(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	dir := agentReportDirPath()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const id = "alpha-vps-host"
	now := time.Now().Truncate(time.Second)
	var body strings.Builder
	for i, system := range []string{
		`{"cpu":{"usage_percent":50},"memory":{"usage_percent":40,"total_kb":1000,"used_kb":400},"load":{"load1":1,"load5":1,"load15":1},"disk":[{"mount_point":"/","usage_percent":25}]}`,
		`{"_error":"synthetic failure"}`,
		`{"disk":[{"mount_point":"/","usage_percent":25}]}`,
	} {
		at := now.Add(time.Duration(i-5) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&body, `{"received_at":%q,"reported_at":%q,"collectors":{"system":%s}}`+"\n", at, at, system)
	}
	if err := os.WriteFile(filepath.Join(dir, "report_"+id+"_"+now.Format("200601")+".jsonl"), []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	cpu, mem := loadWallSparklines(id, now.Add(-time.Hour), now, 24)
	if !reflect.DeepEqual(cpu, []float64{50}) || !reflect.DeepEqual(mem, []float64{40}) {
		t.Errorf("sparklines cpu=%v mem=%v, want only the measured point", cpu, mem)
	}
	for _, s := range GetResourceMetricsGraph(id, "1h").Series {
		if s.Key == "filesystem" {
			continue
		}
		for _, line := range s.Lines {
			if strings.HasPrefix(line.Key, "swap") {
				continue // スワップの無い機械は 0 で届く
			}
			for _, p := range line.Points {
				if p.V != nil && *p.V == 0 && line.Key != "available" {
					t.Errorf("%s/%s has a point at 0 that was not measured: %+v", s.Key, line.Key, line.Points)
				}
			}
		}
	}
	day := GetResourceGraph(id).D7
	total := 0
	for _, p := range day {
		if p.Disk == nil {
			continue
		}
		total++
		if p.CPU != nil && *p.CPU != 50 || p.Mem != nil && *p.Mem != 40 {
			t.Errorf("average was pulled down by a report without the value: cpu=%v mem=%v", *p.CPU, *p.Mem)
		}
	}
	if total == 0 {
		t.Error("the disk history is gone")
	}
}

// 証明書の収集の失敗・期限の欠けを「残り 0 日」と読まない。
func TestGetSSLFailureIsNotZeroDays(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	const id = "alpha-vps-cert"
	for _, tc := range []struct {
		raw                 string
		unavailable, failed bool
	}{
		{`{"_error":"synthetic failure"}`, true, false},
		{`null`, true, false},
		{`[]`, true, false},
		{`{}`, false, true},
		{`{"ssl_expiry":"","ssl_days":0,"le_status":"タイマー稼働中","le_status_class":"ok"}`, false, true},
		{`{"ssl_expiry":"2027-01-29(金) 10:00:00","le_status":"タイマー稼働中"}`, false, true},
		{`{"ssl_expiry":"2026-12-26(土) 01:00:00","ssl_days":0}`, false, false}, // 本当に残り 0 日
		{`{"ssl_expiry":"2027-01-29(金) 10:00:00","ssl_days":35}`, false, false},
	} {
		collectorsForTest(t, id, map[string]string{"ssl": tc.raw})
		if d := GetSSL(nil, id); d.Unavailable != tc.unavailable || d.SSLFailed != tc.failed {
			t.Errorf("%s: unavailable=%v failed=%v, want %v/%v", tc.raw, d.Unavailable, d.SSLFailed, tc.unavailable, tc.failed)
		}
	}
	// 更新の状態は、期限を読めなくても残す。
	collectorsForTest(t, id, map[string]string{"ssl": `{"ssl_expiry":"","ssl_days":0,"le_status":"失敗","le_status_class":"danger"}`})
	if d := GetSSL(nil, id); d.LeStatus != "失敗" || d.LeStatusClass != "danger" {
		t.Errorf("the renewal state was dropped: %+v", d)
	}
	// Monitor の載った台は、その場で openssl を動かす別の道を通る。コマンドの無い PATH で失敗させる。
	t.Setenv("PATH", t.TempDir())
	if d := GetSSL(nil); !d.SSLFailed || d.SSLExpiry != "" {
		t.Errorf("local certificate: %+v", d)
	}
}

// checkOverviewHTML は item を一覧のテンプレート 2 つで描き、出る文字と出ない文字を確かめる。
func checkOverviewHTML(t *testing.T, name string, item AgentOverviewItem, want, notWant []string) {
	t.Helper()
	funcs := template.FuncMap{}
	for _, fn := range []string{"fval", "fpct", "barClass", "pctClass", "pctBarClass", "pctClassStr", "pctWidth", "pctWidthStr", "pctBarClassStr", "cardLabel"} {
		funcs[fn] = func(...interface{}) string { return "" }
	}
	tmpl, err := template.New("").Funcs(funcs).ParseFS(web.Templates(), "*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []string{"agents-overview", "card-agents-overview-shell"} {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, view, struct {
			Items                []AgentOverviewItem
			MonitorBase, AppName string
		}{Items: []AgentOverviewItem{item}}); err != nil {
			t.Fatal(err)
		}
		for _, s := range want {
			if !strings.Contains(buf.String(), s) {
				t.Errorf("%s/%s: %q is missing", view, name, s)
			}
		}
		for _, s := range notWant {
			if strings.Contains(buf.String(), s) {
				t.Errorf("%s/%s: %q must not be shown", view, name, s)
			}
		}
	}
}

// 一覧のカードは、取れていない値を 0% と描かない。測った値の描き方は変わらない。
func TestOverviewTemplatesShowMissingUsageAsUnknown(t *testing.T) {
	received := time.Now().Format(time.RFC3339)
	for _, tc := range []struct {
		name    string
		item    AgentOverviewItem
		want    []string
		notWant []string
	}{
		{"measured", AgentOverviewItem{ReceivedAt: received, HasData: true, CPUPct: 0, MemPct: 41.5, DiskPct: "42%"}, []string{">0.0%<", ">41.5%<", ">42%<"}, []string{"—</span>"}},
		{"missing", AgentOverviewItem{ReceivedAt: received, HasData: true, DiskPct: "42%", CPUUnavailable: true, MemUnavailable: true}, []string{">—</span>", ">42%<", ">0 件<"}, []string{"0.0%"}},
		{"bans not read", AgentOverviewItem{ReceivedAt: received, HasData: true, CPUPct: 5, MemPct: 41.5, DiskPct: "42%", BanUnavailable: true}, []string{">—</span>"}, []string{"0 件"}},
		// 届いている遮断の数は、CPU などが取れない日も消さない。0 件は失敗と見分けられないので出さない。
		{"nothing but bans", AgentOverviewItem{ReceivedAt: received, CPUUnavailable: true, MemUnavailable: true, BanActive: 3}, []string{"取得できていません", `<span class="metric-value warn">3 件</span>`}, []string{"0.0%", "データ取得中"}},
		{"nothing", AgentOverviewItem{ReceivedAt: received, CPUUnavailable: true, MemUnavailable: true}, []string{"取得できていません"}, []string{"0.0%", "データ取得中", "0 件"}},
		{"never reported", AgentOverviewItem{IsAlert: true}, []string{"データ取得中"}, []string{"0.0%", "取得できていません", "0 件"}},
	} {
		checkOverviewHTML(t, tc.name, tc.item, tc.want, tc.notWant)
	}
}

// 報告から一覧のカードまで通しても、「取れていない」の印が落ちない。
// メモリにある値を読む道と、保存した報告から読む道の両方を見る。
func TestOverviewKeepsMissingUsageMarks(t *testing.T) {
	const id = "alpha-vps-overview"
	received := time.Now().Format(time.RFC3339)
	for _, tc := range []struct {
		name            string
		collectors      map[string]string
		cpu, mem        bool // 取れている
		want, notWanted []string
	}{
		{"disk only", map[string]string{"system": diskOnlySystem}, false, false, []string{">42%<", ">—</span>"}, []string{"0.0%"}},
		{"shared hosting", map[string]string{"cpu": `{"usage_percent":12.5}`, "memory": `{"phys_mem_bytes":1073741824}`}, true, false, []string{">12.5%<", ">—</span>"}, []string{"0.0%"}},
		{"failed", map[string]string{"system": `{"_error":"synthetic failure"}`, "fail2ban": `{"active":3}`}, false, false, []string{"取得できていません", ">3 件<"}, []string{"0.0%"}},
		{"measured", map[string]string{"system": `{"cpu":{"usage_percent":0},"memory":{"usage_percent":41.5}}`, "fail2ban": `{"new_events":0,"jails":[{"name":"sshd","ban_count":0}]}`}, true, true, []string{">0.0%<", ">41.5%<", ">0 件<"}, []string{"取得できていません"}},
		// fail2ban を呼べなかった Agent は、失敗の印を付けずに送る。
		{"bans not read", map[string]string{"system": `{"cpu":{"usage_percent":5},"memory":{"usage_percent":41.5}}`, "fail2ban": `{"new_events":0,"jsonl_path":"x"}`}, true, true, []string{">—</span>"}, []string{"0 件"}},
		{"bans failed", map[string]string{"system": `{"cpu":{"usage_percent":5},"memory":{"usage_percent":41.5}}`, "fail2ban": `{"_error":"synthetic failure"}`}, true, true, []string{">—</span>"}, []string{"0 件"}},
	} {
		for _, stored := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stored=%v", tc.name, stored), func(t *testing.T) {
				t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
				isolateAgentMemory(t)
				rec := collectorsForTest(t, id, tc.collectors)
				rec.ReceivedAt, rec.ReportedAt = received, received
				if stored {
					if err := saveAgentReport(rec, 0); err != nil {
						t.Fatal(err)
					}
				}
				agentLastSeenMu.Lock()
				if stored {
					delete(agentLatestCollectors, id)
				}
				agentLastSeen[id] = &AgentLastSeen{AgentID: id, ReceivedAt: received}
				agentLastSeenMu.Unlock()

				items := getAgentOverviewForConfig(&config.AppConfig{}, string(auth.RoleVendorStaff), "")
				if len(items) != 1 {
					t.Fatalf("overview = %+v, want one agent", items)
				}
				if items[0].CPUUnavailable == tc.cpu || items[0].MemUnavailable == tc.mem {
					t.Errorf("cpu_unavailable=%v mem_unavailable=%v, want %v/%v", items[0].CPUUnavailable, items[0].MemUnavailable, !tc.cpu, !tc.mem)
				}
				checkOverviewHTML(t, tc.name, items[0], tc.want, tc.notWanted)
			})
		}
	}
}

// 壁掛けの 24 時間のグラフは、収集が止まったあとの時間へ、古い値の線を延ばさない。
func TestWallDetailChartEndsAtTheLastReading(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	dir := agentReportDirPath()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const id = "alpha-vps-chart"
	now := time.Now().Truncate(time.Second)
	var body strings.Builder
	for ago := 1410; ago >= 0; ago -= 30 { // 30 分おき。後ろの 12 時間は収集に失敗
		system := `{"cpu":{"usage_percent":95},"memory":{"usage_percent":40},"thermal":{"cpu_package_temp_c":60}}`
		if ago < 720 {
			system = `{"_error":"synthetic failure"}`
		}
		at := now.Add(-time.Duration(ago) * time.Minute).Format(time.RFC3339)
		fmt.Fprintf(&body, `{"received_at":%q,"reported_at":%q,"collectors":{"system":%s}}`+"\n", at, at, system)
	}
	if err := os.WriteFile(filepath.Join(dir, "report_"+id+"_"+now.Format("200601")+".jsonl"), []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	agentLastSeenMu.Lock()
	agentLastSeen[id] = &AgentLastSeen{AgentID: id, ReceivedAt: now.Format(time.RFC3339)}
	agentLastSeenMu.Unlock()

	_ = auth.DefaultStore().AddUser("charttest", "charttest", string(auth.RoleVendorStaff), "synthetic-password")
	u, _ := auth.DefaultStore().GetUser("charttest")
	sess, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full"}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.DefaultSessionManager().Delete(sess.ID) })
	req := httptest.NewRequest(http.MethodGet, "/monitor/?api=wall_detail&agent="+id, nil)
	req.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: sess.ID})
	detail, code := (&Handler{appCfg: &config.AppConfig{}}).GetWallDetail(req, id)
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for name, pts := range map[string][]WallSparkPoint{"cpu": detail.CPU24h, "mem": detail.Mem24h, "temp": detail.Temp24h} {
		if len(pts) != 24 {
			t.Fatalf("%s has %d points, want the 24 that were measured", name, len(pts))
		}
		if first, last := pts[0].MinutesAgo, pts[23].MinutesAgo; first < 1410 || first > 1411 || last < 720 || last > 721 {
			t.Errorf("%s points are from %d to %d minutes ago, want 1410 to 720", name, first, last)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for the chart render test")
	}
	payload, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	program := `
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const wall=fs.readFileSync(process.argv[1],'utf8'),data=JSON.parse(process.argv[2]);
const chart=wall.match(/function buildDetailChartSVG\([^)]*\) \{[\s\S]*?\n  \}/);assert(chart,'missing chart');
const c={};vm.createContext(c);
vm.runInContext(wall.match(/const (TEMP_)?CHART_\w+ = \d+;/g).join('\n')+'\n'+chart[0],c);
// 線ごとの点の横の位置（34 が 24 時間前、466 が今）
const lines=(svg,cls)=>[...svg.matchAll(new RegExp('<polyline class="'+cls+'"[^>]*points="([^"]*)"','g'))].map(m=>m[1].split(' ').map(p=>Number(p.split(',')[0])));
const near=(x,want)=>assert(Math.abs(x-want)<1,x+' is not near '+want);
const svg=c.buildDetailChartSVG(data.cpu_24h,data.mem_24h,data.temp_24h);
for(const cls of ['ln-cpu','ln-mem','ln-temp']){
  const l=lines(svg,cls);
  assert.strictEqual(l.length,1);near(l[0][0],43);near(l[0][l[0].length-1],250);
}
const pts=(...ago)=>ago.map(a=>({minutes_ago:a,value:50}));
const every=(from,to,step)=>{const a=[];for(let m=from;m>=to;m-=step)a.push(m);return a};
let l=lines(c.buildDetailChartSVG(pts(...every(1440,0,5)),[],[]),'ln-cpu');
assert.strictEqual(l.length,1);near(l[0][0],34);near(l[0][l[0].length-1],466);
// 途中の数時間だけ取れなかったときは、そこで線が切れる。1 時間おきの報告は切れない。
l=lines(c.buildDetailChartSVG(pts(...every(1440,1080,5),...every(360,0,5)),[],[]),'ln-cpu');
assert.strictEqual(l.length,2);near(l[0][l[0].length-1],142);near(l[1][0],358);
assert.strictEqual(lines(c.buildDetailChartSVG(pts(...every(1440,0,60)),[],[]),'ln-cpu').length,1);
// 1 点だけの値は、その時刻の短い印になる。
l=lines(c.buildDetailChartSVG(pts(720),[],[]),'ln-cpu');
assert.strictEqual(l.length,1);assert(l[0][0]<l[0][1]);near((l[0][0]+l[0][1])/2,250);assert(l[0][1]-l[0][0]<5);
`
	if output, err := exec.Command(node, "-e", program, filepath.Join("..", "..", "web", "static", "js", "wall.js"), string(payload)).CombinedOutput(); err != nil {
		t.Fatalf("chart render: %v\n%s", err, output)
	}
}

// リソースと証明書のカード（JS）は、取れていない値を 0% や残り 0 日と描かない。
func TestCardScriptsShowMissingValuesAsUnknown(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for the card render test")
	}
	setup := `
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const shared=fs.readFileSync(process.argv[1],'utf8');
function pick(name){const m=shared.match(new RegExp('function '+name+'\\([^)]*\\) \\{[\\s\\S]*?\\n\\}'));assert(m,'missing '+name);return m[0];}
function el(){return {innerHTML:'',classList:{remove(){},add(){}},children:[],appendChild(x){this.children.push(x)}}}
const cards={};
const c={window:{},document:{createElement:el,getElementById(){return null}},escapeHtml:s=>String(s),
  getCardOptions(){return {}},CardRegistry:{register(name,card){cards[name]=card}}};
vm.createContext(c);
vm.runInContext(pick('renderResources')+'\n'+pick('renderSsl'),c);
vm.runInContext(fs.readFileSync(process.argv[2],'utf8'),c);
const res=d=>{const e=el();c.renderResources(e,Object.assign({mem_used:0,mem_total:0,swap_total:0,swap_free:0},d));return e.innerHTML};
const sub=d=>{const e=el();c.renderSsl(e,d);return e.children[0].innerHTML};
const card=d=>{const e=el();cards.SSL.wrap(e,d,{});return e.innerHTML};
`
	for name, checks := range map[string]string{
		"resources": `
let html=res({cpu_pct:0,mem_pct:0,cpu_unavailable:true,mem_unavailable:true,load_unavailable:true,disk_pct:'42%'});
assert(!/>0%|\(0%\)|Load: 0/.test(html),'missing usage was drawn as 0: '+html);
assert(html.includes('<span class="res-val">—</span>')&&html.includes('— / —')&&html.includes('Load: —'),html);
html=res({cpu_pct:12.5,mem_pct:0,mem_total:1073741824,mem_unavailable:true});
assert(html.includes('>12.5%<')&&html.includes('— / 1024 MB'),html);
html=res({cpu_pct:0,mem_pct:50,mem_used:536870912,mem_total:1073741824,load1:1,load5:2,load15:3});
assert(html.includes('>0%<')&&html.includes('512 / 1024 MB (50%)')&&html.includes('Load: 1 / 2 / 3'),'measured values changed: '+html);
`,
		"certificate in the resources card": `
let html=sub({ssl_days:0,ssl_expiry:'',ssl_failed:true,renew_allowed:false});
assert(!html.includes('残り')&&html.includes('証明書を読めませんでした'),html);
html=sub({ssl_days:35,ssl_expiry:'2027-01-29',renew_allowed:false});
assert(html.includes('<span class="stat-value ok">残り 35 日 (2027-01-29)</span>'),html);
`,
		"certificate card": `
let html=card({ssl_days:0,ssl_expiry:'',ssl_failed:true,le_status:'タイマー稼働中',le_status_class:'ok'});
assert(!html.includes('残り日数')&&html.includes('証明書を読めませんでした')&&html.includes('タイマー稼働中'),html);
html=card({ssl_days:35,ssl_expiry:'2027-01-29'});
assert(html.includes('35 日')&&!html.includes('読めませんでした'),html);
`,
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(node, "-e", setup+checks,
				filepath.Join("..", "..", "web", "static", "js", "shared.js"),
				filepath.Join("..", "..", "web", "static", "js", "cards", "ssl.js"))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("card render: %v\n%s", err, output)
			}
		})
	}
}
