package attention

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// 試験の時刻は、この時刻を「いま」にする。
var (
	testZone = time.FixedZone("JST", 9*60*60)
	testNow  = time.Date(2026, 12, 25, 14, 0, 0, 0, testZone)
)

const testLine = 15 * time.Minute

func ago(d time.Duration) time.Time { return testNow.Add(-d) }

// 何も起きていない台の値。
const (
	fineSystem = `{"cpu":{"usage_percent":24},"memory":{"usage_percent":41,"total_kb":1000},"disk":[{"mount_point":"/","usage_percent":33,"total_kb":1000,"used_kb":330,"available_kb":670}],
		"load":{"load1":0.1,"load5":0.2,"load15":0.1},"swap":{"total_kb":1000,"usage_percent":16},"host":{"cpu_cores":2}}`
	fineServices = `{"services":{"nginx":{"status":"active"},"app":{"status":"active"}},"order":["nginx","app"]}`
)

// testLevels は、設定を書いていないときの線（どの知らせも入）。
func testLevels() map[string]Level {
	levels := map[string]Level{}
	for metric, l := range map[string]Level{
		MetricMemory: {RuleID: "memory_high", Threshold: 90}, MetricDisk: {RuleID: "disk_high", Threshold: 92},
		MetricCPU: {RuleID: "cpu_high", Threshold: 85}, MetricSwap: {RuleID: "swap_high", Threshold: 50},
		MetricLoad: {RuleID: "load_high", Threshold: 2}, MetricTemp: {RuleID: "temp_high", Threshold: 85},
	} {
		l.On, l.Sustain = true, 15*time.Minute
		levels[metric] = l
	}
	return levels
}

// sampleAt は、at に測って、すぐ届いた値。
func sampleAt(raw string, at time.Time) Sample {
	return Sample{Raw: json.RawMessage(raw), MeasuredAt: at, ReceivedAt: at, ReportedAt: at}
}

// dailyLate は、守りの更新・再起動待ち・証明書・控えの項目。もとの収集は、1 日 1 回まで待つ。
var dailyLate = []string{CheckUpdates, CheckReboot, CheckCert, CheckBackup}

// addFineDaily は、守りの更新・再起動待ち・証明書・控えの、at に測った正常な値を足す。
func addFineDaily(latest map[string]Sample, at time.Time) {
	for name, raw := range fineDaily(at) {
		latest[name] = sampleAt(raw, at)
	}
}

func fineDaily(at time.Time) map[string]string {
	local := func(ago time.Duration) string { return at.Add(-ago).Format(time.DateTime) }
	return map[string]string{
		"updates": `{"update_count":1,"update_list":["vim/noble-updates 2.0 amd64 [upgradable from: 1.9]"],"update_list_status":"ok","update_list_last":"` + local(9*time.Hour) + `",
			"kernel_current":"6.8.0-101-generic","kernel_latest":"6.8.0-101-generic","kernel_outdated":false}`,
		"ssl":    `{"ssl_expiry":"` + at.AddDate(0, 0, 60).Format("2006-01-02(金) 15:04:05") + `","ssl_days":60,"le_status":"タイマー稼働中","le_status_class":"ok"}`,
		"backup": `{"backup_files":null,"nc_backup_files":[{"name":"a.sql.gz","date":"` + local(10*time.Hour) + `"},{"name":"b.sql.gz","date":"` + local(34*time.Hour) + `"}]}`,
	}
}

// server は、since 前に報告のあった本体のサーバー。値はどれも正常。
func server(id string, since time.Duration) Machine {
	m := Machine{
		ID: id, Name: id, Kind: "vps", Company: Company{ID: "alpha"},
		Report: ReportFacts{Seen: SeenYes, LastAt: ago(since), Line: testLine},
		Latest: map[string]Sample{"system": sampleAt(fineSystem, ago(since)), "services": sampleAt(fineServices, ago(since))},
		Levels: testLevels(), Uses: flatWeek(ago(since)),
	}
	addFineDaily(m.Latest, ago(since))
	return m
}

// flatWeek は、at までの 7 日、fineSystem の量のまま増えていない / の記録。
func flatWeek(at time.Time) map[string][]DayUse {
	var days []DayUse
	for i := 7; i >= 0; i-- {
		days = append(days, DayUse{MeasuredAt: at.AddDate(0, 0, -i).UTC(), UsedKB: 330, AvailKB: 670})
	}
	return map[string][]DayUse{"/": days}
}

func with(m Machine, change func(*Machine)) Machine {
	change(&m)
	return m
}

func never(m *Machine) { m.Report.Seen, m.Report.LastAt = SeenNever, time.Time{} }

func decideReport(m Machine) Verdict { return decideAt(testNow, Watcher{}, m) }

func decideAt(at time.Time, w Watcher, m Machine) Verdict {
	return check{CheckReport, judgeReport}.decide(scene{at: at, now: at, watcher: w}, &m)
}

// 作った項目の表は、全項目の一覧の一部で、並びも同じ。返事の並びと、設定に書く名前がずれないように。
func TestBuiltChecksFollowTheSharedList(t *testing.T) {
	last := -1
	for _, c := range built.checks {
		at := slices.Index(Checks(), c.name)
		if at <= last {
			t.Errorf("%q is unknown, repeated or out of order", c.name)
		}
		last = at
		if c.judge == nil {
			t.Errorf("%q has no judge", c.name)
		}
	}
	for _, name := range Checks() {
		if checkLabels[name] == "" {
			t.Errorf("%q has no label", name)
		}
	}
}

// 材料が無い・失敗・空・欄の欠けでは、どの項目も正常にならない。項目が増えたら、表を回すここで自動で見る。
func TestNoCheckIsNormalWithoutEvidence(t *testing.T) {
	collectors := []string{"system", "services", "updates", "ssl", "backup", "cpu", "memory", "disk", "loadavg", "agent_schedule"}
	raws := map[string]string{
		// 欄はあるのに値が無い・端末が読めずに 0 を送った。
		"no values": `{"cpu":{},"memory":{"total_kb":1000,"used_kb":1},"disk":[{"mount_point":"/","total_kb":1000,"used_kb":1}],"swap":{"total_kb":1000},"load":{"load1":1},"host":{"cpu_cores":2},
			"services":{"nginx":{"mem":1}},"order":["nginx"]}`,
		"zeros":              `{"memory":{"usage_percent":0,"total_kb":0},"disk":[{"mount_point":"/","usage_percent":0,"total_kb":0}],"services":{},"order":["nginx"]}`,
		"no disks, no names": `{"disk":[],"services":{},"order":[]}`,
		"unknown services":   `{"services":{"nginx":{"status":"unknown"},"app":{"status":" "}},"order":["nginx","app"]}`,
		"nothing":            "", "failed": `{"_error":"timeout"}`, "failed with values": `{"_error":"timeout","update_count":0,"services":{},"order":[],"ssl_days":90}`,
		"null": "null", "empty object": "{}", "empty list": "[]", "not JSON": "{", "empty sections": `{"cpu":{},"memory":{},"services":{},"backup_files":null}`,
		"empty daily values":    `{"update_count":0,"update_list":[],"update_list_last":"","kernel_current":"","kernel_latest":"","ssl_expiry":"","ssl_days":60,"backup_files":null,"nc_backup_files":[]}`,
		"old daily values":      `{"update_count":0,"update_list":[],"update_list_last":"2026-12-20 04:00:00","ssl_expiry":"60 days","ssl_days":60,"backup_files":[{"name":"a"}],"nc_backup_files":[{"date":"tomorrow"}]}`,
		"dates from the future": `{"update_count":0,"update_list":[],"update_list_last":"2027-12-20 04:00:00","backup_files":[],"nc_backup_files":[{"date":"2027-01-01 04:00:00"}]}`,
		"cut list":              `{"update_count":5,"update_list":["vim/noble-updates 2.0 amd64"],"update_list_last":"2026-12-25 04:00:00"}`,
	}
	reports := map[string]ReportFacts{
		"nothing":            {},
		"line only":          {Line: testLine},
		"never":              {Seen: SeenNever, Line: testLine},
		"no line":            {Seen: SeenYes, LastAt: testNow},
		"unreadable time":    {Seen: SeenYes, Line: testLine},
		"future":             {Seen: SeenYes, LastAt: testNow.Add(time.Hour), Line: testLine},
		"silent":             {Seen: SeenYes, LastAt: ago(time.Hour), Line: testLine},
		"config unreadable":  {Seen: SeenYes, LastAt: testNow, Line: testLine, ConfigUnreadable: true},
		"newest is not kept": {Seen: SeenYes, LastAt: ago(5 * time.Minute), Line: testLine, SaveFailedAt: ago(time.Minute)},
		"unknown value":      {Seen: 99, LastAt: testNow, Line: testLine},
	}
	arriving := ReportFacts{Seen: SeenYes, LastAt: testNow, Line: testLine}
	for _, primary := range []bool{false, true} {
		for rawName, raw := range raws {
			latest := map[string]Sample{}
			if raw != "" {
				for _, name := range collectors {
					latest[name] = Sample{Raw: json.RawMessage(raw), MeasuredAt: testNow, ReportedAt: testNow}
				}
			}
			for reportName, facts := range reports {
				m := Machine{ID: "alpha-vps-1", Primary: primary, Report: facts, Latest: latest, Levels: testLevels()}
				for i, v := range built.judge(scene{at: testNow, now: testNow}, []Machine{m})[0] {
					if v.State == OK {
						t.Errorf("%s: normal with report=%s collectors=%s", built.checks[i].name, reportName, rawName)
					}
				}
			}
			// 報告は届いていて、中身だけが使えないとき。report のほかの項目は、これでも正常にならない。
			m := Machine{ID: "alpha-vps-1", Primary: primary, Report: arriving, Latest: latest, Levels: testLevels()}
			for i, v := range built.judge(scene{at: testNow, now: testNow}, []Machine{m})[0] {
				if built.checks[i].name != CheckReport && v.State == OK {
					t.Errorf("%s: normal with collectors=%s", built.checks[i].name, rawName)
				}
			}
		}
	}
}

// 途中で落ちた項目と、証拠の時刻の無い「正常」は、「分からない」になり、ほかの項目を巻き込まない。
func TestBrokenJudgeIsUnknown(t *testing.T) {
	m := server("alpha-vps-1", time.Minute)
	m.Primary = true // どの項目も判定する台
	broken := map[string]func(scene, *Machine) Verdict{
		"panics": func(scene, *Machine) Verdict { panic("synthetic") },
		"nil map": func(_ scene, m *Machine) Verdict {
			m.NotMeasured["x"] = "x"
			return Verdict{State: OK, MeasuredAt: testNow}
		},
		"no evidence":      func(scene, *Machine) Verdict { return Verdict{State: OK} },
		"from the future":  func(scene, *Machine) Verdict { return Verdict{State: OK, MeasuredAt: testNow.Add(6 * time.Minute)} },
		"off, no reason":   func(scene, *Machine) Verdict { return Verdict{State: Off} },
		"not a state":      func(scene, *Machine) Verdict { return Verdict{State: 77, MeasuredAt: testNow} },
		"forgot to answer": func(scene, *Machine) Verdict { return Verdict{} },
	}
	for i := range built.checks {
		for name, judge := range broken {
			t.Run(built.checks[i].name+"/"+name, func(t *testing.T) {
				checks := slices.Clone(built.checks)
				checks[i].judge = judge
				checks = append(checks, check{CheckLoad, func(scene, *Machine) Verdict { return Verdict{State: OK, MeasuredAt: testNow} }})
				view := examine(Input{Now: testNow, Watcher: watching(Watcher{}, testNow), Machines: []Machine{m}}, table{checks: checks}).For(Viewer{All: true})
				cells := view.Machines[0].Cells
				if cells[i].State != Unknown || cells[i].Text != "分からない" {
					t.Errorf("cell = %+v", cells[i])
				}
				if view.Headline.Kind != KindQuietUnknown || view.Headline.AllClear {
					t.Errorf("headline = %+v", view.Headline)
				}
				if cells[len(cells)-1].State != OK {
					t.Errorf("another check changed: %+v", cells[len(cells)-1])
				}
			})
		}
	}
	// 5 分までの進みは、時計のずれとして許す。
	near := check{CheckLoad, func(scene, *Machine) Verdict { return Verdict{State: OK, MeasuredAt: testNow.Add(4 * time.Minute)} }}
	if v := near.decide(scene{at: testNow, now: testNow}, &m); v.State != OK {
		t.Errorf("a clock 4 minutes ahead = %+v", v)
	}
}

// 1 マスを決める順番。まだ作っていない項目も含めて、全部の項目に当てる。
func TestCellOrder(t *testing.T) {
	silent, arriving := 3*time.Hour, time.Minute
	rental := func(m *Machine) { m.Kind = KindRental }
	pc := func(m *Machine) { m.Intermittent = true }
	primary := func(m *Machine) { m.Primary = true }
	skip := func(reason string) func(*Machine) {
		return func(m *Machine) {
			m.NotMeasured = map[string]string{}
			for _, name := range Checks() {
				m.NotMeasured[name] = reason
			}
		}
	}
	const judged = "項目の決まり"
	tests := []struct {
		name         string
		since        time.Duration
		change       []func(*Machine)
		report, rest string // report と、jobs のほかの項目の、下の段
		restState    State
		jobs         string
		jobsState    State
	}{
		{name: "ordinary server", since: arriving, report: judged, rest: judged, restState: OK, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "the monitor's own server", since: arriving, change: []func(*Machine){primary}, report: judged, rest: judged, restState: OK, jobs: judged, jobsState: OK},
		{name: "1: not measured", since: arriving, change: []func(*Machine){primary, skip("ほかで見る")}, report: judged, rest: "ほかで見る", restState: Off, jobs: "ほかで見る", jobsState: Off},
		{name: "1: not measured, no reason", since: arriving, change: []func(*Machine){skip(" ")}, report: judged, rest: noteNoReason, restState: Off, jobs: noteNoReason, jobsState: Off},
		{name: "1 before 5", since: silent, change: []func(*Machine){skip("ほかで見る")}, report: judged, rest: "ほかで見る", restState: Off, jobs: "ほかで見る", jobsState: Off},
		{name: "2 before 5: jobs of the silent monitor's server", since: silent, change: []func(*Machine){primary}, report: judged, rest: noteSilent, restState: Unknown, jobs: judged, jobsState: OK},
		{name: "2 before 4: jobs on a PC that is off", since: silent, change: []func(*Machine){primary, pc}, report: notePoweredOff, rest: notePoweredOff, restState: Off, jobs: judged, jobsState: OK},
		{name: "3 before 5: silent rental", since: silent, change: []func(*Machine){rental}, report: judged, restState: Off, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "4 before 5: PC that is off", since: silent, change: []func(*Machine){pc}, report: notePoweredOff, rest: notePoweredOff, restState: Off, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "4: PC that is on", since: arriving, change: []func(*Machine){pc}, report: judged, rest: judged, restState: OK, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "5: silent", since: silent, report: judged, rest: noteSilent, restState: Unknown, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "5: never reported", change: []func(*Machine){never}, report: judged, rest: noteNever, restState: Unknown, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "5: not looked up", change: []func(*Machine){func(m *Machine) { m.Report = ReportFacts{} }}, report: judged, rest: noteSilent, restState: Unknown, jobs: noteJobsMainOnly, jobsState: Off},
		{name: "not in the settings", since: arriving, change: []func(*Machine){primary, skip("x"), func(m *Machine) { m.Unlisted = true }}, report: noteUnlisted, rest: noteUnlisted, restState: Unknown, jobs: noteUnlisted, jobsState: Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := server("alpha-vps-1", tt.since)
			for _, change := range tt.change {
				change(&m)
			}
			for _, name := range Checks() {
				var askedAt time.Time
				c := check{name, func(s scene, m *Machine) Verdict {
					askedAt = s.at
					return Verdict{State: OK, Note: judged, MeasuredAt: s.at, Text: "95%"}
				}}
				v := c.decide(scene{at: testNow, now: testNow}, &m)
				want, state := tt.rest, tt.restState
				switch name {
				case CheckReport:
					want, state = tt.report, OK
					if want != judged {
						state = map[bool]State{true: Unknown, false: Off}[want == noteUnlisted]
					}
				case CheckJobs:
					want, state = tt.jobs, tt.jobsState
				default:
					if m.Kind == KindRental {
						want = rentalReasons[name]
					}
				}
				if v.State != state || v.Note != want || v.Note == "" {
					t.Errorf("%s = %s %q, want %s %q", name, v.State, v.Note, state, want)
				}
				// 黙っている台には、最後の報告の時点で見た答えと、その日を添える。
				if v.Note == noteSilent && !m.Report.LastAt.IsZero() {
					if v.LastText != "95%" || !v.LastAt.Equal(m.Report.LastAt) || !askedAt.Equal(m.Report.LastAt) {
						t.Errorf("%s: last seen = %q at %v (asked at %v)", name, v.LastText, v.LastAt, askedAt)
					}
				}
			}
		})
	}
	if rentalReasons[CheckDisk] == rentalReasons[CheckCert] {
		t.Error("rental: 「共用の値しか取れない」と「会社が行う」を分ける")
	}
}
