package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/filelock"
)

// stateScheduler は、jobs だけを持つスケジューラ。状態のファイルは path。
func stateScheduler(path string, jobs ...*JobDef) *Scheduler {
	s := NewScheduler(&config.SchedulerConfig{StateFile: path}, log.New(io.Discard, "", 0))
	s.jobs = map[string]*JobDef{}
	for _, job := range jobs {
		job.Category = CategoryDaemon
		s.jobs[job.ID] = job
	}
	return s
}

func testJob(id string, every time.Duration, handler func() error) *JobDef {
	return &JobDef{ID: id, Interval: every, Handler: func(context.Context, *config.SchedulerConfig) error { return handler() }}
}

func plannedJob(t *testing.T, path, id string) PlannedJob {
	t.Helper()
	jobs, err := ReadPlannedJobs(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.ID == id {
			return job
		}
	}
	t.Fatalf("no plan for %s: %+v", id, jobs)
	return PlannedJob{}
}

// 失敗の始まりと最後の成功は、起動し直しても・手動で動かしても続く。
func TestStateKeepsTheStartOfAFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	var fail error
	id := t.Name()
	job := func() *JobDef { return testJob(id, time.Hour, func() error { return fail }) }
	s := stateScheduler(path, job())
	s.writePlan(time.Now())
	if got := plannedJob(t, path, id); !got.SucceededAt.IsZero() || !got.DueAt.Equal(got.PlannedAt.Add(time.Hour)) || got.Every != time.Hour || got.Label != id {
		t.Errorf("planned = %+v", got)
	}
	_ = s.RunJob(t.Context(), id)
	good := plannedJob(t, path, id)
	if good.SucceededAt.IsZero() || good.Failures != 0 || !good.DueAt.Equal(good.FinishedAt.Add(time.Hour)) {
		t.Errorf("good = %+v", good)
	}
	fail = errors.New("synthetic")
	_ = s.RunJob(t.Context(), id)
	first := plannedJob(t, path, id)
	s = stateScheduler(path, job()) // 起動し直し
	s.writePlan(time.Now())
	_ = s.RunJob(t.Context(), id)
	_ = stateScheduler(path, job()).RunJob(t.Context(), id) // 手動の実行。計画は消えない
	got := plannedJob(t, path, id)
	if first.Failures != 1 || got.Failures != 3 || first.FailingSince.IsZero() || !got.FailingSince.Equal(first.FailingSince) || !got.SucceededAt.Equal(good.SucceededAt) || !got.PlannedAt.After(first.PlannedAt) {
		t.Errorf("first = %+v\ngot = %+v", first, got)
	}
	// 途中で止められた回と、材料の無い回は、失敗に数えない。
	stopped, stop := context.WithCancel(t.Context())
	stop()
	_ = s.RunJob(stopped, id)
	if got = plannedJob(t, path, id); got.Failures != 3 || !got.Interrupted || got.Missed != 1 {
		t.Errorf("interrupted = %+v", got)
	}
	fail = fmt.Errorf("%w: synthetic", ErrNothingToDo)
	_ = s.RunJob(t.Context(), id)
	if got = plannedJob(t, path, id); got.Failures != 0 || !got.NothingToDo || !got.FailingSince.IsZero() || s.SnapshotStates()[id].LastError == "" {
		t.Errorf("nothing to do = %+v", got)
	}
	fail = nil
	_ = s.RunJob(t.Context(), id)
	if got = plannedJob(t, path, id); got.NothingToDo || got.Interrupted || got.Missed != 0 || !got.SucceededAt.After(good.SucceededAt) {
		t.Errorf("good again = %+v", got)
	}
}

// 前の版のファイル・やめた仕事・実行中のまま残った印。
func TestPlanCleansTheState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	prefix := t.Name()
	old := fmt.Sprintf(`{"%[1]s-a":{"job_id":"%[1]s-a","last_started":"2026-12-25T01:00:00+09:00","last_finished":"2026-12-25T01:00:05+09:00","last_duration_ns":5,"last_error":"","running":false},
		"%[1]s-b":{"job_id":"%[1]s-b","last_started":"2026-12-25T01:00:00+09:00","last_finished":"2026-12-25T01:00:05+09:00","last_duration_ns":5,"last_error":"boom","running":false},
		"%[1]s-c":{"job_id":"%[1]s-c","last_started":"2026-12-25T01:00:00+09:00","last_finished":"2026-12-24T01:00:05+09:00","last_duration_ns":5,"last_error":"","running":true},
		"%[1]s-d":{"job_id":"%[1]s-d","last_started":"2026-12-25T01:00:00+09:00","last_finished":"2026-12-24T01:00:05+09:00","last_duration_ns":5,"last_error":"","running":true}}`, prefix)
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPlannedJobs(path); !errors.Is(err, ErrNoPlan) {
		t.Errorf("err = %v", err)
	}
	nothing := func() error { return nil }
	unlock, err := filelock.Acquire(jobLockPath(prefix + "-d")) // ほかのプロセスが、いま動かしている
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	var jobs []*JobDef
	for _, name := range []string{"-a", "-b", "-c", "-d"} {
		jobs = append(jobs, testJob(prefix+name, 24*time.Hour, nothing))
	}
	stateScheduler(path, jobs...).writePlan(time.Now())
	done := time.Date(2026, 12, 24, 16, 0, 5, 0, time.UTC)
	if got := plannedJob(t, path, prefix+"-a"); !got.SucceededAt.Equal(done) || got.Failures != 0 {
		t.Errorf("a = %+v", got)
	}
	if got := plannedJob(t, path, prefix+"-b"); got.Failures != 1 || !got.FailingSince.Equal(done) || !got.SucceededAt.IsZero() {
		t.Errorf("b = %+v", got)
	}
	if got := plannedJob(t, path, prefix+"-c"); got.Running || !got.Interrupted || got.DueAt.Before(got.PlannedAt) {
		t.Errorf("c = %+v", got)
	}
	if got := plannedJob(t, path, prefix+"-d"); !got.Running || !got.DueAt.Equal(got.StartedAt) {
		t.Errorf("d = %+v", got)
	}
	// やめた仕事は計画から消え、画面の「前に動いた時刻」は残る。
	s := stateScheduler(path, jobs[0])
	s.writePlan(time.Now())
	if planned, err := ReadPlannedJobs(path); err != nil || len(planned) != 1 || s.SnapshotStates()[prefix+"-b"].LastError != "boom" {
		t.Errorf("planned = %+v %v", planned, err)
	}
}

func TestStateFileThatCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if _, err := ReadPlannedJobs(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing = %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"x":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPlannedJobs(path); !errors.Is(err, ErrStateBroken) {
		t.Errorf("broken = %v", err)
	}
	id := t.Name()
	s := stateScheduler(path, testJob(id, time.Hour, func() error { return nil }))
	s.writePlan(time.Now())
	if raw, _ := os.ReadFile(path + ".broken"); string(raw) != `{"x":` {
		t.Errorf("moved aside = %q", raw)
	}
	// 消されても、次の書き込みで、計画と手元の記録ごと戻る。
	_ = s.RunJob(t.Context(), id)
	good := plannedJob(t, path, id)
	s.jobs[id].Handler = func(context.Context, *config.SchedulerConfig) error { return errors.New("synthetic") }
	other := testJob(id+"-other", time.Hour, func() error { return nil })
	other.Category = CategoryDaemon
	s.jobs[other.ID] = other
	_ = s.RunJob(t.Context(), id)
	for i, run := range []string{id, other.ID} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		_ = s.RunJob(t.Context(), run)
		if got := plannedJob(t, path, id); !got.SucceededAt.Equal(good.SucceededAt) || got.Failures != 2 {
			t.Errorf("%d: got = %+v", i, got)
		}
	}
}

// 何本もの仕事と、別のプロセスの代わりの 2 つのスケジューラが同時に書いても、どの記録も消えず、途中の形も見えない。
func TestStateIsWrittenByManyAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	var jobs []*JobDef
	for i := range 6 {
		jobs = append(jobs, testJob(fmt.Sprintf("%s-%d", t.Name(), i), time.Hour, func() error { return errors.New("synthetic") }))
	}
	daemon, manual := stateScheduler(path, jobs[:3]...), stateScheduler(path, jobs[3:]...)
	daemon.writePlan(time.Now())
	const rounds = 15
	var writers sync.WaitGroup
	for i, job := range jobs {
		writers.Go(func() {
			for range rounds {
				_ = map[bool]*Scheduler{true: daemon, false: manual}[i < 3].RunJob(t.Context(), job.ID)
			}
		})
	}
	done := make(chan struct{})
	go func() { writers.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		if _, err := ReadPlannedJobs(path); errors.Is(err, ErrStateBroken) || errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	items, err := readStateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, job := range jobs {
		if got := items[job.ID]; got.Failures != rounds || (got.Plan != nil) != (i < 3) {
			t.Errorf("%s = %+v", job.ID, got)
		}
	}
}

func TestPlanOfADailyJob(t *testing.T) {
	zone := time.FixedZone("JST", 9*3600)
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, zone) }
	p := jobPlan{Schedule: "45 4 * * *", Every: time.Hour, PlannedAt: at(20, 10, 0)}
	for _, tt := range []struct {
		name    string
		onStart bool
		started time.Time
		due     time.Time

		finished time.Time
	}{
		{"has not run", false, time.Time{}, at(21, 4, 45), time.Time{}},
		{"ran before the start", false, at(20, 4, 45), at(21, 4, 45), time.Time{}},
		{"ran today", false, at(25, 4, 45), at(26, 4, 45), time.Time{}},
		{"ran a moment early", false, at(25, 4, 45).Add(-time.Second), at(26, 4, 45), time.Time{}},
		{"by hand in the evening", false, at(25, 20, 0), at(26, 4, 45), time.Time{}},
		{"ran past the next time", false, at(25, 4, 45), at(27, 4, 45), at(26, 5, 0)},
		{"runs at the start, too", true, at(20, 4, 45), at(20, 10, 0), time.Time{}},
		{"ran at the start", true, at(20, 10, 0), at(21, 4, 45), time.Time{}},
	} {
		p.OnStart = tt.onStart
		if due, every := p.next(tt.started, tt.finished); !due.Equal(tt.due) || every != 24*time.Hour {
			t.Errorf("%s: due = %s, every = %s", tt.name, due, every)
		}
	}
}

func TestR2JobOnlyWithR2(t *testing.T) {
	for _, tt := range []struct {
		cfg  config.SchedulerConfig
		want bool
	}{{config.SchedulerConfig{}, false}, {config.SchedulerConfig{R2AccountID: "x", R2Buckets: []string{"x"}}, false}, {config.SchedulerConfig{R2APIToken: "x"}, false}, {config.SchedulerConfig{R2AccountID: "x", R2APIToken: "x"}, true}} {
		if _, got := NewScheduler(&tt.cfg, nil).jobs["collect_r2_metrics"]; got != tt.want {
			t.Errorf("%+v: registered = %v", tt.cfg, got)
		}
	}
}

// 動き始めたスケジューラは、計画を書いてから仕事を動かす。
func TestRunWritesThePlan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	ctx, stop := context.WithCancel(t.Context())
	job := testJob(t.Name(), time.Hour, func() error { stop(); return nil })
	job.RunOnStartup, job.Summary = true, "見本の仕事"
	if err := stateScheduler(path, job).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got := plannedJob(t, path, job.ID); got.Label != "見本の仕事" || got.SucceededAt.IsZero() {
		t.Errorf("got = %+v", got)
	}
}

// block は、状態のファイルを読めも書けもしなくして、戻す関数を返す。
func block(t *testing.T, path string) (unblock func()) {
	t.Helper()
	if err := errors.Join(os.Rename(path, path+".kept"), os.Mkdir(path, 0o755)); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := errors.Join(os.Remove(path), os.Rename(path+".kept", path)); err != nil {
			t.Fatal(err)
		}
	}
}

// 書けなかった変更は、次にどれかの記録を書けたときに入る。手元に前の記録が無くても（起動し直した直後・手動の実行）、履歴は消えない。
func TestPendingChangesKeepTheHistory(t *testing.T) {
	var unblock func()
	var fail error
	path := filepath.Join(t.TempDir(), "state.json")
	a, b := t.Name()+"-a", t.Name()+"-b"
	blockAt := ""
	work := func() error {
		if blockAt == "end" {
			unblock = block(t, path)
		}
		if blockAt == "start" {
			unblock()
		}
		return fail
	}
	jobs := func() []*JobDef {
		return []*JobDef{testJob(a, 24*time.Hour, work), testJob(b, time.Hour, func() error { return nil })}
	}
	daemon := stateScheduler(path, jobs()...)
	daemon.writePlan(time.Now())
	_ = daemon.RunJob(t.Context(), a)
	good := plannedJob(t, path, a)
	fail = errors.New("synthetic")
	_ = daemon.RunJob(t.Context(), a)
	_ = daemon.RunJob(t.Context(), a)
	first := plannedJob(t, path, a)

	// 始まりを書けなかった、手動の実行。
	unblock, blockAt = block(t, path), "start"
	_ = stateScheduler(path, jobs()...).RunJob(t.Context(), a)
	if got := plannedJob(t, path, a); got.Failures != 3 || !got.FailingSince.Equal(first.FailingSince) || !got.SucceededAt.Equal(good.SucceededAt) {
		t.Errorf("by hand: %+v", got)
	}

	// 起動し直した直後に終わりを書けず、別の仕事が先に書く。
	again := stateScheduler(path, jobs()...)
	again.writePlan(time.Now())
	blockAt = "end"
	_ = again.RunJob(t.Context(), a)
	unblock()
	if got := plannedJob(t, path, a); !got.Running {
		t.Fatalf("the end was saved: %+v", got)
	}
	_ = again.RunJob(t.Context(), b)
	if got := plannedJob(t, path, a); got.Running || got.Failures != 4 || !got.SucceededAt.Equal(good.SucceededAt) {
		t.Errorf("later: %+v", got)
	}

	// 終わりを書けないうちに、手動で動かして成功した。あとから当てても、成功は消えない。
	_ = again.RunJob(t.Context(), a)
	unblock()
	blockAt, fail = "", nil
	_ = stateScheduler(path, jobs()...).RunJob(t.Context(), a)
	fixed := plannedJob(t, path, a)
	fail = errors.New("synthetic")
	_ = again.RunJob(t.Context(), a)
	if got := plannedJob(t, path, a); got.Failures != 1 || !got.SucceededAt.Equal(fixed.SucceededAt) {
		t.Errorf("after a good run by hand: %+v", got)
	}
}

// 続けて動けなかった回を数える。連休で長く止めていただけなら 1 回。
func TestMissedRuns(t *testing.T) {
	at := func(day, hour int) time.Time {
		return time.Date(2026, 12, day, hour, 0, 0, 0, time.FixedZone("JST", 9*3600))
	}
	state := func(p persistedState) persistedState {
		p.LastStarted, p.LastFinished, p.LastSucceeded = at(1, 3), at(1, 3), at(1, 3)
		p.Plan = &jobPlan{Schedule: "0 3 * * *", PlannedAt: at(1, 1)}
		return p
	}
	restart := func(p *persistedState, now time.Time) {
		p.restart(now, false)
		p.Plan = &jobPlan{Schedule: "0 3 * * *", PlannedAt: now}
	}

	p := state(persistedState{})
	restart(&p, at(1, 9))
	if p.Missed != 0 {
		t.Errorf("restarted in the day: %+v", p)
	}
	restart(&p, at(8, 9))
	if p.Missed != 1 || !p.MissedSince.Equal(at(2, 3)) {
		t.Errorf("off for a week: %+v", p)
	}
	restart(&p, at(8, 10))
	if p.Missed != 1 {
		t.Errorf("restarted again on the same day: %+v", p)
	}
	restart(&p, at(9, 9))
	if p.Missed != 2 || !p.MissedSince.Equal(at(2, 3)) {
		t.Errorf("off for the next night, too: %+v", p)
	}
	p.begin(at(10, 3))
	p.finish(at(10, 3), at(10, 4), nil, false)
	if p.Missed != 0 || !p.MissedSince.IsZero() {
		t.Errorf("good: %+v", p)
	}
	p.begin(at(11, 3))
	restart(&p, at(11, 4)) // 落とされた
	if p.Missed != 1 || p.Running || !p.Interrupted {
		t.Errorf("killed: %+v", p)
	}
	p.Plan = nil // 切ってあった
	restart(&p, at(20, 4))
	if p.Missed != 0 {
		t.Errorf("switched on again: %+v", p)
	}
}

// 時計が進んでいた間の記録が残っていても、いまの回は入る。
func TestRecordAfterTheClockWasAhead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	id, ahead := t.Name(), time.Now().AddDate(1, 0, 0)
	if err := updateStateFile(path, surely, func(items map[string]persistedState) {
		item := persistedState{JobID: id}
		item.begin(ahead)
		item.finish(ahead, ahead, nil, false)
		items[id] = item
	}); err != nil {
		t.Fatal(err)
	}
	s := stateScheduler(path, testJob(id, time.Hour, func() error { return errors.New("synthetic") }))
	s.writePlan(time.Now())
	for range 3 {
		_ = s.RunJob(t.Context(), id)
	}
	if got := plannedJob(t, path, id); got.Failures != 3 || got.DueAt.After(time.Now().Add(2*time.Hour)) {
		t.Errorf("got = %+v", got)
	}
}

// 途中で止められた 1 回は、次の時刻を過ぎてから起動しても 1 回。手動の実行をやめたのは、数えない。
func TestOneStopIsOneMissedRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	id := t.Name()
	job := func() *JobDef { return testJob(id, time.Millisecond, func() error { return context.Canceled }) }
	stopped, stop := context.WithCancel(t.Context())
	stop()
	s := stateScheduler(path, job())
	s.writePlan(time.Now())
	_ = s.RunJob(stopped, id)
	_ = stateScheduler(path, job()).RunJob(stopped, id)
	stateScheduler(path, job()).writePlan(time.Now().Add(time.Hour))
	if got := plannedJob(t, path, id); got.Missed != 1 {
		t.Errorf("got = %+v", got)
	}
}

// 間隔だけで動く仕事は、起動し直すたびに数え直しになって動かないことも、数える。
func TestMissedRunsOfAnIntervalJob(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for name, ran := range map[string]time.Time{"ran before": start.Add(-time.Hour), "never ran": {}} {
		p := persistedState{LastStarted: ran, LastFinished: ran, LastSucceeded: ran}
		for day := range 6 {
			now := start.AddDate(0, 0, day).Add(time.Duration(day) * time.Minute)
			for range 2 { // 続けて起動し直しても、同じ間は 1 回
				if day > 0 {
					p.restart(now, false)
				}
				p.Plan = &jobPlan{Every: 24 * time.Hour, PlannedAt: now}
			}
			if p.Missed != day {
				t.Errorf("%s, day %d: %+v", name, day, p)
			}
		}
	}
	// 何日止めていても 1 回。
	p := persistedState{LastStarted: start, LastFinished: start, Plan: &jobPlan{Every: time.Hour, PlannedAt: start}}
	if p.restart(start.AddDate(0, 0, 9), false); p.Missed != 1 {
		t.Errorf("off for days: %+v", p)
	}
}

// 鍵を使えない構成で、2 つが同時に書いても、途中の形は見えない。
func TestStateWithoutTheLockIsNeverBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.Mkdir(path+".lock", 0o755); err != nil {
		t.Fatal(err)
	}
	var writers sync.WaitGroup
	for i := range 2 {
		s := stateScheduler(path, testJob(fmt.Sprintf("%s-%d", t.Name(), i), time.Hour, func() error { return nil }))
		writers.Go(func() {
			for range 40 {
				for id := range s.jobs {
					_ = s.RunJob(t.Context(), id)
				}
				if _, err := readStateFile(path); errors.Is(err, ErrStateBroken) {
					t.Error(err)
				}
			}
		})
	}
	writers.Wait()
	if _, err := os.Stat(path + ".broken"); err == nil {
		t.Error("the state was moved aside")
	}
}

func TestOldTemporariesAreRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for name, age := range map[string]time.Duration{".1.tmp": 2 * time.Hour, ".2.tmp": time.Minute} {
		if err := os.WriteFile(path+name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path+name, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	stateScheduler(path).writePlan(time.Now())
	left, _ := filepath.Glob(path + ".*.tmp")
	if len(left) != 1 || !strings.HasSuffix(left[0], ".2.tmp") {
		t.Errorf("left = %v", left)
	}
}

// 要る設定の一部だけがある構成では、失敗ではなく「材料が無い」。
func TestJobsWithHalfOfTheirSettings(t *testing.T) {
	for id, cfg := range map[string]config.SchedulerConfig{
		"update_geoip_db": {GeoIPDBPath: filepath.Join(t.TempDir(), "x.mmdb")},
	} {
		if err := NewScheduler(&cfg, nil).jobs[id].Handler(t.Context(), &cfg); !errors.Is(err, ErrNothingToDo) {
			t.Errorf("%s: %v", id, err)
		}
	}
	cfg := config.SchedulerConfig{GeoIPToken: "synthetic"}
	if err := NewScheduler(&cfg, nil).jobs["update_geoip_db"].Handler(t.Context(), &cfg); !errors.Is(err, ErrNothingToDo) {
		t.Error(err)
	}
	if _, ok := NewScheduler(&config.SchedulerConfig{NoAuditAggregated: true}, nil).jobs["audit_aggregated_cleanup"]; ok {
		t.Error("the cleanup is planned without the store")
	}
}

// 画面の側も、スケジューラが実際に使う置き場を見る。
func TestStateFileOfTheApplication(t *testing.T) {
	t.Cleanup(func() {
		registryMu.Lock()
		defer registryMu.Unlock()
		appStateFile = ""
	})
	if got := resolveStateFilePath("configured.json"); got != "configured.json" {
		t.Errorf("path = %s", got)
	}
	for given, want := range map[string]string{"app.json": "app.json", " ": defaultStateFilePath()} {
		UseStateFile(given)
		for _, configured := range []string{"", "configured.json"} {
			if got := resolveStateFilePath(configured); got != want {
				t.Errorf("%q, %q: path = %s", given, configured, got)
			}
		}
	}
}
