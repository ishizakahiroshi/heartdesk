package attention

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// jobAt は、every ごとに動き、最後の回が ago 前に成功した仕事。
func jobAt(id string, every, since time.Duration, at time.Time) Job {
	done := at.Add(-since)
	return Job{ID: id, Label: id, Every: every, PlannedAt: at.Add(-90 * oneDay), DueAt: done.Add(every), StartedAt: done.Add(-time.Second), FinishedAt: done, SucceededAt: done, Took: time.Second}
}

// fineJobs は、at の時点で予定どおりの記録。
func fineJobs(at time.Time) Jobs {
	return Jobs{State: JobsRead, Jobs: []Job{jobAt(JobAlerts, fiveMinutes, 2*time.Minute, at), jobAt("collect", fiveMinutes, 3*time.Minute, at), jobAt("nightly", oneDay, 9*time.Hour, at)}}
}

func judgeJobsWith(change func(*Jobs)) Verdict {
	jobs := fineJobs(testNow)
	change(&jobs)
	m := server("main", 0)
	m.Primary = true
	return check{CheckJobs, judgeJobs}.decide(scene{at: testNow, now: testNow, watcher: Watcher{Jobs: jobs}}, &m)
}

func fails(j *Job, times int, since time.Duration) {
	j.Failures, j.FailingSince = times, ago(since)
}

func TestJobs(t *testing.T) {
	one := func(i int, change func(*Job)) func(*Jobs) { return func(js *Jobs) { change(&js.Jobs[i]) } }
	for _, tt := range []struct {
		name   string
		change func(*Jobs)
		state  State
		note   string
	}{
		{"fine", func(*Jobs) {}, OK, "予定どおり"},
		{"not looked up", func(js *Jobs) { *js = Jobs{} }, Unknown, noteJobsUnread},
		{"no record", func(js *Jobs) { *js = Jobs{State: JobsMissing} }, Unknown, noteJobsMissing},
		{"broken", func(js *Jobs) { *js = Jobs{State: JobsBroken} }, Unknown, noteJobsBroken},
		{"no plan", func(js *Jobs) { *js = Jobs{State: JobsNoPlan} }, Unknown, noteJobsNoPlan},
		{"an empty plan", func(js *Jobs) { js.Jobs = nil }, Unknown, noteJobsHalted},
		{"a daily job failed once", one(2, func(j *Job) { fails(j, 1, 9*time.Hour) }), Act, "1 つが失敗"},
		{"an hourly job failed once", one(1, func(j *Job) { j.Every = time.Hour; fails(j, 1, time.Hour) }), OK, "「collect」が、最後の回に失敗しました"},
		{"an hourly job failed twice", one(1, func(j *Job) { j.Every = time.Hour; fails(j, 2, 2*time.Hour) }), Act, "失敗"},
		{"a job of 5 minutes fails for 29 minutes", one(1, func(j *Job) { fails(j, 6, 29*time.Minute) }), OK, "最後の回に失敗"},
		{"a job of 5 minutes fails for 30 minutes", one(1, func(j *Job) { fails(j, 7, 30*time.Minute) }), Act, "失敗"},
		{"a job of 5 minutes failed once, long ago", one(1, func(j *Job) { fails(j, 1, 10*time.Hour) }), OK, "最後の回に失敗"},
		{"cut off once", one(2, func(j *Job) { j.Missed, j.MissedSince = 1, ago(9*time.Hour) }), OK, ""},
		{"cut off twice", one(2, func(j *Job) { j.Missed, j.MissedSince = 2, ago(33*time.Hour) }), Act, "終わっていません"},
		{"cut off twice, just started", one(2, func(j *Job) { j.Missed, j.MissedSince, j.PlannedAt = 2, ago(33*time.Hour), ago(time.Minute) }), Act, "終わっていません"},
		{"runs again, after it was cut off twice", one(2, func(j *Job) {
			j.Missed, j.MissedSince, j.Running, j.DueAt = 2, ago(20*time.Minute), true, ago(time.Minute)
		}), OK, ""},
		{"a job of 5 minutes, restarted twice", one(1, func(j *Job) { j.Missed, j.MissedSince = 2, ago(10*time.Minute) }), OK, ""},
		{"a job of 5 minutes takes everything down each time", one(1, func(j *Job) { j.Missed, j.MissedSince, j.PlannedAt = 9, ago(61*time.Minute), ago(time.Minute) }), Act, "終わっていません"},
		{"was off for days", one(2, func(j *Job) { j.SucceededAt, j.Missed, j.PlannedAt = ago(5*oneDay), 1, ago(9*time.Hour) }), OK, ""},
		{"late by an hour", one(2, func(j *Job) { j.DueAt = ago(time.Hour) }), OK, ""},
		{"late by more", one(2, func(j *Job) { j.DueAt = ago(61 * time.Minute) }), Act, "1 つが予定どおりに終わっていません"},
		{"runs for more than an hour", one(2, func(j *Job) { j.Running, j.DueAt = true, ago(61*time.Minute) }), Act, "終わっていません"},
		{"runs for long, as the last time", one(2, func(j *Job) { j.Running, j.DueAt, j.Took = true, ago(100*time.Minute), 40*time.Minute }), OK, ""},
		{"runs for the first time", one(2, func(j *Job) {
			j.Running, j.DueAt, j.Took, j.SucceededAt = true, ago(3*time.Hour), 0, time.Time{}
		}), Unknown, "いま動いています"},
		{"has not run yet", one(2, func(j *Job) {
			j.FinishedAt, j.StartedAt, j.SucceededAt = time.Time{}, time.Time{}, time.Time{}
		}), Unknown, "「nightly」が、まだ 1 度も成功していません（次は 12月26日 5:00）"},
		{"nothing to do here", one(1, func(j *Job) { j.NothingToDo, j.SucceededAt = true, time.Time{} }), OK, "予定どおり"},
		{"nothing to do, but it stopped", one(1, func(j *Job) { j.NothingToDo, j.DueAt = true, ago(2*time.Hour) }), Act, "終わっていません"},
		{"the alerts fail", one(0, func(j *Job) { fails(j, 99, 50*time.Hour) }), OK, ""}, // 知らせる側の故障で言う
		{"everything stopped", func(js *Jobs) {
			for i := range js.Jobs {
				js.Jobs[i] = jobAt(js.Jobs[i].ID, js.Jobs[i].Every, 30*time.Hour, testNow)
			}
		}, Unknown, noteJobsHalted},
		{"the clock was ahead", one(1, func(j *Job) { j.FinishedAt = testNow.Add(time.Hour) }), OK, ""},
		{"only daily jobs, the last one 20 hours ago", func(js *Jobs) { js.Jobs = []Job{jobAt("nightly", oneDay, 20*time.Hour, testNow)} }, OK, ""},
	} {
		if v := judgeJobsWith(tt.change); v.State != tt.state || !strings.Contains(v.Note, tt.note) || v.Missing {
			t.Errorf("%s: %s %q", tt.name, v.State, v.Note)
		}
	}

	v := judgeJobsWith(func(js *Jobs) {
		js.Jobs[2].Label = "夜の「まとめ」"
		fails(&js.Jobs[2], 3, 57*time.Hour)
		js.Jobs[2].SucceededAt = ago(81 * time.Hour)
	})
	if v.Title != "定時の仕事「夜のまとめ」が失敗しています" || v.Detail != "「夜のまとめ」は、12月23日 5:00 から 3 回続けて失敗しています。最後に成功したのは 12月22日 5:00 です。" || v.Urgency != Soon || !v.Since.Equal(ago(57*time.Hour)) {
		t.Errorf("v = %+v", v)
	}
	v = judgeJobsWith(func(js *Jobs) { js.Jobs[2].Missed, js.Jobs[2].MissedSince = 3, ago(57*time.Hour) })
	if v.Title != "定時の仕事「nightly」が、予定どおりに終わっていません" || !strings.HasPrefix(v.Detail, "「nightly」は、12月23日 5:00 から 3 回続けて、最後まで動けていません（") || !v.Since.Equal(ago(57*time.Hour)) {
		t.Errorf("v = %+v", v)
	}
	v = judgeJobsWith(func(js *Jobs) {
		js.Jobs[1].DueAt = ago(3 * time.Hour)
		fails(&js.Jobs[2], 1, 9*time.Hour)
	})
	if v.Title != "定時の仕事「nightly」「collect」が、予定どおりに終わっていません" || !strings.HasSuffix(v.Detail, "「collect」は、11:00 に動くはずでしたが、動いた記録がありません。最後に成功したのは 13:57 です。") {
		t.Errorf("v = %+v", v)
	}
}

func TestNotify(t *testing.T) {
	fine := Notify{Read: true, EvaluatedAt: ago(4 * time.Minute), DeliveredAt: ago(9 * oneDay)}
	silent := Notify{Read: true, EvaluatedAt: ago(3 * time.Hour)}
	halted := fineJobs(ago(3 * time.Hour))
	with := func(jobs Jobs, change func(*Jobs)) Jobs {
		jobs.Jobs = slices.Clone(jobs.Jobs)
		change(&jobs)
		return jobs
	}
	noAlerts := with(fineJobs(testNow), func(js *Jobs) { js.Jobs = js.Jobs[1:] })
	peer := func(change func(*Job)) Jobs {
		return with(fineJobs(testNow), func(js *Jobs) {
			j := jobAt(JobPeer, time.Minute, 0, testNow)
			change(&j)
			js.Jobs = append(js.Jobs, j)
		})
	}
	for _, tt := range []struct {
		name  string
		w     Watcher
		state State
		text  string
	}{
		{"fine", Watcher{Notify: fine, Jobs: fineJobs(testNow)}, OK, notifyOK},
		{"fine, the jobs cannot be read", Watcher{Notify: fine}, OK, notifyOK},
		{"not looked up", Watcher{Jobs: fineJobs(testNow)}, Unknown, notifyUnread},
		{"off", Watcher{Notify: silent, Jobs: noAlerts}, Off, notifyOff},
		{"was off, and the scheduler stopped", Watcher{Notify: silent, Jobs: with(halted, func(js *Jobs) { js.Jobs = js.Jobs[1:] })}, Off, notifyOff},
		{"stopped", Watcher{Notify: silent, Jobs: halted}, Stopped, "判定が止まっています。最後に動いたのは 11:00 です"},
		{"never ran", Watcher{Notify: Notify{Read: true}, Jobs: Jobs{State: JobsMissing}}, Stopped, "1 度も動いていません"},
		{"never ran, just started", Watcher{StartedAt: ago(14 * time.Minute), Notify: Notify{Read: true}, Jobs: Jobs{State: JobsMissing}}, Unknown, notifyStarting},
		{"started a while ago", Watcher{StartedAt: ago(16 * time.Minute), Notify: Notify{Read: true}, Jobs: Jobs{State: JobsMissing}}, Stopped, "1 度も"},
		{"the scheduler just started", Watcher{Notify: silent, Jobs: with(halted, func(js *Jobs) { js.Jobs[0].PlannedAt = ago(2 * time.Minute) })}, Unknown, notifyStarting},
		{"once a day, it stopped soon after the start", Watcher{Notify: silent, Jobs: with(halted, func(js *Jobs) { js.Jobs[0].Every, js.Jobs[0].PlannedAt = oneDay, ago(4*time.Hour) })}, Stopped, "判定が止まっています"},
		{"once a day, restarted every day before it is due", Watcher{Notify: silent, Jobs: with(fineJobs(testNow), func(js *Jobs) {
			js.Jobs[0].Every, js.Jobs[0].PlannedAt, js.Jobs[0].Missed, js.Jobs[0].MissedSince = oneDay, ago(time.Hour), 2, ago(2*oneDay)
		})}, Stopped, "判定が止まっています"},
		{"it keeps failing", Watcher{Notify: silent, Jobs: with(fineJobs(testNow), func(js *Jobs) { fails(&js.Jobs[0], 30, 170*time.Minute) })}, Stopped, "11:10 から失敗し続けています"},
		{"every 30 minutes", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(40 * time.Minute)}, Jobs: with(fineJobs(testNow), func(js *Jobs) { js.Jobs[0].Every = 30 * time.Minute })}, OK, notifyOK},
		{"not delivered", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(time.Minute), DeliveredAt: ago(2 * oneDay), FailedAt: ago(time.Hour)}, Jobs: fineJobs(testNow)}, Stopped, "届いていません（13:00）"},
		{"not delivered, two weeks ago", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(time.Minute), FailedAt: ago(14 * oneDay)}, Jobs: fineJobs(testNow)}, OK, notifyOK},
		{"once a day, and the scheduler stopped", Watcher{Notify: silent, Jobs: with(halted, func(js *Jobs) { js.Jobs[0].Every = oneDay })}, Stopped, "判定が止まっています"},
		{"every 30 minutes, no plan yet", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(40 * time.Minute), Every: 30 * time.Minute}, Jobs: Jobs{State: JobsNoPlan}}, OK, notifyOK},
		{"no destination", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(time.Minute), NoDestination: 9}, Jobs: fineJobs(testNow)}, Off, notifyNowhere},
		{"some without a destination", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(time.Minute), NoDestination: 2, Destination: true}, Jobs: fineJobs(testNow)}, OK, "決まりが 2 つ"},
		{"delivered after a failure", Watcher{Notify: Notify{Read: true, EvaluatedAt: ago(time.Minute), DeliveredAt: ago(time.Hour), FailedAt: ago(2 * oneDay)}, Jobs: fineJobs(testNow)}, OK, notifyOK},
		{"the peer is checked", Watcher{Notify: fine, Jobs: peer(func(*Job) {})}, OK, notifyOK},
		{"the check of the peer stopped", Watcher{Notify: fine, Jobs: peer(func(j *Job) { j.DueAt = ago(2 * time.Hour) })}, Stopped, notifyPeer},
		{"the check of the peer fails", Watcher{Notify: fine, Jobs: peer(func(j *Job) { fails(j, 31, 31*time.Minute) })}, Stopped, notifyPeer},
	} {
		if got := judgeNotify(scene{at: testNow, now: testNow, watcher: tt.w}); got.State != tt.state || !strings.Contains(got.Text, tt.text) {
			t.Errorf("%s: %s %q", tt.name, got.State, got.Text)
		}
	}
}

// 見張りの本体の台が設定に無い構成でも、仕事の件と分からない所を出す。見せるのは、知らせる側のようすを見せる人だけ。
func TestJobsWithoutTheMonitorsServer(t *testing.T) {
	bad := fineJobs(testNow)
	fails(&bad.Jobs[2], 1, 9*time.Hour)
	m := server("alpha-vps-1", time.Minute)
	view := viewOf(everyone, Watcher{Jobs: bad}, m)
	if len(view.Items) != 1 || view.Items[0].Key != "jobs" || len(view.Items[0].Machines) != 0 || view.Headline.Text != "いま手を打つことは 1 件です" || !strings.Contains(toJSON(t, view), `"machines":[],"companies":[]`) {
		t.Errorf("view = %+v", view)
	}
	view = viewOf(everyone, Watcher{Jobs: Jobs{State: JobsMissing}}, m)
	if view.Headline.Kind != KindQuietUnknown || view.Headline.AllClear || view.Counts.Unknown != 1 || len(view.Unknown) != 1 || view.Unknown[0].Machine.Name != monitorName {
		t.Errorf("view = %+v", view)
	}
	for name, viewer := range map[string]Viewer{"a company": {Company: "alpha"}, "hidden": {All: true, Watcher: true, Hidden: map[string]bool{CheckJobs: true}}} {
		if view = viewOf(viewer, Watcher{Jobs: bad}, m); len(view.Items) != 0 || strings.Contains(toJSON(t, view), "nightly") {
			t.Errorf("%s: %+v", name, view)
		}
	}
	// 台があれば、その台の件だけ。その台を見られない人には、出さない。
	own := with(server("own-vps-main", 3*time.Hour), func(m *Machine) { m.Primary = true; m.Company.ID = "own" })
	if view = viewOf(everyone, Watcher{Jobs: bad}, m, own); view.Counts.Items != 2 || view.Items[1].Key != "jobs:own-vps-main" {
		t.Errorf("items = %+v", view.Items)
	}
	if view = viewOf(Viewer{Company: "alpha"}, Watcher{Jobs: bad}, m, own); len(view.Items) != 0 {
		t.Errorf("items = %+v", view.Items)
	}
}

// 乱数で作った仕事の記録。正常と言うなら、材料から見ても、どの仕事も失敗を続けておらず、動くはずの時刻から 1 時間以内。
func TestJobsAreFineOnlyWithEvidence(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	span := func() time.Duration {
		return []time.Duration{0, time.Minute, 14 * time.Minute, 40 * time.Minute, 2 * time.Hour, 23 * time.Hour, 49 * time.Hour}[rng.Intn(7)]
	}
	fine := 0
	for range 40000 {
		jobs := Jobs{State: JobsState(rng.Intn(9))}
		if jobs.State > JobsRead {
			jobs.State = JobsRead
		}
		ok := jobs.State == JobsRead
		newest := time.Time{}
		quickest := 400 * oneDay
		for range 1 + rng.Intn(3) {
			every := []time.Duration{time.Minute, fiveMinutes, time.Hour, oneDay}[rng.Intn(4)]
			j := jobAt("x", every, span(), testNow)
			if rng.Intn(6) == 0 {
				j.Failures, j.FailingSince = 1+rng.Intn(3), ago(span())
				j.SucceededAt = time.Time{}
			}
			if rng.Intn(8) == 0 {
				j.SucceededAt = time.Time{}
			}
			if rng.Intn(8) == 0 {
				j.Missed, j.MissedSince = 1+rng.Intn(2), ago(span())
			}
			quickest = min(quickest, every)
			if j.FinishedAt.After(newest) {
				newest = j.FinishedAt
			}
			long := j.Failures > 0 && (every == oneDay || every == time.Hour && j.Failures > 1 || every < time.Hour && j.Failures > 1 && testNow.Sub(j.FailingSince) >= 30*time.Minute)
			ok = ok && !long && testNow.Sub(j.DueAt) <= time.Hour && (j.Missed < 2 || every < 30*time.Minute && testNow.Sub(j.MissedSince) <= time.Hour) && (j.Failures > 0 || !j.SucceededAt.IsZero())
			jobs.Jobs = append(jobs.Jobs, j)
		}
		ok = ok && testNow.Sub(newest) <= max(15*time.Minute, 2*quickest+5*time.Minute)
		v := judgeJobsWith(func(js *Jobs) { *js = jobs })
		if (v.State == OK) != ok {
			t.Fatalf("%s %q, want ok=%v: %+v", v.State, v.Note, ok, jobs)
		}
		if ok {
			fine++
		}
	}
	if fine < 2000 {
		t.Fatalf("fine only %d times", fine)
	}
}

// 全部の電源が切れていても、仕事の失敗と、知らせの停止は隠さない。
func TestAllOffDoesNotHideTheJobs(t *testing.T) {
	pc := with(server("alpha-pc", 9*time.Hour), func(m *Machine) { m.Intermittent = true })
	bad := fineJobs(testNow)
	fails(&bad.Jobs[2], 1, 9*time.Hour)
	for kind, w := range map[string]Watcher{
		KindAllOff: {}, KindAct: {Jobs: bad}, KindNotifyDown: {Notify: Notify{Read: true, EvaluatedAt: ago(9 * time.Hour)}},
	} {
		if got := viewOf(everyone, w, pc).Headline; got.Kind != kind || got.AllClear {
			t.Errorf("%s: %+v", kind, got)
		}
	}
}
