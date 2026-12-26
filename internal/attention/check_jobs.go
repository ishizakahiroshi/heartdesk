package attention

import (
	"slices"
	"time"
)

// 定時の仕事と、知らせる側。どちらも、スケジューラが書いた記録から、いつもいまの時点で決める。

// 知らせる側の仕事の ID。止まったり失敗したりしたら、定時の仕事の件ではなく、知らせる側の故障として言う。
const (
	JobAlerts = "alerts"
	JobPeer   = "peer_check"
)

func notifies(id string) bool { return id == JobAlerts || id == JobPeer }

// activeAt は、スケジューラが最後に動いたことが分かっている時刻と、その後これだけ何も動かなければ止まっているとみなす長さ。
// 先の時刻（見張りの時計が進んでいた間の物）は使わない。
func (js Jobs) activeAt(now time.Time) (at time.Time, limit time.Duration) {
	for i, j := range js.Jobs {
		for _, t := range []time.Time{j.PlannedAt, j.StartedAt, j.FinishedAt} {
			if t.After(at) && !t.After(now.Add(futureMargin)) {
				at = t
			}
		}
		if wait := quiet(j.Every); i == 0 || wait < limit {
			limit = wait
		}
	}
	return at, limit
}

// quiet は、every ごとに動く仕事が最後に動いてから、止まっているとみなすまでの長さ。
func quiet(every time.Duration) time.Duration { return max(notifyWait, 2*every+futureMargin) }

// halted は、スケジューラが止まっているか（計画のどの仕事も動いていない）。
func (js Jobs) halted(now time.Time) bool {
	at, limit := js.activeAt(now)
	return now.Sub(at) > limit
}

func (js Jobs) find(id string) (Job, bool) {
	i := slices.IndexFunc(js.Jobs, func(j Job) bool { return j.ID == id })
	if js.State != JobsRead || i < 0 {
		return Job{}, false
	}
	return js.Jobs[i], true
}

// late は、動くはずの時刻を過ぎても、終わった記録が無いか。長くかかる仕事は、前にかかった長さの分だけ待つ。
func (j Job) late(now time.Time) bool {
	limit := j.DueAt.Add(jobGrace)
	switch {
	case !j.Running:
	case j.Took == 0:
		limit = limit.Add(jobFirstRun)
	default:
		limit = limit.Add(2 * j.Took)
	}
	return now.After(limit)
}

// stuck は、2 回続けて最後まで動けなかったか（毎回、起動し直しで切られる・動く時刻にいつも止まっている）。1 回だけなら、次の回を
// 待つ。よく動く仕事は、起動し直しが重なってもすぐ次の回が成功するので、続くのを待つ。成功するまで残す。
func (j Job) stuck(now time.Time) bool {
	long := now.Sub(j.MissedSince) > jobGrace
	return j.Missed >= 2 && (long || j.Every >= jobOften && !j.Running)
}

// failing は、続いている失敗を件にするか。よく動く仕事ほど、すぐ次の回で直ることがあるので、続くのを待つ。
func (j Job) failing(now time.Time) bool {
	switch {
	case j.Failures == 0:
		return false
	case j.Every >= 24*time.Hour:
		return true
	case j.Every >= jobOften:
		return j.Failures >= 2
	}
	return j.Failures >= 2 && now.Sub(j.FailingSince) >= jobOften
}

// judgeJobs は、スケジューラが計画に書いた仕事を決める。1 つの件にまとめる。
func judgeJobs(s scene, _ *Machine) Verdict {
	jobs, now := s.watcher.Jobs, s.now
	switch jobs.State {
	case JobsUnread:
		return unknown(noteJobsUnread)
	case JobsMissing:
		return unknown(noteJobsMissing)
	case JobsBroken:
		return unknown(noteJobsBroken)
	case JobsNoPlan:
		return unknown(noteJobsNoPlan)
	}
	if len(jobs.Jobs) == 0 || jobs.halted(now) {
		return unknown(noteJobsHalted) // 全部が止まっていることは、知らせる側の故障で言う
	}
	at, _ := jobs.activeAt(now)
	var failed, late, shaky, waiting []Job
	for _, j := range jobs.Jobs {
		switch {
		case notifies(j.ID):
		case j.failing(now):
			failed = append(failed, j)
		case j.late(now) || j.stuck(now):
			late = append(late, j)
		case j.NothingToDo:
		case j.Failures > 0:
			shaky = append(shaky, j)
		case j.SucceededAt.IsZero():
			waiting = append(waiting, j)
		}
	}
	switch {
	case len(failed)+len(late) > 0:
		v := Verdict{
			State: Act, Urgency: Soon, KindTitle: "定時の仕事がうまく動いていません", MeasuredAt: at,
			Title: titleJobs(failed, late), Detail: detailJobs(now, failed, late), Note: noteJobs(failed, late),
		}
		for _, j := range failed {
			v.Since = oldest(v.Since, j.FailingSince)
		}
		for _, j := range late {
			since := j.MissedSince
			if j.late(now) {
				since = j.DueAt
			}
			v.Since = oldest(v.Since, since)
		}
		return v
	case len(waiting) > 0:
		return unknown(noteJobsWaiting(now, waiting))
	}
	return Verdict{State: OK, MeasuredAt: at, Note: noteJobsFine(shaky)}
}

// judgeNotify は、知らせる側のようす。止まっている・判定に失敗し続けている・届いていない、を分けて言う。
//
// 仕事の記録が読めなくても、評価の記録（EvaluatedAt）が続いていれば、止まってはいない。
func judgeNotify(s scene) WatchState {
	n, jobs, now := s.watcher.Notify, s.watcher.Jobs, s.now
	alerts, planned := jobs.find(JobAlerts)
	if jobs.State == JobsRead && !planned {
		return WatchState{State: Off, Text: notifyOff}
	}
	if !n.Read {
		return WatchState{Text: notifyUnread}
	}
	every, halted := n.Every, false
	if planned {
		every, halted = alerts.Every, jobs.halted(now)
	}
	if alerts.stuck(now) {
		return WatchState{State: Stopped, Text: notifyHalted(now, n.EvaluatedAt)}
	}
	if halted || !recent(now, n.EvaluatedAt, quiet(every)) {
		// 見張りかスケジューラが起動した直後は、まだ 1 回目が動いていないだけかもしれない。
		if recent(now, s.watcher.StartedAt, notifyWait) || !halted && recent(now, alerts.PlannedAt, quiet(every)) && alerts.Failures == 0 {
			return WatchState{Text: notifyStarting}
		}
		if alerts.Failures > 0 && !halted {
			return WatchState{State: Stopped, Text: notifyFailing(now, alerts.FailingSince)}
		}
		return WatchState{State: Stopped, Text: notifyHalted(now, n.EvaluatedAt)}
	}
	if n.FailedAt.After(n.DeliveredAt) && now.Sub(n.FailedAt) <= undeliveredFor {
		return WatchState{State: Stopped, Text: notifyUndelivered(now, n.FailedAt)}
	}
	if peer, ok := jobs.find(JobPeer); ok && (peer.failing(now) || peer.late(now)) {
		return WatchState{State: Stopped, Text: notifyPeer}
	}
	switch {
	case n.NoDestination > 0 && !n.Destination:
		return WatchState{State: Off, Text: notifyNowhere}
	case n.NoDestination > 0:
		return WatchState{State: OK, Text: notifySomeNowhere(n.NoDestination)}
	}
	return WatchState{State: OK, Text: notifyOK}
}
