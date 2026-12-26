package monitor

import (
	"errors"
	"io/fs"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/scheduler"
)

// 定時の仕事と、知らせる側の材料。スケジューラは別のプロセスなので、書いた記録のファイルから読む。

// attentionSchedule は、now の時点の記録を読む（試験で、正常な記録を返す物に替える）。
var attentionSchedule = func(cfg *config.AppConfig, _ time.Time) (attention.Jobs, attention.Notify) {
	return attentionJobs(cfg), attentionNotify(cfg)
}

// attentionJobs は、スケジューラが計画に書いた仕事の記録。
func attentionJobs(cfg *config.AppConfig) attention.Jobs {
	configured := ""
	if cfg != nil {
		configured = cfg.Scheduler.StateFile
	}
	planned, err := scheduler.ReadPlannedJobs(configured)
	switch {
	case errors.Is(err, scheduler.ErrNoPlan):
		return attention.Jobs{State: attention.JobsNoPlan}
	case errors.Is(err, scheduler.ErrStateBroken):
		return attention.Jobs{State: attention.JobsBroken}
	case errors.Is(err, fs.ErrNotExist):
		return attention.Jobs{State: attention.JobsMissing}
	case err != nil:
		return attention.Jobs{}
	}
	jobs := attention.Jobs{State: attention.JobsRead, Jobs: make([]attention.Job, len(planned))}
	for i, p := range planned {
		jobs.Jobs[i] = attention.Job{
			ID: p.ID, Label: p.Label, Every: p.Every, PlannedAt: p.PlannedAt, DueAt: p.DueAt,
			StartedAt: p.StartedAt, FinishedAt: p.FinishedAt, SucceededAt: p.SucceededAt, Took: p.Took,
			FailingSince: p.FailingSince, Failures: p.Failures, Running: p.Running, NothingToDo: p.NothingToDo,
			Missed: p.Missed, MissedSince: p.MissedSince,
		}
	}
	return jobs
}

// attentionNotify は、知らせるかどうかの判定と、送った結果の、最後の時刻。
func attentionNotify(cfg *config.AppConfig) attention.Notify {
	last, err := alerts.ReadLastDuty()
	n := attention.Notify{
		Read: err == nil, EvaluatedAt: last.Evaluated, DeliveredAt: last.Delivered, FailedAt: last.Failed,
		NoDestination: last.NoDestination, Destination: last.AnyDestination,
	}
	if cfg != nil {
		n.Every = time.Duration(cfg.Scheduler.AlertsIntervalMinutes) * time.Minute
	}
	return n
}
