package monitor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/scheduler"
)

// 知らせる側の仕事の ID は、スケジューラの物と同じ。違うと、知らせが止まっても、ふつうの仕事として扱う。
func TestAttentionKnowsTheJobOfTheAlerts(t *testing.T) {
	if _, err := scheduler.GetJobDef(attention.JobAlerts); err != nil {
		t.Error(err)
	}
	if _, err := scheduler.GetJobDef(attention.JobPeer); err == nil {
		t.Error("peer_check is registered only with [peer]")
	}
}

// スケジューラと知らせの記録を、書いてあるファイルから読む。
func TestAttentionReadsTheRecordsOfTheScheduler(t *testing.T) {
	read := attentionSchedule
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n"})
	now := time.Now().Truncate(time.Second)
	if jobs, notify := read(cfg, now); jobs.State != attention.JobsMissing || !notify.Read || !notify.EvaluatedAt.IsZero() {
		t.Errorf("no files = %+v %+v", jobs, notify)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := now.Format(time.RFC3339)
	state := `{"nightly":{"job_id":"nightly","last_started":"` + at + `","last_finished":"` + at + `","last_error":"secret text","failures":2,"failing_since":"` + at + `","plan":{"label":"夜の仕事","every_ns":60000000000,"planned_at":"` + at + `"}}}`
	write(heartdesk.Path("data/json/scheduler_state.json"), state)
	write(heartdesk.Path("data/json/alert_duty.json"), `{"evaluated_at":"`+at+`","last_failed_at":"`+at+`"}`)
	jobs, notify := read(cfg, now)
	if jobs.State != attention.JobsRead || len(jobs.Jobs) != 1 || jobs.Jobs[0].Label != "夜の仕事" || jobs.Jobs[0].Failures != 2 || !jobs.Jobs[0].DueAt.Equal(now.Add(time.Minute)) || !notify.EvaluatedAt.Equal(now) || !notify.FailedAt.Equal(now) || !notify.Destination {
		t.Errorf("read = %+v %+v", jobs, notify)
	}
	// 設定に書いた置き場を先に見る。
	cfg.Scheduler.StateFile = filepath.Join(t.TempDir(), "other.json")
	write(cfg.Scheduler.StateFile, `{"nightly":{"job_id":"nightly"}}`)
	if jobs, _ = read(cfg, now); jobs.State != attention.JobsNoPlan {
		t.Errorf("another file = %+v", jobs)
	}
	write(cfg.Scheduler.StateFile, `{`)
	write(heartdesk.Path("data/json/alert_duty.json"), `{`)
	if jobs, notify = read(cfg, now); jobs.State != attention.JobsBroken || notify.Read {
		t.Errorf("broken = %+v %+v", jobs, notify)
	}

	// 返事まで通す。エラーの文は出さない。
	cfg.Scheduler.StateFile = ""
	attentionSchedule = read
	acceptForTest(t, cfg, "default-vps-1", now, now, map[string]string{"system": partialSystem, "services": nginxUp})
	later := now.Add(31 * time.Minute)
	acceptForTest(t, cfg, "default-vps-1", later, later, map[string]string{"system": partialSystem, "services": nginxUp})
	write(heartdesk.Path("data/json/scheduler_state.json"), strings.Replace(state, `"last_finished":"`+at, `"last_finished":"`+later.Format(time.RFC3339), 1))
	view := attentionFor(cfg, attentionStaff, true, later)
	item, ok := itemOf(view, attention.CheckJobs)
	if !ok || item.Title != "定時の仕事「夜の仕事」が失敗しています" || strings.Contains(item.Detail, "secret") {
		t.Errorf("view = %+v", view)
	}
}
