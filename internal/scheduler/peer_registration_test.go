package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// もう 1 台の中央を見るジョブは、[peer] healthz_url を書いた構成でだけ動く。
func TestPeerCheckRunsOnlyWithPeerConfig(t *testing.T) {
	if _, ok := NewScheduler(&config.SchedulerConfig{}, nil).jobs[peerCheckJobID]; ok {
		t.Error("peer_check was registered without [peer]")
	}
	if _, err := GetJobDef(peerCheckJobID); err == nil {
		t.Error("peer_check must not appear in the default job list")
	}

	app := &config.AppConfig{}
	if app.ToSchedulerConfig().PeerCheck {
		t.Error("PeerCheck is on without [peer]")
	}
	app.Peer.HealthzURL = "https://monitor-b.example.com/healthz"
	cfg := app.ToSchedulerConfig()
	s := NewScheduler(cfg, nil)
	job, ok := s.jobs[peerCheckJobID]
	if !ok || job.Handler == nil || job.Category != CategoryDaemon || job.Interval != time.Minute || !job.RunOnStartup {
		t.Fatalf("peer_check = %+v", job)
	}
	listed := false
	for _, def := range s.daemonJobs() {
		listed = listed || def.ID == peerCheckJobID
	}
	if !listed {
		t.Error("peer_check is registered but never started")
	}

	cfg.DisabledJobs = map[string]bool{peerCheckJobID: true}
	if _, ok := NewScheduler(cfg, nil).jobs[peerCheckJobID]; ok {
		t.Error("[scheduler.jobs] peer_check = false was ignored")
	}
}

func TestApplicationJobCannotReplacePeerCheck(t *testing.T) {
	job := JobDef{ID: peerCheckJobID, Handler: func(context.Context, *config.SchedulerConfig) error { return nil }}
	if err := ValidateJobPlan("", []JobDef{job}, true); err == nil {
		t.Fatal("an application job took the ID of peer_check")
	}
	// [peer] を書いていなければ、同じ名前のジョブを持つアプリの起動を止めない。
	if err := ValidateJobPlan("", []JobDef{job}, false); err != nil {
		t.Fatalf("peer_check is reserved although [peer] is not configured: %v", err)
	}
}
