package config

import (
	"os"
	"path/filepath"
	"testing"
)

func loadPeerConfig(t *testing.T, body string) *AppConfig {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAppConfigForTenantAt(dir, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestPeerConfig(t *testing.T) {
	none := loadPeerConfig(t, "[alerts]\nenabled = true\n")
	if none.Peer.Configured() || none.Alerts.NotifyWhen != "" || none.ToSchedulerConfig().PeerCheck {
		t.Fatalf("defaults = %+v %q", none.Peer, none.Alerts.NotifyWhen)
	}
	set := loadPeerConfig(t, `
[peer]
name = "monitor-b"
healthz_url = "https://monitor-b.example.com/healthz"

[alerts]
notify_when = "peer_down"
`)
	if !set.Peer.Configured() || set.Peer.Name != "monitor-b" || set.Peer.FailLimit() != 3 || set.Alerts.NotifyWhen != "peer_down" {
		t.Fatalf("peer = %+v %q", set.Peer, set.Alerts.NotifyWhen)
	}
	for value, want := range map[int]int{-1: 3, 0: 3, 1: 1, 7: 7} {
		if got := (PeerConfig{FailAfter: value}).FailLimit(); got != want {
			t.Errorf("fail_after = %d means %d, want %d", value, got, want)
		}
	}
	if (PeerConfig{HealthzURL: "  "}).Configured() {
		t.Error("a blank URL must mean no peer")
	}
}
