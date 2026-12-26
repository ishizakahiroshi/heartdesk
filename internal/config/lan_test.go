package config

import "testing"

// [lan_watch] learn_days の読み方は [egress] と同じ。片方の設定は、もう片方を変えない。
func TestLanLearnDays(t *testing.T) {
	for body, want := range map[string]int{
		"":                                   7,
		"[lan_watch]\n":                      7,
		"[egress]\nlearn_days = 3\n":         7,
		"[lan_watch]\nlearn_days = 0\n":      0,
		"[lan_watch]\nlearn_days = 30\n":     30,
		"[lan_watch]\nlearn_days = -3\n":     7,
		"[lan_watch]\nlearn_days = 999999\n": 3650,
	} {
		if got := loadPeerConfig(t, body).LanWatch.Days(); got != want {
			t.Errorf("%q = %d days, want %d", body, got, want)
		}
	}
	if got := loadPeerConfig(t, "[lan_watch]\nlearn_days = 3\n").Egress.Days(); got != 7 {
		t.Errorf("[lan_watch] changed [egress]: %d days", got)
	}
}
