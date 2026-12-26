package config

import (
	"encoding/json"
	"testing"
)

// learn_days は、書かなければ 7。0 は「覚える期間なし」で、書かないときと取り違えない（写しでも残る）。
func TestEgressLearnDays(t *testing.T) {
	for body, want := range map[string]int{
		"":                                7,
		"[egress]\n":                      7,
		"[egress]\nlearn_days = 0\n":      0,
		"[egress]\nlearn_days = 1\n":      1,
		"[egress]\nlearn_days = 30\n":     30,
		"[egress]\nlearn_days = -3\n":     7,
		"[egress]\nlearn_days = 999999\n": 3650,
	} {
		cfg := loadPeerConfig(t, body)
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var copied AppConfig
		if err := json.Unmarshal(raw, &copied); err != nil {
			t.Fatal(err)
		}
		if got, again := cfg.Egress.Days(), copied.Egress.Days(); got != want || again != want {
			t.Errorf("%q = %d days (%d in the copy), want %d", body, got, again, want)
		}
	}
}

// 機械と利用者の両方が合う時だけ当たる。片方が空の行は、だれにも当たらない。
func TestEgressWebCrawlers(t *testing.T) {
	cfg := loadPeerConfig(t, `
[egress]
learn_days = 3

[[egress.web_crawlers]]
agent_id = "alpha-vps-one"
user = " crawler "

[[egress.web_crawlers]]
user = "nobody"

[[egress.web_crawlers]]
agent_id = "alpha-vps-two"
`)
	if cfg.Egress.Days() != 3 {
		t.Fatalf("learn_days = %d", cfg.Egress.Days())
	}
	for _, c := range []struct {
		agent, user string
		want        bool
	}{
		{"alpha-vps-one", "crawler", true}, {"alpha-vps-one", "root", false}, {"alpha-vps-two", "crawler", false},
		{"", "nobody", false}, {"alpha-vps-one", "nobody", false}, {"alpha-vps-two", "", false}, {"", "", false},
	} {
		if got := cfg.Egress.WebCrawler(c.agent, c.user); got != c.want {
			t.Errorf("%q %q = %v", c.agent, c.user, got)
		}
	}
}
