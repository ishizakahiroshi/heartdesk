package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func loadTestConfig(t *testing.T, body string) *AppConfig {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "config.toml"), body)
	cfg, err := LoadAppConfigForTenantAt(dir, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// 書かなければ空。書いた値は、app が設定を JSON に通して写したあとも残る。
func TestNewMonitoringSettingsAreRead(t *testing.T) {
	empty := loadTestConfig(t, "[agent.\"alpha-vps-pc\"]\nagent_id = \"alpha-vps-pc\"\nintermittent = true\n")
	if empty.WatchFiles != nil || empty.Alerts.AgentResources != nil || empty.AwakeWith("alpha-vps-pc") != nil || empty.CheckWatchFiles() != nil {
		t.Fatalf("nothing is written: %+v %v", empty.WatchFiles, empty.Alerts.AgentResources)
	}
	read := loadTestConfig(t, `
[alerts]
agent_resources = ["memory_high", "disk_high"]

[agent."alpha-vps-pc"]
agent_id = "alpha-vps-pc"
intermittent = true
awake_with = ["alpha-vps-guest"]

[agent."alpha-vps-guest"]
agent_id = "alpha-vps-guest"

[[watch_files]]
id = "hourly-export"
label = "hourly export"
path = "/var/lib/watch-stamps/hourly-export"
hint = "The exporter may have stopped."

[[watch_files]]
id = "nightly_dump"
path = "/var/lib/watch-stamps/nightly"
stale_after_minutes = 1500
`)
	raw, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}
	copied := &AppConfig{}
	if err := json.Unmarshal(raw, copied); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*AppConfig{"read": read, "copied": copied} {
		if err := cfg.CheckWatchFiles(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(cfg.Alerts.AgentResources, []string{"memory_high", "disk_high"}) || !reflect.DeepEqual(cfg.AwakeWith("alpha-vps-pc"), []string{"alpha-vps-guest"}) {
			t.Errorf("%s: %v %v", name, cfg.Alerts.AgentResources, cfg.AwakeWith("alpha-vps-pc"))
		}
		if len(cfg.WatchFiles) != 2 {
			t.Fatalf("%s: %+v", name, cfg.WatchFiles)
		}
		a, b := cfg.WatchFiles[0], cfg.WatchFiles[1]
		if a.Name() != "hourly export" || a.StaleAfter() != 3*time.Hour || a.Hint != "The exporter may have stopped." || b.Name() != "nightly_dump" || b.StaleAfter() != 25*time.Hour || b.Hint != "" {
			t.Errorf("%s: %+v %+v", name, a, b)
		}
	}
}

func TestStaleAfterStaysInRange(t *testing.T) {
	for minutes, want := range map[int]time.Duration{0: 3 * time.Hour, -5: 3 * time.Hour, 1: time.Minute, 1 << 40: 366 * 24 * time.Hour} {
		if got := (WatchFileConfig{StaleAfterMinutes: minutes}).StaleAfter(); got != want {
			t.Errorf("%d minutes = %v, want %v", minutes, got, want)
		}
	}
}

func TestCheckWatchFiles(t *testing.T) {
	const abs = "/var/lib/watch-stamps/a"
	many := func(n int) (out []WatchFileConfig) {
		for i := range n {
			out = append(out, WatchFileConfig{ID: fmt.Sprintf("w%d", i), Path: abs})
		}
		return out
	}
	for name, c := range map[string]struct {
		files []WatchFileConfig
		want  []string // エラーに入る文。無ければ通る
	}{
		"nothing":                  {},
		"32 files":                 {files: many(32)},
		"33 files":                 {files: many(33), want: []string{"33 entries, at most 32"}},
		"no id":                    {files: []WatchFileConfig{{Path: abs}}, want: []string{`number 1: id ""`}},
		"characters":               {files: []WatchFileConfig{{ID: "Hourly", Path: abs}, {ID: "a b", Path: abs}, {ID: "../x", Path: abs}, {ID: "x\n", Path: abs}}, want: []string{"number 1", "number 2", "number 3", "number 4"}},
		"too long":                 {files: []WatchFileConfig{{ID: strings.Repeat("a", 65), Path: abs}}, want: []string{"1 to 64 characters"}},
		"the same id twice":        {files: []WatchFileConfig{{ID: "a", Path: abs}, {ID: "b", Path: abs}, {ID: "a", Path: abs}}, want: []string{`number 3: id "a" is used twice`}},
		"the name of an agent":     {files: []WatchFileConfig{{ID: "alpha-vps-host1", Path: abs}}, want: []string{"is the name of an agent"}},
		"no path":                  {files: []WatchFileConfig{{ID: "a"}}, want: []string{"absolute path"}},
		"a relative path":          {files: []WatchFileConfig{{ID: "a", Path: "stamps/a"}, {ID: "b", Path: "../b"}}, want: []string{"number 1: path", "number 2: path"}},
		"several mistakes at once": {files: []WatchFileConfig{{ID: "A", Path: "a"}}, want: []string{"id \"A\"", "absolute path"}},
	} {
		cfg := &AppConfig{WatchFiles: c.files, Agents: map[string]AgentConfig{"alpha-vps-host1": {}}}
		err := cfg.CheckWatchFiles()
		if (err != nil) != (len(c.want) > 0) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q is not in %v", name, want, err)
			}
		}
	}
	if err := (*AppConfig)(nil).CheckWatchFiles(); err != nil {
		t.Errorf("nil config: %v", err)
	}
}

// 見本の [[watch_files]] は、行頭の "# " を外せばそのまま使える。
func TestSampleWatchFileWorksAsWritten(t *testing.T) {
	sample, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "config.toml.example"))
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(strings.ReplaceAll(string(sample), "\r\n", "\n"), "# [[watch_files]]\n")
	block, _, _ = strings.Cut(block, "\n\n")
	body := "[[watch_files]]\n"
	for line := range strings.Lines(block) {
		body += strings.TrimPrefix(line, "# ")
	}
	cfg := loadTestConfig(t, body)
	if !found || len(cfg.WatchFiles) != 1 || cfg.WatchFiles[0].Hint == "" || cfg.WatchFiles[0].StaleAfterMinutes != 180 || cfg.CheckWatchFiles() != nil {
		t.Fatalf("%+v %v\n%s", cfg.WatchFiles, cfg.CheckWatchFiles(), body)
	}
}

// awake_with の書き間違いは知らせて、その分だけ無視する。
func TestAwakeWithMistakes(t *testing.T) {
	agents := func(intermittent bool, with ...string) *AppConfig {
		return &AppConfig{Agents: map[string]AgentConfig{
			"alpha-vps-pc":    {Intermittent: intermittent, AwakeWith: with},
			"alpha-vps-guest": {},
		}}
	}
	for name, c := range map[string]struct {
		cfg      *AppConfig
		used     []string
		problems []string
	}{
		"correct":  {agents(true, "alpha-vps-guest"), []string{"alpha-vps-guest"}, nil},
		"itself":   {agents(true, "alpha-vps-pc", "alpha-vps-guest"), []string{"alpha-vps-guest"}, []string{`[agent."alpha-vps-pc"] awake_with: "alpha-vps-pc" is this agent itself`}},
		"unknown":  {agents(true, "alpha-vps-typo", ""), nil, []string{`[agent."alpha-vps-pc"] awake_with: there is no agent "alpha-vps-typo"`, `[agent."alpha-vps-pc"] awake_with: there is no agent ""`}},
		"a server": {agents(false, "alpha-vps-guest"), nil, []string{`[agent."alpha-vps-pc"] awake_with: has no effect without intermittent = true`}},
	} {
		if got := c.cfg.AwakeWith("alpha-vps-pc"); !slices.Equal(got, c.used) {
			t.Errorf("%s: used %v, want %v", name, got, c.used)
		}
		if got := c.cfg.AgentSettingProblems(); !slices.Equal(got, c.problems) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.problems)
		}
	}
	if (*AppConfig)(nil).AwakeWith("x") != nil {
		t.Error("nil config")
	}
}
