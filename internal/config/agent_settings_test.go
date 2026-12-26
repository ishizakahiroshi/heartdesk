package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 共通の config.toml に書いた設定が、テナントの agent.toml から台を組み立てたあとにも残る。
// ほかのテナントの設定として読んだときも同じで、読んだ設定どうしは map と slice を共有しない。
func TestAgentSettingsSurviveTheTenantAgentFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", dir)
	ReloadConfigCache()
	t.Cleanup(ReloadConfigCache)

	writeTestFile(t, filepath.Join(dir, "config.toml"), `
[agent."alpha-vps-host1"]
agent_id = "alpha-vps-host1"
short_name = "one"

[agent."beta-vps-host2"]
agent_id = "beta-vps-host2"
agent_label = "host-2.example.com"
short_name = "two"
not_measured = { backup = "made by the hosting provider", cert = "no web site" }
security_packages = ["php8.*", "libexample-*"]
`)
	writeTestFile(t, filepath.Join(dir, "tenants", "alpha", "vps", "host1.agent.toml"), "[agent]\nid = \"alpha-vps-host1\"\ntype = \"vps\"\n")
	writeTestFile(t, filepath.Join(dir, "tenants", "beta", "vps", "host2.agent.toml"), "[agent]\nid = \"beta-vps-host2\"\ntype = \"vps\"\n\n[deploy]\nagent_ip = \"203.0.113.40\"\n")
	want := AgentConfig{
		AgentID:          "beta-vps-host2",
		AgentType:        "vps",
		AgentLabel:       "host-2.example.com",
		AgentIP:          "203.0.113.40",
		ShortName:        "two",
		NotMeasured:      map[string]string{"backup": "made by the hosting provider", "cert": "no web site"},
		SecurityPackages: []string{"php8.*", "libexample-*"},
	}

	alpha, err := CachedAppConfigForTenant("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := alpha.Agents["beta-vps-host2"]; ok {
		t.Fatal("the test must build the agent from the other tenant's files")
	}
	if one := alpha.Agents["alpha-vps-host1"]; one.ShortName != "one" || one.NotMeasured != nil || one.SecurityPackages != nil {
		t.Fatalf("agent = %+v, want the short name and nothing else", one)
	}
	first, err := CachedAppConfigForTenant("beta")
	if err != nil {
		t.Fatal(err)
	}
	if got := first.Agents["beta-vps-host2"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("agent = %+v, want %+v", got, want)
	}

	first.Agents["beta-vps-host2"].NotMeasured["backup"] = "changed"
	first.Agents["beta-vps-host2"].SecurityPackages[0] = "changed"
	ReloadConfigCache()
	second, err := CachedAppConfigForTenant("beta")
	if err != nil {
		t.Fatal(err)
	}
	if got := second.Agents["beta-vps-host2"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("two loads share storage: %+v", got)
	}
}

func TestAgentSettingProblems(t *testing.T) {
	const known = "(use services, memory, disk, disk_full, load, updates, reboot, cert, backup, jobs)"
	for name, tc := range map[string]struct {
		agent AgentConfig
		want  []string
	}{
		"何も書かない": {},
		"正しい": {agent: AgentConfig{
			NotMeasured:      map[string]string{"backup": "made by the hosting provider", "jobs": "none"},
			SecurityPackages: []string{"php8.*", "php8.[34]-*", "libexample?"},
		}},
		"知らない項目": {
			agent: AgentConfig{NotMeasured: map[string]string{"backups": "x", "Cert": "x", "": ""}},
			want: []string{
				`[agent."alpha-vps-host1"] not_measured: unknown check "" ` + known,
				`[agent."alpha-vps-host1"] not_measured: unknown check "Cert" ` + known,
				`[agent."alpha-vps-host1"] not_measured: unknown check "backups" ` + known,
			},
		},
		"空の理由": {
			agent: AgentConfig{NotMeasured: map[string]string{"backup": "", "cert": " \t"}},
			want: []string{
				`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`,
				`[agent."alpha-vps-host1"] not_measured: "cert" has no reason`,
			},
		},
		"報告は外せない": {
			agent: AgentConfig{NotMeasured: map[string]string{"report": "switched off at night"}},
			want:  []string{`[agent."alpha-vps-host1"] not_measured: "report" cannot be left out`},
		},
		"壊れた形": {
			agent: AgentConfig{SecurityPackages: []string{"php8.[", "php8.*", "*-[", "", " "}},
			want: []string{
				`[agent."alpha-vps-host1"] security_packages: "php8.[" is not a valid pattern`,
				`[agent."alpha-vps-host1"] security_packages: "*-[" is not a valid pattern`,
				`[agent."alpha-vps-host1"] security_packages: "" is not a valid pattern`,
				`[agent."alpha-vps-host1"] security_packages: " " is not a valid pattern`,
			},
		},
	} {
		cfg := &AppConfig{Agents: map[string]AgentConfig{"alpha-vps-host1": tc.agent}}
		if got := cfg.AgentSettingProblems(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
	if got := (*AppConfig)(nil).AgentSettingProblems(); got != nil {
		t.Errorf("nil config: %q", got)
	}
}

// not_measured を表で書かなかったときに、何も書いていないのと同じにならない。
// 名前だけを並べた形は、理由の無い項目として知らせる。読めない形は、ほかの設定の型違いと同じ読み込みエラーにする。
func TestNotMeasuredWrittenInAnotherForm(t *testing.T) {
	load := func(value string) (*AppConfig, error) {
		t.Helper()
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "config.toml"), "[agent.\"alpha-vps-host1\"]\nagent_id = \"alpha-vps-host1\"\nnot_measured = "+value+"\n")
		return LoadAppConfigForTenantAt(dir, "alpha")
	}
	for value, want := range map[string][]string{
		`["backup", "cert"]`: {
			`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`,
			`[agent."alpha-vps-host1"] not_measured: "cert" has no reason`,
		},
		`"backup"`:                      {`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`},
		`{ backup = true }`:             {`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`},
		`{ backup = { reason = "x" } }`: {`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`},
		`{ backup.full = "x" }`:         {`[agent."alpha-vps-host1"] not_measured: "backup" has no reason`},
		`[]`:                            nil,
		`{}`:                            nil,
	} {
		cfg, err := load(value)
		if err != nil {
			t.Errorf("%s must not stop start-up: %v", value, err)
			continue
		}
		if got := cfg.AgentSettingProblems(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", value, got, want)
		}
	}
	for _, value := range []string{`true`, `1`, `[1]`, `[{ backup = "x" }]`} {
		if _, err := load(value); err == nil || !strings.Contains(err.Error(), "not_measured") {
			t.Errorf("%s: error = %v, want one that names not_measured", value, err)
		}
	}
}

// 見本の設定は、行頭の "# " を外せばそのまま使える。README の見本も同じ行。
func TestSampleAgentSettingsWorkAsWritten(t *testing.T) {
	sample, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "config.toml.example"))
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(sample), "\r\n", "\n"), "\n")
	for _, key := range []string{"short_name", "not_measured", "security_packages"} {
		found := 0
		for i, line := range lines {
			if setting, ok := strings.CutPrefix(line, "# "); ok && strings.HasPrefix(setting, key+" = ") {
				lines[i] = setting
				found++
				if !strings.Contains(string(readme), setting) {
					t.Errorf("README.md has no line %q", setting)
				}
			}
		}
		if found != 1 {
			t.Errorf("%s is in the sample %d times, want 1", key, found)
		}
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "config.toml"), strings.Join(lines, "\n"))
	cfg, err := LoadAppConfigForTenantAt(dir, "default")
	if err != nil {
		t.Fatal(err)
	}
	agent := cfg.Agents["default-web-01"]
	if agent.ShortName == "" || len(agent.NotMeasured) == 0 || len(agent.SecurityPackages) == 0 {
		t.Errorf("the sample settings did not reach the agent: %+v", agent)
	}
	if problems := cfg.AgentSettingProblems(); len(problems) > 0 {
		t.Errorf("the sample has problems: %q", problems)
	}
}
