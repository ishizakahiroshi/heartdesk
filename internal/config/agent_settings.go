package config

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/ishizakahiroshi/heartdesk/internal/attention"
)

// NotMeasured は、わざと測っていない項目とその理由（項目の名前 → 理由）。
type NotMeasured map[string]string

// UnmarshalTOML は { 項目 = "理由" } の表を読む。ただの map だと、TOML の部品が表でない値を
// エラーにせず捨てるので、書いたつもりの項目が消えたことに気づけない。
// 名前だけを並べた形（配列・文字列 1 つ）と、理由が文字列でない項目は、理由が空の項目として残し、
// AgentSettingProblems が知らせる。書き間違いで、見張り全体を止めない。
func (n *NotMeasured) UnmarshalTOML(data any) error {
	read := NotMeasured{}
	switch value := data.(type) {
	case map[string]any:
		for name, reason := range value {
			text, _ := reason.(string)
			read[name] = text
		}
	case []any:
		for _, item := range value {
			name, ok := item.(string)
			if !ok {
				return errNotMeasuredForm
			}
			read[name] = ""
		}
	case string:
		read[value] = ""
	default:
		return errNotMeasuredForm
	}
	*n = read
	return nil
}

var errNotMeasuredForm = errors.New(`must be a table of checks and reasons, such as { backup = "made elsewhere" }`)

// AgentSettingProblems は [agent."<id>"] の not_measured・security_packages・awake_with と、[ui] default_view の書き間違いを、
// 1 件 1 行で返す（無ければ空）。起動のログと heartdesk-doctor が同じ文を出す。
// 設定の値は変えず、起動も止めない。
func (cfg *AppConfig) AgentSettingProblems() []string {
	if cfg == nil {
		return nil
	}
	var problems []string
	for _, id := range slices.Sorted(maps.Keys(cfg.Agents)) {
		add := func(key, format string, args ...any) {
			problems = append(problems, fmt.Sprintf("[agent.%q] %s: ", id, key)+fmt.Sprintf(format, args...))
		}
		agent := cfg.Agents[id]
		for _, name := range slices.Sorted(maps.Keys(agent.NotMeasured)) {
			switch {
			case name == attention.CheckReport:
				// 報告が来ないことは、どの台でも見る。外せると、止まったサーバーに気づけない。
				add("not_measured", "%q cannot be left out", name)
			case !attention.Known(name):
				add("not_measured", "unknown check %q (use %s)", name, strings.Join(notMeasurableChecks(), ", "))
			case strings.TrimSpace(agent.NotMeasured[name]) == "":
				add("not_measured", "%q has no reason", name)
			}
		}
		for _, pattern := range agent.SecurityPackages {
			if _, err := path.Match(pattern, ""); err != nil || strings.TrimSpace(pattern) == "" {
				add("security_packages", "%q is not a valid pattern", pattern)
			}
		}
		if len(agent.AwakeWith) > 0 && !agent.Intermittent {
			add("awake_with", "has no effect without intermittent = true")
		}
		for _, other := range agent.AwakeWith {
			if _, known := cfg.Agents[other]; other == id {
				add("awake_with", "%q is this agent itself", other)
			} else if !known {
				add("awake_with", "there is no agent %q", other)
			}
		}
	}
	if view := cfg.UI.DefaultView; view != "" && view != "home" {
		problems = append(problems, fmt.Sprintf("[ui] default_view: unknown view %q (use home, or leave it out)", view))
	}
	return problems
}

// notMeasurableChecks は not_measured に書ける項目の名前（report のほか全部）。
func notMeasurableChecks() []string {
	return slices.DeleteFunc(attention.Checks(), func(name string) bool { return name == attention.CheckReport })
}
