package monitor

import (
	"encoding/json"
	"os"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 資源の線と秒数。報告ごとの知らせの判定（evaluateResourceThresholdsOnReport）と「いま手を打つこと」が、同じ関数で決める。
// 違う線で見ると、知らせが鳴っているのに「手を打つことはありません」と出る。

// resourceRules は、資源の線を決める alert_rules.json の中身。
type resourceRules struct {
	report     map[string]AlertRuleConfig // 報告ごとの知らせの決まり（書いていない物は、初めの値）
	thresholds alerts.ResourceThresholds
	local      alerts.AlertRules // 見張りの本体が自分で測った値の知らせの決まり（書いてある物だけ）
}

// loadResourceRules は、cfg の alert_rules.json を 1 回だけ読む。err は resource_thresholds を読めなかったとき。
// そのときも、読めた分と組み込みの値で決められる物を返す。
func loadResourceRules(cfg *config.AppConfig) (resourceRules, error) {
	alertRulesMu.RLock()
	raw, err := os.ReadFile(alertRulesPath(cfg))
	alertRulesMu.RUnlock()

	r := resourceRules{report: parseAlertRules(raw).Rules}
	if json.Unmarshal(raw, &r.local) != nil {
		r.local = alerts.AlertRules{}
	}
	if os.IsNotExist(err) {
		return r, nil
	}
	if err == nil {
		r.thresholds, err = alerts.ParseResourceThresholds(raw)
	}
	return r, err
}

// onReport は、報告ごとの知らせの判定が、その台のその指標に使う条件。Enabled は、その知らせが「入」か。
func (r resourceRules) onReport(agentID string, def alerts.ResourceMetricDef) alerts.ResolvedThreshold {
	rule := r.report[def.ID]
	resolved := r.thresholds.Resolve(agentID, def, rule.Threshold)
	resolved.Enabled = resolved.Enabled && rule.Enabled
	return resolved
}

// localServices は、見張りの本体が、自分で止まったかを見て知らせるサービス。
var localServices = []string{"nginx", "mariadb"}

// attentionLevels は、1 台の線を決める。rules は、受け口がその台の報告に使う設定の決まり。
//
// 見張りの本体の台（host）は、報告のほかに、本体が自分で測った値でも知らせが鳴る（evaluateResourceAlerts）。
// どちらが鳴っても件があるように、線は低い方、秒数は短い方を使う（知らせが切なら、もう片方の値）。戻る線は、画面で
// 保存した値。
// own は、その知らせが使う、見張り自身の設定の決まり。
func attentionLevels(rules, own resourceRules, agentID string, host bool) map[string]attention.Level {
	levels := map[string]attention.Level{}
	for _, def := range alerts.ResourceMetricDefs {
		if def.LocalOnly {
			continue
		}
		on := rules.onReport(agentID, def)
		level := attention.Level{RuleID: def.ID, On: on.Enabled, Threshold: on.Threshold, Sustain: seconds(on.SustainSec), Bridge: seconds(on.SustainSec)}
		if host {
			local := own.local.LocalResource(def)
			if local.Enabled && (!level.On || local.Threshold < level.Threshold) {
				level.Threshold = local.Threshold
			}
			if sustain := seconds(local.SustainSec); (local.Enabled || local.Saved) && (!level.On || sustain < level.Sustain) {
				level.Sustain = sustain
			}
			level.Recovery = local.Recovery
			level.On = level.On || local.Enabled
		}
		levels[def.Key] = level
	}
	if host {
		for _, name := range localServices {
			id := "service_down_" + name
			levels[id] = attention.Level{RuleID: id, On: own.local.Rules[id].Enabled}
		}
	}
	return levels
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

// resourceRuleFiles は、alert_rules.json をファイルごとに 1 回だけ読む（台の数だけ読み直さない）。
type resourceRuleFiles map[string]resourceRules

func (files resourceRuleFiles) of(cfg *config.AppConfig) resourceRules {
	path := alertRulesPath(cfg)
	r, read := files[path]
	if !read {
		r, _ = loadResourceRules(cfg) // 読めないことは、報告を受けたときの判定がログに残す
		files[path] = r
	}
	return r
}
