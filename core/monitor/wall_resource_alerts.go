package monitor

import (
	"fmt"
	"log"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// resourceBreachState はサーバー×指標ごとの超過状態（wall_alert_state.json に保存）。
type resourceBreachState struct {
	Since     string `json:"since,omitempty"`      // 超過開始時刻（RFC3339 JST）
	Active    bool   `json:"active,omitempty"`     // 発報済みで復帰待ち
	LastAlert string `json:"last_alert,omitempty"` // 最終発報時刻
}

// agentResourceValues は agent 報告の system collector から指標キー -> 値を取り出す。
// 取れない指標（センサー無し・スワップ無し等）は欠損として含めない。
func agentResourceValues(record agentReportRecord) map[string]float64 {
	raw := record.Collectors["system"]
	if raw == nil {
		return nil
	}
	sys, ok := decodeSystemCollectorResult(raw)
	if !ok {
		return nil
	}
	values := map[string]float64{
		"cpu_percent":    sys.CPU.UsagePercent,
		"memory_percent": sys.Memory.UsagePercent,
	}
	diskMax, diskOK := 0.0, false
	for _, d := range sys.Disk {
		if d.TotalKB > 0 && (!diskOK || d.UsagePercent > diskMax) {
			diskMax, diskOK = d.UsagePercent, true
		}
	}
	if diskOK {
		values["disk_percent"] = diskMax
	}
	if sys.Swap.TotalKB > 0 {
		values["swap_percent"] = sys.Swap.UsagePercent
	}
	if sys.Host.CPUCores > 0 {
		values["load_ratio"] = sys.Load.Load5 / float64(sys.Host.CPUCores)
	}
	if temp, ok := cpuPackageTempC(sys); ok {
		values["temp_celsius"] = temp
	}
	return values
}

// evaluateResourceThresholdsOnReport は agent 報告のたびに、そのサーバーの資源指標を
// resource_thresholds 設定（alert_rules.json）で判定する。設定に無いサーバーは
// 既定値で有効。超過が sustain 秒続いたら 1 回だけ通知し、復帰でも通知する。
// ntfy が無効な環境では通知の代わりにログへ 1 回だけ残す（黙って捨てない）。
func evaluateResourceThresholdsOnReport(cfg *config.AppConfig, settings WallSettings, record agentReportRecord) {
	values := agentResourceValues(record)
	if len(values) == 0 {
		return
	}
	thresholds, err := alerts.LoadResourceThresholds(alertRulesPath(cfg))
	if err != nil {
		log.Printf("WARN: wall_alerts: resource_thresholds を読めないため既定値で判定します: %v", err)
		thresholds = alerts.ResourceThresholds{}
	}
	rules := LoadAlertRules(cfg).Rules
	label := resolveAgentDisplayLabel(cfg, record.AgentID, record.AgentLabel)
	if label == "" {
		label = record.AgentID
	}

	wallAlertMu.Lock()
	defer wallAlertMu.Unlock()
	st := loadWallAlertStateUnlocked()
	if st.ResourceBreaches == nil {
		st.ResourceBreaches = map[string]resourceBreachState{}
	}
	now := wallAlertNowFn().In(heartdesk.JST())
	changed := false

	for _, def := range alerts.ResourceMetricDefs {
		if def.LocalOnly {
			continue
		}
		value, ok := values[def.Key]
		if !ok {
			continue
		}
		rule := rules[def.ID]
		if !rule.Enabled {
			continue
		}
		resolved := thresholds.Resolve(record.AgentID, def, rule.Threshold)
		if !resolved.Enabled {
			continue
		}
		key := record.AgentID + "|" + def.Key
		breach := st.ResourceBreaches[key]
		if value >= resolved.Threshold {
			if breach.Since == "" {
				breach.Since = now.Format(time.RFC3339)
				changed = true
			}
			since, err := time.Parse(time.RFC3339, breach.Since)
			if err != nil {
				since = now
				breach.Since = now.Format(time.RFC3339)
				changed = true
			}
			cooldownOK := true
			if breach.LastAlert != "" {
				if last, err := time.Parse(time.RFC3339, breach.LastAlert); err == nil &&
					now.Sub(last) < time.Duration(resolved.CooldownSec)*time.Second {
					cooldownOK = false
				}
			}
			if !breach.Active && cooldownOK && now.Sub(since) >= time.Duration(resolved.SustainSec)*time.Second {
				title := fmt.Sprintf("%s: %s", label, def.Label)
				msg := fmt.Sprintf("%s の%sが %s です（しきい値 %s、%s から継続）",
					label, def.Label, alerts.FormatResourceValue(def, value),
					alerts.FormatResourceValue(def, resolved.Threshold), since.Format("01/02 15:04"))
				notifyResourceAlert(settings, title, msg, "high", "warning")
				breach.Active = true
				breach.LastAlert = now.Format(time.RFC3339)
				changed = true
			}
		} else {
			if breach.Active && resolved.NotifyRecovery {
				title := fmt.Sprintf("%s: %sが復帰", label, def.Label)
				msg := fmt.Sprintf("%s の%sが %s に戻りました", label, def.Label, alerts.FormatResourceValue(def, value))
				notifyResourceAlert(settings, title, msg, "default", "white_check_mark")
			}
			if breach.Since != "" || breach.Active {
				breach.Since = ""
				breach.Active = false
				changed = true
			}
		}
		st.ResourceBreaches[key] = breach
	}
	if changed {
		saveWallAlertStateUnlocked(st)
	}
}

func notifyResourceAlert(settings WallSettings, title, msg, priority, tags string) {
	if !settings.NtfyEnabled {
		log.Printf("WARN: wall_alerts: resource alert (ntfy disabled): %s: %s", title, msg)
		return
	}
	if err := SendWallNtfy(settings, title, msg, priority, tags); err != nil {
		log.Printf("WARN: wall_alerts: resource notify failed: %v", err)
	}
}
