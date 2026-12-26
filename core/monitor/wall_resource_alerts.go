package monitor

import (
	"cmp"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// resourceBreachState はサーバー×指標ごとの超過状態（wall_alert_state.json に保存）。
type resourceBreachState struct {
	Since     string `json:"since,omitempty"`      // 超過開始時刻（RFC3339 JST）
	Unread    string `json:"unread,omitempty"`     // 発報の前に測れなくなった時刻。測れたら消す
	Active    bool   `json:"active,omitempty"`     // 発報済みで復帰待ち
	LastAlert string `json:"last_alert,omitempty"` // 最終発報時刻
	Seen      string `json:"seen,omitempty"`       // 発報の前に、最後に超えていた時刻（agent_resources の指標だけ）
	Gone      string `json:"gone,omitempty"`       // 報告から消えた時刻（外したドライブ。1 つずつ見るディスクだけ）。戻ったら消す

	// 超えたと決めた時の値・しきい値・場所（ディスクだけ）と、その値を測った時刻。agent_resources の指標だけ、
	// 発報済みの間だけ残す。
	// スケジューラが知らせの文に使う（resource_events.go）。
	Value   float64 `json:"value,omitempty"`
	Limit   float64 `json:"limit,omitempty"`
	Where   string  `json:"where,omitempty"`
	ValueAt string  `json:"value_at,omitempty"`
}

// resourceUnreadLimit より長く測れなかった指標は、超えたままだったとみなさない。
const resourceUnreadLimit = attention.UnreadLimit

// resourceUnreadFor は、続いた時間を数え直すまでの、測れなかった長さ。
func resourceUnreadFor(r alerts.ResolvedThreshold) time.Duration {
	return max(resourceUnreadLimit, time.Duration(r.SustainSec)*time.Second)
}

// agentResourceValues は agent 報告の system collector から指標キー -> 値を取り出す。
// 取れない指標（収集の失敗・欄の欠け・センサー無し・スワップ無し等）は欠損として含めない。
// 0 として渡すと、超えたままの指標を「戻った」と知らせてしまう。
func agentResourceValues(record agentReportRecord) map[string]float64 {
	raw := record.Collectors["system"]
	if raw == nil {
		return nil
	}
	sys, ok := decodeSystemCollectorResult(raw)
	if !ok {
		return nil
	}
	values := map[string]float64{}
	if sys.CPU.UsagePercent != nil {
		values["cpu_percent"] = *sys.CPU.UsagePercent
	}
	if sys.Memory.UsagePercent != nil {
		values["memory_percent"] = *sys.Memory.UsagePercent
	}
	if disks := diskReadings(sys); len(disks) > 0 {
		values["disk_percent"] = disks[0].value
	}
	if sys.Swap.TotalKB > 0 {
		values["swap_percent"] = sys.Swap.UsagePercent
	}
	if sys.Host.CPUCores > 0 && sys.Load.Load5 != nil {
		values["load_ratio"] = *sys.Load.Load5 / float64(sys.Host.CPUCores)
	}
	if temp, ok := cpuPackageTempC(sys); ok {
		values["temp_celsius"] = temp
	}
	return values
}

// resourceReading は、しきい値と比べる 1 つの値。
type resourceReading struct {
	def   alerts.ResourceMetricDef
	key   string // resource_breaches のキー（サーバー|指標、ディスクを 1 つずつ見る時は サーバー|指標|場所）
	where string // ディスクの場所。1 つずつ見る時だけ
	value float64
	ok    bool
}

// maxDisksPerAgent は、1 台で 1 つずつ見るディスクの数（使用率の高い順）。報告の行の数は端末が決められる。
const maxDisksPerAgent = 16

// goneDiskKeep は、報告から消えたディスクの記録を残す長さ。すぐ消すと、抜き差しするたびに、同じドライブを
// 初めて見る物として知らせてしまう。
const goneDiskKeep = attention.GoneDiskKeep

// diskReadings は、大きさの分かるディスクを、使用率の高い順に返す。同じ場所は 1 つにまとめる。
func diskReadings(sys systemCollectorResult) []resourceReading {
	var out []resourceReading
	for _, d := range sys.Disk {
		if d.TotalKB > 0 {
			out = append(out, resourceReading{where: cleanStateText(d.MountPoint, 64), value: d.UsagePercent, ok: true})
		}
	}
	slices.SortStableFunc(out, func(a, b resourceReading) int { return cmp.Compare(b.value, a.value) })
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(r resourceReading) bool {
		again := seen[r.where]
		seen[r.where] = true
		return again
	})
}

// resourceReadings は、この報告でしきい値と比べる値を並べる。
//
// ディスクは、ふだんは 1 台でいちばん埋まっている 1 つだけを見る。told（LINE とメールでも知らせる指標）に
// ある時は 1 つずつ見る。まとめて見ると、いつも埋まっているドライブが 1 つある PC で、ほかのドライブが
// 満杯になっても知らせが出ない。
//
// 1 つずつ見る時は、超えている途中の物（breaches）を先に選ぶ。使用率の順だけで選ぶと、空きを作ったディスクが
// 選ばれなくなり、「戻った」ことに気づけない。
func resourceReadings(record agentReportRecord, told []alerts.ResourceMetricDef, breaches map[string]resourceBreachState) []resourceReading {
	values := agentResourceValues(record)
	var out []resourceReading
	for _, def := range alerts.ResourceMetricDefs {
		if def.LocalOnly {
			continue
		}
		key := record.AgentID + "|" + def.Key
		if def.Key == diskMetricKey && slices.Contains(told, def) {
			sys, _ := decodeSystemCollectorResult(record.Collectors["system"])
			disks := diskReadings(sys)
			for i := range disks {
				disks[i].def, disks[i].key = def, key+"|"+disks[i].where
			}
			over := func(r resourceReading) int {
				if b := breaches[r.key]; b.Since != "" || b.Active {
					return 0
				}
				return 1
			}
			slices.SortStableFunc(disks, func(a, b resourceReading) int { return over(a) - over(b) })
			out = append(out, disks[:min(len(disks), maxDisksPerAgent)]...)
			continue
		}
		value, ok := values[def.Key]
		out = append(out, resourceReading{def: def, key: key, value: value, ok: ok})
	}
	return out
}

const diskMetricKey = "disk_percent"

// noteGoneDisks は、この報告に無いディスクの記録を片付ける。変えたら true。
//
//   - 見方を変える前の記録（1 つずつ見ているのに場所が無い・その逆）は、すぐ消す
//   - 外したドライブの記録は、消えた時刻を付けて goneDiskKeep の間だけ残す。付いている間は知らせない
//     （resource_events.go）。戻ったら続きから数えるので、抜き差しだけでは鳴り直さない
//
// ディスクが 1 つも読めなかった報告では、何もしない。
func (st *wallAlertState) noteGoneDisks(agentID string, readings []resourceReading, now time.Time) bool {
	prefix, seen, each := agentID+"|"+diskMetricKey, map[string]bool{}, false
	for _, r := range readings {
		if r.def.Key == diskMetricKey {
			seen[r.key], each = true, r.key != prefix
		}
	}
	if len(seen) == 0 {
		return false
	}
	changed := false
	var gone []string
	for key, breach := range st.ResourceBreaches {
		if (key != prefix && !strings.HasPrefix(key, prefix+"|")) || seen[key] {
			continue
		}
		if breach.Gone == "" {
			breach.Gone = now.Format(time.RFC3339)
			st.ResourceBreaches[key] = breach
			changed = true
		}
		since, err := time.Parse(time.RFC3339, breach.Gone)
		if !each || key == prefix || err != nil || now.Sub(since) >= goneDiskKeep ||
			(!breach.Active && breach.Since == "" && breach.LastAlert == "") {
			delete(st.ResourceBreaches, key)
			changed = true
			continue
		}
		gone = append(gone, key)
	}
	// 端末が名前を変え続けても、記録が増え続けないようにする（古い物から消す）。
	slices.SortFunc(gone, func(a, b string) int {
		return cmp.Or(cmp.Compare(st.ResourceBreaches[b].Gone, st.ResourceBreaches[a].Gone), cmp.Compare(a, b))
	})
	for _, key := range gone[min(len(gone), maxDisksPerAgent):] {
		delete(st.ResourceBreaches, key)
	}
	return changed
}

// evaluateResourceThresholdsOnReport は agent 報告のたびに、そのサーバーの資源指標を
// resource_thresholds 設定（alert_rules.json）で判定する。設定に無いサーバーは
// 既定値で有効。超過が sustain 秒続いたら 1 回だけ通知し、復帰でも通知する。
// ntfy が無効な環境では通知の代わりにログへ 1 回だけ残す（黙って捨てない）。
func evaluateResourceThresholdsOnReport(cfg *config.AppConfig, settings WallSettings, record agentReportRecord) {
	// 遅れて届いた古い値では判定しない。いまは下がっているのに「超えた」、いまも超えているのに
	// 「戻った」と知らせてしまう。
	if record.Collectors["system"] == nil || hasNewerCollector(record, "system") {
		return
	}
	rules, err := loadResourceRules(cfg)
	if err != nil {
		log.Printf("WARN: wall_alerts: resource_thresholds を読めないため既定値で判定します: %v", err)
	}
	// told は、LINE とメールでも知らせる指標（[alerts] agent_resources）。書いていない指標の数え方は、前から変えない。
	told := alerts.AgentResourceMetrics(cfg)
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
	readings := resourceReadings(record, told, st.ResourceBreaches)
	changed := st.noteGoneDisks(record.AgentID, readings, now)
	silence := agentSilenceThreshold(cfg.EffectiveAgentType(record.AgentID, record.AgentType), cfg)

	for _, r := range readings {
		def, key, value := r.def, r.key, r.value
		if !r.ok {
			// 測れなくなった時刻だけを覚え、続いているかは次に測れたときに決める（下）。
			if breach := st.ResourceBreaches[key]; breach.Since != "" && !breach.Active && breach.Unread == "" {
				breach.Unread = now.Format(time.RFC3339)
				st.ResourceBreaches[key] = breach
				changed = true
			}
			continue
		}
		resolved := rules.onReport(record.AgentID, def)
		what := def.Label
		if r.where != "" {
			what += "「" + r.where + "」"
		}
		breach := st.ResourceBreaches[key]
		tell := slices.Contains(told, def)
		if breach.Gone != "" { // 外したドライブが戻った
			breach.Gone = ""
			st.ResourceBreaches[key] = breach
			changed = true
		}
		if !resolved.Enabled {
			// 切ってある間の上がり下がりは見ていない。記録を残すと、入れ直した時に、もう下がった物を「超えた
			// まま」と知らせ、新しく超えた物は知らせない。
			if tell && (breach.Since != "" || breach.Active) {
				st.ResourceBreaches[key] = resourceBreachState{LastAlert: breach.LastAlert}
				changed = true
			}
			continue
		}
		if tell && !breach.Active {
			// 報告そのものが長く空いたら（眠っていた PC・外したドライブなど）、その間を「続いた時間」に数えない。
			// 報告の間隔が 1 時間より長いサーバーでは、「止まった」とみなす長さまでは空いたことにしない。
			if t, err := time.Parse(time.RFC3339, breach.Seen); err == nil && now.Sub(t) >= max(resourceUnreadFor(resolved), silence) {
				breach.Since, breach.Seen = "", ""
				changed = true
			}
			if value >= resolved.Threshold {
				breach.Seen = now.Format(time.RFC3339)
				changed = true
			}
		}
		if breach.Unread != "" {
			// 長く測れなかったら、数え直す。残すと、測れない日が続いたあとの 1 回目で「3 日前から継続」と
			// 知らせてしまう。短い失敗では数え直さない。数え直すと、ときどき失敗する機械で、いつまでも
			// 知らせが出ない。
			if t, err := time.Parse(time.RFC3339, breach.Unread); err != nil || now.Sub(t) >= resourceUnreadFor(resolved) {
				breach.Since = ""
			}
			breach.Unread = ""
			changed = true
		}
		if value >= resolved.Threshold {
			at := newCollectorStamp(record.ReceivedAt, record.ReportedAt).shownAt().Format(time.RFC3339)
			if tell && breach.Active && breach.Value == 0 {
				// agent_resources を書く前から超えていた。LINE には初めて知らせるので、いまの値を入れておく。
				breach.Value, breach.Limit, breach.Where, breach.ValueAt = value, resolved.Threshold, r.where, at
				changed = true
			}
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
				title := fmt.Sprintf("%s: %s", label, what)
				msg := fmt.Sprintf("%s の%sが %s です（しきい値 %s、%s から継続）",
					label, what, alerts.FormatResourceValue(def, value),
					alerts.FormatResourceValue(def, resolved.Threshold), since.Format("01/02 15:04"))
				st.addResourceAlert(cfg, settings, title, msg, "high", "warning")
				breach.Active, breach.Seen = true, ""
				breach.LastAlert = now.Format(time.RFC3339)
				if tell {
					breach.Value, breach.Limit, breach.Where, breach.ValueAt = value, resolved.Threshold, r.where, at
				}
				changed = true
			}
		} else {
			if breach.Active && resolved.NotifyRecovery {
				title := fmt.Sprintf("%s: %sが復帰", label, what)
				msg := fmt.Sprintf("%s の%sが %s に戻りました", label, what, alerts.FormatResourceValue(def, value))
				st.addResourceAlert(cfg, settings, title, msg, "default", "white_check_mark")
			}
			if breach.Since != "" || breach.Active {
				breach = resourceBreachState{LastAlert: breach.LastAlert}
				changed = true
			}
		}
		st.ResourceBreaches[key] = breach
	}
	if changed {
		if err := saveWallAlertStateUnlocked(st); err != nil {
			log.Printf("WARN: wall_alerts: save state failed: %v", err)
		}
	}
}

// addResourceAlert は知らせを送る列へ入れる。届くまでの送り直しと、もう 1 台の中央が知らせて
// いる間の控えは、ほかの知らせと同じ（wallAlertState.add）。
func (st *wallAlertState) addResourceAlert(cfg *config.AppConfig, settings WallSettings, title, msg, priority, tags string) {
	if !settings.NtfyEnabled {
		log.Printf("WARN: wall_alerts: resource alert (ntfy disabled): %s: %s", title, msg)
		return
	}
	st.add(cfg, title, msg, priority, tags)
}
