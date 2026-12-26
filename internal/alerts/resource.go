package alerts

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"strings"
)

// ResourceLogColumns は resource CSV の列順（単一情報源）。
// collect.go（package daemon）はこの定数を import して参照する。
// import 方向は daemon -> alerts に統一する。daemon/alerts.go が既に
// internal/alerts を import しているため、alerts 側に const を置き daemon が
// import することで循環（daemon -> alerts -> daemon）を避ける。
const ResourceLogColumns = "timestamp,cpu,mem,disk,swap,load_ratio,temp,self_cpu,self_mem"

// resource CSV の列と指標キーの対応（ResourceLogColumns の順）。
// 旧形式（timestamp,cpu,mem,disk の 4 列）の行も読めるよう、列が無い指標は欠損として扱う。
var resourceColumns = []struct {
	index int
	key   string
}{
	{1, "cpu_percent"},
	{2, "memory_percent"},
	{3, "disk_percent"},
	{4, "swap_percent"},
	{5, "load_ratio"},
	{6, "temp_celsius"},
	{7, "self_cpu_percent"},
	{8, "self_memory_percent"},
}

const resourceMinCols = 4

// parseResourceLine は 1 行を指標キー -> 値に分解する。指標ごとに独立に有効判定し、
// 空欄・列不足・数値でないものはその指標だけ欠損にする（温度や自己指標は取れない環境がある）。
func parseResourceLine(ln string) map[string]float64 {
	out := map[string]float64{}
	parts := strings.Split(ln, ",")
	if len(parts) < resourceMinCols {
		return out
	}
	for _, col := range resourceColumns {
		if col.index >= len(parts) {
			continue
		}
		if v, err := parseFloat(parts[col.index]); err == nil {
			out[col.key] = v
		}
	}
	return out
}

// parseFloat は厳密な float パース（部分一致や空文字を弾く）。
func parseFloat(s string) (float64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	var v float64
	n, err := fmt.Sscanf(s, "%f", &v)
	if err != nil || n != 1 {
		return 0, fmt.Errorf("not a float: %q", s)
	}
	return v, nil
}

// resourceLastLineSuffix は、最後に評価した行の指紋を state.Offsets に置くときのキーの接尾辞。
// resource CSV は collect が上限の行数で先頭を捨てて丸ごと書き直すため、バイトの offset では
// 新しい行を見分けられない（書き直しの前後で大きさが同じだと 0 行になる）。
const resourceLastLineSuffix = "#last_line_fnv64"

// lineFingerprint は 1 行の指紋（FNV-1a 64bit）を返す。
func lineFingerprint(ln string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(ln))
	return int64(h.Sum64())
}

// readResourceNew は resource CSV を毎回全体から読み（上限の行数があるので小さい）、
// 前回最後に評価した行より後ろの行だけを返す。前回の行が見つからない（初回・書き直しで
// 押し出された）ときは全体を返す。戻り値の 2 つ目は、次回のための最後の行の指紋と、その有無。
func readResourceNew(path string, prev int64, hasPrev bool) ([]string, int64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, prev, hasPrev
	}
	defer f.Close()

	var all []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if ln := sc.Text(); strings.TrimSpace(ln) != "" {
			all = append(all, ln)
		}
	}
	if len(all) == 0 {
		return nil, prev, hasPrev
	}
	start := 0
	if hasPrev {
		for i := len(all) - 1; i >= 0; i-- {
			if lineFingerprint(all[i]) == prev {
				start = i + 1
				break
			}
		}
	}
	return all[start:], lineFingerprint(all[len(all)-1]), true
}

// latestValid は行群から指標ごとに最後の有効値を独立に取り出す（last-N-valid）。
// 片方の指標が欠損しても、もう片方は評価できるようにする。
func latestValid(lines []string) map[string]float64 {
	out := map[string]float64{}
	for _, ln := range lines {
		for k, v := range parseResourceLine(ln) {
			out[k] = v
		}
	}
	return out
}

// LocalResource は、見張りの本体が自分で測った値の知らせの条件。Saved は、画面で保存した決まりがあるか。
type LocalResource struct {
	ResolvedThreshold
	Recovery float64 // 0 でなければ、これを下回るまで発報中を保つ
	Saved    bool
}

// LocalResource は、見張りの本体が自分で測った値の知らせ（evaluateResourceAlerts）が使う条件を返す。
// ?api=attention が、見張りの本体の台の線を同じ物にするのにも使う。
func (rules AlertRules) LocalResource(def ResourceMetricDef) LocalResource {
	rule, saved := rules.Rules[def.ID]
	r := LocalResource{ResolvedThreshold: rules.ResourceThresholds.Resolve(LocalServerID, def, rule.Threshold), Saved: saved}
	if saved {
		r.Enabled = r.Enabled && rule.Enabled
		r.SustainSec, r.CooldownSec, r.NotifyRecovery, r.Recovery = rule.SustainSec, rule.CooldownSec, rule.NotifyRecovery, rule.Recovery
	}
	return r
}

// evaluateResourceAlerts は resource CSV のうち前回より後ろの行を読み、
// ResourceMetricDefs の全指標をしきい値で評価する。閾値超過が sustain 秒続いたら発報し、
// 復帰時は notify_recovery に従い復帰通知する。
//
// 有効/無効: resource_thresholds の全体・"local" サーバー設定と、画面ルールの
// enabled の両方を見る。画面ルールが保存されていない指標は既定で有効
// （鳴らない監視は無いのと同じため）。画面で明示的に切った指標だけ止まる。
func evaluateResourceAlerts(logPath string, rules AlertRules, state *AlertState) []string {
	markKey := logPath + resourceLastLineSuffix
	prev, hasPrev := state.Offsets[markKey]
	lines, next, hasNext := readResourceNew(logPath, prev, hasPrev)
	if hasNext {
		state.Offsets[markKey] = next
	}
	// 以前のバイト offset 方式の値は使わないので残さない。
	delete(state.Offsets, logPath)

	values := latestValid(lines)
	now := nowFn()
	var out []string
	for _, def := range ResourceMetricDefs {
		value, ok := values[def.Key]
		if !ok {
			continue
		}
		resolved := rules.LocalResource(def)
		if !resolved.Enabled {
			continue
		}
		sustain, cooldown, notifyRecovery := resolved.SustainSec, resolved.CooldownSec, resolved.NotifyRecovery
		key := def.ID
		active := value >= resolved.Threshold
		if state.Active[key] && resolved.Recovery > 0 && value >= resolved.Recovery {
			// 復旧値が設定されている間は、しきい値を下回っても復旧値未満まで発報中を保つ。
			active = true
		}
		if active {
			snap := snapshotAlertKey(key, state)
			if !state.Active[key] && shouldAlert(key, sustain, cooldown, state, now) {
				msg := fmt.Sprintf("%s: %s（しきい値 %s）", def.Label,
					FormatResourceValue(def, value), FormatResourceValue(def, resolved.Threshold))
				// メールが全宛先で失敗したら Active / LastAlertTime を更新せず、次の評価で再試行する。
				if fired, ok := fireTracked(rules, def.ID, key, state, snap, msg); ok {
					out = append(out, fired)
					state.Active[key] = true
				}
			}
		} else {
			clearBreach(key, state)
			if state.Active[key] && notifyRecovery {
				msg := fmt.Sprintf("%sが正常に戻りました: %s", def.Label, FormatResourceValue(def, value))
				if _, ok := fireDelivered(rules, def.ID, msg); !ok {
					// 復旧通知が届かなかったので Active を残し、次の評価で再試行する。
					log.Printf("alerts: recovery delivery failed for %s; will retry on next evaluation", def.ID)
					continue
				}
				out = append(out, msg)
			}
			state.Active[key] = false
		}
	}
	return out
}
