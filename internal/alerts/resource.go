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
const ResourceLogColumns = "timestamp,cpu,mem,disk"

// resource CSV の列インデックス（ResourceLogColumns = "timestamp,cpu,mem,disk" に対応）。
const (
	colMem          = 2
	colDisk         = 3
	resourceMinCols = 4
)

// resourceSample は 1 サンプル（mem/disk の有効値）を表す。
type resourceSample struct {
	mem    float64
	memOK  bool
	disk   float64
	diskOK bool
}

// parseResourceLine は 1 行を mem/disk に分解する。mem/disk は独立に有効判定する。
func parseResourceLine(ln string) resourceSample {
	var s resourceSample
	parts := strings.Split(ln, ",")
	if len(parts) < resourceMinCols {
		return s
	}
	if v, err := parseFloat(parts[colMem]); err == nil {
		s.mem, s.memOK = v, true
	}
	if v, err := parseFloat(parts[colDisk]); err == nil {
		s.disk, s.diskOK = v, true
	}
	return s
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

// latestValid は行群から mem/disk それぞれ最後の有効値を独立に取り出す。
// 「mem も disk も両方 OK」を要求する `||`/`&&` ガードを排し、片方が欠損しても
// もう片方は評価できるようにする（last-N-valid）。
func latestValid(lines []string) (mem float64, memOK bool, disk float64, diskOK bool) {
	for _, ln := range lines {
		s := parseResourceLine(ln)
		if s.memOK {
			mem, memOK = s.mem, true
		}
		if s.diskOK {
			disk, diskOK = s.disk, true
		}
	}
	return
}

// evaluateResourceAlerts は resource CSV のうち前回より後ろの行を読み、memory_high /
// disk_high ルールを評価する。閾値超過で発報、復帰時は NotifyRecovery に従い復帰通知。
func evaluateResourceAlerts(logPath string, rules AlertRules, state *AlertState) []string {
	markKey := logPath + resourceLastLineSuffix
	prev, hasPrev := state.Offsets[markKey]
	lines, next, hasNext := readResourceNew(logPath, prev, hasPrev)
	if hasNext {
		state.Offsets[markKey] = next
	}
	// 以前のバイト offset 方式の値は使わないので残さない。
	delete(state.Offsets, logPath)

	mem, memOK, disk, diskOK := latestValid(lines)
	now := nowFn()

	var out []string
	type metric struct {
		ruleID   string
		value    float64
		ok       bool
		defTh    float64
		breached func(v, th float64) string // 発報文言
		recovery string
	}
	metrics := []metric{
		{
			ruleID: "memory_high", value: mem, ok: memOK, defTh: 90,
			breached: func(v, th float64) string {
				return fmt.Sprintf("メモリ使用率が高騰しています: %.1f%%", v)
			},
			recovery: "メモリ使用率が正常に戻りました",
		},
		{
			ruleID: "disk_high", value: disk, ok: diskOK, defTh: 92,
			breached: func(v, th float64) string {
				return fmt.Sprintf("ディスク使用率が高騰しています: %d%%", int(v))
			},
			recovery: "ディスク使用率が正常に戻りました",
		},
	}

	for _, m := range metrics {
		rule, defined := rules.Rules[m.ruleID]
		if !defined || !rule.Enabled || !m.ok {
			continue
		}
		th := rule.Threshold
		if th == 0 {
			th = m.defTh
		}
		key := m.ruleID
		active := m.value >= th
		if active {
			snap := snapshotAlertKey(key, state)
			if !state.Active[key] && shouldAlert(key, rule.SustainSec, rule.CooldownSec, state, now) {
				// メールが全宛先で失敗したら Active / LastAlertTime を更新せず、次の評価で再試行する。
				if msg, ok := fireTracked(rules, m.ruleID, key, state, snap, m.breached(m.value, th)); ok {
					out = append(out, msg)
					state.Active[key] = true
				}
			}
		} else {
			clearBreach(key, state)
			if state.Active[key] && rule.NotifyRecovery {
				msg, ok := fireDelivered(rules, m.ruleID, m.recovery)
				if !ok {
					// 復旧通知が届かなかったので Active を残し、次の評価で再試行する。
					log.Printf("alerts: recovery delivery failed for %s; will retry on next evaluation", m.ruleID)
					continue
				}
				out = append(out, msg)
			}
			state.Active[key] = false
		}
	}
	return out
}
