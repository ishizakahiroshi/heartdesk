package attention

import (
	"cmp"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

// サービス・メモリ・ディスク・動きの重さの値の読み方。判定（check_*.go）と「いつから」の記録（history.go）が、
// 同じ読み方をするための物。読めない値・欠けた欄は、0 とも正常とも読まない。

// 報告に入っている収集の名前。
const (
	collectorSystem   = "system"
	collectorServices = "services"
	collectorUpdates  = "updates"
	// collectorSchedule は、変わったときだけ送る設定の台が、毎回の報告に付ける合図。
	collectorSchedule = "agent_schedule"
)

// 資源の指標の名前。internal/alerts の ResourceMetricDefs の Key と同じ（ずれは core/monitor の試験で見る）。
const (
	MetricMemory = "memory_percent"
	MetricDisk   = "disk_percent"
	MetricCPU    = "cpu_percent"
	MetricSwap   = "swap_percent"
	MetricLoad   = "load_ratio"
	MetricTemp   = "temp_celsius"
)

// loadMetrics は、動きの重さで見る指標（並べて書くときの順）。
var loadMetrics = []string{MetricCPU, MetricSwap, MetricLoad, MetricTemp}

// systemReading は、system の値から読んだ物。
type systemReading struct {
	metrics map[string]float64 // ディスクのほかの指標。読めなかった指標は入れない
	absent  map[string]bool    // この台に無いと分かった指標（スワップの大きさが 0）
	disk    diskReading
}

// diskReading は、ディスクの場所ごとの使用率。
type diskReading struct {
	places map[string]float64 // 読めた場所（名前 → 使用率）
	unread map[string]bool    // 一覧にあるのに、使用率を読めなかった場所
	uses   map[string]DayUse  // 使用と空きの両方を読めた場所（測った時刻は入れない）
}

// listed は、場所の一覧を読めたか。
func (d diskReading) listed() bool { return len(d.places)+len(d.unread) > 0 }

// names は、一覧にある場所の名前。
func (d diskReading) names() []string {
	return slices.AppendSeq(slices.Collect(maps.Keys(d.places)), maps.Keys(d.unread))
}

// measured は、一覧にある場所の全部の、使用と空きを読めたか。
func (d diskReading) measured() bool {
	return d.listed() && !slices.ContainsFunc(d.names(), func(name string) bool { _, ok := d.uses[name]; return !ok })
}

// readSystem は system の値を読む。失敗の報告・null では、何も読めなかったことにする。
//
// メモリの 0% は、端末が全体の量を読めなかったときの値（動いている機械の使用率は 0 にならない）なので、読めなかった物とする。
// スワップと温度は、無い台がある。読めた指標だけを入れ、無い物を 0 にしない。
func readSystem(raw json.RawMessage) systemReading {
	out := systemReading{metrics: map[string]float64{}, absent: map[string]bool{}}
	sys, ok := ReadSystem(raw)
	if !ok {
		return out
	}
	if v := sys.CPU.UsagePercent; v != nil {
		out.metrics[MetricCPU] = *v
	}
	if v := sys.Memory.UsagePercent; v != nil && *v > 0 {
		out.metrics[MetricMemory] = *v
	}
	if v := sys.Load.Load5; v != nil && sys.Host.CPUCores > 0 {
		out.metrics[MetricLoad] = *v / float64(sys.Host.CPUCores)
	}
	if v, ok := sys.PackageTemp(); ok {
		out.metrics[MetricTemp] = v
	}
	if CollectorObject(raw, "swap") {
		var swap struct {
			Swap struct {
				TotalKB      *int64   `json:"total_kb"`
				UsagePercent *float64 `json:"usage_percent"`
			} `json:"swap"`
		}
		if json.Unmarshal(raw, &swap) == nil && swap.Swap.TotalKB != nil {
			if *swap.Swap.TotalKB <= 0 {
				out.absent[MetricSwap] = true
			} else if v := swap.Swap.UsagePercent; v != nil {
				out.metrics[MetricSwap] = *v
			}
		}
	}
	out.disk = readDisk(raw)
	return out
}

func readDisk(raw json.RawMessage) diskReading {
	out := diskReading{places: map[string]float64{}, unread: map[string]bool{}, uses: map[string]DayUse{}}
	places, ok := ReadDisks(raw)
	if !ok {
		return out
	}
	for _, p := range places {
		name := cmp.Or(p.MountPoint, "?") // 名前の無い場所も、使用率は見る
		if sized := p.TotalKB == nil || *p.TotalKB > 0; sized && p.UsedKB != nil && p.AvailableKB != nil {
			use := DayUse{UsedKB: *p.UsedKB, AvailKB: *p.AvailableKB}
			if old, twice := out.uses[name]; use.valid() && (!twice || use.AvailKB < old.AvailKB) {
				out.uses[name] = use
			}
		}
		switch {
		case p.TotalKB != nil && *p.TotalKB <= 0:
			// 大きさの無い場所は、使い切ることが無い（知らせの判定も見ない）。
		case p.TotalKB == nil || p.UsagePercent == nil:
			out.unread[name] = true
		default:
			out.places[name] = max(*p.UsagePercent, out.places[name])
		}
	}
	return out
}

// answer は、ディスクの答えに使う場所を返す。線を超えている場所があれば、その中でいちばん埋まった場所（over=true）、
// 無ければ、全部の中でいちばん埋まった場所。held は、その場所がもう件になっているか（なっていれば、戻る線で見る）。
// 使用率を読めなかった場所が残っていれば、もう件になっている場所があるときだけ答えになる（ok。読めなかった場所が
// いっぱいかもしれないので、正常とは言えない。線を超えたばかりの場所があっても同じ）。
func (d diskReading) answer(level Level, held func(place string) bool) (place string, over, ok bool) {
	for _, name := range slices.Sorted(maps.Keys(d.places)) {
		v := d.places[name]
		if o := level.over(v, held(name)); place == "" || o && !over || o == over && v > d.places[place] {
			place, over = name, o
		}
	}
	return place, over, place != "" && (len(d.unread) == 0 || held(place))
}

// over は、value が線を超えているか。held（もう件にした）なら、戻る線を下回るまでは超えたままとみなす。
func (l Level) over(value float64, held bool) bool {
	return l.Threshold > 0 && value >= l.Threshold || held && l.Recovery > 0 && value >= l.Recovery
}

// loadAnswers は、動きの重さの答えに使える値が、この報告にあるか。
//
// CPU の値はどの端末も送るので、CPU を見る設定なのに無ければ、読めなかった物とする。スワップ・温度・負荷は、送らない台がある
// （スワップの無い台・センサーの無い台・PC）。それしか見ない設定で 1 つも無いときは、CPU が読めていれば「この台に無い」と
// 分かる。負荷だけは、サーバーにはいつもあるので、読めなかった物とする。
func loadAnswers(metrics map[string]float64, levels map[string]Level) bool {
	_, cpu := metrics[MetricCPU]
	if levels[MetricCPU].On {
		return cpu
	}
	for _, name := range loadMetrics {
		if _, read := metrics[name]; read && levels[name].On {
			return true
		}
	}
	return cpu && !levels[MetricLoad].On
}

// サービスの状態の言葉（systemctl is-active の答え）。
const (
	serviceActive  = "active"
	serviceUnknown = "unknown"
)

// readServices は services の値から、サービスの名前 → 状態を読む。1 つも名前が無ければ ok=false
// （見る名前が設定に無い台は、空の一覧か null を送る）。状態の欄の無い物・一覧の並びにだけある物は unknown にする。
func readServices(raw json.RawMessage) (states map[string]string, ok bool) {
	if !CollectorObject(raw, "services", "order") {
		return nil, false
	}
	var report struct {
		Services map[string]struct {
			Status string `json:"status"`
		} `json:"services"`
		Order []string `json:"order"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return nil, false
	}
	states = make(map[string]string, len(report.Services))
	for _, name := range report.Order {
		states[name] = serviceUnknown
	}
	for name, service := range report.Services {
		states[name] = serviceUnknown
		if status := strings.TrimSpace(service.Status); status != "" {
			states[name] = status
		}
	}
	return states, len(states) > 0
}

// badService は、止まっている（動いていると言えない）状態か。unknown は、止まっているとも動いているとも言えない。
func badService(status string) bool { return status != serviceActive && status != serviceUnknown }

// allKnown は、全部のサービスの状態が分かったか。
func allKnown(states map[string]string) bool {
	for _, status := range states {
		if status == serviceUnknown {
			return false
		}
	}
	return len(states) > 0
}

// PendingSecurity は updates の値から、残っているセキュリティ更新の数を返す。配布元がセキュリティの修正と印を付けた物と、
// 名前が patterns（[agent."<id>"] security_packages）のどれかに合う物を数える。一覧を読めていなければ ok=false。
func PendingSecurity(raw json.RawMessage, patterns []string) (n int, ok bool) {
	if !CollectorObject(raw, "update_count") {
		return 0, false
	}
	var report struct {
		Count  int      `json:"update_count"`
		List   []string `json:"update_list"`
		Status string   `json:"update_list_status"`
	}
	if json.Unmarshal(raw, &report) != nil || report.Status == "error" || report.Count < 0 || report.Count > 0 && len(report.List) == 0 {
		return 0, false
	}
	for _, line := range report.List {
		name, _, _ := strings.Cut(line, "/")
		named := slices.ContainsFunc(patterns, func(p string) bool { hit, err := path.Match(p, name); return err == nil && hit })
		if named || len(SecurityUpdates([]string{line})) > 0 {
			n++
		}
	}
	return n, true
}

// receivedAt は受け取った時刻。分からなければ、測った時刻。
func (s Sample) receivedAt() time.Time {
	if s.ReceivedAt.IsZero() {
		return s.MeasuredAt
	}
	return s.ReceivedAt
}

// recent は、t に測った値が、at の時点で limit より古くないか。先の時刻は、時計がおかしいので使わない。
func recent(at, t time.Time, limit time.Duration) bool {
	return !t.IsZero() && at.Sub(t) <= limit && !t.After(at.Add(futureMargin))
}
