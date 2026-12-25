package monitor

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// WallServerMetrics carries the extended per-server metrics decoded from the
// heartpost system collector. Every field is a pointer: nil means the agent
// did not report it (older agents omit thermal/battery/network_io), and the
// frontend hides the row instead of showing a fake zero.
type WallServerMetrics struct {
	Load1  *float64 `json:"load1,omitempty"`
	Load5  *float64 `json:"load5,omitempty"`
	Load15 *float64 `json:"load15,omitempty"`

	MemUsedKB      *int64 `json:"mem_used_kb,omitempty"`
	MemTotalKB     *int64 `json:"mem_total_kb,omitempty"`
	MemAvailableKB *int64 `json:"mem_available_kb,omitempty"`

	SwapPercent *float64 `json:"swap_percent,omitempty"`
	SwapUsedKB  *int64   `json:"swap_used_kb,omitempty"`
	SwapTotalKB *int64   `json:"swap_total_kb,omitempty"`

	// Root disk (mount_point == "/") actual sizes.
	DiskUsedKB      *int64 `json:"disk_used_kb,omitempty"`
	DiskTotalKB     *int64 `json:"disk_total_kb,omitempty"`
	DiskAvailableKB *int64 `json:"disk_available_kb,omitempty"`

	UptimeSeconds *int64 `json:"uptime_seconds,omitempty"`

	// Network totals are cumulative counters since boot, summed over the
	// reported interfaces. Per-interface values are kept alongside.
	NetworkRxBytes    *int64                 `json:"network_rx_bytes,omitempty"`
	NetworkTxBytes    *int64                 `json:"network_tx_bytes,omitempty"`
	NetworkInterfaces []WallNetworkInterface `json:"network_interfaces,omitempty"`

	CPUPackageTempC *float64     `json:"cpu_package_temp_c,omitempty"`
	Battery         *WallBattery `json:"battery,omitempty"`
}

// WallNetworkInterface is one interface's cumulative rx/tx counters.
type WallNetworkInterface struct {
	Interface string `json:"interface"`
	RxBytes   int64  `json:"rx_bytes"`
	TxBytes   int64  `json:"tx_bytes"`
}

// WallBattery mirrors the optional battery section of the system collector.
// Capacity/health are float so agents may send either ints or decimals.
type WallBattery struct {
	Status          string   `json:"status,omitempty"`
	CapacityPercent *float64 `json:"capacity_percent,omitempty"`
	CycleCount      *int64   `json:"cycle_count,omitempty"`
	HealthPercent   *float64 `json:"health_percent,omitempty"`
}

func f64p(v float64) *float64 { return &v }
func i64p(v int64) *int64     { return &v }

// buildWallServerMetrics converts a decoded system collector report into the
// wall API metrics shape. It returns nil when nothing usable was reported.
func buildWallServerMetrics(sys systemCollectorResult) *WallServerMetrics {
	m := &WallServerMetrics{}
	// Windows には load average が無い。0 と出すと、測った値に見える。
	if sys.Host.OSName != "Windows" {
		m.Load1 = f64p(round2(sys.Load.Load1))
		m.Load5 = f64p(round2(sys.Load.Load5))
		m.Load15 = f64p(round2(sys.Load.Load15))
	}
	if sys.Memory.TotalKB > 0 {
		m.MemUsedKB = i64p(sys.Memory.UsedKB)
		m.MemTotalKB = i64p(sys.Memory.TotalKB)
		m.MemAvailableKB = i64p(sys.Memory.AvailableKB)
	}
	if sys.Swap.TotalKB > 0 {
		m.SwapPercent = f64p(round1(sys.Swap.UsagePercent))
		m.SwapUsedKB = i64p(sys.Swap.UsedKB)
		m.SwapTotalKB = i64p(sys.Swap.TotalKB)
	}
	for _, d := range sys.Disk {
		if d.MountPoint == "/" && d.TotalKB > 0 {
			m.DiskUsedKB = i64p(d.UsedKB)
			m.DiskTotalKB = i64p(d.TotalKB)
			m.DiskAvailableKB = i64p(d.AvailableKB)
			break
		}
	}
	if sys.Uptime.UptimeSeconds > 0 {
		m.UptimeSeconds = i64p(sys.Uptime.UptimeSeconds)
	}
	if len(sys.NetworkIO) > 0 {
		var rx, tx int64
		for _, n := range sys.NetworkIO {
			rx += n.RxBytes
			tx += n.TxBytes
			m.NetworkInterfaces = append(m.NetworkInterfaces, WallNetworkInterface{
				Interface: n.Interface,
				RxBytes:   n.RxBytes,
				TxBytes:   n.TxBytes,
			})
		}
		m.NetworkRxBytes = i64p(rx)
		m.NetworkTxBytes = i64p(tx)
	}
	if temp, ok := cpuPackageTempC(sys); ok {
		m.CPUPackageTempC = f64p(round1(temp))
	}
	if sys.Battery != nil && sys.Battery.Present {
		b := &WallBattery{Status: sys.Battery.Status}
		if sys.Battery.CapacityPercent != nil {
			b.CapacityPercent = f64p(round1(*sys.Battery.CapacityPercent))
		}
		if sys.Battery.CycleCount != nil {
			b.CycleCount = i64p(*sys.Battery.CycleCount)
		}
		if sys.Battery.HealthPercent != nil {
			b.HealthPercent = f64p(round1(*sys.Battery.HealthPercent))
		}
		m.Battery = b
	}
	return m
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// --- Sibling activity metrics ---------------------------------------------
//
// An external aggregator (outside heartdesk) may drop a sibling_metrics.json
// file into the data directory:
//
//	<HEARTDESK_DATA_DIR>/json/sibling_metrics.json
//	(i.e. heartdesk.Path("data/json/sibling_metrics.json"), next to
//	wall_settings.json)
//
// Schema:
//
//	{"generated_at":"RFC3339","source":"string","siblings":[
//	  {"id":"alpha","name":"Alpha","last_activity_at":"RFC3339 or null",
//	   "activity_today":0,"activity_7d":0,"in_progress":null,
//	   "done_7d":null,"note":""}]}
//
// A null field means the source could not determine it; the UI shows "—"
// rather than a fake zero. A missing or corrupt file hides the whole
// section. Data older than siblingMetricsStaleAfter is marked stale.

const siblingMetricsStaleAfter = 2 * time.Hour

// siblingMetricsPath is a var so tests can point it at a temp file.
var siblingMetricsPath = func() string {
	return heartdesk.Path("data/json/sibling_metrics.json")
}

// WallSiblingMetrics is the sibling section of the wall summary response.
type WallSiblingMetrics struct {
	GeneratedAt string        `json:"generated_at"`
	Source      string        `json:"source,omitempty"`
	Stale       bool          `json:"stale"`
	Siblings    []WallSibling `json:"siblings"`
}

// WallSibling is one sibling agent's activity summary. Pointer fields stay
// nil (JSON null) when the aggregator reported null.
type WallSibling struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	LastActivityAt *string `json:"last_activity_at"`
	ActivityToday  *int64  `json:"activity_today"`
	Activity7d     *int64  `json:"activity_7d"`
	InProgress     *int64  `json:"in_progress"`
	Done7d         *int64  `json:"done_7d"`
	Note           string  `json:"note,omitempty"`
}

type siblingMetricsFile struct {
	GeneratedAt string        `json:"generated_at"`
	Source      string        `json:"source"`
	Siblings    []WallSibling `json:"siblings"`
}

// loadSiblingMetrics reads and validates sibling_metrics.json. It returns
// nil (section hidden) when the file is missing, unreadable, corrupt, has
// an unparseable generated_at, or lists no siblings.
func loadSiblingMetrics(now time.Time) *WallSiblingMetrics {
	f, err := os.Open(siblingMetricsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	// The file is written by an external aggregator; cap the read so a
	// runaway writer cannot make the wall summary load unbounded data.
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil
	}
	var parsed siblingMetricsFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	generatedAt, err := time.Parse(time.RFC3339, parsed.GeneratedAt)
	if err != nil || len(parsed.Siblings) == 0 {
		return nil
	}
	siblings := parsed.Siblings
	if len(siblings) > 128 {
		siblings = siblings[:128]
	}
	for i := range siblings {
		if siblings[i].Name == "" {
			siblings[i].Name = siblings[i].ID
		}
		// A last_activity_at that does not parse is treated as unknown,
		// not as a reason to drop the whole section.
		if siblings[i].LastActivityAt != nil {
			if _, err := time.Parse(time.RFC3339, *siblings[i].LastActivityAt); err != nil {
				siblings[i].LastActivityAt = nil
			}
		}
	}
	return &WallSiblingMetrics{
		GeneratedAt: parsed.GeneratedAt,
		Source:      parsed.Source,
		Stale:       now.Sub(generatedAt) > siblingMetricsStaleAfter,
		Siblings:    siblings,
	}
}

// cpuPackageTempC extracts the CPU package temperature from a system
// collector report. ok is false when the agent reported no thermal data
// (older agents, hosts without sensors) — callers must not fake a zero.
func cpuPackageTempC(sys systemCollectorResult) (float64, bool) {
	if sys.Thermal == nil {
		return 0, false
	}
	if sys.Thermal.CPUPackageTempC != nil {
		return *sys.Thermal.CPUPackageTempC, true
	}
	// Fall back to the package thermal zone when the agent only
	// reported raw zones.
	for _, z := range sys.Thermal.Zones {
		if z.Type == "x86_pkg_temp" {
			return z.TempC, true
		}
	}
	return 0, false
}

// buildTemp24h extracts the CPU temperature series from stored reports.
// Reports without thermal data contribute no point (never a fake zero),
// so hosts that only recently gained temperature collection show a
// partial line instead of a cliff to 0°C.
func buildTemp24h(reports []graphReport) []WallSparkPoint {
	out := make([]WallSparkPoint, 0, len(reports))
	for _, rep := range reports {
		temp, ok := cpuPackageTempC(rep.sys)
		if !ok {
			continue
		}
		tLoc := rep.ts.In(heartdesk.JST())
		out = append(out, WallSparkPoint{
			TS:     tLoc.Format("15:04"),
			Minute: tLoc.Hour()*60 + tLoc.Minute(),
			Value:  round1(temp),
		})
	}
	return out
}
