package attention

import (
	"bytes"
	"encoding/json"
	"strings"
)

// 端末から届いた生の報告を読む関数。画面・知らせ（core/monitor）と、ここの判定が、同じ読み方をするための物。

// CollectorObject は、raw が「収集に成功した報告」の形で、required の欄がそろっているかを返す。
//
// It rejects failure envelopes before decoding into a success struct. json.Unmarshal otherwise
// ignores _error and produces zero values. Check field presence as well: {} is not evidence of
// a successful collection.
func CollectorObject(raw json.RawMessage, required ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	if _, failed := fields["_error"]; failed {
		return false
	}
	for _, key := range required {
		value, ok := fields[key]
		if !ok || len(value) == 0 {
			return false
		}
		if key != "order" && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}

// SystemReport は system collector の JSON 構造。
// CPU・メモリの使用率と負荷は、欄が無いことを 0 と見分けるためポインタで持つ。使う側が nil を見る。
// ディスクとスワップは、欄が無くても 0 になる（今の画面が使う形のまま）。判定では、ディスクは ReadDisks で読み、
// スワップは CollectorObject(raw, "swap") で欄があることを先に確かめる。
type SystemReport struct {
	CPU struct {
		UsagePercent *float64 `json:"usage_percent"`
	} `json:"cpu"`
	Memory struct {
		TotalKB      int64    `json:"total_kb"`
		AvailableKB  int64    `json:"available_kb"`
		UsedKB       int64    `json:"used_kb"`
		UsagePercent *float64 `json:"usage_percent"`
	} `json:"memory"`
	Disk []struct {
		MountPoint   string  `json:"mount_point"`
		TotalKB      int64   `json:"total_kb"`
		UsedKB       int64   `json:"used_kb"`
		AvailableKB  int64   `json:"available_kb"`
		UsagePercent float64 `json:"usage_percent"`
	} `json:"disk"`
	Load struct {
		Load1  *float64 `json:"load1"`
		Load5  *float64 `json:"load5"`
		Load15 *float64 `json:"load15"`
	} `json:"load"`
	Uptime struct {
		UptimeSeconds int64 `json:"uptime_seconds"`
	} `json:"uptime"`
	Swap struct {
		TotalKB      int64   `json:"total_kb"`
		FreeKB       int64   `json:"free_kb"`
		UsedKB       int64   `json:"used_kb"`
		UsagePercent float64 `json:"usage_percent"`
		SwapInPages  int64   `json:"swap_in_pages"`
		SwapOutPages int64   `json:"swap_out_pages"`
	} `json:"swap"`
	CPUTimes struct {
		UserPct    float64 `json:"user_pct"`
		NicePct    float64 `json:"nice_pct"`
		SystemPct  float64 `json:"system_pct"`
		IdlePct    float64 `json:"idle_pct"`
		IowaitPct  float64 `json:"iowait_pct"`
		IrqPct     float64 `json:"irq_pct"`
		SoftirqPct float64 `json:"softirq_pct"`
		StealPct   float64 `json:"steal_pct"`
	} `json:"cpu_times"`
	DiskIO []struct {
		Device       string `json:"device"`
		ReadIOs      int64  `json:"read_ios"`
		ReadSectors  int64  `json:"read_sectors"`
		ReadBytes    int64  `json:"read_bytes"`
		WriteIOs     int64  `json:"write_ios"`
		WriteSectors int64  `json:"write_sectors"`
		WriteBytes   int64  `json:"write_bytes"`
		InFlight     int64  `json:"in_flight"`
		IOMs         int64  `json:"io_ms"`
		WeightedIOMs int64  `json:"weighted_io_ms"`
	} `json:"disk_io"`
	OpenFiles struct {
		Allocated int64 `json:"allocated"`
		Unused    int64 `json:"unused"`
		Max       int64 `json:"max"`
		Used      int64 `json:"used"`
	} `json:"open_files"`
	NetworkErrors []struct {
		Interface string `json:"interface"`
		RxErrors  int64  `json:"rx_errors"`
		RxDropped int64  `json:"rx_dropped"`
		TxErrors  int64  `json:"tx_errors"`
		TxDropped int64  `json:"tx_dropped"`
	} `json:"network_errors"`
	NetworkIO []struct {
		Interface string `json:"interface"`
		RxBytes   int64  `json:"rx_bytes"`
		TxBytes   int64  `json:"tx_bytes"`
	} `json:"network_io"`
	Host struct {
		Hostname      string `json:"hostname"`
		OSName        string `json:"os_name"`
		OSVersion     string `json:"os_version"`
		OSPrettyName  string `json:"os_pretty_name"`
		KernelVersion string `json:"kernel_version"`
		CPUModel      string `json:"cpu_model"`
		CPUCores      int    `json:"cpu_cores"`
		RAMTotalKB    int64  `json:"ram_total_kb"`
	} `json:"host"`
	// Thermal and Battery are optional sections newer agents may send.
	// Pointers keep "absent" (old agent / no sensor) distinct from zero.
	Thermal *struct {
		CPUPackageTempC *float64 `json:"cpu_package_temp_c"`
		Zones           []struct {
			Type  string  `json:"type"`
			TempC float64 `json:"temp_c"`
		} `json:"zones"`
	} `json:"thermal"`
	Battery *struct {
		Present         bool     `json:"present"`
		Status          string   `json:"status"`
		CapacityPercent *float64 `json:"capacity_percent"`
		CycleCount      *int64   `json:"cycle_count"`
		HealthPercent   *float64 `json:"health_percent"`
	} `json:"battery"`
}

// ReadSystem は system collector の値を読む。失敗の報告（_error）と null は、
// 0% に化けるので断る。欄の欠けは断らない（ディスクだけの報告もある）。使う側で nil を見る。
func ReadSystem(raw json.RawMessage) (SystemReport, bool) {
	var sys SystemReport
	if !CollectorObject(raw) {
		return sys, false
	}
	if err := json.Unmarshal(raw, &sys); err != nil {
		return sys, false
	}
	return sys, true
}

// PackageTemp は CPU の温度を返す。温度の欄の無い報告（センサーの無い台・古い Agent）は ok=false で、0 度とは読まない。
func (sys SystemReport) PackageTemp() (float64, bool) {
	if sys.Thermal == nil {
		return 0, false
	}
	if sys.Thermal.CPUPackageTempC != nil {
		return *sys.Thermal.CPUPackageTempC, true
	}
	// Fall back to the package thermal zone when the agent only reported raw zones.
	for _, z := range sys.Thermal.Zones {
		if z.Type == "x86_pkg_temp" {
			return z.TempC, true
		}
	}
	return 0, false
}

// DiskPlace は、ディスクの場所 1 つの値。届いていない欄は nil（0% や空き 0 と見分ける）。
type DiskPlace struct {
	MountPoint   string   `json:"mount_point"`
	UsagePercent *float64 `json:"usage_percent"`
	TotalKB      *int64   `json:"total_kb"`
	UsedKB       *int64   `json:"used_kb"`
	AvailableKB  *int64   `json:"available_kb"`
}

// ReadDisks は system collector の値から、ディスクの場所を読む。失敗の報告・null・ディスクの欄の無い報告は断る。
func ReadDisks(raw json.RawMessage) ([]DiskPlace, bool) {
	var report struct {
		Disk []DiskPlace `json:"disk"`
	}
	if !CollectorObject(raw, "disk") || json.Unmarshal(raw, &report) != nil {
		return nil, false
	}
	return report.Disk, true
}

// SecurityUpdates は apt list --upgradable の行のうち、セキュリティの修正を返す。
// 行の形は「名前/配布元[,配布元…] 版 アーキテクチャ [upgradable from: 旧版]」で、
// 配布元のどれかが "-security" で終われば、Ubuntu がセキュリティの修正として配った更新
// （noble-security・ESM の noble-infra-security / noble-apps-security を含む）。
func SecurityUpdates(lines []string) []string {
	var out []string
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		slash := strings.Index(fields[0], "/")
		if slash < 0 {
			continue
		}
		for _, suite := range strings.Split(fields[0][slash+1:], ",") {
			if strings.HasSuffix(suite, "-security") {
				out = append(out, line)
				break
			}
		}
	}
	return out
}
