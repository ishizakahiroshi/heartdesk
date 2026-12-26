package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const systemCollectorFullFixture = `{
	"cpu": {"usage_percent": 42.5},
	"cpu_times": {"user_pct": 20.0, "system_pct": 10.0, "idle_pct": 65.0, "iowait_pct": 5.0},
	"memory": {"total_kb": 8000000, "available_kb": 5000000, "used_kb": 3000000, "usage_percent": 37.5},
	"disk": [
		{"mount_point": "/boot", "total_kb": 1000000, "used_kb": 200000, "available_kb": 800000, "usage_percent": 20.0},
		{"mount_point": "/", "total_kb": 160000000, "used_kb": 50000000, "available_kb": 110000000, "usage_percent": 31.3}
	],
	"load": {"load1": 2.11, "load5": 1.24, "load15": 1.03},
	"uptime": {"uptime_seconds": 136620},
	"swap": {"total_kb": 4000000, "free_kb": 3900000, "used_kb": 100000, "usage_percent": 2.5, "swap_in_pages": 10, "swap_out_pages": 20},
	"disk_io": [{"device": "sda", "read_bytes": 1000, "write_bytes": 2000}],
	"network_io": [
		{"interface": "eth0", "rx_bytes": 1000000, "tx_bytes": 2000000},
		{"interface": "wlan0", "rx_bytes": 3000000, "tx_bytes": 4000000}
	],
	"network_errors": [{"interface": "eth0", "rx_errors": 0, "rx_dropped": 1, "tx_errors": 0, "tx_dropped": 0}],
	"open_files": {"allocated": 100, "unused": 10, "max": 100000, "used": 90},
	"host": {"hostname": "host-1", "os_name": "Ubuntu", "os_version": "24.04", "kernel_version": "6.8.0", "cpu_model": "Example CPU", "cpu_cores": 2, "ram_total_kb": 8000000},
	"thermal": {"cpu_package_temp_c": 77.0, "zones": [{"type": "x86_pkg_temp", "temp_c": 77.0}, {"type": "BAT0", "temp_c": 31.3}]},
	"battery": {"present": true, "status": "Full", "capacity_percent": 78, "cycle_count": 276, "health_percent": 82.5}
}`

// Old agents omit thermal/battery (and may omit network_io).
const systemCollectorOldFixture = `{
	"cpu": {"usage_percent": 10.0},
	"memory": {"total_kb": 4000000, "available_kb": 3000000, "used_kb": 1000000, "usage_percent": 25.0},
	"disk": [{"mount_point": "/", "total_kb": 20000000, "used_kb": 5000000, "available_kb": 15000000, "usage_percent": 25.0}],
	"load": {"load1": 0.5, "load5": 0.4, "load15": 0.3},
	"uptime": {"uptime_seconds": 3600},
	"swap": {"total_kb": 0, "free_kb": 0, "used_kb": 0, "usage_percent": 0},
	"host": {"hostname": "host-2", "os_name": "Debian", "os_version": "12"}
}`

func TestBuildWallServerMetricsFull(t *testing.T) {
	sys, ok := decodeSystemCollectorResult(json.RawMessage(systemCollectorFullFixture))
	if !ok {
		t.Fatal("decode failed")
	}
	m := buildWallServerMetrics(sys)
	if m == nil {
		t.Fatal("metrics is nil")
	}
	if m.Load1 == nil || *m.Load1 != 2.11 || *m.Load5 != 1.24 || *m.Load15 != 1.03 {
		t.Errorf("load = %v/%v/%v", m.Load1, m.Load5, m.Load15)
	}
	if *m.MemUsedKB != 3000000 || *m.MemTotalKB != 8000000 || *m.MemAvailableKB != 5000000 {
		t.Errorf("memory = %d/%d avail %d", *m.MemUsedKB, *m.MemTotalKB, *m.MemAvailableKB)
	}
	if *m.SwapPercent != 2.5 || *m.SwapUsedKB != 100000 || *m.SwapTotalKB != 4000000 {
		t.Errorf("swap = %v%% %d/%d", *m.SwapPercent, *m.SwapUsedKB, *m.SwapTotalKB)
	}
	// Root disk, not /boot.
	if *m.DiskUsedKB != 50000000 || *m.DiskTotalKB != 160000000 || *m.DiskAvailableKB != 110000000 {
		t.Errorf("disk = %d/%d avail %d", *m.DiskUsedKB, *m.DiskTotalKB, *m.DiskAvailableKB)
	}
	if *m.UptimeSeconds != 136620 {
		t.Errorf("uptime = %d", *m.UptimeSeconds)
	}
	if *m.NetworkRxBytes != 4000000 || *m.NetworkTxBytes != 6000000 {
		t.Errorf("network totals = rx %d tx %d", *m.NetworkRxBytes, *m.NetworkTxBytes)
	}
	if len(m.NetworkInterfaces) != 2 || m.NetworkInterfaces[0].Interface != "eth0" {
		t.Errorf("network interfaces = %+v", m.NetworkInterfaces)
	}
	if m.CPUPackageTempC == nil || *m.CPUPackageTempC != 77.0 {
		t.Errorf("cpu temp = %v", m.CPUPackageTempC)
	}
	if m.Battery == nil || m.Battery.Status != "Full" ||
		*m.Battery.CapacityPercent != 78 || *m.Battery.CycleCount != 276 ||
		*m.Battery.HealthPercent != 82.5 {
		t.Errorf("battery = %+v", m.Battery)
	}
}

func TestBuildWallServerMetricsOldAgent(t *testing.T) {
	sys, ok := decodeSystemCollectorResult(json.RawMessage(systemCollectorOldFixture))
	if !ok {
		t.Fatal("decode failed")
	}
	m := buildWallServerMetrics(sys)
	if m.CPUPackageTempC != nil {
		t.Errorf("cpu temp should be nil for old agent, got %v", *m.CPUPackageTempC)
	}
	if m.Battery != nil {
		t.Errorf("battery should be nil for old agent, got %+v", m.Battery)
	}
	if m.NetworkRxBytes != nil || m.NetworkTxBytes != nil || m.NetworkInterfaces != nil {
		t.Errorf("network should be absent for old agent, got %+v", m)
	}
	// No swap configured: percent must not be faked as 0.
	if m.SwapPercent != nil || m.SwapTotalKB != nil {
		t.Errorf("swap should be absent when total is 0, got %+v", m)
	}
	if m.Load1 == nil || *m.Load1 != 0.5 {
		t.Errorf("load1 = %v", m.Load1)
	}
	// JSON must omit the absent fields entirely.
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cpu_package_temp_c", "battery", "network_rx_bytes", "swap_percent"} {
		if _, present := decoded[key]; present {
			t.Errorf("key %q should be omitted, json=%s", key, raw)
		}
	}
}

func TestBuildWallServerMetricsThermalZoneFallbackAndNoBattery(t *testing.T) {
	fixture := `{
		"cpu": {"usage_percent": 1},
		"memory": {"total_kb": 1000, "available_kb": 500, "used_kb": 500, "usage_percent": 50},
		"disk": [], "load": {"load1": 0, "load5": 0, "load15": 0},
		"uptime": {"uptime_seconds": 10},
		"swap": {"total_kb": 0},
		"thermal": {"zones": [{"type": "BAT0", "temp_c": 30}, {"type": "x86_pkg_temp", "temp_c": 66.6}]},
		"battery": {"present": false}
	}`
	sys, ok := decodeSystemCollectorResult(json.RawMessage(fixture))
	if !ok {
		t.Fatal("decode failed")
	}
	m := buildWallServerMetrics(sys)
	if m.CPUPackageTempC == nil || *m.CPUPackageTempC != 66.6 {
		t.Errorf("cpu temp fallback = %v", m.CPUPackageTempC)
	}
	if m.Battery != nil {
		t.Errorf("battery present=false should be omitted, got %+v", m.Battery)
	}
	if m.DiskTotalKB != nil {
		t.Errorf("disk should be absent without root mount, got %d", *m.DiskTotalKB)
	}
}

func writeSiblingMetrics(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sibling_metrics.json")
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := siblingMetricsPath
	siblingMetricsPath = func() string { return path }
	t.Cleanup(func() { siblingMetricsPath = old })
}

func TestLoadSiblingMetricsValid(t *testing.T) {
	now := time.Date(2026, 12, 15, 1, 30, 0, 0, time.UTC)
	writeSiblingMetrics(t, `{
		"generated_at": "2026-12-15T01:20:00Z",
		"source": "example-aggregator",
		"siblings": [
			{"id": "alpha", "name": "Alpha", "last_activity_at": "2026-12-15T01:10:00Z",
			 "activity_today": 3, "activity_7d": 21, "in_progress": 1, "done_7d": 9, "note": ""},
			{"id": "beta", "name": "Beta", "last_activity_at": null,
			 "activity_today": 0, "activity_7d": 0, "in_progress": null, "done_7d": null, "note": "source unavailable"}
		]
	}`)
	got := loadSiblingMetrics(now)
	if got == nil {
		t.Fatal("expected metrics, got nil")
	}
	if got.Stale {
		t.Error("10-minute-old data must not be stale")
	}
	if got.Source != "example-aggregator" || len(got.Siblings) != 2 {
		t.Errorf("got %+v", got)
	}
	alpha := got.Siblings[0]
	if alpha.LastActivityAt == nil || *alpha.ActivityToday != 3 || *alpha.InProgress != 1 || *alpha.Done7d != 9 {
		t.Errorf("alpha = %+v", alpha)
	}
	beta := got.Siblings[1]
	// Nulls stay null (unavailable), explicit zeros stay zero.
	if beta.LastActivityAt != nil || beta.InProgress != nil || beta.Done7d != nil {
		t.Errorf("beta nulls must stay nil: %+v", beta)
	}
	if beta.ActivityToday == nil || *beta.ActivityToday != 0 {
		t.Errorf("beta activity_today explicit 0 must stay 0: %+v", beta)
	}
	// Nulls must round-trip as JSON null, not disappear or become 0.
	raw, err := json.Marshal(beta)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if string(decoded["in_progress"]) != "null" || string(decoded["last_activity_at"]) != "null" {
		t.Errorf("null fields must marshal as null: %s", raw)
	}
}

func TestLoadSiblingMetricsMissingAndCorrupt(t *testing.T) {
	now := time.Date(2026, 12, 15, 1, 30, 0, 0, time.UTC)

	writeSiblingMetrics(t, "") // file does not exist
	if got := loadSiblingMetrics(now); got != nil {
		t.Errorf("missing file: expected nil, got %+v", got)
	}

	for name, content := range map[string]string{
		"not json":          `{broken`,
		"bad generated_at":  `{"generated_at":"yesterday","siblings":[{"id":"alpha"}]}`,
		"no siblings":       `{"generated_at":"2026-12-15T01:20:00Z","siblings":[]}`,
		"missing timestamp": `{"siblings":[{"id":"alpha"}]}`,
	} {
		writeSiblingMetrics(t, content)
		if got := loadSiblingMetrics(now); got != nil {
			t.Errorf("%s: expected nil, got %+v", name, got)
		}
	}
}

func TestLoadSiblingMetricsStale(t *testing.T) {
	now := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	writeSiblingMetrics(t, `{
		"generated_at": "2026-12-15T01:30:00Z",
		"source": "example-aggregator",
		"siblings": [{"id": "alpha", "name": "Alpha", "last_activity_at": "not-a-time",
		              "activity_today": 1, "activity_7d": 2, "in_progress": null, "done_7d": null}]
	}`)
	got := loadSiblingMetrics(now)
	if got == nil {
		t.Fatal("expected metrics, got nil")
	}
	if !got.Stale {
		t.Error("data older than 2 hours must be stale")
	}
	// Unparseable last_activity_at degrades to unknown, section stays.
	if got.Siblings[0].LastActivityAt != nil {
		t.Errorf("bad last_activity_at should become nil, got %v", *got.Siblings[0].LastActivityAt)
	}
}

func TestBuildTemp24hSkipsReportsWithoutThermal(t *testing.T) {
	decode := func(fixture string) systemCollectorResult {
		sys, ok := decodeSystemCollectorResult(json.RawMessage(fixture))
		if !ok {
			t.Fatal("decode failed")
		}
		return sys
	}
	base := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	reports := []graphReport{
		{ts: base, sys: decode(systemCollectorOldFixture)},
		{ts: base.Add(time.Hour), sys: decode(systemCollectorFullFixture)},
		{ts: base.Add(2 * time.Hour), sys: decode(systemCollectorOldFixture)},
	}
	pts := buildTemp24h(reports, base.Add(3*time.Hour))
	if len(pts) != 1 {
		t.Fatalf("temp_24h points = %d, want 1 (missing thermal must not fake zero)", len(pts))
	}
	if pts[0].Value != 77.0 || pts[0].MinutesAgo != 120 {
		t.Errorf("temp point = %+v, want 77 measured 120 minutes ago", pts[0])
	}
	if got := buildTemp24h(nil, base); len(got) != 0 {
		t.Errorf("empty reports temp_24h = %v, want empty", got)
	}
	// Zone-only thermal (no cpu_package_temp_c) still contributes.
	zoneOnly := decode(`{"thermal": {"zones": [{"type": "x86_pkg_temp", "temp_c": 66.6}]}}`)
	pts = buildTemp24h([]graphReport{{ts: base, sys: zoneOnly}}, base)
	if len(pts) != 1 || pts[0].Value != 66.6 {
		t.Errorf("zone fallback temp_24h = %+v, want one 66.6 point", pts)
	}
}
