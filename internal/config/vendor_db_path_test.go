package config

import (
	"path/filepath"
	"testing"
)

// purge_old_reports / purge_archived_tenants は、Monitor が agent の報告を書く vendor.db を開く。
// [audit_aggregated].db_path（監査ログ集約の別 DB）を開かない。
func TestSchedulerVendorDBPathIsReportStore(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	t.Setenv("HEARTDESK_DATA_DIR", "")
	ac := &AppConfig{}
	ac.AuditAggregated.DBPath = filepath.Join(base, "data", "audit_aggregated.db")
	ac.AuditAggregated.RetentionYears = 1
	ac.Scheduler.VendorPurgeIntervalHours = 24
	got := ac.ToSchedulerConfig().VendorDBPath
	want := filepath.Join(base, "data", "vendor", "vendor.db")
	if got != want {
		t.Fatalf("scheduler vendor DB = %q, want the report store %q", got, want)
	}
}
