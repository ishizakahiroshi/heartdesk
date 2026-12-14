package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// retention_months = N は「当月とその前の N か月」を残す。暦の日数や時刻で、
// 保持期間内の月や書いたばかりの当月のファイルを消さない。
func TestCleanOldAgentReportsKeepsMonthsWithinRetention(t *testing.T) {
	zone := time.FixedZone("fixture", 9*60*60)
	cases := []struct {
		name    string
		now     time.Time
		months  int
		keep    []string
		removed []string
	}{
		{
			name: "end of month after a short month", now: time.Date(2026, 3, 31, 12, 0, 0, 0, zone), months: 1,
			keep: []string{"202603", "202602"}, removed: []string{"202601"},
		},
		{
			name: "day after the 30th-day month", now: time.Date(2026, 5, 31, 23, 30, 0, 0, zone), months: 1,
			keep: []string{"202605", "202604"}, removed: []string{"202603"},
		},
		{
			name: "second day of month", now: time.Date(2026, 6, 2, 12, 0, 0, 0, zone), months: 1,
			keep: []string{"202606", "202605"}, removed: []string{"202604"},
		},
		{
			name: "first hour of the month in a positive offset", now: time.Date(2026, 11, 1, 0, 30, 0, 0, zone), months: 2,
			keep: []string{"202611", "202610", "202609"}, removed: []string{"202608"},
		},
		{
			name: "across a year", now: time.Date(2027, 1, 31, 12, 0, 0, 0, zone), months: 3,
			keep: []string{"202701", "202612", "202611", "202610"}, removed: []string{"202609", "202512"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(ym string) string { return filepath.Join(dir, "report_alpha-vps-web_"+ym+".jsonl") }
			for _, ym := range append(append([]string{}, tc.keep...), tc.removed...) {
				if err := os.WriteFile(path(ym), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cleanOldAgentReports(dir, "alpha-vps-web", tc.months, tc.now)
			for _, ym := range tc.keep {
				if _, err := os.Stat(path(ym)); err != nil {
					t.Errorf("%s is within retention but was removed: %v", ym, err)
				}
			}
			for _, ym := range tc.removed {
				if _, err := os.Stat(path(ym)); !os.IsNotExist(err) {
					t.Errorf("%s is past retention but was kept: %v", ym, err)
				}
			}
		})
	}
}
