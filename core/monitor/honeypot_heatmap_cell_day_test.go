package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
)

// ヒートマップのマス詳細は、マスの数と同じ「JST の 0 時」で 7 日を区切る。
// 6 日前の早朝（JST 0〜8 時）は数に入るので詳細にも出る。7 日前の夜は数に入らないので詳細にも出ない。
func TestHoneypotHeatmapCellUsesJSTDayBoundary(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	const agent = "alpha-vps-host1"
	dir := filepath.Join(base, "data", "logs", "agents", agent)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	jst := heartdesk.JST()
	now := time.Now().In(jst)
	sixDaysAgoEarly := time.Date(now.Year(), now.Month(), now.Day()-6, 3, 0, 0, 0, jst)
	sevenDaysAgoLate := time.Date(now.Year(), now.Month(), now.Day()-7, 23, 0, 0, 0, jst)
	line := func(ts time.Time, ip string) string {
		return `{"ts":"` + ts.Format(time.RFC3339) + `","ip":"` + ip + `","method":"GET","path":"/.env","trigger":"dotfile"}` + "\n"
	}
	body := line(sixDaysAgoEarly, "203.0.113.41") + line(sevenDaysAgoLate, "203.0.113.42")
	if err := os.WriteFile(filepath.Join(dir, "honeypot.jsonl"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	dowOf := func(ts time.Time) int { return int(ts.Weekday()+6) % 7 }

	// カードの数は honeypot_all、単独の API は honeypot_heatmap。どちらも同じ区切り。
	for name, heat := range map[string]HoneypotHeatmapResponse{
		"honeypot_all":     GetHoneypotAll(7, 1000, agent).Heatmap,
		"honeypot_heatmap": GetHoneypotHeatmap(agent),
	} {
		if got := heat.HeatmapTotal[dowOf(sixDaysAgoEarly)][3]; got != 1 {
			t.Fatalf("%s: count for 6 days ago 03:00 = %d, want 1", name, got)
		}
		if got := heat.HeatmapTotal[dowOf(sevenDaysAgoLate)][23]; got != 0 {
			t.Fatalf("%s: count for 7 days ago 23:00 = %d, want 0", name, got)
		}
	}

	cell := GetHoneypotHeatmapCell("all", dowOf(sixDaysAgoEarly), 3, agent)
	if cell.Total != 1 {
		t.Fatalf("cell detail for 6 days ago 03:00 has %d entries, want 1 (the count shows 1)", cell.Total)
	}
	old := GetHoneypotHeatmapCell("all", dowOf(sevenDaysAgoLate), 23, agent)
	if old.Total != 0 {
		t.Fatalf("cell detail for today's weekday 23:00 includes %d entries from 7 days ago", old.Total)
	}
}
