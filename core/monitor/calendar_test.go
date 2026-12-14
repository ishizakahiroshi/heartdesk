package monitor

import (
	"reflect"
	"testing"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
)

func TestJSTDayStart(t *testing.T) {
	jst := heartdesk.JST()
	// UTC 20:00 は JST の翌日 05:00。日の区切りは JST の 0 時。
	now := time.Date(2026, 3, 9, 20, 0, 0, 0, time.UTC)
	if got, want := jstDayStart(now, 0), time.Date(2026, 3, 10, 0, 0, 0, 0, jst); !got.Equal(want) {
		t.Fatalf("jstDayStart(now, 0) = %v, want %v", got, want)
	}
	if got, want := jstDayStart(now, 6), time.Date(2026, 3, 4, 0, 0, 0, 0, jst); !got.Equal(want) {
		t.Fatalf("jstDayStart(now, 6) = %v, want %v", got, want)
	}
}

func TestMonthKeysBackAtMonthEnd(t *testing.T) {
	jst := heartdesk.JST()
	for _, tc := range []struct {
		now  time.Time
		want []string
	}{
		{time.Date(2026, 3, 31, 12, 0, 0, 0, jst), []string{"202603", "202602"}},
		{time.Date(2028, 3, 30, 12, 0, 0, 0, jst), []string{"202803", "202802"}},
		{time.Date(2026, 5, 31, 12, 0, 0, 0, jst), []string{"202605", "202604"}},
		{time.Date(2026, 12, 31, 23, 0, 0, 0, jst), []string{"202612", "202611", "202610"}},
		{time.Date(2026, 1, 15, 0, 0, 0, 0, jst), []string{"202601", "202512"}},
	} {
		if got := monthKeysBack(tc.now, len(tc.want)); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("monthKeysBack(%s) = %v, want %v", tc.now.Format(time.RFC3339), got, tc.want)
		}
	}
}

// ハニーポットの export は当月と前月を読む。月末でも前月を落とさず、当月を 2 回読まない。
func TestHoneypotExportMonthsAtMonthEnd(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	jst := heartdesk.JST()
	got := honeypotExportFiles(time.Date(2026, 3, 31, 9, 0, 0, 0, jst))
	if len(got) != 2 {
		t.Fatalf("files = %v", got)
	}
	if got[0] == got[1] {
		t.Fatalf("the same month file is read twice: %v", got)
	}
	want := []string{"honeypot_202603.jsonl", "honeypot_202602.jsonl"}
	for i, path := range got {
		if base := path[len(path)-len(want[i]):]; base != want[i] {
			t.Fatalf("files = %v, want %v", got, want)
		}
	}
}
