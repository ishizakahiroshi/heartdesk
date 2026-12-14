package monitor

import (
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// jstDayStart は now の JST の日付から daysAgo 日前の JST 0 時を返す。
// time.Truncate(24*time.Hour) は時間帯ではなくゼロ時刻からの経過で切るので UTC の 0 時
// （JST 9 時）になる。日単位の区切りはこの関数でそろえる。
func jstDayStart(now time.Time, daysAgo int) time.Time {
	jst := heartdesk.JST()
	n := now.In(jst)
	return time.Date(n.Year(), n.Month(), n.Day()-daysAgo, 0, 0, 0, 0, jst)
}

// monthKeysBack は now の月から数えて n か月分の "YYYYMM" を新しい順に返す（now の時間帯のまま）。
// now.AddDate(0, -i, 0) は月末に日付を正規化して（3/31 の 1 か月前 = 3/3）同じ月を返すので、
// 月の 1 日を起点に数える。
func monthKeysBack(now time.Time, n int) []string {
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	keys := make([]string, 0, n)
	for i := 0; i < n; i++ {
		keys = append(keys, first.AddDate(0, -i, 0).Format("200601"))
	}
	return keys
}
