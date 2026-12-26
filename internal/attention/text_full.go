package attention

import (
	"fmt"
	"math"
	"strconv"
	"time"
)

// ディスクの空きが無くなる日の文。

const noteFewDays = "増え方を見る記録が、まだ足りません"

func titleFull(machine string, f filling, left time.Duration) string {
	disk := machine + "のディスク（" + shown(f.place) + "）"
	switch {
	case f.last.AvailKB <= 0:
		return disk + "の空きがありません"
	case left <= 0:
		return disk + "の空きが、もう無いかもしれません"
	}
	return disk + "の空きが、" + within(left) + "無くなりそうです"
}

// within は「あと約 12 日で」。
func within(left time.Duration) string {
	if left <= 24*time.Hour {
		return "あと 1 日以内に"
	}
	return fmt.Sprintf("あと約 %d 日で", wholeDays(left))
}

func wholeDays(d time.Duration) int { return int(math.Round(inDays(d))) }

func detailFull(f filling) string {
	if f.last.AvailKB <= 0 {
		return ""
	}
	return fmt.Sprintf("この %d 日は、1 日に約 %s ずつ増えています。空きは %s です。", wholeDays(f.span), sizeText(f.perDay), sizeText(float64(f.last.AvailKB)))
}

// partUsage は、空きの見込みと 1 件にまとめるときの、使用率の文。
func partUsage(now time.Time, r reading) string {
	text := "いまは " + amount(r.metric, r.value) + " まで使われています。"
	if !r.fresh {
		text = "使用率は、最後の値で " + amount(r.metric, r.value) + " です。"
	}
	return text + lineText(now, r)
}

func noteFull(f filling, left time.Duration) string {
	place := "（" + shown(f.place) + "）"
	switch {
	case f.last.AvailKB <= 0:
		return "空きがありません" + place
	case left <= 0:
		return "もう無いかもしれません" + place
	}
	return within(left) + "無くなりそうです" + place
}

// noteRoom は、正常なときのマスの下の段。growing は、増え続けている場所があるか。
func noteRoom(place string, left time.Duration, growing bool) string {
	if !growing {
		return "空きが無くなる増え方ではありません"
	}
	return fmt.Sprintf("このまま増えても、約 %d 日もちます（%s）", wholeDays(left), shown(place))
}

// sizeText は、KB の量を「1.2 GB」と書く。
func sizeText(kb float64) string {
	unit := "KB"
	for _, next := range []string{"MB", "GB", "TB"} {
		if kb < 1000 {
			break
		}
		kb, unit = kb/1024, next
	}
	scale := 1.0
	if kb < 10 {
		scale = 10
	}
	return strconv.FormatFloat(math.Round(kb*scale)/scale, 'f', -1, 64) + " " + unit
}
