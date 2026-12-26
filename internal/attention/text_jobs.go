package attention

import (
	"fmt"
	"strings"
	"time"
)

// 定時の仕事と、知らせる側の文。

const (
	noteJobsUnread  = "定時の仕事の記録を調べられませんでした"
	noteJobsMissing = "定時の仕事の記録がありません"
	noteJobsBroken  = "定時の仕事の記録が壊れています"
	noteJobsNoPlan  = "何を動かす予定かの記録が、まだありません"
	noteJobsHalted  = "定時の仕事が、どれも動いていません"

	notifyOK       = "知らせを送れる状態です"
	notifyOff      = "知らせを使わない設定です"
	notifyUnread   = "知らせの記録を読めません"
	notifyStarting = "起動した直後で、まだ確かめていません"
	notifyNowhere  = "知らせ先が 1 つも設定されていません"
	notifyPeer     = "もう 1 台の見張りを確かめる仕事が動いていません"

	// monitorName は、見張りの本体の台が設定に無いときの、件と分からない所の相手の名前。
	monitorName = "見張りの本体"
)

func notifyFailing(now, since time.Time) string {
	return "知らせるかどうかの判定が、" + clock(now, since) + " から失敗し続けています"
}

func notifyHalted(now, last time.Time) string {
	if last.IsZero() {
		return "知らせるかどうかの判定が、1 度も動いていません"
	}
	return "知らせるかどうかの判定が止まっています。最後に動いたのは " + clock(now, last) + " です"
}

func notifyUndelivered(now, at time.Time) string {
	return "最後に送った知らせが、届いていません（" + clock(now, at) + "）"
}

func notifySomeNowhere(rules int) string {
	return fmt.Sprintf("%s。知らせ先の無い決まりが %d つあります", notifyOK, rules)
}

func jobNames(jobs []Job) string {
	names := make([]string, len(jobs))
	for i, j := range jobs {
		names[i] = "「" + strings.NewReplacer("「", "", "」", "").Replace(j.Label) + "」"
	}
	if len(names) > shownNames {
		return strings.Join(names[:shownNames], "") + fmt.Sprintf(" ほか %d つ", len(names)-shownNames)
	}
	return strings.Join(names, "")
}

func titleJobs(failed, late []Job) string {
	if len(late) == 0 {
		return "定時の仕事" + jobNames(failed) + "が失敗しています"
	}
	return "定時の仕事" + jobNames(append(append([]Job{}, failed...), late...)) + "が、予定どおりに終わっていません"
}

// detailJobs は、仕事ごとの 1〜2 文。late は、遅れている物と、続けて最後まで動けなかった物。
func detailJobs(now time.Time, failed, late []Job) string {
	var text strings.Builder
	last := func(j Job) string {
		if j.SucceededAt.IsZero() {
			return "成功した記録はありません。"
		}
		return "最後に成功したのは " + clock(now, j.SucceededAt) + " です。"
	}
	for i, j := range failed {
		if i >= shownNames {
			break
		}
		text.WriteString(jobNames([]Job{j}) + "は、")
		if j.Failures == 1 {
			text.WriteString(clock(now, j.FailingSince) + " の回が失敗しました。" + last(j))
		} else {
			fmt.Fprintf(&text, "%s から %d 回続けて失敗しています。%s", clock(now, j.FailingSince), j.Failures, last(j))
		}
	}
	for i, j := range late {
		if i >= shownNames {
			break
		}
		text.WriteString(jobNames([]Job{j}) + "は、")
		switch {
		case !j.late(now):
			fmt.Fprintf(&text, "%s から %d 回続けて、最後まで動けていません（途中で止められたか、動く時刻に止まっていました）。%s", clock(now, j.MissedSince), j.Missed, last(j))
		case j.Running:
			text.WriteString(clock(now, j.DueAt) + " に始まったまま終わっていません。" + last(j))
		default:
			text.WriteString(clock(now, j.DueAt) + " に動くはずでしたが、動いた記録がありません。" + last(j))
		}
	}
	return text.String()
}

func noteJobs(failed, late []Job) string {
	var parts []string
	if len(failed) > 0 {
		parts = append(parts, fmt.Sprintf("%d つが失敗しています", len(failed)))
	}
	if len(late) > 0 {
		parts = append(parts, fmt.Sprintf("%d つが予定どおりに終わっていません", len(late)))
	}
	return strings.Join(parts, "・")
}

func noteJobsWaiting(now time.Time, waiting []Job) string {
	next := waiting[0]
	for _, j := range waiting {
		if j.DueAt.Before(next.DueAt) {
			next = j
		}
	}
	if next.Running {
		return jobNames(waiting) + "が、まだ 1 度も終わっていません（いま動いています）"
	}
	return jobNames(waiting) + "が、まだ 1 度も成功していません（次は " + clock(now, next.DueAt) + "）"
}

func noteJobsFine(shaky []Job) string {
	if len(shaky) == 0 {
		return "予定どおりに動いています"
	}
	return jobNames(shaky) + "が、最後の回に失敗しました。続くかを見ています"
}
