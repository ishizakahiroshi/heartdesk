package attention

import "time"

// missingItem は、測るはずの項目の値が 36 時間より長く届いていない台の件を作る。checks は、その人に見せる項目のうち、
// いまの答えが「値が届いていないので分からない」になっている物（確かめ中・もう悪いと分かって件にした物は入らない）。
// 1 つも無ければ ok=false。
//
// 何日も見えていないのに「手を打つことはありません」と出し続けないための物で、マスは「分からない」のまま。
// 台が黙っていれば、報告の 1 件で言うので作らない。
func missingItem(s scene, m *Machine, checks []string) (Verdict, []string, bool) {
	if !m.Report.Within(s.at) {
		return Verdict{}, nil, false
	}
	v := Verdict{State: Act, Urgency: Soon, KindTitle: "情報が届いていません"}
	var long []string
	var last []time.Time // long の項目ごとの、最後に届いた時刻。1 度も届いていなければゼロ値
	for _, check := range checks {
		from, seen := m.usableAt(check), true
		// 端末が「更新の一覧を読めなかった」と言っているときだけは、待たない（知らせも、すぐ鳴る）。
		refused := check == CheckUpdates && m.listRefused()
		if from.IsZero() {
			from, seen = m.MissingSince[check], false // 1 度も使える値が無い
		}
		if from.IsZero() && refused {
			from = m.Latest[collectorUpdates].MeasuredAt
		}
		if from.IsZero() || !refused && s.at.Sub(from) < missingLimit {
			continue
		}
		// 何日も黙っていた台が戻った直後は、値がまだそろっていないだけかもしれない。気づいた時刻がまだ無ければ、
		// 戻って最初の報告を記録に入れる前なので、いま気づいたとみなす。
		if noticed := m.MissingSince[check]; !refused && (noticed.IsZero() || s.at.Sub(noticed) < missingNotice) {
			continue
		}
		// 途切れている途中も、最後の報告から missingNotice までしか、聞いていた間に数えない（戻ったあとの unheard と同じ）。全部を
		// 数えると、出た件が、戻ったときに消える。
		silent := max(0, s.at.Sub(m.Report.LastAt)-missingNotice)
		if !refused && s.at.Sub(from)-m.Unheard[check]-silent < m.missingWait(check) {
			continue // 長く届いていないのは、台か見張りが止まっていたせいかもしれない
		}
		long = append(long, check)
		if refused {
			v.AlertRules = append(v.AlertRules, ruleUpdatesFailed)
		}
		if seen {
			last = append(last, from)
		} else {
			last = append(last, time.Time{})
		}
		if v.Since.IsZero() || from.Before(v.Since) {
			v.Since, v.SinceAtLeast = from, !seen
		}
		if seen {
			v.MeasuredAt = oldest(v.MeasuredAt, from)
		}
	}
	if len(long) == 0 {
		return Verdict{}, nil, false
	}
	v.Title, v.Detail = titleMissing(m.Name, long), detailMissing(s.now, long, last)
	return v, long, true
}

// missingWait は、報告を聞いていた間に、値が来ないことをどれだけ確かめたら件にするか。端末が、その値を送る間隔で決める。
func (m *Machine) missingWait(check string) time.Duration {
	switch {
	case (daily(check) || check == CheckServices) && m.sendsOnChange():
		return missingNoticeOnChange
	case daily(check):
		return missingNoticeDaily
	}
	return missingNotice
}
