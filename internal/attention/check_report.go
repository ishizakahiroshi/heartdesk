package attention

import (
	"slices"
	"time"
)

// ruleAgentSilent は、報告が止まったときに鳴る知らせの ID（internal/alerts の RuleAgentSilent と同じ）。
const ruleAgentSilent = "agent_silent"

// after は、受け口で起きたこと t が、最後に受け付けた報告より後で、at の時点でも続いているとみなせるか。
// 線の長さより前のことは、もう終わったとみなす。失効した台では見ない。時計や保存を直しても、報告は受け付けないため。
func (r ReportFacts) after(t, at time.Time) bool {
	return !r.Revoked && !t.IsZero() && t.After(r.LastAt) && at.Sub(t) <= r.Line
}

// clockOff は、鍵の合った報告が届いているのに、時計のずれで断っているか。
func (m *Machine) clockOff(at time.Time) bool { return m.Report.after(m.Report.ClockOffAt, at) }

// notSaved は、受け付けた報告を保存できていないか。
func (m *Machine) notSaved(at time.Time) bool { return m.Report.after(m.Report.SaveFailedAt, at) }

// refusedNow は、この台の名前で届いた報告を断っているか。鍵が合っているとは限らない。
func (m *Machine) refusedNow(at time.Time) bool { return m.Report.after(m.Report.RefusedAt, at) }

// refusedNow は、どれかの台の名前で届いた報告を断っているかと、その理由の言葉（決まった順）を返す。
func refusedNow(at time.Time, machines []Machine) (reasons []string, refused bool) {
	for i := range machines {
		if !machines[i].refusedNow(at) {
			continue
		}
		refused = true
		if reason := refusalReasons[machines[i].Report.RefusedReason]; reason != "" && !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	slices.Sort(reasons)
	return reasons, refused
}

// waiting は、見張りが起動した直後で、止まる直前まで線の内だった台かを返す。
// 起動の前から黙っていた台は、ここに入れない（見張りを入れ替えても、赤を消さない）。失効した台も、待っても届かない。
func (m *Machine) waiting(s scene) bool {
	start, alive := s.watcher.StartedAt, s.watcher.AliveUntil
	if m.Report.Revoked || start.IsZero() || s.at.Before(start) || s.at.Sub(start) > m.Report.Line {
		return false
	}
	if alive.IsZero() || alive.After(start) {
		alive = start
	}
	return m.Report.LastAt.Before(start) && m.Report.Within(alive)
}

// arriving は、報告が線の内に届いている（または、起動の直後でまだ決められない）か。
func (m *Machine) arriving(s scene) bool { return m.Report.Within(s.at) || m.waiting(s) }

// poweredOff は、ふだん電源を切る台が黙っているか。1 度も届いていない台は、設定の間違いかもしれないので入れない。
// 最後の報告の時刻が読めない台も、いつ黙ったか分からないので入れない。
// 鍵の合った報告がいまも届いているなら、電源は入っている。
func (m *Machine) poweredOff(s scene) bool {
	r := m.Report
	return m.Intermittent && r.Seen == SeenYes && !r.LastAt.IsZero() && !r.ConfigUnreadable && r.Line > 0 &&
		!m.arriving(s) && !m.clockOff(s.at) && !m.notSaved(s.at)
}

// judgeReport は、報告が届いているかを決める。
//
// 赤（止まっている）を「今日中」に下げてよいのは、見張りの本体が動いている台・レンタル・1 度も届いていない台の
// ほかは、鍵は合っているのに時計がずれている台と、見張りがその会社の設定を読めないときの 2 つだけ。
// 鍵が合っているか分からない要求（RefusedAt）は添え書きにだけ使う。鍵を持たない人が、赤を弱められないため。
func judgeReport(s scene, m *Machine) Verdict {
	r := m.Report
	last := ""
	if r.Seen == SeenYes {
		last = lastReport(s.now, r.LastAt)
	}
	act := Verdict{State: Act, Urgency: Today, MeasuredAt: r.LastAt, Since: r.LastAt}
	if r.ConfigUnreadable {
		act.Text, act.Note = cellRefused, noteConfig
		act.KindTitle = "見張り側の設定を読めません"
		act.Title = m.Name + "の報告を受け付けていません"
		act.Detail = "見張り側の設定を読めないため、届いた報告を断っています。"
		act.Since = time.Time{} // いつから読めないかは分からない
		return act
	}
	switch {
	case r.Seen != SeenYes && r.Seen != SeenNever:
		return unknown(noteUnread)
	case r.Line <= 0:
		return unknown(noteUnread)
	case r.Within(s.at):
		ok := Verdict{State: OK, Note: reportedAt(s.now, r.LastAt), MeasuredAt: r.LastAt}
		if m.notSaved(s.at) && !r.SaveFailedAt.After(s.at) {
			v := unknown(noteNotSaved)
			v.remember(ok)
			return v
		}
		return ok
	case m.waiting(s):
		v := unknown(noteStarting)
		v.LastText, v.LastAt = cellOK, r.LastAt
		return v
	case m.Intermittent && r.Seen == SeenYes && r.LastAt.IsZero() && !m.clockOff(s.at) && !m.notSaved(s.at):
		return unknown(noteNoTime) // 電源を切っただけなのか、止まったのかが分からない
	}

	act.KindTitle, act.Text = "報告が止まっています", cellSilent
	act.Title = m.Name + "から、報告が止まっています"
	act.Note, act.Detail = lastAt(s.now, r.LastAt), last
	act.AlertRules = []string{ruleAgentSilent}
	if r.Seen == SeenNever {
		act.KindTitle, act.Note = "報告が 1 度も届いていません", noteNever
		act.Title = m.Name + "から、報告が 1 度も届いていません"
		act.Detail = "報告を送る設定と、鍵を確かめます。"
		act.AlertRules = nil // 1 度も届いていない台は、知らせが鳴らない
	}
	if m.clockOff(s.at) {
		act.Text, act.Note = cellRefused, noteClockOff
		act.KindTitle = "時計がずれています"
		act.Title = m.Name + "の時計がずれています"
		act.Detail = "見張りの時計と合わないため、届いた報告を断っています。" + last
		return act
	}
	if m.Primary {
		act.Detail = "サーバーは動いています。報告を送る係を確かめます。" + last
	}
	switch {
	case r.Revoked:
		act.Detail = noteRevoked + "。" + last
	case m.notSaved(s.at):
		act.Detail += noteNotSaved + "。"
	case m.refusedNow(s.at):
		act.Detail += refusedText(r.RefusedReason)
	}
	if r.Seen == SeenYes && !m.Primary && m.Kind != KindRental {
		act.State = Stopped
	}
	return act
}
