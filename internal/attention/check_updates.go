package attention

import "time"

// 守りの更新と、再起動待ち。どちらも、件は台をまたいで 1 つにまとめる（gather.go）。同じ日に同じ作業で片付けるため。

// 同じことを知らせる決まりの ID（core/monitor の updates_events.go と同じ。ずれは core/monitor の試験で見る）。
const (
	ruleSecurityUpdates = "security_updates_pending"
	ruleReboot          = "reboot_required"
	ruleUpdatesFailed   = "updates_collection_failed"
)

// judgeUpdates は、守りの更新が残っているかを決める。
//
// 残りがあると言っている一覧は、古くても信じる。0 件は、一覧が古ければ信じない。自動で更新が入る台は、残っている状態が
// 48 時間続いたのを見るまでは「自動で入る予定」として正常に数える。続いた長さは、残りを最後に見た時刻までで数え、いまの時刻では
// 数えない（そのあとに入ったかは分からない）。残っていると分かったあとに一覧を読めなくなっても、0 件の一覧が届くまで残す。
// 待っている途中で読めなくなったら「分からない」にする。
func judgeUpdates(s scene, m *Machine) Verdict {
	latest := m.Latest[collectorUpdates]
	r := readUpdates(latest, m.SecurityPackages)
	t, tracked := m.Tracks[TrackKey{Check: CheckUpdates}]
	newer := tracked && latest.MeasuredAt.Before(t.MeasuredAt)
	if newer {
		r.ok = false // 値の控えのほうが古い。記録を信じる
	}
	if tracked && r.pending == 0 && m.Report.ConfigUnreadable {
		r.ok = false // 数える部品の名前（その会社の設定にある）が分からない。報告を受けたときに数えた記録を信じる
	}
	fresh := r.ok && recent(s.at, latest.MeasuredAt, staleDaily)
	listOK := recent(s.at, r.listAt, staleList)
	p := pendingUpdates{count: r.pending, auto: r.auto, since: t.Since, atLeast: t.AtLeast, measuredAt: latest.MeasuredAt, fresh: fresh}
	p.auto = !r.held(m.AutoUpdates)
	switch {
	case r.ok && r.pending == 0:
		if fresh && listOK {
			return Verdict{State: OK, MeasuredAt: latest.MeasuredAt, Note: noteNoUpdates}
		}
		v := m.missing(CheckUpdates)
		if fresh {
			v.Note = noteOldList(s.now, r.listAt)
		}
		return v
	case r.ok:
		if !tracked {
			p.since, p.atLeast = latest.MeasuredAt, true
			t.Since = latest.MeasuredAt
		}
		t.MeasuredAt = latest.MeasuredAt
	case tracked:
		p.count, p.auto, p.measuredAt = int(t.Value), !t.Held, t.MeasuredAt
		if newer {
			fresh = recent(s.at, t.MeasuredAt, staleDaily)
			p.fresh = fresh
		}
	default:
		v := m.missing(CheckUpdates)
		if r.refused {
			v.Note = noteListUnread
		}
		return v
	}
	p.partial = !fresh || !listOK

	if p.auto && t.seenFor() < autoUpdateWait {
		switch {
		case !fresh:
			v := m.missing(CheckUpdates)
			if r.refused {
				v.Note = noteListUnread
			}
			return v
		case !listOK:
			return unknown(noteOldList(s.now, r.listAt)) // 一覧を取り直せていない台に、自動で入るとは言えない
		}
		return Verdict{State: OK, MeasuredAt: p.measuredAt, Note: noteAutoUpdates(p)}
	}
	v := Verdict{
		State: Act, Urgency: Soon, KindTitle: "セキュリティ更新が残っています", MeasuredAt: p.measuredAt, Since: p.since, SinceAtLeast: p.atLeast,
		Note: noteUpdates(s.now, p), Title: titleUpdates(m.Name), Detail: detailUpdates(s.now, p), Part: partUpdates(m.Name, p),
	}
	if r.ok && r.marked > 0 {
		v.AlertRules = []string{ruleSecurityUpdates}
	}
	return v
}

// seenFor は、守りの更新が残っているのを、続けて見ていた長さ。台が黙っていた間は入れない。
func (t Track) seenFor() time.Duration { return t.MeasuredAt.Sub(t.waitFrom()) }

// listRefused は、端末が「更新の一覧を読めなかった」と言っているか。知らせがすぐ鳴るので、36 時間を待たずに件にする。
// そのあとに収集そのものが失敗しても、読めた一覧が届くまで続いているとみなす。
func (m *Machine) listRefused() bool {
	r := readUpdates(m.Latest[collectorUpdates], nil)
	return r.refused || m.ListRefused && !r.ok
}

// judgeReboot は、動いているカーネルが、入っている最新と同じかを決める。
func judgeReboot(s scene, m *Machine) Verdict {
	kernel, at, latest := lastRead(m, CheckReboot, collectorUpdates, readKernel)
	fresh := latest && recent(s.at, at, staleDaily)
	if !kernel.Pending {
		if fresh {
			return Verdict{State: OK, MeasuredAt: at, Note: noteKernel(kernel)}
		}
		v := m.missing(CheckReboot)
		if arrived := m.Latest[collectorUpdates]; !latest && CollectorObject(arrived.Raw) && recent(s.at, arrived.MeasuredAt, staleDaily) {
			v.Note = noteNoKernel
		}
		return v
	}
	since, atLeast := at, true
	if t, tracked := m.Tracks[TrackKey{Check: CheckReboot}]; tracked {
		since, atLeast = t.Since, t.AtLeast
	}
	return Verdict{
		State: Act, Urgency: Soon, KindTitle: "再起動を待っています", MeasuredAt: at, Since: since, SinceAtLeast: atLeast,
		Note: noteKernel(kernel) + valueTime(s.now, at, fresh), Title: titleReboot(m.Name), Detail: detailReboot(s.now, kernel, since, atLeast, at, fresh),
		Part: m.Name, AlertRules: []string{ruleReboot},
	}
}
