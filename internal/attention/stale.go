package attention

import "time"

// staleness は、報告を受ける側のようすが分からない理由。
type staleness uint8

const (
	notStale staleness = iota
	staleSilent
	staleStarting
	staleNotSaved
)

func (s staleness) text() string {
	switch s {
	case staleSilent:
		return receiveSilent
	case staleStarting:
		return receiveStarting
	case staleNotSaved:
		return receiveNotSaved
	}
	return ""
}

// staleness は、見張り全体が「いまの状態は分かりません」に当たるかを、会社で絞る前の台で決める。
// 1 台だけの会社の台が止まっただけで、全体が分からないと間違えないため。返すのは理由だけで、台の数や時刻は返さない。
//
//   - 届いた報告を保存できていない（保存できている台が 1 つも無い）
//   - 見張りが起動した直後で、まだ 1 台も届いていない。止まる直前まで届いていた台があるときだけ
//   - いま届いている台が 1 台も無く、ふだん電源を切る台のほかに、同じころに黙った台が 2 台以上ある
//
// 「同じころ」は、その台が黙ったあとに、どの台（電源を切る PC も含む）の報告も届いていないこと。1 通でも届いていれば、
// 受ける側は動いていて、その台だけが止まっている。前から止まっている台を数に入れると、残りの 1 台が止まったときの
// 赤が消え、PC の電源の入・切でも見出しが変わってしまう。
//
// 1 台だけの構成が黙ったときは、ここに入れず、報告の判定（赤か手を打つ）を出す。電源を切る PC が一緒に黙っていても同じ。
func (in Input) staleness() staleness {
	s := scene{at: in.Now, now: in.Now, watcher: in.Watcher}
	var received, notSaved, arrivedSinceStart, waiting, evidence bool
	var newest time.Time // どれかの台の報告が、最後に届いた時刻
	for i := range in.Machines {
		if at := in.Machines[i].Report.arrivedAt(); at.After(newest) {
			newest = at
		}
	}
	together := 0
	for i := range in.Machines {
		m := &in.Machines[i]
		r := m.Report
		failing := m.notSaved(in.Now)
		clockOff := m.clockOff(in.Now)
		within := r.Within(in.Now)
		notSaved = notSaved || failing
		received = received || (within && !failing)
		evidence = evidence || within || clockOff
		arrivedSinceStart = arrivedSinceStart || failing || clockOff || (r.Seen == SeenYes && !r.LastAt.Before(in.Watcher.StartedAt))
		// 見張りが設定を読めない会社の台と、失効した台が黙っている理由は分かっているので、受ける側の故障の証拠にしない。
		if m.Unlisted || m.Intermittent || r.ConfigUnreadable || r.Revoked || r.Seen != SeenYes {
			continue
		}
		if !newest.After(r.arrivedAt().Add(r.Line)) {
			together++
		}
		waiting = waiting || m.waiting(s)
	}
	switch {
	case notSaved && !received:
		return staleNotSaved
	case waiting && !arrivedSinceStart:
		return staleStarting
	case together >= 2 && !evidence:
		return staleSilent
	}
	return notStale
}

// newestReport は、最後の報告のうち、いちばん新しい時刻を返す（無ければゼロ値）。
func newestReport(now time.Time, machines []Machine) time.Time {
	var newest time.Time
	for i := range machines {
		if r := machines[i].Report; r.dated(now) && r.LastAt.After(newest) {
			newest = r.LastAt
		}
	}
	return newest
}
