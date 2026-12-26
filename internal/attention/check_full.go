package attention

import (
	"maps"
	"math"
	"slices"
	"strings"
	"time"
)

// ディスクの空きが無くなる日。材料は、場所ごとの、1 日 1 点の使用と空き（History の Uses）。

// filling は、ディスクの場所 1 つの増え方。
type filling struct {
	place  string
	last   DayUse        // いちばん新しい測定
	span   time.Duration // 増え方を見た長さ
	enough bool          // 増え方を言えるだけの日数があるか
	// once は、間を空けた 2 回しか測っていなくて、その速さで増え続ければ件になるか。1 回だけの増え方か、続いているのかが分からない。
	once bool
	// perDay は、続いている増え方（1 日あたりの KB）。0 なら、空きが無くなる増え方ではない。
	perDay float64
	// pace は、最後の 1 日と全体の、速い方の増え方。jump は、最後の 1 日の増え方がもう 1 度あれば、いっぱいになるか。どちらも、
	// いっぱいに近い場所の急ぎを決めるのにだけ使う（1 日で大きく増えた場所も急ぐ）。
	pace float64
	jump bool
}

// fillingOf は、測った日ごとの量（古い順）から、増え方を読む。
//
// 増え方は、1 日ごとの増え方の真ん中の値と、いちばん増えた区間を除いてならした値の、小さい方。大きい物を 1 回だけ置いた場所と、
// 毎週片付けている場所を、空きが無くなると言わないため。毎週の片付けがいつも 1 回は入るように、7 日前の点まで見る。
// 測らなかった日があれば、その間は同じ速さで増えたとみなすが、増えた回数には 1 回と数える。
func fillingOf(place string, days []DayUse) filling {
	f := filling{place: place}
	if len(days) == 0 {
		return f
	}
	f.last = days[len(days)-1]
	points := []DayUse{f.last} // 新しい順
	for _, d := range slices.Backward(days[:len(days)-1]) {
		if f.last.MeasuredAt.Sub(points[len(points)-1].MeasuredAt) >= fillWindow {
			break
		}
		if points[len(points)-1].MeasuredAt.Sub(d.MeasuredAt) >= fillStep {
			points = append(points, d)
		}
	}
	first := points[len(points)-1]
	f.span = f.last.MeasuredAt.Sub(first.MeasuredAt)
	f.enough = f.span >= fillShortest
	if len(points) < 2 {
		return f
	}
	var rates []float64 // 1 日ごと
	grown, most := 0, 1
	for i := 1; i < len(points); i++ {
		length := inDays(points[i-1].MeasuredAt.Sub(points[i].MeasuredAt))
		rate := float64(points[i-1].UsedKB-points[i].UsedKB) / length
		for range max(1, int(math.Round(length))) {
			rates = append(rates, rate)
		}
		if rate > 0 {
			grown++
		}
		if points[i-1].UsedKB-points[i].UsedKB > points[most-1].UsedKB-points[most].UsedKB {
			most = i
		}
	}
	f.pace = max(0, float64(f.last.UsedKB-first.UsedKB)/inDays(f.span), rates[0])
	f.jump = f.last.UsedKB > points[1].UsedKB && f.last.UsedKB-points[1].UsedKB >= f.last.AvailKB
	if at, ok := f.emptyAt(f.pace); ok && len(points) == 2 {
		f.once = at.Sub(f.last.MeasuredAt) <= fillLine
	}
	slices.Sort(rates)
	middle := (rates[(len(rates)-1)/2] + rates[len(rates)/2]) / 2
	rest := 0.0
	if days := inDays(f.span - points[most-1].MeasuredAt.Sub(points[most].MeasuredAt)); days > 0 {
		rest = float64(f.last.UsedKB-first.UsedKB-(points[most-1].UsedKB-points[most].UsedKB)) / days
	}
	if f.enough && (grown >= fillGrownDays || grown >= 2 && grown == len(points)-1) {
		f.perDay = max(0, min(middle, rest))
	}
	return f
}

func inDays(d time.Duration) float64 { return d.Hours() / 24 }

// emptyAt は、1 日に perDay ずつ増えたときに、空きが無くなる時刻。ずっと先（fillFarthest より先）なら ok=false。
func (f filling) emptyAt(perDay float64) (at time.Time, ok bool) {
	if f.last.AvailKB <= 0 {
		return f.last.MeasuredAt, true
	}
	if perDay <= 0 {
		return time.Time{}, false
	}
	left := float64(f.last.AvailKB) / perDay
	if left > inDays(fillFarthest) {
		return time.Time{}, false
	}
	return f.last.MeasuredAt.Add(time.Duration(left * float64(24*time.Hour))), true
}

// fillUrgency は、空きが無くなるまでの長さの急ぎ。
func fillUrgency(left time.Duration) Urgency {
	switch {
	case left <= 24*time.Hour:
		return Today
	case left <= 7*24*time.Hour:
		return Soon
	}
	return Later
}

// forecast は、その場所を件にするか（due）と、空きが無くなる時刻・そのときの増え方。t は、もう件にした記録（held）。
//
// 1 度件にしたら、前の増え方で見て fillClear より先になるまでは、増え方が収まって fillCalm が過ぎるまで残す。その先なら
// fillRoom だけ待ち、fillPlenty より先ならすぐ消す。増え方と空きは毎日動く（夜だけ空きが減る場所もある）ので、同じ線で
// 消すと、線の近くの場所が、報告のたびに点いて消える。日数は、いまの時刻ではなく測った時刻から数える（記録と返事が、同じ答えに
// なるように）。
func (f filling) forecast(t Track, held bool) (empty time.Time, perDay float64, due bool) {
	empty, ok := f.emptyAt(f.perDay)
	if ok && empty.Sub(f.last.MeasuredAt) <= fillLine || held && f.bad() {
		return empty, f.perDay, true
	}
	if !held {
		return empty, f.perDay, false
	}
	before, ok := f.emptyAt(t.Value)
	if !ok {
		return empty, f.perDay, false
	}
	wait := time.Duration(0)
	if left := before.Sub(f.last.MeasuredAt); left <= fillClear {
		wait = fillCalm
	} else if left <= fillPlenty {
		wait = fillRoom
	}
	if f.last.MeasuredAt.Sub(t.MeasuredAt) < wait {
		return before, t.Value, true
	}
	return empty, f.perDay, false
}

// bad は、いまの増え方が、もう件にした場所を残す物か。
func (f filling) bad() bool {
	empty, ok := f.emptyAt(f.perDay)
	return ok && empty.Sub(f.last.MeasuredAt) <= fillClear
}

func fullKey(place string) TrackKey { return TrackKey{CheckDiskFull, shortSubject(place)} }

// judgeDiskFull は、いちばん早く空きが無くなる場所で決める。
//
// 空きが無くなると分かった場所は、直った値が届くまで残す。言い切れない場所が 1 つでもあれば、正常とは言わない。
func judgeDiskFull(s scene, m *Machine) Verdict {
	places, missing := m.fillPlaces()
	var worst filling
	var worstAt, near, measured time.Time
	var nearPlace string
	short := false
	for _, name := range slices.Sorted(maps.Keys(places)) {
		f := fillingOf(name, m.Uses[name])
		if f.last.MeasuredAt.IsZero() {
			missing = true
			continue
		}
		t, held := m.Tracks[fullKey(name)]
		at, perDay, due := f.forecast(t, held)
		if due {
			if worstAt.IsZero() || at.Before(worstAt) {
				f.perDay = perDay
				worst, worstAt = f, at
			}
			continue
		}
		missing = missing || !recent(s.at, f.last.MeasuredAt, staleDaily)
		short = short || !f.enough || f.once
		if !at.IsZero() && (near.IsZero() || at.Before(near)) {
			near, nearPlace = at, name
		}
		measured = oldest(measured, f.last.MeasuredAt)
	}
	switch {
	case !worstAt.IsZero():
		fresh := recent(s.at, worst.last.MeasuredAt, staleDaily)
		return Verdict{
			State: Act, Urgency: fillUrgency(worstAt.Sub(s.at)), Place: worst.place, MeasuredAt: worst.last.MeasuredAt, Due: worstAt,
			Since:     m.Tracks[fullKey(worst.place)].Since,
			KindTitle: "ディスクの空きが無くなります", Title: titleFull(m.Name, worst, worstAt.Sub(s.now)),
			Detail: detailFull(worst) + lastSeenText(s.now, worst.last.MeasuredAt, fresh),
			Note:   noteFull(worst, worstAt.Sub(s.now)) + valueTime(s.now, worst.last.MeasuredAt, fresh),
		}
	case missing:
		return m.missing(CheckDiskFull)
	case short:
		return unknown(noteFewDays)
	}
	return Verdict{State: OK, MeasuredAt: measured, Note: noteRoom(nearPlace, near.Sub(s.now), !near.IsZero())}
}

// fillPlaces は、見る場所（短くした名前）。最後の報告の一覧にある場所で、一覧を読めなければ、最後に読めた一覧にあった場所と、もう
// 件にした場所。外したドライブは見ない。missing は、量を読めていない場所がありうるか。
func (m *Machine) fillPlaces() (places map[string]bool, missing bool) {
	places = map[string]bool{}
	if disk := readSystem(m.Latest[collectorSystem].Raw).disk; disk.listed() {
		for _, name := range disk.names() {
			places[shortSubject(name)] = true
		}
		return places, false
	}
	var newest time.Time // 1 つの一覧の場所は、測った時刻が同じ
	for _, days := range m.Uses {
		if at := days[len(days)-1].MeasuredAt; at.After(newest) {
			newest = at
		}
	}
	for name, days := range m.Uses {
		_, held := m.Tracks[fullKey(name)]
		if held || days[len(days)-1].MeasuredAt.Equal(newest) {
			places[name] = true
		}
	}
	return places, len(places) == 0 || m.usableAt(CheckDiskFull).Before(newest)
}

// diskUrgency は、線を超えた場所（places）の使用率の件を、いつまでに手を打つか。いちばん早くいっぱいになりうる場所で決める。
// 増え方を言えない場所か、急に増えた場所があれば、今日中。
func (m *Machine) diskUrgency(s scene, places []string) Urgency {
	urgency := Later
	for _, name := range places {
		f := fillingOf(name, m.Uses[shortSubject(name)])
		if f.jump || !f.enough || !recent(s.at, f.last.MeasuredAt, staleDaily) {
			return Today
		}
		if at, ok := f.emptyAt(f.pace); ok {
			urgency = min(urgency, fillUrgency(at.Sub(s.at)))
		}
	}
	return urgency
}

// ---- 記録 ----

// AddUses は、system の値から、場所ごとの使用と空きを、測った日の点に入れる。1 日に 1 点（その日の最後の測定）だけを残す。
// 日は協定世界時で分ける（24 時間ごとの点があればよく、日の名前は使わない）。now は、いまの時刻。新しい日の点ができたら true。
func (h *History) AddUses(raw []byte, measured, now time.Time) bool {
	return h.addUses(readSystem(raw).disk, storable(measured), storable(now))
}

func (h *History) addUses(disk diskReading, measured, now time.Time) bool {
	if measured.IsZero() || measured.After(now.Add(futureMargin)) {
		return false
	}
	added := false
	for _, name := range slices.Sorted(maps.Keys(disk.uses)) {
		u := disk.uses[name]
		u.MeasuredAt = measured
		added = h.addUse(shortSubject(name), u, now) || added
	}
	return added
}

// addUse は、点を 1 つ入れる。Fill で渡した物を書き換えないように、いつも新しく作る。
func (h *History) addUse(place string, u DayUse, now time.Time) (added bool) {
	old, known := h.Uses[place]
	if !known && len(h.Uses) >= maxTracks {
		return false
	}
	days := make([]DayUse, 0, len(old)+1)
	added = true
	for _, d := range old {
		switch {
		case d.MeasuredAt.After(now.Add(futureMargin)): // 見張りの時計が進んでいた間の物
		case sameDay(d.MeasuredAt, u.MeasuredAt):
			added = false
			if d.MeasuredAt.After(u.MeasuredAt) {
				u = d
			}
		default:
			days = append(days, d)
		}
	}
	days = append(days, u)
	slices.SortFunc(days, func(a, b DayUse) int { return a.MeasuredAt.Compare(b.MeasuredAt) })
	newest := days[len(days)-1].MeasuredAt
	days = slices.DeleteFunc(days, func(d DayUse) bool { return newest.Sub(d.MeasuredAt) > fillKeep })
	if h.Uses == nil {
		h.Uses = map[string][]DayUse{}
	}
	h.Uses[place] = days
	return added && newest.Sub(u.MeasuredAt) <= fillKeep
}

func sameDay(a, b time.Time) bool {
	return a.UTC().Truncate(24 * time.Hour).Equal(b.UTC().Truncate(24 * time.Hour))
}

// fills は、一覧にある場所を件にするか・もう残さないかを、記録に入れる。一覧から消えた場所（外したドライブ）は、件をすぐやめ、
// 点は GoneDiskKeep より長く戻らなければ捨てる。
func (o *observer) fills(disk diskReading) {
	if !disk.listed() {
		return
	}
	listed := map[string]bool{}
	for _, name := range disk.names() {
		listed[shortSubject(name)] = true
	}
	for _, key := range o.subjects(CheckDiskFull) {
		if _, name, _ := strings.Cut(key, "|"); !listed[name] {
			o.end(key)
		}
	}
	for name, days := range o.Uses {
		if !listed[name] {
			if o.a.MeasuredAt.Sub(days[len(days)-1].MeasuredAt) > GoneDiskKeep {
				delete(o.Uses, name)
				o.changed = true
			}
			continue
		}
		f, key := fillingOf(name, days), fullKey(name).name()
		t, held := o.Tracks[key]
		_, _, due := f.forecast(t.Track, held)
		if !due {
			o.end(key)
			continue
		}
		if held && !f.bad() {
			continue // 増え方が収まるかを待っている
		}
		// 起動し直しても待つ長さが変わらないように、1 日に 1 回は保存する。
		o.changed = o.changed || !held || !sameDay(t.MeasuredAt, f.last.MeasuredAt)
		if !held {
			t = TrackHistory{Track: Track{Since: o.a.ReceivedAt, Held: true}}
		}
		t.MeasuredAt, t.Value = f.last.MeasuredAt, f.perDay
		o.Tracks[key] = t
	}
}

// MergePast は、報告の記録から読んだ、前の日の点を足す。complete は、読むべき所を全部読めたか（読めていれば、もう読まない）。
func (h *History) MergePast(past *History, complete bool, now time.Time) {
	for _, name := range slices.Sorted(maps.Keys(past.Uses)) {
		for _, u := range past.Uses[name] {
			h.addUse(name, u, storable(now))
		}
	}
	h.PastRead = h.PastRead || complete
}

// tidyUses は、ファイルから読んだ点のうち、使えない物を捨てる。
func (h *History) tidyUses() {
	for name, days := range h.Uses {
		days = slices.DeleteFunc(days, func(d DayUse) bool { return d.MeasuredAt.IsZero() || !d.valid() })
		slices.SortFunc(days, func(a, b DayUse) int { return a.MeasuredAt.Compare(b.MeasuredAt) })
		if h.Uses[name] = days; len(days) == 0 {
			delete(h.Uses, name)
		}
	}
}
