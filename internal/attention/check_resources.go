package attention

import (
	"cmp"
	"slices"
	"time"
)

// 資源（メモリ・ディスク・動きの重さ）の判定。線と秒数は、報告ごとの知らせの判定と同じ物を材料で受け取る。
//
// 線を超えてから決めた秒数が過ぎるまでは、正常とし、値と続いた長さを添える。「分からない」にすると、CPU が短く跳ねるたびに
// 点いて消える。メモリとディスクの 97% 以上だけは待たない。続いた長さは「いまの値を受け取った時刻 − 始まり」で見る。
// いまの時刻で見ると、報告と報告の間に、知らせより先に件になる。
//
// 件にした物は、戻った値が届くまで残す。収集が失敗し始めても・値が古くなっても消さず、最後に見た時刻を添える。

// reading は、指標 1 つについて分かっていること。
type reading struct {
	metric, place string
	value         float64
	measuredAt    time.Time
	level         Level
	read          bool // 最後に届いた値から読めたか
	fresh         bool // いまの値か（読めていて、古くない）
	over, due     bool // 線を超えているか、件にするか
	since         time.Time
	atLeast       bool
}

// look は、指標 1 つを読む。value と read は、最後に届いた値から読めた物。
func (m *Machine) look(s scene, key TrackKey, metric string, value float64, read bool) reading {
	latest := m.Latest[collectorSystem]
	t, tracked := m.Tracks[key]
	if tracked && latest.MeasuredAt.Before(t.MeasuredAt) {
		read = false // 値の控えのほうが古い（控えを保存できていなかった）。記録を信じる
	}
	r := reading{metric: metric, level: m.Levels[metric], value: value, measuredAt: latest.MeasuredAt, read: read}
	r.fresh = read && recent(s.at, latest.MeasuredAt, staleResource)
	if !read {
		if !tracked {
			return r
		}
		r.value, r.measuredAt = t.Value, t.MeasuredAt // 前に見た、悪い値
	}
	if r.over = r.level.over(r.value, t.Held); !r.over {
		return r
	}
	r.since, r.atLeast = t.Since, t.AtLeast
	if !tracked {
		r.since, r.atLeast = latest.MeasuredAt, true
	}
	r.due = t.Held || read && r.level.due(key.Check, value, latest.receivedAt().Sub(r.since))
	return r
}

// judgeMemory は、メモリの使用率を決める。
func judgeMemory(s scene, m *Machine) Verdict {
	value, read := readSystem(m.Latest[collectorSystem].Raw).metrics[MetricMemory]
	return m.usage(s, CheckMemory, m.look(s, TrackKey{Check: CheckMemory}, MetricMemory, value, read), Soon)
}

// judgeDisk は、線を超えている場所のうち、いちばん埋まった場所で決める。無ければ、全部の中でいちばん埋まった場所を書く。
// いつまでに手を打つかは、線を超えている場所の増え方で決める。
func judgeDisk(s scene, m *Machine) Verdict {
	key, latest, level := TrackKey{Check: CheckDisk}, m.Latest[collectorSystem], m.Levels[MetricDisk]
	disk := readSystem(latest.Raw).disk
	if latest.MeasuredAt.Before(m.Tracks[key].MeasuredAt) {
		disk = diskReading{} // 値の控えのほうが古い。記録を信じる
	}
	place, over, read := disk.answer(level, m.heldPlace)
	r := reading{metric: MetricDisk, value: disk.places[place], measuredAt: latest.MeasuredAt, level: level, read: read}
	r.fresh = read && recent(s.at, latest.MeasuredAt, staleResource)
	if over {
		r = m.look(s, key, MetricDisk, disk.places[place], true)
		r.fresh = r.fresh && (read || r.due)
		if t, ok := m.Tracks[placeKey(place)]; ok {
			r.since, r.atLeast = t.Since, t.AtLeast // 件にするかは全体で決め、いつからかは、その場所の物を書く
		}
	} else if name, t, ok := m.fullestUnread(disk); ok && level.over(t.Value, t.Held) {
		place = name // 線を超えていた場所の、いまの値が分からない。前に見た値で残す
		r = reading{
			metric: MetricDisk, value: t.Value, measuredAt: t.MeasuredAt, level: level,
			over: true, due: t.Held, since: t.Since, atLeast: t.AtLeast,
		}
	}
	r.place = place
	v := m.usage(s, CheckDisk, r, Today)
	if v.State != Act {
		return v
	}
	if r.value < fullPercent {
		full := []string{place}
		for name, value := range disk.places {
			if level.over(value, m.heldPlace(name)) {
				full = append(full, name)
			}
		}
		for name := range disk.unread {
			if m.heldPlace(name) {
				full = append(full, name)
			}
		}
		v.Urgency = m.diskUrgency(s, full)
	}
	v.Place, v.Part = shortSubject(place), partUsage(s.now, r)
	return v
}

func (m *Machine) heldPlace(place string) bool { return m.Tracks[placeKey(place)].Held }

// fullestUnread は、線を超えた記録があって、いまの値が disk に無い場所のうち、いちばん埋まっていた場所。
func (m *Machine) fullestUnread(disk diskReading) (place string, track Track, ok bool) {
	unread, read := map[string]bool{}, map[string]bool{}
	for name := range disk.unread {
		unread[shortSubject(name)] = true
	}
	for name := range disk.places {
		read[shortSubject(name)] = true
	}
	for key, t := range m.Tracks {
		name := key.Subject
		if key.Check != CheckDisk || name == "" || read[name] || disk.listed() && !unread[name] {
			continue // 値が届いている。または、一覧から外れた
		}
		if !ok || t.Value > track.Value || t.Value == track.Value && name < place {
			place, track, ok = name, t, true
		}
	}
	return place, track, ok
}

// usage は、使用率 1 つで決まる項目（メモリ・ディスク）の答え。
func (m *Machine) usage(s scene, check string, r reading, urgency Urgency) Verdict {
	switch {
	case r.level.Threshold <= 0:
		return unknown(noteNoLine)
	case r.due:
		if r.value >= fullPercent {
			urgency = Today
		}
		return Verdict{
			State: Act, Urgency: urgency, MeasuredAt: r.measuredAt, Note: noteValue(s.now, r),
			KindTitle: usageKinds[check], Title: titleUsage(m.Name, check, r), Detail: detailUsage(s.now, r),
			Since: r.since, SinceAtLeast: r.atLeast, AlertRules: r.level.rules(),
		}
	case !r.fresh:
		return m.missing(check)
	}
	return Verdict{State: OK, MeasuredAt: r.measuredAt, Note: noteValue(s.now, r)}
}

// rules は、この線で鳴る知らせの ID。知らせが「切」なら無い。
func (l Level) rules() []string {
	if !l.On {
		return nil
	}
	return []string{l.RuleID}
}

// judgeLoad は、動きの重さ（CPU・スワップ・負荷・温度）を決める。知らせが「入」の指標だけを見て、1 台で 1 件にまとめる。
func judgeLoad(s scene, m *Machine) Verdict {
	latest := m.Latest[collectorSystem]
	system := readSystem(latest.Raw)
	metrics := system.metrics
	var due, over, calm []reading
	watched := 0
	for _, name := range loadMetrics {
		level := m.Levels[name]
		if level.Threshold <= 0 {
			return unknown(noteNoLine)
		}
		if !level.On {
			continue
		}
		watched++
		if system.absent[name] {
			continue
		}
		value, read := metrics[name]
		r := m.look(s, TrackKey{CheckLoad, name}, name, value, read)
		switch {
		case r.due:
			due = append(due, r)
		case !r.fresh:
		case r.over:
			over = append(over, r)
		default:
			calm = append(calm, r)
		}
	}
	switch {
	case watched == 0:
		return off(noteLoadOff)
	case len(due) > 0:
		return m.heavy(s, due)
	case !loadAnswers(metrics, m.Levels) || !recent(s.at, latest.MeasuredAt, staleResource):
		return m.missing(CheckLoad)
	case len(over) > 0:
		return Verdict{State: OK, MeasuredAt: latest.MeasuredAt, Note: joinNotes(s.now, over)}
	case len(calm) > 0:
		// 値は、線にいちばん近い物だけを書く。
		near := slices.MaxFunc(calm, func(a, b reading) int {
			return cmp.Compare(a.value/a.level.Threshold, b.value/b.level.Threshold)
		})
		return Verdict{State: OK, MeasuredAt: latest.MeasuredAt, Note: joinNotes(s.now, []reading{near})}
	}
	return off(noteLoadNone)
}

func (m *Machine) heavy(s scene, due []reading) Verdict {
	v := Verdict{
		State: Act, Urgency: Soon, Note: joinNotes(s.now, due),
		KindTitle: "動きが重くなっています", Title: titleLoad(m.Name, due), Detail: detailLoad(s.now, due),
	}
	for _, r := range due {
		if r.metric == MetricTemp {
			v.Urgency = Today // 熱で止まると、使えなくなる
		}
		if v.Since.IsZero() || r.since.Before(v.Since) {
			v.Since, v.SinceAtLeast = r.since, r.atLeast
		}
		v.MeasuredAt = oldest(v.MeasuredAt, r.measuredAt)
		v.AlertRules = append(v.AlertRules, r.level.rules()...)
	}
	return v
}
