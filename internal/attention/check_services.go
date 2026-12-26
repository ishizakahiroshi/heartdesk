package attention

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// badServiceSeen は、動いていると言えないサービス 1 つ。
type badServiceSeen struct {
	name   string
	status string // いまの状態の言葉。いまの値が無ければ空
	Track
}

// judgeServices は、サービスが動いているかを決める。
//
// 止まっていると言うのは、別々に測った 2 回続けて動いていないか、最初に見えてから 10 分過ぎても直った値が来ないとき。
// 起動し直しの途中を 1 回だけ見た日に、赤くしないため。それまでは「分からない」（確かめ中）で、正常とは言わない。
// 台が黙っていた間と、見張りが止まっていた間は、見ていないので 10 分に数えない（history.go の silence と waited）。
// 一度止まったと分かったサービスは、動いているか、見る一覧から外れたと報告が言うまで残す。
func judgeServices(s scene, m *Machine) Verdict {
	latest := m.Latest[collectorServices]
	states, read := readServices(latest.Raw)
	fresh := read && recent(s.at, latest.MeasuredAt, staleAfter(CheckServices, m.sendsOnChange()))

	var stopped, looking []badServiceSeen
	add := func(b badServiceSeen) {
		if b.Count >= serviceTimes || s.waited(b.Track, m.Report.LastAt) >= serviceWait {
			stopped = append(stopped, b)
		} else {
			looking = append(looking, b)
		}
	}
	tracked := map[string]bool{}
	named := make(map[string]string, len(states))
	for name := range states {
		named[shortSubject(name)] = name
	}
	for key, t := range m.Tracks {
		if key.Check != CheckServices {
			continue
		}
		b := badServiceSeen{name: key.Subject, Track: t}
		if read && !latest.MeasuredAt.Before(t.MeasuredAt) {
			name, listed := named[key.Subject]
			if !listed || states[name] == serviceActive {
				continue // 記録より新しい値が、直ったか、もう見ていないと言っている
			}
			b.name, b.status = name, states[name]
		}
		tracked[key.Subject] = true
		add(b)
	}
	unread := ""
	for _, name := range slices.Sorted(maps.Keys(states)) {
		switch {
		case tracked[shortSubject(name)]:
		case badService(states[name]):
			// 記録が無い。測った時刻を始まりにする。
			add(badServiceSeen{name, states[name], Track{Since: latest.MeasuredAt, AtLeast: true, MeasuredAt: latest.MeasuredAt, Count: 1}})
		case states[name] == serviceUnknown && unread == "":
			unread = name
		}
	}
	byName := func(a, b badServiceSeen) int { return cmp.Compare(a.name, b.name) }
	slices.SortFunc(stopped, byName)
	slices.SortFunc(looking, byName)
	switch {
	case len(stopped) > 0:
		return stoppedServices(s, m, stopped, fresh)
	case len(looking) > 0:
		return unknown(noteLooking(looking))
	case !fresh:
		return m.missing(CheckServices)
	case unread != "":
		v := m.missing(CheckServices)
		v.Note = noteServiceUnread(unread)
		return v
	}
	return Verdict{State: OK, Note: noteRunning(len(states)), MeasuredAt: latest.MeasuredAt}
}

// waited は、直った値を待った長さ。最後の報告 heard までで数える（報告が途切れている間は、直っていても届かない。電源を
// 切る途中の PC も、赤くしない）。見張りが止まっていた間も、同じ理由で除く。
func (s scene) waited(t Track, heard time.Time) time.Duration {
	from, until := t.waitFrom(), s.at
	if heard.Before(until) {
		until = heard
	}
	length := until.Sub(from)
	if started := s.watcher.StartedAt; from.Before(started) && until.After(started) {
		if alive := s.watcher.lastAlive(); alive.After(from) {
			from = alive
		}
		length -= started.Sub(from)
	}
	return length
}

func stoppedServices(s scene, m *Machine, stopped []badServiceSeen, fresh bool) Verdict {
	for _, b := range stopped {
		fresh = fresh && b.status != "" && b.status != serviceUnknown // いまの値が、このサービスのことを言っていない
	}
	v := Verdict{State: Stopped, KindTitle: "サービスが止まっています", Title: titleServices(m.Name, stopped)}
	for _, b := range stopped {
		if v.Since.IsZero() || b.Since.Before(v.Since) {
			v.Since, v.SinceAtLeast = b.Since, b.AtLeast
		}
		if b.MeasuredAt.After(v.MeasuredAt) {
			v.MeasuredAt = b.MeasuredAt
		}
		// 見張りの本体の台の nginx などは、止まると知らせも鳴る。
		if l := m.Levels["service_down_"+b.name]; l.On {
			v.AlertRules = append(v.AlertRules, l.RuleID)
		}
	}
	if fresh {
		v.MeasuredAt = m.Latest[collectorServices].MeasuredAt
	}
	v.Note = noteStopped(s.now, stopped, v.MeasuredAt, fresh)
	v.Detail = detailServices(s.now, stopped, v.MeasuredAt, fresh)
	return v
}

// sendsOnChange は、変わったときだけ送る設定の台か。合図は毎回の報告に付くので、最後の報告より古い合図は、前の設定の物。
func (m *Machine) sendsOnChange() bool {
	mark := m.Latest[collectorSchedule]
	return CollectorObject(mark.Raw) && !mark.MeasuredAt.IsZero() && m.Report.LastAt.Sub(mark.MeasuredAt) <= staleResource
}

// missing は、値が届いていない・読めないための「分からない」。最後に見た答えを添える（悪いと分かっている物は、
// ここへ来る前に件になっているので、最後の答えは正常）。
func (m *Machine) missing(check string) Verdict {
	v := Verdict{Note: noteMissing, Missing: true}
	if at := m.usableAt(check); !at.IsZero() {
		v.LastText, v.LastAt = cellOK, at
	}
	return v
}

// usableAt は、項目に使える値を最後に測った時刻。1 度も無ければゼロ値。
func (m *Machine) usableAt(check string) time.Time {
	at := m.Usable[check].MeasuredAt
	for _, c := range historyChecks {
		latest := m.Latest[c.collector]
		if c.check != check || !latest.MeasuredAt.After(at) {
			continue
		}
		usable := false
		if check == CheckServices {
			states, read := readServices(latest.Raw)
			usable = read && allKnown(states)
		} else if daily(check) {
			usable = readDaily(check, latest, m.SecurityPackages).usable
		} else {
			usable = readSystem(latest.Raw).answers(check, m.Levels, m.heldPlace)
		}
		if usable {
			at = latest.MeasuredAt
		}
	}
	return at
}
