package monitor

import (
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"slices"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
)

// 端末の見張りに共通の、様子（数えられているか・覚える期間の中か）と、気づいたことの持ち方。
//
// 報告は遅れて届く・二重に届く・順番が入れ替わる。同じ出来事は id で 1 回だけ数え、順番は届いた順ではなく
// 端末の時刻で見る。2 台の中央で同じ印になるように、気づいたことの印にも、端末の時刻と出来事の id だけを使う。

const (
	watchEventStatus = "status" // 記録だけの行（端末からは届かない）

	// watchMergeWindow は、続いている同じ動きを 1 つの知らせにまとめる長さ。
	watchMergeWindow = time.Hour
	// watchBlindAfter は、数えられていないままを知らせるまでの時間。
	watchBlindAfter = 30 * time.Minute
)

// 気づいたことの種類のうち、どの見張りにもある物。
const (
	watchLearned = "learned" // 覚え終わった

	// ここから下は抜け。
	watchRecount    = "recount"    // 数える表が消えていた・書き換えられていた・数が消されていた
	watchBlind      = "blind"      // 数えられていないまま 30 分
	watchAbsent     = "absent"     // ほかの報告は届いているのに、この見張りだけが来ない
	watchFull       = "full"       // 端末の数える表がいっぱいになった
	watchOmitted    = "omitted"    // 端末が、送りきれずに捨てた
	watchUnreadable = "unreadable" // 読めない出来事があった
	watchTableFull  = "table_full" // 覚えられる数がいっぱい
	watchTableLost  = "table_lost" // current.json が読めなくなった
	watchLogFull    = "log_full"   // 1 日の記録の量の上限
	watchTooMany    = "too_many"   // 気づいたことが多すぎて残せなかった
)

// watchState は、1 台の様子（current.json の初めの所）。
type watchState struct {
	SchemaVersion int    `json:"schema_version"`
	AgentID       string `json:"agent_id"`

	// FirstAt は、この端末からこの見張りが初めて届いた時刻、CountedAt は、「数えられている」（status が ok）と
	// 初めて届いた時刻（どちらも中央の時計）。覚える期間は CountedAt から始まる。
	FirstAt   time.Time `json:"first_at"`
	CountedAt time.Time `json:"counted_at,omitzero"`
	// CountedMark は、「数えられている」と答えた報告のうち、一番早い物の時刻（端末の時計）。覚え終わったことの
	// 印に使う。届いた時刻を使うと、2 台の中央で印が違ってしまう。
	CountedMark time.Time `json:"counted_mark,omitzero"`
	// LearnDays は覚える日数（0 なら覚える期間なし）、LearnUntil はその終わり（まだ始まっていなければゼロ値）。
	// 設定を変えたら、次の報告から変わる。
	LearnDays  int       `json:"learn_days"`
	LearnUntil time.Time `json:"learn_until,omitzero"`
	// LearnedAt は、覚え終わったと分かった時刻。
	LearnedAt time.Time `json:"learned_at,omitzero"`

	// ReportedAt は、最後に届いた報告の、端末が送った時刻（来なくなったことの印に使う）。
	ReportedAt time.Time `json:"reported_at,omitzero"`
	// ReceivedAt は最後に届いた時刻、ObservedAt は届いた中で一番新しい「端末が見た時刻」。
	ReceivedAt    time.Time `json:"received_at"`
	ObservedAt    time.Time `json:"observed_at,omitzero"`
	CountingSince time.Time `json:"counting_since,omitzero"`
	Status        string    `json:"status"`
	ErrorCode     string    `json:"error_code,omitempty"`
	// NotOKSince は、数えられなくなった時刻（端末の時計）。NotOKSeen は、それがここに届いた時刻。
	NotOKSince time.Time `json:"not_ok_since,omitzero"`
	NotOKSeen  time.Time `json:"not_ok_seen,omitzero"`
	// FullSince は、端末の数える表がいっぱいになった時刻（いっぱいでなければゼロ値）。
	FullSince time.Time `json:"full_since,omitzero"`
	// AbsentAt は、この見張りだけが来なくなったと分かった時刻（届いていればゼロ値）。
	AbsentAt time.Time `json:"absent_at,omitzero"`
	// Omitted は、端末が上限で捨てたと最後に答えた合計の数。
	Omitted int64 `json:"omitted,omitempty"`
}

// watchNotes は、もう数えた出来事の id と、気づいたこと（current.json の終わりの所）。
type watchNotes struct {
	Seen    []string       `json:"seen,omitempty"`
	Notices []*watchNotice `json:"notices,omitempty"`

	// status は、もう知らせたか・待たせているかの答え方（初めて呼んだ時に、状態のファイルを 1 回読む）。
	// room は、いっぱいの時に n を入れる場所を空ける。無ければ、新しい分を残さない。
	status func() alerts.DigestStatus
	room   func(n *watchNotice, received time.Time) bool
}

// watchNotice は気づいたこと 1 つ。ID が同じ間は 1 回だけ知らせる。
type watchNotice struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// At はここで気づいた時刻（中央の時計）、Since は端末で起きた時刻。
	At    time.Time `json:"at"`
	Since time.Time `json:"since,omitzero"`
	Until time.Time `json:"until,omitzero"`

	User   string `json:"user,omitempty"`
	Code   string `json:"code,omitempty"`
	Count  int64  `json:"count,omitempty"`
	Times  int64  `json:"times,omitempty"`
	Hosts  int64  `json:"hosts,omitempty"`
	Ports  int64  `json:"ports,omitempty"`
	Inside int64  `json:"inside,omitempty"`
	Users  int64  `json:"users,omitempty"` // 何人の利用者の分を合わせたか（合わせていなければ 0）
	// PortList は番号（egressWide と、家の網の入り口）。
	PortList []int `json:"port_list,omitempty"`
	// Bytes は 1 時間に出た量、Before はそれまでの最大。
	Bytes  int64              `json:"bytes,omitempty"`
	Before int64              `json:"before,omitempty"`
	Peers  []egressNoticePeer `json:"peers,omitempty"`

	// ここから下は、家の網（lan_*.go）だけが使う。
	Device     string `json:"device,omitempty"`
	DeviceKind string `json:"device_kind,omitempty"`
	Minutes    int64  `json:"minutes,omitempty"`
	Random     bool   `json:"random,omitempty"`
	Listed     int64  `json:"listed,omitempty"`
}

// gap は、見張りの抜けか。知らない種類も抜けとみなす。
func (n *watchNotice) gap() bool {
	switch n.Kind {
	case watchLearned, egressNews, egressWide, egressVolume, egressBurst, egressSweep, lanEventSweep, lanEventKnock, lanEventNewDevice:
		return false
	}
	return true
}

// ---- 届く形の、共通の所 ----
// heartpost の型は取り込まず、受け側の型で読む。1 つの項目の形が違っても、ほかの項目は読む。

type watchReport struct {
	observed      time.Time
	readable      bool // 決まりの形だったか（collector の失敗や、形の違う報告では false）
	status        string
	code          string
	full          bool
	countingSince time.Time
	omitted       int64
	broken        int64 // 読めなかった出来事の数
}

// decodeWatch は、報告の共通の所と、まだ読んでいない出来事を返す。fields は、決まりの形でなければ nil。
func decodeWatch(raw json.RawMessage, reported, received time.Time) (r watchReport, events []json.RawMessage, fields map[string]json.RawMessage) {
	r = watchReport{observed: reported, status: stateStatusError}
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		r.code = "unreadable"
		return r, nil, nil
	}
	if failed, ok := fields["_error"]; ok {
		var text string
		_ = json.Unmarshal(failed, &text)
		r.code = nonEmpty(cleanStateText(text, 64), "collector_error")
		return r, nil, nil
	}
	text := func(name string) (s string) {
		_ = json.Unmarshal(fields[name], &s)
		return s
	}
	var version int
	if json.Unmarshal(fields["schema_version"], &version) != nil || version != 1 {
		r.code = "unreadable"
		return r, nil, nil
	}
	r.readable = true
	if at, ok := agentStateTime(text("observed_at"), received); ok {
		r.observed = at.UTC()
	}
	if at, ok := agentStateTime(text("counting_since"), received); ok {
		r.countingSince = at.UTC()
	}
	if r.status = cleanStateText(text("status"), 32); r.status != stateStatusOK {
		r.code = nonEmpty(cleanStateText(text("error_code"), 64), nonEmpty(r.status, "no_status"))
		r.status = nonEmpty(r.status, stateStatusError)
	}
	_ = json.Unmarshal(fields["full"], &r.full)
	r.full = r.full && r.status == stateStatusOK
	if json.Unmarshal(fields["omitted_events"], &r.omitted) != nil || r.omitted < 0 {
		r.omitted = 0
	}
	if list, ok := fields["events"]; ok && json.Unmarshal(list, &events) != nil {
		r.broken++
	}
	if over := len(events) - watchMaxEvents; over > 0 {
		r.broken += int64(over)
		events = events[:watchMaxEvents]
	}
	return r, events, fields
}

var watchIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// watchEventTime は、出来事の id と時刻を確かめて、時刻を返す。
func watchEventTime(id, ts string, received time.Time) (at time.Time, ok bool) {
	if !watchIDPattern.MatchString(id) {
		return at, false
	}
	if at, ok = agentStateTime(ts, received); !ok {
		return at, false
	}
	if received.Sub(at) > watchMaxLate {
		at = received // 信じられない古さ。覚える期間の中の出来事に見せて、知らせを逃れられないようにする
	}
	return at.UTC(), true
}

// inRange は、どの値も 0 から limit までか。
func inRange(limit int64, values ...int64) bool {
	return !slices.ContainsFunc(values, func(v int64) bool { return v < 0 || v > limit })
}

// ---- 取り込み ----

// begin は、報告 1 通の共通の所を取り込む。learned は、この報告で覚え終わったときに、知らせに入れる数を書く。
// changed は、数えられているかが変わったか。
func (s *watchState) begin(notes *watchNotes, r watchReport, learnDays int, first bool, reported, received time.Time, learned func(*watchNotice)) (changed bool) {
	s.arrived(notes, reported, received)
	if r.status == stateStatusOK {
		if s.CountedAt.IsZero() {
			s.CountedAt = received
		}
		if s.CountedMark.IsZero() || reported.Before(s.CountedMark) { // 届く順番が入れ替わっても同じになる
			s.CountedMark = reported
		}
	}
	if s.setLearning(learnDays, r.observed, received) && !first { // 初めての報告で終わるのは、覚える期間が無い設定のとき
		n := watchNotice{ID: fmt.Sprintf("%s|%s|%d", watchLearned, formatStateTime(s.CountedMark), s.LearnDays), Kind: watchLearned}
		learned(&n)
		notes.note(n, received)
	}
	return s.applyStatus(notes, r, received)
}

// setLearning は、覚える期間の終わりを設定から決め直し、いま終わったら true を返す（1 回だけ）。
// 終わったかどうかは、端末が見た時刻で決める（止まっていた間の分がまとめて届くとき、期間の中の分を覚えてから終える）。
func (s *watchState) setLearning(days int, observed, received time.Time) (finished bool) {
	s.LearnDays, s.LearnUntil = max(days, 0), time.Time{}
	if days > 0 && !s.CountedAt.IsZero() {
		s.LearnUntil = s.CountedAt.Add(time.Duration(days) * 24 * time.Hour)
	}
	over := !s.learning(observed)
	switch {
	case over && s.LearnedAt.IsZero():
		s.LearnedAt = received
		return true
	case !over && s.learning(received):
		s.LearnedAt = time.Time{} // 設定で期間を延ばした
	}
	return false
}

// learning は、at の出来事が覚える期間の中か。まだ 1 度も数えられていなければ、期間は始まってもいない。
func (s *watchState) learning(at time.Time) bool {
	return s.LearnDays > 0 && (s.LearnUntil.IsZero() || at.Before(s.LearnUntil))
}

// applyStatus は、端末が数えられているかを取り込み、変わったかを返す。あとから届いた古い報告で、今の様子を変えない。
func (s *watchState) applyStatus(notes *watchNotes, r watchReport, received time.Time) (changed bool) {
	newest := !r.observed.Before(s.ObservedAt)
	if r.full && (!newest || s.FullSince.IsZero()) {
		notes.note(s.fullNotice(r.observed), received)
	}
	// 捨てた数は合計で届く。前と同じ数や、古い報告の少ない数は、もう見た分。減っていたら、端末が数え直した。
	if r.omitted > s.Omitted || (newest && r.omitted > 0 && r.omitted != s.Omitted) {
		n := notes.tally(watchOmitted, 0, received)
		n.Count = max(n.Count, r.omitted)
	}
	if !newest {
		return false
	}
	s.ObservedAt = r.observed
	if r.readable {
		s.Omitted = r.omitted
		if !r.countingSince.IsZero() {
			s.CountingSince = r.countingSince
		}
	}
	changed = r.status != s.Status || r.code != s.ErrorCode
	s.Status, s.ErrorCode = r.status, r.code
	if r.status == stateStatusOK {
		for _, n := range notes.Notices {
			if n.Kind == watchBlind && !s.NotOKSince.IsZero() && n.ID == s.blindNotice().ID {
				n.Until = r.observed
			}
		}
		s.NotOKSince, s.NotOKSeen = time.Time{}, time.Time{}
		if !r.full {
			s.FullSince = time.Time{}
		} else if s.FullSince.IsZero() {
			s.FullSince = r.observed
		}
		return changed
	}
	if s.NotOKSince.IsZero() {
		s.NotOKSince, s.NotOKSeen = r.observed, received
	}
	// まとめて届いた報告の中で 30 分続いていたことが分かれば、ここで残す（次の報告で直っていても知らせる）。
	if r.observed.Sub(s.NotOKSince) >= watchBlindAfter {
		notes.note(s.blindNotice(), received)
	}
	return changed
}

// ---- 気づいたこと ----

// unseen は、まだ数えていない出来事なら true を返し、数えたことにする関数を作る。
func (w *watchNotes) unseen() func(id string) bool {
	seen := make(map[string]bool, len(w.Seen))
	for _, id := range w.Seen {
		seen[id] = true
	}
	return func(id string) bool {
		if seen[id] {
			return false
		}
		seen[id] = true
		w.Seen = append(w.Seen, id)
		return true
	}
}

// skipped は、読めない出来事があったことを残す。read は読めた数、counted はそのうち新しい物の数。
func (w *watchNotes) skipped(name, agentID string, broken int64, read, counted int, received time.Time) {
	if broken == 0 || (counted == 0 && read > 0) { // 読めた分が全部 2 回目なら、同じ報告の送り直し
		return
	}
	log.Printf("WARN: %s: %d unreadable events agent=%s; the rest is recorded", name, broken, agentID)
	w.tally(watchUnreadable, broken, received)
}

// same は、同じ種類の、at から 1 時間以内に始まった気づきを返す。
func (w *watchNotes) same(at time.Time, match func(*watchNotice) bool) *watchNotice {
	for _, n := range w.Notices {
		if at.Sub(n.Since).Abs() < watchMergeWindow && match(n) {
			return n
		}
	}
	return nil
}

// recounted は、端末が数え直したことを残す。起動（boot）と、初めて（first）は、ふつうのこと。own は、その見張り
// だけの理由。
func (w *watchNotes) recounted(id, reason string, at, received time.Time, own ...string) {
	code := reason
	switch {
	case code == "boot" || code == "first":
		return
	case !slices.Contains(append(own, "missing", "changed", "cleared", "unreadable"), code): // 知らない理由も、黙って捨てずに知らせる
		code = "other"
	}
	n := w.same(at, func(n *watchNotice) bool { return n.Kind == watchRecount && n.Code == code })
	if n == nil {
		n = w.note(watchNotice{ID: watchRecount + "|" + id, Kind: watchRecount, Code: code, Since: at}, received)
	}
	n.Times++
}

// note は気づいたことを 1 つ残す。同じ ID がもうあれば、それを返す。多すぎれば残さず、その数だけを残す。
func (w *watchNotes) note(n watchNotice, received time.Time) *watchNotice {
	for _, old := range w.Notices {
		if old.ID == n.ID {
			return old
		}
	}
	n.At = received
	limit := watchMaxNotices
	if n.gap() {
		limit *= 2 // ほかの知らせであふれさせて、抜けを隠せないように
	}
	if len(w.Notices) >= limit && (w.room == nil || !w.room(&n, received)) {
		w.tally(watchTooMany, 1, received)
		return &n
	}
	w.Notices = append(w.Notices, &n)
	return &n
}

// tally は、1 日に 1 つにまとめる抜けの数を足す。
func (w *watchNotes) tally(kind string, count int64, received time.Time) *watchNotice {
	id := kind + "|" + stateDay(received)
	for _, n := range w.Notices {
		if n.ID == id {
			n.Count += count
			return n
		}
	}
	n := &watchNotice{ID: id, Kind: kind, At: received, Since: received, Count: count}
	w.Notices = append(w.Notices, n)
	return n
}

// trim は、持っておく数と長さを超えた分を落とす。
func (w *watchNotes) trim(received time.Time) {
	if over := len(w.Seen) - watchSeenKeep; over > 0 {
		w.Seen = append([]string(nil), w.Seen[over:]...)
	}
	w.Notices = slices.DeleteFunc(w.Notices, func(n *watchNotice) bool { return received.Sub(n.At) > watchNoticeKeep })
}

// ---- 抜け ----

// absent は、ほかの報告は届いているのにこの見張りだけが来なくなったことを残す。
func (s *watchState) absent(notes *watchNotes, received time.Time) bool {
	if received.Sub(s.ReceivedAt) < watchAbsentAfter {
		return false
	}
	s.AbsentAt = received
	notes.note(s.absentNotice(received), received)
	return true
}

// arrived は、この見張りが届いたことを取り込む。来なくなっていたなら、そこまでで閉じる。
func (s *watchState) arrived(notes *watchNotes, reported, received time.Time) {
	if !s.AbsentAt.IsZero() {
		id := s.absentNotice(received).ID
		for _, n := range notes.Notices {
			if n.ID == id {
				n.Until = received
			}
		}
		s.AbsentAt = time.Time{}
	}
	s.ReceivedAt, s.ReportedAt = received, reported
}

// absentNotice は、最後の報告から now までの長さを入れた気づき。
func (s *watchState) absentNotice(now time.Time) watchNotice {
	return watchNotice{ID: watchAbsent + "|" + formatStateTime(s.ReportedAt), Kind: watchAbsent, Since: s.ReceivedAt, Count: int64(now.Sub(s.ReceivedAt) / time.Minute)}
}

func (s *watchState) fullNotice(since time.Time) watchNotice {
	return watchNotice{ID: watchFull + "|" + stateDay(since), Kind: watchFull, Since: since}
}

func (s *watchState) blindNotice() watchNotice {
	return watchNotice{ID: watchBlind + "|" + formatStateTime(s.NotOKSince), Kind: watchBlind, Since: s.NotOKSince, Code: s.ErrorCode}
}

// ongoing は、いま続いている抜けを返す（知らせる側と画面が使う）。
func (s *watchState) ongoing(now time.Time) []*watchNotice {
	var out []*watchNotice
	add := func(n watchNotice) {
		n.At = now
		out = append(out, &n)
	}
	// 「届いてから」と「端末の時刻で」のどちらかで 30 分続いていれば知らせる。まとめて届いている途中の、
	// すぐ後の報告で直る分を、続いていることにしない。
	if !s.NotOKSince.IsZero() && (now.Sub(s.NotOKSeen) >= watchBlindAfter || s.ObservedAt.Sub(s.NotOKSince) >= watchBlindAfter) {
		add(s.blindNotice())
	}
	if !s.FullSince.IsZero() {
		add(s.fullNotice(s.FullSince))
	}
	if !s.AbsentAt.IsZero() {
		add(s.absentNotice(now))
		// 端末の持ち主がやめたのなら、ずっと続く。気づいた時刻のままにして、1 日たったら知らせの対象から外す
		// （知らせた印が消えたあとに、もう 1 回知らせない）。
		out[len(out)-1].At = s.AbsentAt
	}
	return out
}
