package monitor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// 写しを前と比べて、変化の行を作る（置き場と書き方は state_log.go）。
//
// 端末は乗っ取られうるので、1 台が中央の時間と置き場を食いつぶせないように、どの量にも上限を置く。
// 上限を超えたときは黙って捨てず、「抜け」（state_gap）として知らせる。

// ---- 節 ----

// stateCriticalSections は、だれがいたかに関係なく必ず知らせる節（access_state の中だけ。大事な順）。
var stateCriticalSections = []string{"ssh_keys", "accounts", "sudoers", "sshd", "remote_desktop", "pam"}

func stateCritical(collector, section string) bool {
	return collector == stateCollectorAccess && slices.Contains(stateCriticalSections, section)
}

// stateSectionRank は、知らせと画面で並べる順（小さいほど先）。上限で受けない節を決めるときも、この順に見る
// （知らない名前の節をたくさん送って、鍵の節を追い出せないように）。
func stateSectionRank(collector, section string) int {
	if collector == stateCollectorAccess {
		if i := slices.Index(stateCriticalSections, section); i >= 0 {
			return i
		}
	}
	if collector == stateCollectorAccess && section == "listeners" {
		return len(stateCriticalSections)
	}
	if _, known := stateSectionLabels[collector+"/"+section]; known {
		return len(stateCriticalSections) + 1
	}
	return len(stateCriticalSections) + 2
}

func (c *stateCurrent) collector(name string) *stateCollectorCurrent {
	col := c.Collectors[name]
	if col == nil {
		col = &stateCollectorCurrent{Sections: map[string]*stateSectionCurrent{}}
		c.Collectors[name] = col
	}
	return col
}

func (col *stateCollectorCurrent) section(name string) *stateSectionCurrent {
	sec := col.Sections[name]
	if sec == nil {
		sec = &stateSectionCurrent{Status: stateStatusMissing, Items: map[string]string{}}
		col.Sections[name] = sec
	}
	return sec
}

// setStatus は節の状態を変える。ok でなくなった時刻（中央の時計）を覚え、30 分続いたら抜けとして知らせる。
func (sec *stateSectionCurrent) setStatus(status, errorCode string, observed, received time.Time) {
	sec.Status, sec.ErrorCode, sec.StatusAt = status, errorCode, formatStateTime(observed)
	if status == stateStatusOK {
		sec.NotOKSince = ""
	} else if sec.NotOKSince == "" {
		sec.NotOKSince = formatStateTime(received)
	}
}

// fail は、写しそのものが取れなかったことを残す（{"_error": ...}・読めない形・節が 1 つも無い）。
func (col *stateCollectorCurrent) fail(code string, reported, received time.Time) {
	if reported.Before(parseStateTime(col.ReportedAt)) {
		return // あとから届いた古い報告
	}
	if col.FailingSince == "" {
		col.FailingSince = formatStateTime(received)
	}
	col.FailCode, col.FailedAt = code, formatStateTime(reported)
}

// refuse は、上限を超えて受けなかったことを残す。
func (col *stateCollectorCurrent) refuse(n int, received time.Time) {
	if n <= 0 {
		return
	}
	if col.RefusedAt == "" || stateDay(parseStateTime(col.RefusedAt)) != stateDay(received) {
		col.RefusedAt, col.Refused = formatStateTime(received), 0
	}
	col.Refused = max(col.Refused, n)
}

// markSeen は、この節を確かに見た時刻を覚える。
func (sec *stateSectionCurrent) markSeen(at time.Time) {
	if at.IsZero() {
		return
	}
	s := formatStateTime(at)
	i := sort.Search(len(sec.Seen), func(i int) bool { return !parseStateTime(sec.Seen[i]).Before(at) })
	if i < len(sec.Seen) && parseStateTime(sec.Seen[i]).Equal(at) {
		return
	}
	sec.Seen = append(sec.Seen, "")
	copy(sec.Seen[i+1:], sec.Seen[i:])
	sec.Seen[i] = s
	if over := len(sec.Seen) - stateSeenKeep; over > 0 {
		sec.Seen = append([]string(nil), sec.Seen[over:]...)
	}
}

// seenAround は at より前で最後に見た時刻と、at より後で最初に見た時刻を返す（無ければゼロ値）。
func (sec *stateSectionCurrent) seenAround(at time.Time) (before, after time.Time) {
	for _, s := range sec.Seen {
		t := parseStateTime(s)
		if t.Before(at) {
			before = t
		} else if t.After(at) {
			return before, t
		}
	}
	return before, time.Time{}
}

// ---- 追いつき ----

// replay は、今の状態がまだ取り込んでいない記録 1 行を取り込む。
func (c *stateCurrent) replay(row StateChange) {
	c.LastChangeAt = row.ReceivedAt
	if row.Kind == stateKindStopped {
		c.Day.stop(parseStateTime(row.ReceivedAt))
		return
	}
	if row.Collector == "" {
		return
	}
	if row.Kind == stateKindTooMany {
		// 中身は次の写しで分かる。同じ写しの送り直しで、同じ行を足さない印だけを残す。
		c.collector(row.Collector).rememberCollapsed(row.Snapshot)
		return
	}
	if row.Section == "" {
		return
	}
	sec := c.collector(row.Collector).section(row.Section)
	at, from := parseStateTime(row.ObservedAt), parseStateTime(row.WindowFrom)
	if row.Late {
		// あとから届いた古い写しの変化は、今の中身を変えない。見た時刻だけを取り込む。
		if first := parseStateTime(sec.FirstSeenAt); !from.IsZero() && from.Before(first) {
			sec.FirstSeenAt = row.WindowFrom
		}
		sec.markSeen(from)
		sec.markSeen(at)
		sec.dropSkipped(row.Name, at)
		return
	}
	switch row.Kind {
	case stateKindFirstSeen:
		// 中身は次の写しで分かる。ObservedAt を空のままにして、2 行目の first_seen を出さない印にする。
		sec.FirstSeenAt = row.ObservedAt
		return
	case stateKindRemoved:
		delete(sec.Items, row.Name)
	case stateKindAdded, stateKindChanged:
		sec.Items[row.Name] = row.After
	default:
		return
	}
	if at.After(parseStateTime(sec.ObservedAt)) {
		sec.ObservedAt = row.ObservedAt
	}
	sec.markSeen(at)
}

// rememberCollapsed は、中身を並べなかった写しの指紋を覚える。
func (col *stateCollectorCurrent) rememberCollapsed(snapshot string) {
	if snapshot == "" || slices.Contains(col.Collapsed, snapshot) {
		return
	}
	col.Collapsed = append(col.Collapsed, snapshot)
	if over := len(col.Collapsed) - stateCollapsedKeep; over > 0 {
		col.Collapsed = append([]string(nil), col.Collapsed[over:]...)
	}
}

// ---- 写しを読む ----

var stateNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// decodeStateSection は節 1 つを読む。形が合わない・大きすぎる節は、中身を使わず error にする
// （読めなかったことを「消えた」と取り違えない）。
func decodeStateSection(raw json.RawMessage) stateSectionWire {
	var sec stateSectionWire
	if err := json.Unmarshal(raw, &sec); err != nil {
		return stateSectionWire{Status: stateStatusError, ErrorCode: "invalid_section"}
	}
	sec.Source = truncateStr(sec.Source, 200)
	sec.ErrorCode = truncateStr(sec.ErrorCode, 64)
	reject := func(code string) stateSectionWire {
		return stateSectionWire{Status: stateStatusError, Source: sec.Source, ErrorCode: code, OmittedItems: sec.OmittedItems}
	}
	switch sec.Status {
	case stateStatusOK:
	case "partial", "error", stateStatusUnsupported:
		sec.Items = nil
		return sec
	default:
		return reject("invalid_status")
	}
	switch {
	case sec.Items == nil:
		return reject("items_missing")
	case len(sec.Items) > stateMaxItems:
		sec.OmittedItems = len(sec.Items) - stateMaxItems
		return reject("too_many_items")
	case sec.OmittedItems > 0:
		return reject("too_many_items")
	}
	for name, value := range sec.Items {
		if len(name) > stateMaxNameBytes || len(value) > stateMaxValueBytes {
			return reject("item_too_long")
		}
	}
	return sec
}

// stateSnapshotFailure は、写しとして読めないときに短い理由を返す（読めれば空）。
func stateSnapshotFailure(raw json.RawMessage, snap *stateSnapshotWire) string {
	var failed struct {
		Error any `json:"_error"`
	}
	if json.Unmarshal(raw, &failed) == nil && failed.Error != nil {
		if text, ok := failed.Error.(string); ok && strings.TrimSpace(text) != "" {
			return cleanStateText(text, 64)
		}
		return "collector_error"
	}
	switch {
	case !collectorObject(raw, "schema_version") || json.Unmarshal(raw, snap) != nil || snap.SchemaVersion != 1:
		return "unreadable"
	case parseStateTime(snap.ObservedAt).IsZero():
		return "no_observed_at"
	case len(snap.Sections) == 0:
		return "no_sections"
	}
	return ""
}

// jsonStringSize は、文字列を JSON に書いたときの大きさの上限（置き場の量を先に見積もる）。
func jsonStringSize(s string) int {
	n := 2
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c < 0x20:
			n += 6
		case c == '"' || c == '\\':
			n += 2
		case c == '<' || c == '>' || c == '&':
			n += 6 // current.json は HTML 用の置き換えつきで書く
		default:
			n++
		}
	}
	return n
}

func stateItemsSize(items map[string]string) int {
	n := 0
	for name, value := range items {
		n += jsonStringSize(name) + jsonStringSize(value) + 2
	}
	return n
}

// ---- 比べる ----

// stateHistory は、あとから届いた古い写しを並べるために読み直した記録。写し 1 つにつき 1 回だけ読む。
type stateHistory struct {
	rows     map[string][]StateChange // 節 → 行（古い順）
	complete bool
}

type stateHistoryReader func(since time.Time) (rows []StateChange, complete bool, err error)

// applySnapshot は写し 1 つを今の状態と比べ、記録に足す行を返す。
func (c *stateCurrent) applySnapshot(collector string, raw json.RawMessage, reported, received time.Time, read stateHistoryReader) ([]StateChange, error) {
	col := c.collector(collector)
	var snap stateSnapshotWire
	if code := stateSnapshotFailure(raw, &snap); code != "" {
		log.Printf("WARN: state_log: %s was not collected agent=%s: %s", collector, c.AgentID, code)
		col.fail(code, reported, received)
		return nil, nil
	}
	observed, _ := agentStateTime(snap.ObservedAt, received)
	newest := !observed.Before(parseStateTime(col.ObservedAt))
	sum := sha256.Sum256(raw)
	snapshot := hex.EncodeToString(sum[:12])

	names := make([]string, 0, len(snap.Sections))
	for name := range snap.Sections {
		if stateNamePattern.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := stateSectionRank(collector, names[i]), stateSectionRank(collector, names[j])
		if a != b {
			return a < b
		}
		return names[i] < names[j]
	})
	refused := len(snap.Sections) - len(names)

	var history *stateHistory
	loadHistory := func() (*stateHistory, error) {
		if history != nil {
			return history, nil
		}
		rows, complete, err := read(observed.Add(-stateFutureMargin - time.Minute))
		if err != nil {
			return nil, err
		}
		history = &stateHistory{rows: map[string][]StateChange{}, complete: complete}
		for _, row := range rows {
			if row.Collector == collector && row.Section != "" && row.Kind != stateKindFirstSeen {
				history.rows[row.Section] = append(history.rows[row.Section], row)
			}
		}
		return history, nil
	}

	size := c.itemsSize()
	var first []StateChange
	buf := &stateRowBuf{c: c, collector: collector, received: received, counts: map[string]int{}, late: true}
	present := make(map[string]bool, len(names))
	for _, name := range names {
		present[name] = true
		sec := col.Sections[name]
		if sec == nil {
			if len(col.Sections) >= stateMaxSections {
				refused++
				continue
			}
			sec = col.section(name)
		}
		wire := decodeStateSection(snap.Sections[name])
		late := observed.Before(parseStateTime(sec.ObservedAt))
		if wire.Status == stateStatusOK && !late {
			grown := size - stateItemsSize(sec.Items) + stateItemsSize(wire.Items)
			if grown > stateMaxCurrentBytes && len(wire.Items) > 0 {
				wire = stateSectionWire{Status: stateStatusError, Source: wire.Source, ErrorCode: "state_too_large", OmittedItems: len(wire.Items)}
				refused++
			} else {
				size = grown
			}
		}
		if !observed.Before(parseStateTime(sec.StatusAt)) {
			sec.setStatus(wire.Status, wire.ErrorCode, observed, received)
			sec.Source, sec.OmittedItems = wire.Source, wire.OmittedItems
		}
		if wire.Status != stateStatusOK {
			continue // 見えなかっただけ。前に見た中身はそのまま持つ
		}
		if late {
			h, err := loadHistory()
			if err != nil {
				return nil, err
			}
			c.lateSectionRows(buf, name, sec, wire.Items, observed, h)
			sec.markSeen(observed)
			continue
		}
		if row, ok := c.firstSeenRow(collector, name, sec, wire.Items, observed, received); ok {
			first = append(first, row)
		} else if sec.ObservedAt != "" { // 空なら、first_seen の行だけを書いて落ちたあと。中身をそのまま受け入れる
			from, _ := sec.seenAround(observed)
			for _, d := range diffStateItems(sec.Items, wire.Items) {
				buf.add(name, d, from, observed, false)
			}
		}
		sec.Items = wire.Items
		sec.ObservedAt = formatStateTime(observed)
		sec.markSeen(observed)
	}
	col.refuse(refused, received)
	if newest {
		for name, sec := range col.Sections {
			if !present[name] {
				sec.setStatus(stateStatusMissing, "", observed, received)
			}
		}
		col.ObservedAt = formatStateTime(observed)
		col.ReceivedAt = formatStateTime(received)
		col.Digest = truncateStr(snap.Digest, 128)
	}
	if !reported.Before(parseStateTime(col.ReportedAt)) {
		col.ReportedAt = formatStateTime(reported)
	}
	if !reported.Before(parseStateTime(col.FailedAt)) {
		col.FailingSince, col.FailCode = "", ""
	}

	rows := append(first, buf.rows...)
	if buf.tooMany() {
		if !slices.Contains(col.Collapsed, snapshot) { // あれば、前に 1 行にした写しの送り直し
			rows = append(rows, buf.collapsed(snapshot, observed))
			col.rememberCollapsed(snapshot)
		}
		for name := range buf.counts {
			col.Sections[name].forgetHistory()
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Section < rows[j].Section })
	return rows, nil
}

// forgetHistory は、この節の今までの中身が記録から組み立てられなくなったことを残す（変化を並べなかったとき）。
func (sec *stateSectionCurrent) forgetHistory() {
	sec.LogFrom, sec.Skipped = sec.ObservedAt, nil
}

func (c *stateCurrent) itemsSize() int {
	n := 0
	for _, col := range c.Collectors {
		for _, sec := range col.Sections {
			n += stateItemsSize(sec.Items)
		}
	}
	return n
}

// stateRowBuf は、写し 1 つの変化を集める。上限を超えたら中身は持たず、節ごとの件数だけを数える。
type stateRowBuf struct {
	c           *stateCurrent
	collector   string
	received    time.Time
	rows        []StateChange
	counts      map[string]int
	total, size int
	from        time.Time
	late        bool // 全部が、あとから届いた古い写しの変化か
}

func (b *stateRowBuf) tooMany() bool {
	return b.total > stateMaxRowsPerSnapshot || b.size > stateMaxRowBytesPerSnapshot
}

func (b *stateRowBuf) add(section string, d stateItemDiff, from, observed time.Time, late bool) {
	b.total++
	b.counts[section]++
	b.size += 600 + jsonStringSize(d.name) + jsonStringSize(d.before) + jsonStringSize(d.after)
	b.late = b.late && late
	if !from.IsZero() && (b.from.IsZero() || from.Before(b.from)) {
		b.from = from
	}
	if b.tooMany() {
		b.rows = nil
		return
	}
	b.rows = append(b.rows, b.c.newRow(b.collector, section, d.name, d.kind(), d.before, d.after, from, observed, b.received, late))
}

// collapsed は、多すぎる変化を、節ごとの件数だけの 1 行にする。
func (b *stateRowBuf) collapsed(snapshot string, observed time.Time) StateChange {
	row := b.c.newRow(b.collector, "", "", stateKindTooMany, "", snapshot, b.from, observed, b.received, b.late)
	row.After, row.Snapshot = "", snapshot
	row.Items, row.Counts = b.total, b.counts
	return row
}

func (c *stateCurrent) newRow(collector, section, name, kind, before, after string, from, observed, received time.Time, late bool) StateChange {
	row := StateChange{
		AgentID: c.AgentID, ObservedAt: formatStateTime(observed), ReceivedAt: formatStateTime(received),
		Collector: collector, Section: section, Name: name, Kind: kind, Before: before, After: after, Late: late,
	}
	if kind != stateKindFirstSeen {
		row.WindowFrom, row.WindowTo = formatStateTime(from), row.ObservedAt
	}
	// 届いた時刻も混ぜる。同じ observed_at で中身の違う写しが続いても、別の変化は別の ID になる
	// （送り直しは、比べた時点で差が無いので行にならない）。
	sum := sha256.Sum256([]byte(strings.Join([]string{row.AgentID, row.ObservedAt, row.ReceivedAt, collector, section, name, kind, before, after}, "\x00")))
	row.ID = hex.EncodeToString(sum[:12])
	return row
}

// firstSeenRow は、初めて見た節の 1 行を返す。中身は変化ではないので並べない。
func (c *stateCurrent) firstSeenRow(collector, name string, sec *stateSectionCurrent, items map[string]string, observed, received time.Time) (StateChange, bool) {
	if sec.ObservedAt != "" || sec.FirstSeenAt != "" {
		return StateChange{}, false
	}
	sec.FirstSeenAt = formatStateTime(observed)
	row := c.newRow(collector, name, "", stateKindFirstSeen, "", "", time.Time{}, observed, received, false)
	row.Items = len(items)
	return row, true
}

// lateSectionRows は、持っている中身より古い写しで分かった変化を buf に足す。今の状態は変えない。
//
// 記録をさかのぼって、その時刻（observed）の時点で分かっていた中身 a と、その次に見た時刻（next）の
// 中身 b を組み立て、古い写しの値 s と比べる。
//   - s が a と同じ: 変化なし
//   - s が b と同じ: a → b の変化は、もう記録にある（同じ変化を 2 回残さない）。早く起きていたことだけを
//     Skipped に覚えておく
//   - どちらとも違う: 一時の変化が見えていなかった。a → s を足す。b が a に戻っていたら s → b も足す
//
// Skipped に覚えた変化のあとに別の値が挟まったと分かったら、その変化は記録の行では言い表せないので、
// そのときに行として足す。こうすると、どの順に届いても、同じ写しを送り直しても、足す行は同じになる。
//
// この節を初めて見た時刻より前の写しなら、a は分からないので、s → b だけを足す。
func (c *stateCurrent) lateSectionRows(buf *stateRowBuf, name string, sec *stateSectionCurrent, items map[string]string, observed time.Time, history *stateHistory) {
	if !history.complete || observed.Before(parseStateTime(sec.LogFrom)) {
		log.Printf("WARN: state_log: cannot place a late %s/%s agent=%s; its changes are not recorded", buf.collector, name, c.AgentID)
		c.miss(buf.received)
		return
	}
	logged := history.rows[name]
	known := append(append([]StateChange(nil), logged...), sec.skippedRows()...)

	// 前後に見た時刻。覚えている時刻（Seen）は新しい分だけなので、記録の行の時刻も使う。
	from, next := sec.seenAround(observed)
	if next.IsZero() {
		next = parseStateTime(sec.ObservedAt)
	}
	for _, row := range known {
		t := parseStateTime(row.ObservedAt)
		if t.After(observed) && t.Before(next) {
			next = t
		}
		if t.Before(observed) && t.After(from) {
			from = t
		}
	}

	b := stateItemsAt(sec.Items, known, next)
	if first := parseStateTime(sec.FirstSeenAt); observed.Before(first) {
		sec.FirstSeenAt = formatStateTime(observed)
		for _, d := range diffStateItems(items, b) {
			buf.add(name, d, observed, next, true)
		}
		return
	}
	byName := map[string][]StateChange{}
	for _, row := range logged {
		byName[row.Name] = append(byName[row.Name], row)
	}
	loggedAt := func(at time.Time, item, value string, have bool) bool {
		return slices.ContainsFunc(byName[item], func(row StateChange) bool {
			return (row.Kind != stateKindRemoved) == have && row.After == value && parseStateTime(row.ObservedAt).Equal(at)
		})
	}
	a := stateItemsAt(sec.Items, known, observed)
	for _, d := range diffStateItems(a, items) {
		after, afterOK := b[d.name]
		if afterOK == d.hasAfter && after == d.after {
			sec.skip(d, observed)
			continue
		}
		since := from
		if k, ok := sec.takeSkipped(d.name, observed, byName[d.name]); ok {
			since = parseStateTime(k.At)
			before, _ := sec.seenAround(since)
			buf.add(name, stateItemDiff{
				name: k.Name, before: k.Before, hasBefore: k.Kind != stateKindAdded, after: k.After, hasAfter: k.Kind != stateKindRemoved,
			}, before, since, true)
		}
		buf.add(name, d, since, observed, true)
		if before, ok := a[d.name]; ok == afterOK && before == after && !loggedAt(next, d.name, after, afterOK) {
			back := stateItemDiff{name: d.name, before: d.after, hasBefore: d.hasAfter, after: after, hasAfter: afterOK}
			buf.add(name, back, observed, next, true)
			sec.dropSkipped(d.name, next)
		}
	}
}

// miss は、古い写しの変化を記録に並べられなかったことを残す（1 日 1 回、抜けとして知らせる）。
func (c *stateCurrent) miss(received time.Time) {
	if c.Missed == nil || stateDay(parseStateTime(c.Missed.At)) != stateDay(received) {
		c.Missed = &stateMissed{At: formatStateTime(received)}
	}
	c.Missed.Count++
}

func (sec *stateSectionCurrent) skippedRows() []StateChange {
	rows := make([]StateChange, 0, len(sec.Skipped))
	for _, k := range sec.Skipped {
		rows = append(rows, StateChange{ObservedAt: k.At, Name: k.Name, Before: k.Before, After: k.After, Kind: k.Kind})
	}
	return rows
}

// skip は、記録の次の行に含まれるので足さなかった変化を覚える。同じ変化をより早く見たら、時刻を早める。
func (sec *stateSectionCurrent) skip(d stateItemDiff, at time.Time) {
	entry := stateSkipped{At: formatStateTime(at), Name: d.name, Before: d.before, After: d.after, Kind: d.kind()}
	for i, k := range sec.Skipped {
		if k.Name == d.name && k.Before == entry.Before && k.After == entry.After && k.Kind == entry.Kind && parseStateTime(k.At).After(at) {
			sec.Skipped[i] = entry
			return
		}
	}
	sec.Skipped = append(sec.Skipped, entry)
	size, first := 0, len(sec.Skipped)
	for first > 0 && len(sec.Skipped)-first < stateSkippedKeep {
		k := sec.Skipped[first-1]
		if size += len(k.Name) + len(k.Before) + len(k.After); size > stateSkippedBytes {
			break
		}
		first--
	}
	if first > 0 {
		sec.Skipped = append([]stateSkipped(nil), sec.Skipped[first:]...)
	}
}

// takeSkipped は、at までの name の最後の動きが Skipped の変化なら、それを取り出す（logged は name の記録の行）。
func (sec *stateSectionCurrent) takeSkipped(name string, at time.Time, logged []StateChange) (stateSkipped, bool) {
	found := -1
	var latest time.Time
	for i, k := range sec.Skipped {
		if k.Name != name {
			continue
		}
		if t := parseStateTime(k.At); !t.After(at) && (found < 0 || t.After(latest)) {
			found, latest = i, t
		}
	}
	if found < 0 {
		return stateSkipped{}, false
	}
	for _, row := range logged {
		if t := parseStateTime(row.ObservedAt); !t.After(at) && t.After(latest) {
			return stateSkipped{}, false
		}
	}
	k := sec.Skipped[found]
	sec.Skipped = append(sec.Skipped[:found:found], sec.Skipped[found+1:]...)
	return k, true
}

func (sec *stateSectionCurrent) dropSkipped(name string, at time.Time) {
	sec.Skipped = slices.DeleteFunc(sec.Skipped, func(k stateSkipped) bool {
		return k.Name == name && parseStateTime(k.At).Equal(at)
	})
}

// stateItemsAt は、今の中身と記録から、時刻 at の時点の中身を組み立てる。
// 項目ごとに、at までの最後の行の「後」、無ければ at より後の最初の行の「前」、どちらも無ければ今の値。
func stateItemsAt(items map[string]string, rows []StateChange, at time.Time) map[string]string {
	type point struct {
		at    time.Time
		value string
		have  bool
	}
	before := map[string]point{} // at までの最後の行の「後」
	after := map[string]point{}  // at より後の最初の行の「前」
	for _, row := range rows {
		if row.Kind == stateKindTooMany {
			continue
		}
		t := parseStateTime(row.ObservedAt)
		if !t.After(at) {
			if prev, ok := before[row.Name]; !ok || !t.Before(prev.at) {
				before[row.Name] = point{t, row.After, row.Kind != stateKindRemoved}
			}
		} else if prev, ok := after[row.Name]; !ok || t.Before(prev.at) {
			after[row.Name] = point{t, row.Before, row.Kind != stateKindAdded}
		}
	}
	out := make(map[string]string, len(items))
	for name, value := range items {
		out[name] = value
	}
	set := func(name string, p point) {
		if p.have {
			out[name] = p.value
		} else {
			delete(out, name)
		}
	}
	for name, p := range after {
		set(name, p)
	}
	for name, p := range before {
		set(name, p)
	}
	return out
}

type stateItemDiff struct {
	name                string
	before, after       string
	hasBefore, hasAfter bool
}

func (d stateItemDiff) kind() string {
	switch {
	case !d.hasBefore:
		return stateKindAdded
	case !d.hasAfter:
		return stateKindRemoved
	}
	return stateKindChanged
}

func diffStateItems(before, after map[string]string) []stateItemDiff {
	var out []stateItemDiff
	for name, value := range before {
		if next, ok := after[name]; !ok || next != value {
			out = append(out, stateItemDiff{name: name, before: value, hasBefore: true, after: next, hasAfter: ok})
		}
	}
	for name, value := range after {
		if _, ok := before[name]; !ok {
			out = append(out, stateItemDiff{name: name, after: value, hasAfter: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// ---- 合図 ----

// applySignal は毎回の報告に付く合図（agent_schedule）を取り込む。
func (c *stateCurrent) applySignal(raw json.RawMessage, reported, received time.Time) {
	var wire stateSignalWire
	if !collectorObject(raw) || json.Unmarshal(raw, &wire) != nil || (wire.SchemaVersion != 0 && wire.SchemaVersion != 1) {
		log.Printf("WARN: state_log: unreadable %s agent=%s; ignored", stateCollectorSignal, c.AgentID)
		return
	}
	first := c.Signal == nil
	if first {
		c.Signal = &stateSignalCurrent{}
	}
	sig := c.Signal
	if sig.States == nil {
		sig.States = map[string]*stateSignalState{}
	}
	if !first && reported.Before(parseStateTime(sig.ReportedAt)) {
		return // あとから届いた古い合図
	}
	for _, name := range stateCollectors {
		st, ok := wire.States[name]
		if !ok {
			continue
		}
		checked, looked := agentStateTime(st.CheckedAt, received)
		if !looked && st.Error == "" {
			continue
		}
		prev := sig.States[name]
		if prev != nil && looked && checked.Before(parseStateTime(prev.CheckedAt)) {
			continue
		}
		next := &stateSignalState{Digest: truncateStr(st.Digest, 128), CheckedAt: formatStateTime(checked)}
		if prev != nil {
			next.MismatchSince, next.StaleSince = prev.MismatchSince, prev.StaleSince
		}
		// 端末が写しを取れていない。digest と checked_at は最後に取れたときのまま（1 度も取れていなければ空）で届く。
		if st.Error != "" {
			next.Error, next.FailingSince = cleanStateText(st.Error, 64), formatStateTime(received)
			if prev != nil && prev.FailingSince != "" {
				next.FailingSince = prev.FailingSince
			}
		}
		sig.States[name] = next
	}
	// この合図に載っていない写しも見る（端末の設定から消えた時も、もう見ていない）。
	paused := received.Sub(parseStateTime(sig.ReceivedAt)) > stateGapCheckStale // 眠っていた間は、続いた時間に数えない
	for _, st := range sig.States {
		if st == nil {
			continue
		}
		// 端末の時計どうしで比べる（中央の時計とのずれで鳴らさない）。
		if checked := parseStateTime(st.CheckedAt); st.Error != "" || checked.IsZero() || reported.Sub(checked) <= stateGapCheckStale {
			st.StaleSince = ""
		} else if st.StaleSince == "" || paused {
			st.StaleSince = formatStateTime(received)
		}
	}
	sig.ReportedAt, sig.ReceivedAt = formatStateTime(reported), formatStateTime(received)
	if wire.Backlog != nil {
		pending, dropped := max(wire.Backlog.Pending, 0), max(wire.Backlog.Dropped, 0)
		// 初めての合図の数は、いつ捨てた分か分からないので基準にするだけ。減ったら数え直しとみなす。
		if !first && dropped > sig.Dropped {
			sig.DroppedBy, sig.DroppedAt = dropped-sig.Dropped, formatStateTime(received)
		}
		sig.Pending, sig.Dropped = pending, dropped
	}
}

// reconcile は、合図の digest と持っている写しを突き合わせる。写しと合図のどちらが届いたあとにも呼ぶ。
func (c *stateCurrent) reconcile(received time.Time) {
	if c.Signal == nil {
		return
	}
	for name, st := range c.Signal.States {
		if st == nil || st.Digest == "" {
			continue
		}
		col := c.Collectors[name]
		checked := parseStateTime(st.CheckedAt)
		if col != nil && checked.Before(parseStateTime(col.ObservedAt)) {
			st.MismatchSince = "" // 合図のあとに見た写しを、もう持っている
			continue
		}
		if col == nil || col.Digest != st.Digest {
			if st.MismatchSince == "" {
				st.MismatchSince = formatStateTime(received)
			}
			continue
		}
		st.MismatchSince = ""
		// 合図の時刻にも、写しと同じ状態だったことが確かめられた。digest が見ているのは ok の節だけ。
		for _, sec := range col.Sections {
			if sec.Status == stateStatusOK && sec.ObservedAt == col.ObservedAt {
				sec.markSeen(checked)
			}
		}
	}
}

// stateRowsJSON は行を JSON Lines にする。
func stateRowsJSON[T any](rows []T) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
