package monitor

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

// 変化が起きた時間に、人が入っていたか。
//
// 材料は 3 つ。どれも保存した物から読むので、報告を受けるプロセスでも、スケジューラでも同じ判定になる。
//   - 入室・出室・sudo の記録（data/logs/agents/<id>/activity.jsonl と ssh.jsonl）
//   - 報告のたびに見た「いま入っている人」（data/state_log/<id>.sessions.json）
//   - 自動更新の記録（updates の update_log）
//
// 機械どうしの出入り（known_devices の role=machine）は、人が入っていたことに数えない。
// 登録していない端末と、休止にした端末（role=inactive）からの入室も「人がいた」には数えず、
// 知らない端末から入っていたこととして残す（盗んだ鍵で入った相手を、本人の作業と取り違えない）。

const (
	attendanceAttended   = "attended"   // 登録した端末から人が入っていた
	attendanceStranger   = "stranger"   // 知らない端末・休止にした端末からだけ、入っていた
	attendanceAutomatic  = "automatic"  // 自動更新が、実際に入れた・消した
	attendanceUnattended = "unattended" // だれも入っていない
	attendanceUnknown    = "unknown"    // 判定できる材料が無い
)

// unknown の理由。
const (
	reasonNoWindow     = "no_window"     // 前に見た時刻が分からない
	reasonNotCollected = "not_collected" // 入室の様子が届いていない
	reasonLogShort     = "log_short"     // 入室の記録が多く、その時間まで読めない
)

// attendanceResult は判定 1 つ。By は登録した端末の人、Strangers は知らない端末・休止にした端末の人。
type attendanceResult struct {
	Attendance string   `json:"attendance,omitempty"`
	By         []string `json:"by,omitempty"`
	Strangers  []string `json:"strangers,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// rank は判定の強さ。材料はあとから増えるだけなので、判定は強いほうへだけ直す
// （古い記録が読める範囲から外れたことを「だれも入っていなかった」と取り違えない）。
func (r attendanceResult) rank() int {
	n := 0
	switch r.Attendance {
	case attendanceAttended:
		n = 8
	case attendanceStranger:
		n = 6
	case attendanceAutomatic:
		n = 4
	case attendanceUnattended:
		n = 2
	}
	if len(r.Strangers) > 0 {
		n++
	}
	return n
}

const (
	// 入室の記録だけがあって出室の記録が無いとき、入ったままとみなす長さ。
	// Tailscale SSH は出室を記録しないので短くする。長く入っている人は sessions のほうで分かる。
	openLoginMax         = 12 * time.Hour
	openLoginNoLogoutMax = 2 * time.Hour

	// 「いま入っている人」の控えの数の上限。
	sessionSnapshotKeep = 500
	sessionPerSnapshot  = 50

	// rejudgeFor は、あとから届いた入室の記録で判定を直す期間（届いてから）。
	rejudgeFor = 24 * time.Hour

	// attendanceNames は、記録に残す人の名前の数の上限。
	attendanceNames = 5
)

// ---- いま入っている人の控え ----

type sessionEvidence struct {
	AgentID   string            `json:"agent_id"`
	Snapshots []sessionSnapshot `json:"snapshots"`
}

type sessionSnapshot struct {
	At       string        `json:"at"`
	Sessions []sessionSeen `json:"sessions,omitempty"`
}

type sessionSeen struct {
	User       string `json:"user"`
	Host       string `json:"host,omitempty"`
	IP         string `json:"ip,omitempty"`
	ElapsedSec int64  `json:"elapsed_sec,omitempty"`
}

func readSessionEvidence(p statePaths, agentID string) sessionEvidence {
	raw, err := os.ReadFile(p.sessions)
	if err != nil {
		return sessionEvidence{AgentID: agentID}
	}
	var ev sessionEvidence
	if json.Unmarshal(raw, &ev) != nil || ev.AgentID != agentID {
		return sessionEvidence{AgentID: agentID}
	}
	return ev
}

// saveSessionEvidence は activity の sessions を、見た時刻つきで控える（ロックを持って呼ぶ）。
func saveSessionEvidence(p statePaths, agentID string, raw json.RawMessage, received time.Time) error {
	if !collectorObject(raw) {
		return nil
	}
	var act rawActivityCollector
	if json.Unmarshal(raw, &act) != nil {
		return nil
	}
	at, ok := agentStateTime(act.CollectedAt, received)
	if !ok {
		at = received
	}
	snap := sessionSnapshot{At: formatStateTime(at)}
	for _, s := range act.Sessions {
		if len(snap.Sessions) >= sessionPerSnapshot {
			break
		}
		snap.Sessions = append(snap.Sessions, sessionSeen{
			User: truncateStr(s.LocalUser, 64), Host: truncateStr(s.RemoteHost, 128), IP: truncateStr(s.RemoteIP, 64), ElapsedSec: max(s.ElapsedSec, 0),
		})
	}
	ev := readSessionEvidence(p, agentID)
	i := sort.Search(len(ev.Snapshots), func(i int) bool { return !parseStateTime(ev.Snapshots[i].At).Before(at) })
	if i < len(ev.Snapshots) && parseStateTime(ev.Snapshots[i].At).Equal(at) {
		ev.Snapshots[i] = snap
	} else {
		ev.Snapshots = append(ev.Snapshots, sessionSnapshot{})
		copy(ev.Snapshots[i+1:], ev.Snapshots[i:])
		ev.Snapshots[i] = snap
	}
	if over := len(ev.Snapshots) - sessionSnapshotKeep; over > 0 {
		ev.Snapshots = ev.Snapshots[over:]
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return err
	}
	return replaceFile(p.sessions, data)
}

// ---- 材料 ----

type attendanceEvent struct {
	at     time.Time
	kind   string // ssh_login / ssh_logout / sudo
	user   string
	source string // 入ってきた元（IP か端末名）。出室との突き合わせに使う
	method string
	who    string
	class  attendanceClass
}

// attendanceClass は、その出入りをだれのものと見るか。
type attendanceClass int

const (
	classPerson   attendanceClass = iota // 登録した端末の人
	classStranger                        // 知らない端末・休止にした端末
	classUnsure                          // 端末が分からない（sudo・この台の中からの入室）
)

// attendanceSpan は、who が入っていたとみなす時間（端も含む。UnixNano）。
type attendanceSpan struct {
	from, to int64
	who      string
}

// attendanceSpans は、始まりの順に並べた時間の列。last[i] は、i 番目までの終わりのうち一番遅いもの。
type attendanceSpans struct {
	list []attendanceSpan
	last []int64
}

func (s *attendanceSpans) add(from, to time.Time, who string) {
	if !to.Before(from) {
		s.list = append(s.list, attendanceSpan{from.UnixNano(), to.UnixNano(), who})
	}
}

// index は、同じ人の重なる時間を 1 つにまとめ、引けるようにする（add のあとに 1 回呼ぶ）。
func (s *attendanceSpans) index() {
	sort.Slice(s.list, func(i, j int) bool { return s.list[i].from < s.list[j].from })
	open := map[string]int{}
	merged := make([]attendanceSpan, 0, len(s.list))
	for _, span := range s.list {
		if i, ok := open[span.who]; ok && span.from <= merged[i].to {
			merged[i].to = max(merged[i].to, span.to)
			continue
		}
		open[span.who] = len(merged)
		merged = append(merged, span)
	}
	s.list, s.last = merged, make([]int64, len(merged))
	for i, span := range merged {
		s.last[i] = span.to
		if i > 0 {
			s.last[i] = max(s.last[i], s.last[i-1])
		}
	}
}

// overlapping は、from〜to に少しでも入っていた人を、早い順に最大 limit 人返す。
func (s *attendanceSpans) overlapping(from, to int64, limit int) []string {
	var out []string
	i := sort.Search(len(s.list), func(i int) bool { return s.list[i].from > to }) - 1
	for ; i >= 0 && s.last[i] >= from && len(out) < limit; i-- {
		if s.list[i].to >= from && !slices.Contains(out, s.list[i].who) {
			out = append(out, s.list[i].who)
		}
	}
	slices.Reverse(out)
	return out
}

type attendanceEvidence struct {
	// collected は、この Agent が activity（入室と sudo）を集めているか。
	collected bool
	// eventsFrom より前の入室の記録は読めていない（全部読めたらゼロ値）。
	eventsFrom time.Time
	people     attendanceSpans
	strangers  attendanceSpans
	automatic  attendanceSpans
	// lastAt は、入室の様子が最後に届いた時刻。
	lastAt time.Time

	judged map[[2]int64]attendanceResult // 時間の幅ごとに 1 回だけ計算する
}

// attendanceWho は、人の見せ方を決める。利用者の名前は端末から届く文字列なので、かっこや区切りを使えなくし、
// 端末の名前を装った利用者の名前（「ops（登録した端末: Home PC）」など）を作れないようにする。
func attendanceWho(user, from string) string {
	name := strings.Map(func(r rune) rune {
		if strings.ContainsRune("（）()［］[]{}｛｝〔〕：:／/「」『』、。,; 　", r) {
			return '_'
		}
		return r
	}, cleanStateText(nonEmpty(user, "不明"), 64))
	return name + "（" + from + "）"
}

// classifyLogin は、入室・出室・いま入っている人の 1 件を、だれのものと見るかと見せ方を返す。
// machine は、機械どうしの出入りで、数えないもの。
func classifyLogin(devices []WallKnownDevice, user, host, ip string) (class attendanceClass, who string, machine bool) {
	if addr := net.ParseIP(strings.TrimSpace(ip)); addr != nil && addr.IsLoopback() {
		return classUnsure, attendanceWho(user, "この台の中から"), false
	}
	dev, known := MatchesKnownDevice(devices, host, ip, user)
	label := cleanStateText(nonEmpty(dev.Label, "名前なし"), 64)
	switch {
	case known && dev.Role == "machine":
		return classPerson, "", true
	case known:
		return classPerson, attendanceWho(user, "登録した端末: "+label), false
	case dev.Role == "inactive":
		return classStranger, attendanceWho(user, "休止にした端末: "+label), false
	}
	if from := nonEmpty(ip, host); from != "" {
		return classStranger, attendanceWho(user, "知らない端末: "+cleanStateText(from, 64)), false
	}
	return classStranger, attendanceWho(user, "知らない端末"), false
}

// machineOnlyUser は、機械どうしの出入りにだけ使う利用者か（その利用者の sudo は人の命令に数えない）。
func machineOnlyUser(devices []WallKnownDevice, user string) bool {
	machine := false
	for _, d := range devices {
		if user == "" || !strings.EqualFold(strings.TrimSpace(d.MatchUser), strings.TrimSpace(user)) {
			continue
		}
		if normalizeWallDeviceRole(d.Role) != "machine" {
			return false
		}
		machine = true
	}
	return machine
}

func loadAttendanceEvidence(p statePaths, agentID string) *attendanceEvidence {
	devices := LoadWallSettings().KnownDevices
	ev := &attendanceEvidence{judged: map[[2]int64]attendanceResult{}}

	var events []attendanceEvent
	dir := agentEventDirPath(agentID)
	for _, stream := range []string{"activity", "ssh"} {
		path := filepath.Join(dir, stream+".jsonl")
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		read := readWallEventsJSONL(path, stream, devices)
		if stream == "activity" {
			ev.collected = st.Size() > 0
			// readWallEventsJSONL は末尾だけを読む。読めた一番古い記録より前は、無かったとは言えない。
			if st.Size() > wallEventTailBytes {
				for _, e := range read {
					if t := parseStateTime(e.TS); ev.eventsFrom.IsZero() || t.Before(ev.eventsFrom) {
						ev.eventsFrom = t
					}
				}
				if ev.eventsFrom.IsZero() {
					ev.eventsFrom = time.Now()
				}
			}
		}
		for _, e := range read {
			next := attendanceEvent{at: parseStateTime(e.TS), kind: e.Event, user: e.User, source: nonEmpty(e.IP, normalizeHostForMatch(e.Host)), method: e.Method}
			switch e.Event {
			case "ssh_login", "ssh_logout":
				machine := false
				if next.class, next.who, machine = classifyLogin(devices, e.User, e.Host, e.IP); machine {
					continue
				}
			case "sudo":
				if machineOnlyUser(devices, e.User) {
					continue
				}
				next.class, next.who = classUnsure, attendanceWho(e.User, "管理者の命令")
			default:
				continue
			}
			events = append(events, next)
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	events = dropStrangerLogouts(events)

	snapshots := readSessionSnapshots(p, agentID)
	type unsureSpan struct {
		attendanceEvent
		to time.Time
	}
	var unsure []unsureSpan                       // 端末が分からないもの
	peopleByUser := map[string]*attendanceSpans{} // 利用者 → 登録した端末から入っていた時間
	place := func(class attendanceClass, from, to time.Time, e attendanceEvent) {
		switch class {
		case classPerson:
			ev.people.add(from, to, e.who)
			if peopleByUser[e.user] == nil {
				peopleByUser[e.user] = &attendanceSpans{}
			}
			peopleByUser[e.user].add(from, to, "")
		case classStranger:
			ev.strangers.add(from, to, e.who)
		default:
			e.at = from
			unsure = append(unsure, unsureSpan{e, to})
		}
	}
	for i, close := range loginCloses(events, snapshots) {
		place(events[i].class, events[i].at, close, events[i])
	}
	for _, snap := range snapshots {
		ev.collected = true
		if snap.at.After(ev.lastAt) {
			ev.lastAt = snap.at
		}
		for _, sess := range snap.sessions {
			class, who, machine := classifyLogin(devices, sess.User, sess.Host, sess.IP)
			if machine {
				continue
			}
			place(class, snap.at.Add(-time.Duration(sess.ElapsedSec)*time.Second), snap.at, attendanceEvent{user: sess.User, who: who})
		}
	}
	ev.people.index()
	ev.strangers.index()

	// 端末の分からない sudo と、この台の中からの入室は、その時に知らない端末から入っている人がいれば、
	// その人のものとみなす（盗んだ鍵で入ってから打った命令を「本人がいた」と数えない）。
	// 同じ利用者が登録した端末からも入っていれば、本人とみなす。
	for _, spans := range peopleByUser {
		spans.index()
	}
	var theirs []unsureSpan
	for _, e := range unsure {
		at := e.at.UnixNano()
		mine := peopleByUser[e.user] != nil && len(peopleByUser[e.user].overlapping(at, at, 1)) > 0
		if !mine && len(ev.strangers.overlapping(at, at, 1)) > 0 {
			theirs = append(theirs, e)
		} else {
			ev.people.add(e.at, e.to, e.who)
		}
	}
	for _, e := range theirs {
		ev.strangers.add(e.at, e.to, e.who)
	}
	if len(unsure) > 0 {
		ev.people.index()
		ev.strangers.index()
	}

	if f, ok := loadAgentLatestFile(agentID); ok {
		if e, ok := f.Collectors["updates"]; ok && collectorObject(e.Value) {
			var act rawActivityCollector
			if a, ok := f.Collectors["activity"]; ok && collectorObject(a.Value) {
				_ = json.Unmarshal(a.Value, &act)
			}
			ev.automatic = automaticUpdateSpans(extractString(e.Value, "update_log"), act.CollectedAt, e.ReportedAt)
		}
	}
	return ev
}

type attendanceSnapshot struct {
	at       time.Time
	sessions []sessionSeen
	users    map[string]bool
}

func readSessionSnapshots(p statePaths, agentID string) []attendanceSnapshot {
	var out []attendanceSnapshot
	for _, s := range readSessionEvidence(p, agentID).Snapshots {
		snap := attendanceSnapshot{at: parseStateTime(s.At), sessions: s.Sessions, users: map[string]bool{}}
		if snap.at.IsZero() {
			continue
		}
		for _, sess := range s.Sessions {
			snap.users[sess.User] = true
		}
		out = append(out, snap)
	}
	return out // 控えは時刻の順に並んでいる
}

// loginCloses は、出来事ごとに「入っていたとみなす終わり」を返す（入室でなければ、その時刻だけ）。
//
// 入室は、合う出室があった・そのあとの「いま入っている人」に居なかった・長さの上限、の一番早い所で終わる。
// 出来事は時刻の順。後ろから見て、利用者と元ごとに次の出室を覚えておくので、出来事の数に比例した時間で済む。
func loginCloses(events []attendanceEvent, snapshots []attendanceSnapshot) []time.Time {
	type key struct{ user, source string }
	next := map[key]time.Time{}       // 利用者と元 → 次の出室
	anyFrom := map[string]time.Time{} // 利用者 → 次の出室（元は問わない）
	absent := map[string][]int{}      // 利用者 → i 番目より後ろで、その人が居ない最初の控え
	absentFrom := func(user string, i int) int {
		list, ok := absent[user]
		if !ok {
			list = make([]int, len(snapshots)+1)
			list[len(snapshots)] = len(snapshots)
			for k := len(snapshots) - 1; k >= 0; k-- {
				list[k] = k
				if snapshots[k].users[user] {
					list[k] = list[k+1]
				}
			}
			absent[user] = list
		}
		return list[i]
	}
	seen := map[string]bool{}
	for _, snap := range snapshots {
		for user := range snap.users {
			seen[user] = true
		}
	}

	out := make([]time.Time, len(events))
	for end := len(events); end > 0; {
		start := end - 1
		for start > 0 && events[start-1].at.Equal(events[start].at) {
			start--
		}
		group := events[start:end]
		for i, e := range group {
			out[start+i] = e.at
			if e.kind == "ssh_logout" {
				next[key{e.user, e.source}], anyFrom[e.user] = e.at, e.at
			}
		}
		for i, e := range group {
			if e.kind != "ssh_login" {
				continue
			}
			close := e.at.Add(openLoginMax)
			if e.method == "tailscale" {
				close = e.at.Add(openLoginNoLogoutMax)
			}
			earlier := func(t time.Time, ok bool) {
				if ok && t.Before(close) {
					close = t
				}
			}
			for _, user := range []string{"", e.user} {
				if e.source == "" {
					t, ok := anyFrom[user]
					earlier(t, ok)
					continue
				}
				for _, source := range []string{e.source, ""} {
					t, ok := next[key{user, source}]
					earlier(t, ok)
				}
			}
			// 入室の直後の控えには、まだ載っていないことがある。
			k := sort.Search(len(snapshots), func(k int) bool { return snapshots[k].at.After(e.at.Add(time.Minute)) })
			if seen[e.user] {
				k = absentFrom(e.user, k)
			}
			if k < len(snapshots) {
				earlier(snapshots[k].at.Add(-time.Nanosecond), true)
			}
			out[start+i] = close
		}
		end = start
	}
	return out
}

// dropStrangerLogouts は、利用者の名前が無い切断の記録のうち、同じ元からの入室が無いものを除く。
// sshd は、認証できなかった相手（総当たりなど）の切断も同じ形で書くので、数えるといつも
// 「だれかが入っていた」になってしまう。
func dropStrangerLogouts(events []attendanceEvent) []attendanceEvent {
	lastFrom := map[string]attendanceEvent{}
	out := events[:0]
	for _, e := range events {
		switch {
		case e.kind == "ssh_login" && e.source != "":
			lastFrom[e.source] = e
		case e.kind == "ssh_logout" && e.user == "":
			login, ok := lastFrom[e.source]
			if !ok || e.source == "" {
				continue
			}
			e.who, e.class = login.who, login.class
		}
		out = append(out, e)
	}
	return out
}

// updateLogLine は unattended-upgrades のログ 1 行（時刻・種類・本文）。
var updateLogLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:[,.]\d+)? ([A-Z]+) (.*)$`)

var (
	// updateLogBegin は、入れ始める・消し始めるときの行。これだけでは、実際に入れたことにならない。
	updateLogBegin = []string{"Packages that will be upgraded:", "Removing unused kernel packages:", "Writing dpkg log to"}
	// updateLogDone は、実際に入れた・消したことを示す行。
	updateLogDone = []string{"All upgrades installed", "Packages that were upgraded:", "Packages that were successfully auto-removed:", "Packages that were removed:"}
)

// updateRunMax は、入れ始めから終わりまでの長さの上限（終わりの行を、別の日の始まりと結び付けない）。
const updateRunMax = 3 * time.Hour

// automaticUpdateSpans は unattended-upgrades のログの末尾から、更新を実際に入れていた時間を取り出す。
//
// 終わりの行（updateLogDone）があるときだけ数える。その前に始まりの行があれば、そこから終わりまで。
// 入れる物が無かった回・失敗した回・ERROR の行では成り立たない。
//
// ログの時刻には時差が書かれていない。activity の collected_at に付く端末の時差で読む。それが無いときだけ、
// UTC と、報告の時刻（reported_at）の時差の両方で読む（どちらかで時間に入っていれば自動更新とみなす）。
func automaticUpdateSpans(updateLog, collectedAt, reportedAt string) attendanceSpans {
	var zones []*time.Location
	if t, err := time.Parse(time.RFC3339, collectedAt); err == nil {
		_, offset := t.Zone()
		zones = []*time.Location{time.FixedZone("", offset)}
	} else {
		zones = []*time.Location{time.UTC}
		if t, err := time.Parse(time.RFC3339, reportedAt); err == nil {
			if _, offset := t.Zone(); offset != 0 {
				zones = append(zones, time.FixedZone("", offset))
			}
		}
	}
	has := func(text string, list []string) bool {
		return slices.ContainsFunc(list, func(mark string) bool { return strings.HasPrefix(text, mark) })
	}
	var out attendanceSpans
	for _, zone := range zones {
		var began time.Time
		for _, line := range strings.Split(updateLog, "\n") {
			m := updateLogLine.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			at, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], zone)
			if err != nil {
				continue
			}
			switch {
			case m[2] != "INFO":
				if m[2] == "ERROR" {
					began = time.Time{} // 失敗した回
				}
			case has(m[3], updateLogDone):
				if began.IsZero() || at.Before(began) || at.Sub(began) > updateRunMax {
					began = at
				}
				out.add(began, at, "自動更新")
			case has(m[3], updateLogBegin):
				if began.IsZero() || at.Sub(began) > updateRunMax {
					began = at
				}
			case strings.HasPrefix(m[3], "Starting unattended upgrades script"):
				began = time.Time{} // 次の回
			}
		}
	}
	out.index()
	return out
}

// ---- 判定 ----

// judge は from〜to の間に人が入っていたかを返す。
func (ev *attendanceEvidence) judge(from, to time.Time) attendanceResult {
	if from.IsZero() || to.IsZero() || to.Before(from) {
		return attendanceResult{Attendance: attendanceUnknown, Reason: reasonNoWindow}
	}
	key := [2]int64{from.UnixNano(), to.UnixNano()}
	if r, ok := ev.judged[key]; ok {
		return r
	}
	r := attendanceResult{
		By:        ev.people.overlapping(key[0], key[1], attendanceNames),
		Strangers: ev.strangers.overlapping(key[0], key[1], attendanceNames),
	}
	switch {
	case len(r.By) > 0:
		r.Attendance = attendanceAttended
	case len(r.Strangers) > 0:
		r.Attendance = attendanceStranger
	case len(ev.automatic.overlapping(key[0], key[1], 1)) > 0:
		r.Attendance = attendanceAutomatic
	case !ev.collected:
		r.Attendance, r.Reason = attendanceUnknown, reasonNotCollected
	case from.Before(ev.eventsFrom):
		r.Attendance, r.Reason = attendanceUnknown, reasonLogShort
	default:
		r.Attendance = attendanceUnattended
	}
	if ev.judged == nil {
		ev.judged = map[[2]int64]attendanceResult{}
	}
	ev.judged[key] = r
	return r
}

// judgeable は、だれがいたかを決める行か（初めて見た節と、記録を止めた印は変化ではない）。
func (row StateChange) judgeable() bool {
	return row.Kind != stateKindFirstSeen && row.Kind != stateKindStopped
}

func judgeNewRows(agentID string, rows []StateChange) {
	p, err := statePathsFor(agentID)
	if err != nil {
		return
	}
	var ev *attendanceEvidence
	for i := range rows {
		if !rows[i].judgeable() {
			continue
		}
		if ev == nil {
			ev = loadAttendanceEvidence(p, agentID)
		}
		rows[i].attendanceResult = ev.judge(parseStateTime(rows[i].WindowFrom), parseStateTime(rows[i].WindowTo))
	}
}

// ---- 判定の直し ----

// stateJudgement は、記録の行の判定を、あとから届いた材料で直したもの（<agent_id>.judged.jsonl の 1 行）。
// 変化の記録のほうは「1 行 = 1 つの変化」のまま、足すだけにして書き換えない。
type stateJudgement struct {
	Ref string `json:"ref"`
	attendanceResult
	JudgedAt string `json:"judged_at"`
}

func readStateJudgements(p statePaths) (map[string]stateJudgement, error) {
	rows, _, err := readJSONLinesTail(p.judged, stateTailBudget, func([]stateJudgement) bool { return false })
	if err != nil {
		return nil, err
	}
	out := make(map[string]stateJudgement, len(rows))
	for _, row := range rows {
		if row.rank() >= out[row.Ref].rank() {
			out[row.Ref] = row
		}
	}
	return out, nil
}

func (row *StateChange) applyJudgement(r attendanceResult) {
	if r.rank() > row.rank() {
		row.attendanceResult = r
	}
}

// rejudgeRecentRows は、最近の変化の判定を、いまある材料でやり直す（ロックを持って呼ぶ）。
func rejudgeRecentRows(p statePaths, cur *stateCurrent, now time.Time) error {
	if parseStateTime(cur.LastChangeAt).Before(now.Add(-rejudgeFor)) {
		return nil
	}
	rows, _, err := readStateRowsSince(p, now.Add(-rejudgeFor))
	if err != nil || len(rows) == 0 {
		return err
	}
	judged, err := readStateJudgements(p)
	if err != nil {
		return err
	}
	var ev *attendanceEvidence
	var fixes []stateJudgement
	for _, row := range rows {
		row.applyJudgement(judged[row.ID].attendanceResult)
		if !row.judgeable() {
			continue
		}
		if ev == nil {
			ev = loadAttendanceEvidence(p, cur.AgentID)
		}
		if r := ev.judge(parseStateTime(row.WindowFrom), parseStateTime(row.WindowTo)); r.rank() > row.rank() {
			fixes = append(fixes, stateJudgement{Ref: row.ID, attendanceResult: r, JudgedAt: formatStateTime(now)})
		}
	}
	if len(fixes) == 0 {
		return nil
	}
	_, err = appendJSONLines(p.judged, fixes)
	return err
}

// cleanStateText は、Agent から届いた文字列を 1 行の短い文にする。乗っ取られた台が、改行や見えない文字で
// 別の知らせに見える文を作れないようにする。
//   - 改行・タブなどの制御文字は空白に、見えない文字（向きを変える文字・幅の無い文字・空白に見える文字）は ? にする
//   - 「」などのかっこは [ ] にする（知らせの文が、名前を「」で囲むため）
func cleanStateText(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			r = ' '
		case invisibleRune(r):
			r = '?'
		case strings.ContainsRune("「『【〔﹁﹃｢", r):
			r = '['
		case strings.ContainsRune("」』】〕﹂﹄｣", r):
			r = ']'
		}
		if n >= limit {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// invisibleRune は、画面に出ない・向きを変える・空白に見える文字か。
func invisibleRune(r rune) bool {
	switch r {
	case '\ufffd', // 読めない文字
		'\u034f', '\u115f', '\u1160', '\u17b4', '\u17b5', '\u2800', '\u3164', '\uffa0': // 何も描かない文字
		return true
	}
	return unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs, unicode.Variation_Selector) ||
		(unicode.Is(unicode.Zs, r) && r != ' ' && r != '\u3000') ||
		!(unicode.IsGraphic(r) || r == ' ')
}
