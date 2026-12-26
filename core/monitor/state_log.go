package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// 変化の記録。
//
// Agent は自分の設定の写し（host_state・access_state）を、変わったときだけ送る。ここで前の写しと比べ、
// 変わったことを data/state_log/<agent_id>.jsonl へ 1 行ずつ足す。この記録は月で消さない。
// 今の状態は data/state_log/<agent_id>.current.json に持つ。
//
// 書く順番は「記録へ足す → 今の状態を置き換える」。間で落ちたときは、次に読むときに、
// 今の状態がまだ知らない行（LogBytes より後ろ）を読み直して追いつく。だから同じ報告が
// 送り直されても、同じ変化を 2 行残さない。
//
// 書くのは報告を受けるプロセスだけ。スケジューラ（通知の評価）は読むだけ。

const (
	stateCollectorHost   = "host_state"
	stateCollectorAccess = "access_state"
	stateCollectorSignal = "agent_schedule"
)

// stateCollectors は、写しとして比べる collector（この順に処理する）。
var stateCollectors = []string{stateCollectorAccess, stateCollectorHost}

const (
	// stateMaxSections は、collector ごとに持つ節の数（いまの写しに無い節も数える）。
	stateMaxSections   = 64
	stateMaxItems      = 5000
	stateMaxValueBytes = 512
	stateMaxNameBytes  = 1024

	// 写し 1 つの変化がこれを超えたら、中身を並べず「変化が多すぎる」の 1 行にする。
	stateMaxRowsPerSnapshot     = 1000
	stateMaxRowBytesPerSnapshot = 1 << 20

	// stateMaxCurrentBytes は、今の状態に持つ中身の合計。超える節は受けない（前の中身を持ち続ける）。
	stateMaxCurrentBytes = 8 << 20

	// stateMaxLogBytesPerDay は、1 台が 1 日に足せる記録の量。超えたらその日は止める。
	// 必ず知らせる節（鍵・入れる人など）の変化だけは、もう stateExtraLogBytes まで足す
	// （ほかの節の変化であふれさせて、鍵の変化を隠せないように）。
	stateMaxLogBytesPerDay = 10 << 20
	stateExtraLogBytes     = 2 << 20

	// stateFutureMargin は、Agent の時計の進みとして許す幅。これより先の時刻は受け取った時刻に直す
	// （先の時刻のまま持つと、そのあとの正しい報告がすべて「古い」ことになる）。
	stateFutureMargin = 5 * time.Minute

	// stateSeenKeep は、節ごとに持つ「確かに見た時刻」の数。あとから届いた古い写しの、前後の時刻を知るのに使う。
	stateSeenKeep = 64
	// stateSkippedKeep・stateCollapsedKeep は、節・collector ごとに覚えておく数（state_diff.go）。
	stateSkippedKeep   = 100
	stateSkippedBytes  = 16 << 10
	stateCollapsedKeep = 16

	// stateRejudgeEvery は、画面に出す判定を直す間隔（報告のたびに記録を読み直さない）。
	stateRejudgeEvery = time.Minute
)

// 記録の行の種類。
const (
	stateKindFirstSeen = "first_seen"
	stateKindAdded     = "added"
	stateKindRemoved   = "removed"
	stateKindChanged   = "changed"
	stateKindTooMany   = "too_many" // 写し 1 つの変化が多すぎて、中身を並べていない
	stateKindStopped   = "stopped"  // 1 日の量の上限を超えたので、この日の記録を止めた
)

// 節の状態。Agent が送るのは ok・partial・error・unsupported。stateStatusMissing は、
// 前はあった節が写しに入っていなかったときに受け側で付ける。
const (
	stateStatusOK          = "ok"
	stateStatusError       = "error"
	stateStatusUnsupported = "unsupported"
	stateStatusMissing     = "missing"
)

// StateChange は変化の記録 1 行。
type StateChange struct {
	ID         string `json:"id"`
	AgentID    string `json:"agent_id"`
	ObservedAt string `json:"observed_at"` // Agent が見た時刻
	ReceivedAt string `json:"received_at"` // 届いた時刻
	Collector  string `json:"collector"`
	Section    string `json:"section"`
	Name       string `json:"name,omitempty"`
	Before     string `json:"before,omitempty"`
	After      string `json:"after,omitempty"`
	Kind       string `json:"kind"`
	Items      int    `json:"items,omitempty"` // first_seen・too_many のときの件数
	// Counts・Snapshot は too_many の、節ごとの件数と、もとの写しの指紋。
	Counts   map[string]int `json:"counts,omitempty"`
	Snapshot string         `json:"snapshot,omitempty"`

	// WindowFrom〜WindowTo は、この変化が起きた可能性のある時間（前に見た時刻から今回まで）。
	// WindowFrom が空なら、前に見た時刻が分からない。
	WindowFrom string `json:"window_from,omitempty"`
	WindowTo   string `json:"window_to,omitempty"`
	// その時間に人が入っていたか（state_attendance.go）。
	attendanceResult

	// Late は、あとから届いた古い写しで分かった変化。
	Late bool `json:"late,omitempty"`
	// Batch は同じ報告で分かった変化をまとめる印（知らせを 1 通にする）。
	Batch string `json:"batch,omitempty"`
}

// ---- 届く形 ----
// heartpost の型は取り込まず、受け側の型で読む（inventorySnapshot と同じやり方）。

type stateSnapshotWire struct {
	SchemaVersion int                        `json:"schema_version"`
	ObservedAt    string                     `json:"observed_at"`
	Digest        string                     `json:"digest"`
	Sections      map[string]json.RawMessage `json:"sections"`
}

type stateSectionWire struct {
	Status       string            `json:"status"`
	Source       string            `json:"source"`
	ErrorCode    string            `json:"error_code"`
	OmittedItems int               `json:"omitted_items"`
	Items        map[string]string `json:"items"`
}

type stateSignalWire struct {
	SchemaVersion int `json:"schema_version"`
	States        map[string]struct {
		Digest    string `json:"digest"`
		CheckedAt string `json:"checked_at"`
		// Error は、端末が写しを取れていない間だけ付く（collect_failed）。
		Error string `json:"error"`
	} `json:"states"`
	Backlog *struct {
		Pending int64 `json:"pending"`
		Dropped int64 `json:"dropped"`
	} `json:"backlog"`
}

// ---- 今の状態 ----

type stateCurrent struct {
	SchemaVersion int    `json:"schema_version"`
	AgentID       string `json:"agent_id"`
	UpdatedAt     string `json:"updated_at"`
	// LogBytes は、この状態に取り込み済みの記録の大きさ。
	LogBytes int64 `json:"log_bytes"`
	// LastChangeAt は最後に記録へ足した時刻（届いた時刻）。
	LastChangeAt string                            `json:"last_change_at,omitempty"`
	Collectors   map[string]*stateCollectorCurrent `json:"collectors"`
	Signal       *stateSignalCurrent               `json:"signal,omitempty"`
	Day          stateDayLog                       `json:"day,omitzero"`
	Missed       *stateMissed                      `json:"missed,omitempty"`
}

// stateDayLog は、1 日（日本時間）に記録へ足した量。
type stateDayLog struct {
	Day   string `json:"day"`
	Bytes int64  `json:"bytes"`
	// StoppedAt は、上限を超えて記録を止めた時刻。Lost は、止めたあとに残せなかった変化の数。
	StoppedAt string `json:"stopped_at,omitempty"`
	Lost      int    `json:"lost,omitempty"`
}

func stateDay(t time.Time) string { return t.In(heartdesk.JST()).Format("2006-01-02") }

func (d *stateDayLog) begin(now time.Time) {
	if day := stateDay(now); d.Day != day {
		*d = stateDayLog{Day: day}
	}
}

func (d *stateDayLog) stop(now time.Time) {
	d.begin(now)
	if d.StoppedAt == "" {
		d.StoppedAt = formatStateTime(now)
	}
}

// stateMissed は、あとから届いた古い写しの変化を、記録に並べられなかった数（1 日ごと）。
type stateMissed struct {
	At    string `json:"at"`
	Count int    `json:"count"`
}

type stateCollectorCurrent struct {
	ObservedAt string                          `json:"observed_at"`
	ReceivedAt string                          `json:"received_at"`
	Digest     string                          `json:"digest,omitempty"`
	Sections   map[string]*stateSectionCurrent `json:"sections"`
	// ReportedAt は、最後に写しを読めた報告の時刻（端末の時計）。
	ReportedAt string `json:"reported_at,omitempty"`

	// 写しそのものが取れていないとき: 取れなくなった時刻（中央の時計）・理由・最後に取れなかった報告の時刻。
	FailingSince string `json:"failing_since,omitempty"`
	FailCode     string `json:"fail_code,omitempty"`
	FailedAt     string `json:"failed_at,omitempty"`
	// 上限を超えて受けなかった節の数と、その日に初めて受けなかった時刻。
	Refused   int    `json:"refused,omitempty"`
	RefusedAt string `json:"refused_at,omitempty"`
	// Collapsed は、中身を並べなかった写しの指紋（送り直しで同じ行を足さない）。
	Collapsed []string `json:"collapsed,omitempty"`
}

type stateSectionCurrent struct {
	Status       string `json:"status"`
	StatusAt     string `json:"status_at"`
	Source       string `json:"source,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	OmittedItems int    `json:"omitted_items,omitempty"`
	// NotOKSince は、ok でなくなった時刻（中央の時計。ok なら空）。
	NotOKSince string `json:"not_ok_since,omitempty"`

	// ObservedAt は Items を見た時刻（最後に ok だった時刻）。読めなかった回では進めない。
	ObservedAt  string            `json:"observed_at,omitempty"`
	FirstSeenAt string            `json:"first_seen_at,omitempty"`
	Seen        []string          `json:"seen,omitempty"`
	Items       map[string]string `json:"items"`
	// LogFrom より前の中身は、記録から組み立てられない（変化を並べなかったため）。
	LogFrom string `json:"log_from,omitempty"`
	// Skipped は、古い写しで見えたが、記録の次の行に含まれるので足さなかった変化。
	Skipped []stateSkipped `json:"skipped,omitempty"`
}

type stateSkipped struct {
	At     string `json:"at"`
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Kind   string `json:"kind"`
}

type stateSignalCurrent struct {
	ReportedAt string                       `json:"reported_at"`
	ReceivedAt string                       `json:"received_at"`
	States     map[string]*stateSignalState `json:"states"`
	Pending    int64                        `json:"pending"`
	Dropped    int64                        `json:"dropped"`
	// DroppedBy・DroppedAt は、捨てた数が最後に増えた分と、それを知った時刻。
	DroppedBy int64  `json:"dropped_by,omitempty"`
	DroppedAt string `json:"dropped_at,omitempty"`
}

type stateSignalState struct {
	Digest    string `json:"digest"`
	CheckedAt string `json:"checked_at"`
	// MismatchSince は、合図の digest が持っている写しと違うと分かった時刻（合っていれば空）。
	MismatchSince string `json:"mismatch_since,omitempty"`
	// StaleSince は、端末が最後に見た時刻が古すぎると、初めて知った時刻（古くなければ空）。
	StaleSince string `json:"stale_since,omitempty"`
	// Error・FailingSince は、端末が写しを取れていないと答えている間の理由と、それを初めて知った時刻。
	Error        string `json:"error,omitempty"`
	FailingSince string `json:"failing_since,omitempty"`
}

// ---- 置き場とロック ----

type statePaths struct {
	dir, log, current, judged, sessions string
}

func statePathsFor(agentID string) (statePaths, error) {
	if len(agentID) > agentIDMaxLen || strings.TrimSpace(agentID) != agentID || !isValidAgentID(agentID) {
		return statePaths{}, fmt.Errorf("invalid agent_id")
	}
	p := statePaths{dir: heartdesk.Path("data/state_log")}
	for _, f := range []struct {
		dst    *string
		suffix string
	}{{&p.log, ".jsonl"}, {&p.current, ".current.json"}, {&p.judged, ".judged.jsonl"}, {&p.sessions, ".sessions.json"}} {
		path, err := safeAgentPathJoin(p.dir, agentID+f.suffix)
		if err != nil {
			return statePaths{}, err
		}
		*f.dst = path
	}
	return p, nil
}

// stateLocks は記録の path → *sync.Mutex。同じ Agent の報告が同時に来ても、比べる → 足す → 置き換えるを 1 つずつにする。
var stateLocks sync.Map

func lockState(p statePaths) func() {
	v, _ := stateLocks.LoadOrStore(p.log, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func formatStateTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseStateTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// agentStateTime は Agent が書いた時刻を読む。先の時刻は受け取った時刻に直す。
func agentStateTime(s string, received time.Time) (time.Time, bool) {
	t := parseStateTime(s)
	if t.IsZero() {
		return time.Time{}, false
	}
	if t.After(received.Add(stateFutureMargin)) {
		return received, true
	}
	return t, true
}

// ---- 読み書き ----

// loadStateCurrent は今の状態を読む。exists は、この Agent の状態がすでにあるか。
// 記録のほうが先に進んでいたら（置き換える前に落ちた）、その分を取り込む。
func loadStateCurrent(p statePaths, agentID string) (cur *stateCurrent, exists bool, err error) {
	cur, err = readStateCurrent(p, agentID)
	if errors.Is(err, errStateCorrupt) {
		// 壊れたファイルで報告を受けられなくしない。別名へ移し、次の写しから first_seen で始め直す。
		aside := p.current + ".corrupt-" + time.Now().Format("20060102-150405")
		log.Printf("ERROR: state_log: unreadable current state agent=%s; moving it to %s", agentID, filepath.Base(aside))
		cur, err = nil, os.Rename(p.current, aside)
	}
	if err != nil {
		return nil, false, err
	}
	size := int64(0)
	if st, statErr := os.Stat(p.log); statErr == nil {
		size = st.Size()
	} else if !os.IsNotExist(statErr) {
		return nil, false, statErr
	}
	if cur == nil {
		return &stateCurrent{SchemaVersion: 1, AgentID: agentID, LogBytes: size, Collectors: map[string]*stateCollectorCurrent{}}, false, nil
	}
	if size > cur.LogBytes {
		rows, err := readStateRowsFrom(p.log, cur.LogBytes)
		if err != nil {
			return nil, false, err
		}
		if len(rows) > 0 {
			cur.Day.begin(parseStateTime(rows[len(rows)-1].ReceivedAt))
			cur.Day.Bytes += size - cur.LogBytes
		}
		for _, row := range rows {
			cur.replay(row)
		}
	}
	cur.LogBytes = size
	return cur, true, nil
}

// errStateCorrupt は、今の状態のファイルが読めない形だったこと。
var errStateCorrupt = errors.New("current state file is corrupt")

// readStateCurrent は今の状態のファイルだけを読む。無ければ nil。
func readStateCurrent(p statePaths, agentID string) (*stateCurrent, error) {
	raw, err := os.ReadFile(p.current)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cur stateCurrent
	if err := json.Unmarshal(raw, &cur); err != nil || cur.SchemaVersion != 1 || cur.AgentID != agentID {
		return nil, errStateCorrupt
	}
	if cur.Collectors == nil {
		cur.Collectors = map[string]*stateCollectorCurrent{}
	}
	for name, col := range cur.Collectors {
		if col == nil {
			delete(cur.Collectors, name)
			continue
		}
		if col.Sections == nil {
			col.Sections = map[string]*stateSectionCurrent{}
		}
		for key, sec := range col.Sections {
			if sec == nil {
				delete(col.Sections, key)
			} else if sec.Items == nil {
				sec.Items = map[string]string{}
			}
		}
	}
	return &cur, nil
}

func (c *stateCurrent) save(p statePaths) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return err
	}
	return replaceFile(p.current, data)
}

// appendJSONLines は行を 1 回の書き込みで足し、足したあとの大きさを返す。
// 前の書き込みが途中で切れていたら、改行を入れてから足す（切れた行と新しい行をつなげない）。
func appendJSONLines[T any](path string, rows []T) (int64, error) {
	data, err := stateRowsJSON(rows)
	if err != nil {
		return 0, err
	}
	return appendLines(path, data)
}

func appendLines(path string, out []byte) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	fail := func(err error) (int64, error) {
		_ = f.Close()
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if st.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, st.Size()-1); err != nil {
			return fail(err)
		}
		if last[0] != '\n' {
			out = append([]byte{'\n'}, out...)
		}
	}
	if _, err := f.Write(out); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	return st.Size() + int64(len(out)), f.Close()
}

// decodeJSONLines は改行で終わっている行だけを読む。壊れた行は飛ばす。
func decodeJSONLines[T any](data []byte) []T {
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return nil
	}
	var out []T
	for _, line := range bytes.Split(data[:end], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v T
		if json.Unmarshal(line, &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func readFileRange(path string, offset, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, size)
	n, err := f.ReadAt(data, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return data[:n], nil
}

func readStateRowsFrom(path string, offset int64) ([]StateChange, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	data, err := readFileRange(path, offset, st.Size()-offset)
	if err != nil {
		return nil, err
	}
	return decodeJSONLines[StateChange](data), nil
}

// stateTailBudget は、記録を末尾から読む量の上限（テストで差し替える）。1 日の上限の 2 日分より大きくして、
// 知らせの評価（直近 24 時間）がいつも読み切れるようにする。
var stateTailBudget int64 = 32 << 20

// readJSONLinesTail は末尾から読み、古い順に返す。enough が true を返したら、それより前は読まない。
// complete は、必要な所まで（ファイルの先頭か、enough まで）読めたか。
func readJSONLinesTail[T any](path string, budget int64, enough func(rows []T) bool) (rows []T, complete bool, err error) {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	size := st.Size()
	for n := int64(256 << 10); ; n *= 4 {
		if n > budget {
			n = budget
		}
		if n > size {
			n = size
		}
		data, err := readFileRange(path, size-n, n)
		if err != nil {
			return nil, false, err
		}
		if n < size {
			// 先頭の行は途中から始まっている。
			cut := bytes.IndexByte(data, '\n')
			if cut < 0 {
				data = nil
			} else {
				data = data[cut+1:]
			}
		}
		rows = decodeJSONLines[T](data)
		if n == size || (len(rows) > 0 && enough(rows)) {
			return rows, true, nil
		}
		if n >= budget {
			return rows, false, nil
		}
	}
}

// readStateRowsSince は、since 以降に届いた行を古い順に返す。
func readStateRowsSince(p statePaths, since time.Time) ([]StateChange, bool, error) {
	rows, complete, err := readJSONLinesTail(p.log, stateTailBudget, func(rows []StateChange) bool {
		return parseStateTime(rows[0].ReceivedAt).Before(since)
	})
	if err != nil {
		return nil, false, err
	}
	out := rows[:0]
	for _, row := range rows {
		if !parseStateTime(row.ReceivedAt).Before(since) {
			out = append(out, row)
		}
	}
	return out, complete, nil
}

// ---- 入口 ----

// saveAgentState は報告 1 通の写し・合図・入室の様子を取り込む。
// 中身が読めない報告は飛ばす（エラーにしない）。エラーを返すのは読み書きに失敗したときだけで、
// 呼び出し側が 500 を返せば、Agent がもう一度送る。
func saveAgentState(record agentReportRecord) error {
	hasState, hasPeople := false, false
	for _, name := range append([]string{stateCollectorSignal}, stateCollectors...) {
		_, ok := record.Collectors[name]
		hasState = hasState || ok
	}
	for _, name := range []string{"activity", "ssh", "updates"} {
		_, ok := record.Collectors[name]
		hasPeople = hasPeople || ok
	}
	if !hasState && !hasPeople {
		return nil
	}
	p, err := statePathsFor(record.AgentID)
	if err != nil {
		return err
	}
	received := parseStateTime(record.ReceivedAt)
	if received.IsZero() {
		received = time.Now()
	}
	reported, ok := agentStateTime(record.ReportedAt, received)
	if !ok {
		reported = received
	}

	defer lockState(p)()
	if !hasState {
		// 写しを送っていない Agent には、記録のファイルを作らない。
		if _, err := os.Stat(p.current); os.IsNotExist(err) {
			return nil
		}
	}
	if raw, ok := record.Collectors["activity"]; ok {
		if err := saveSessionEvidence(p, record.AgentID, raw, received); err != nil {
			return fmt.Errorf("save sessions: %w", err)
		}
	}
	cur, _, err := loadStateCurrent(p, record.AgentID)
	if err != nil {
		return fmt.Errorf("load current state: %w", err)
	}

	var rows []StateChange
	history := func(since time.Time) ([]StateChange, bool, error) { return readStateRowsSince(p, since) }
	for _, name := range stateCollectors {
		raw, ok := record.Collectors[name]
		if !ok {
			continue
		}
		next, err := cur.applySnapshot(name, raw, reported, received, history)
		if err != nil {
			return fmt.Errorf("compare %s: %w", name, err)
		}
		rows = append(rows, next...)
	}
	if raw, ok := record.Collectors[stateCollectorSignal]; ok {
		cur.applySignal(raw, reported, received)
	}
	cur.reconcile(received)

	if len(rows) > 0 {
		judgeNewRows(record.AgentID, rows)
		batch := rows[0].ID
		for i := range rows {
			rows[i].Batch = batch
		}
		if err := cur.appendRows(p, rows, received); err != nil {
			return fmt.Errorf("append changes: %w", err)
		}
	}
	if hasState || len(rows) > 0 {
		cur.UpdatedAt = formatStateTime(received)
		if err := cur.save(p); err != nil {
			return fmt.Errorf("save current state: %w", err)
		}
	}
	if hasPeople && rejudgeDue(p, received) {
		if err := rejudgeRecentRows(p, cur, received); err != nil {
			// 記録そのものは残っている。判定は次の報告と、知らせる時にもやり直す。
			log.Printf("WARN: state_log: rejudge failed agent=%s: %v", record.AgentID, err)
		}
	}
	return nil
}

// appendRows は行を記録へ足す。1 日の量の上限を超える分は足さず、「この日の記録を止めた」の 1 行を残す。
// 今の状態はどちらでも新しい写しに進める（止めている間の変化を、再開したときにまとめて並べない）。
func (c *stateCurrent) appendRows(p statePaths, rows []StateChange, received time.Time) error {
	c.Day.begin(received)
	var critical, others []StateChange
	for _, row := range rows {
		if row.critical() {
			critical = append(critical, row)
		} else {
			others = append(others, row)
		}
	}
	var out []byte
	for _, part := range []struct {
		rows  []StateChange
		limit int64
		open  bool // 止めたあとでも、上限までは足すか
	}{{critical, stateMaxLogBytesPerDay + stateExtraLogBytes, true}, {others, stateMaxLogBytesPerDay, c.Day.StoppedAt == ""}} {
		if len(part.rows) == 0 {
			continue
		}
		data, err := stateRowsJSON(part.rows)
		if err != nil {
			return err
		}
		if part.open && c.Day.Bytes+int64(len(out)+len(data)) <= part.limit {
			out = append(out, data...)
			continue
		}
		c.Day.Lost += len(part.rows)
		for _, row := range part.rows {
			if col := c.Collectors[row.Collector]; col != nil && col.Sections[row.Section] != nil {
				col.Sections[row.Section].forgetHistory()
			}
		}
		if c.Day.StoppedAt == "" {
			c.Day.stop(received)
			log.Printf("WARN: state_log: agent=%s reached the daily limit of the change log; recording stops until tomorrow", c.AgentID)
			stop := c.newRow("", "", "", stateKindStopped, "", "", received, received, received, false)
			stop.WindowFrom, stop.WindowTo = "", ""
			line, err := stateRowsJSON([]StateChange{stop})
			if err != nil {
				return err
			}
			out = append(out, line...)
		}
	}
	if len(out) == 0 {
		return nil
	}
	size, err := appendLines(p.log, out)
	if err != nil {
		return err
	}
	c.Day.Bytes += int64(len(out))
	c.LogBytes, c.LastChangeAt = size, formatStateTime(received)
	return nil
}

// critical は、だれがいたかに関係なく必ず知らせる変化か（多すぎて並べなかった行は、その中に 1 件でもあれば）。
func (row StateChange) critical() bool {
	if row.Kind == stateKindFirstSeen {
		return false
	}
	for section := range row.Counts {
		if stateCritical(row.Collector, section) {
			return true
		}
	}
	return stateCritical(row.Collector, row.Section)
}

// stateRejudged は記録の path → 最後に判定を直した時刻。
var stateRejudged sync.Map

func rejudgeDue(p statePaths, now time.Time) bool {
	if v, ok := stateRejudged.Load(p.log); ok {
		if since := now.Sub(v.(time.Time)); since >= 0 && since < stateRejudgeEvery {
			return false
		}
	}
	stateRejudged.Store(p.log, now)
	return true
}
