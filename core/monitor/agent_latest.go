package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
)

// collector ごとの「一番新しい値」。
//
// Agent は用途ごとに別の報告を送り、変わっていない collector を省く。最新の 1 通だけを見ると、
// その報告に入っていない collector（CPU・入室・更新など）が画面から消えるため、collector ごとに
// 「その collector が入っている一番新しい報告」の値を使う。
//
// 値はメモリ（agentLatestCollectors）と、Agent ごとの小さなファイルの両方に持つ。ファイルは
// 再起動のあとの復元と、報告を受けないプロセス（スケジューラだけの起動）のためのもの。
// 報告の記録（JSONL）の末尾だけを読む復元では、1 日 1 回の collector まで届かない。

// agentLatestMaxCollectors は 1 つの Agent について持つ collector の数の上限。
// 知らない名前を送り続けられても、ファイルを際限なく大きくしない。
const agentLatestMaxCollectors = 128

// agentLatestMaxBytes は、1 つの Agent について持つ値の合計の上限。超えたら大きい collector の値から落とし、
// 落としたことが分かる印（agentLatestDropped）に置き換える。報告のたびに読み書きするファイルを小さく保つ。
const agentLatestMaxBytes = 8 << 20

// agentLatestDropped は、大きすぎて落とした値の代わりに置く印。画面と通知は、取れなかった collector と同じに扱う。
var agentLatestDropped = json.RawMessage(`{"_error":"dropped_too_large"}`)

// agentLatestAlertMaxAge より古い値は、通知の評価に使わない（やめた collector の古い値で、
// 知らせを出し続けない。Agent は 1 日 1 回、全部を送り直す）。
const agentLatestAlertMaxAge = 3 * 24 * time.Hour

// agentLateReportMargin は、測った時刻と受け取った時刻の差がこれを超えたら
// 「あとから届いた報告」とみなし、画面には測った時刻を出す境目。
const agentLateReportMargin = 5 * time.Minute

// collectorStamp は collector の値 1 つの時刻。
type collectorStamp struct {
	ReceivedAt time.Time // 受け取った時刻
	ReportedAt time.Time // Agent が書いた時刻（読めなければゼロ値）
}

// measuredAt は値の新旧を比べる時刻。Agent の時計が進んでいても、受け取った時刻より先にはしない。
func (s collectorStamp) measuredAt() time.Time {
	if s.ReportedAt.IsZero() || s.ReportedAt.After(s.ReceivedAt) {
		return s.ReceivedAt
	}
	return s.ReportedAt
}

// shownAt は画面に「いつの値か」として出す時刻。ふだんは受け取った時刻で、
// あとから届いた報告の値だけは測った時刻にする（古い値を、いまの値に見せない）。
func (s collectorStamp) shownAt() time.Time {
	if at := s.measuredAt(); s.ReceivedAt.Sub(at) > agentLateReportMargin {
		return at
	}
	return s.ReceivedAt
}

func newCollectorStamp(receivedAt, reportedAt string) collectorStamp {
	var s collectorStamp
	s.ReceivedAt, _ = time.Parse(time.RFC3339, receivedAt)
	s.ReportedAt, _ = time.Parse(time.RFC3339, reportedAt)
	return s
}

// agentLatestStamps は agentLatestCollectors の値の時刻（agentLastSeenMu で守る）。
var agentLatestStamps = map[string]map[string]collectorStamp{}

// mergeLatestCollectorsLocked は報告の collector を、値が新しいものだけメモリへ入れる。
// agentLastSeenMu を持って呼ぶ。あとから届いた古い報告で、新しい値を上書きしない。
func mergeLatestCollectorsLocked(agentID string, collectors map[string]json.RawMessage, stamp collectorStamp) {
	if len(collectors) == 0 {
		return
	}
	values := agentLatestCollectors[agentID]
	if values == nil {
		values = make(map[string]json.RawMessage, len(collectors))
		agentLatestCollectors[agentID] = values
	}
	stamps := agentLatestStamps[agentID]
	if stamps == nil {
		stamps = make(map[string]collectorStamp, len(collectors))
		agentLatestStamps[agentID] = stamps
	}
	for name, raw := range collectors {
		if _, have := values[name]; have {
			if prev, ok := stamps[name]; ok && stamp.measuredAt().Before(prev.measuredAt()) {
				continue
			}
		} else if len(values) >= agentLatestMaxCollectors {
			continue
		}
		values[name] = raw
		stamps[name] = stamp
	}
	total := 0
	for _, raw := range values {
		total += len(raw)
	}
	for total > agentLatestMaxBytes {
		name := largestCollector(values)
		total -= len(values[name]) - len(agentLatestDropped)
		values[name] = agentLatestDropped
	}
}

// largestCollector は一番大きい値の名前を返す（同じ大きさなら名前の順）。
func largestCollector(values map[string]json.RawMessage) string {
	best := ""
	for name, raw := range values {
		if best == "" || len(raw) > len(values[best]) || (len(raw) == len(values[best]) && name < best) {
			best = name
		}
	}
	return best
}

// ---- Agent ごとのファイル ----

type agentLatestFile struct {
	AgentID    string                      `json:"agent_id"`
	AgentLabel string                      `json:"agent_label,omitempty"`
	AgentType  string                      `json:"agent_type,omitempty"`
	ReceivedAt string                      `json:"received_at"`
	Collectors map[string]agentLatestEntry `json:"collectors"`
}

type agentLatestEntry struct {
	ReceivedAt string          `json:"received_at"`
	ReportedAt string          `json:"reported_at,omitempty"`
	Value      json.RawMessage `json:"value"`
	// DroppedBytes は、大きすぎて落とした値のもとの大きさ（落としていなければ 0）。
	DroppedBytes int `json:"dropped_bytes,omitempty"`
}

func (e agentLatestEntry) stamp() collectorStamp {
	return newCollectorStamp(e.ReceivedAt, e.ReportedAt)
}

// agentLatestLocks は path → *sync.Mutex（同じ Agent の読み書きを直列にする）。
var agentLatestLocks sync.Map

func agentLatestFilePath(agentID string) (string, error) {
	if !isValidAgentID(agentID) || strings.TrimSpace(agentID) != agentID {
		return "", fmt.Errorf("invalid agent_id")
	}
	return safeAgentPathJoin(heartdesk.Path("data/json/agent_latest"), agentID+".json")
}

func lockAgentLatest(path string) func() {
	v, _ := agentLatestLocks.LoadOrStore(path, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func readAgentLatestFile(path, agentID string) (agentLatestFile, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return agentLatestFile{}, false
	}
	var f agentLatestFile
	if json.Unmarshal(raw, &f) != nil || f.AgentID != agentID {
		return agentLatestFile{}, false
	}
	return f, true
}

// loadAgentLatestFile は agentID のファイルを読む。無い・壊れているときは ok=false。
func loadAgentLatestFile(agentID string) (agentLatestFile, bool) {
	path, err := agentLatestFilePath(agentID)
	if err != nil {
		return agentLatestFile{}, false
	}
	return readAgentLatestFile(path, agentID)
}

// saveAgentLatest は報告 1 通の collector を、Agent ごとのファイルへ入れる。
func saveAgentLatest(record agentReportRecord) error {
	entries := make(map[string]agentLatestEntry, len(record.Collectors))
	for name, raw := range record.Collectors {
		entries[name] = agentLatestEntry{ReceivedAt: record.ReceivedAt, ReportedAt: record.ReportedAt, Value: raw}
	}
	return mergeAgentLatestFile(record, entries)
}

func mergeAgentLatestFile(record agentReportRecord, entries map[string]agentLatestEntry) error {
	if len(entries) == 0 {
		return nil
	}
	path, err := agentLatestFilePath(record.AgentID)
	if err != nil {
		return err
	}
	defer lockAgentLatest(path)()

	f, _ := readAgentLatestFile(path, record.AgentID)
	f.AgentID = record.AgentID
	if f.Collectors == nil {
		f.Collectors = make(map[string]agentLatestEntry, len(entries))
	}
	if record.AgentLabel != "" {
		f.AgentLabel = record.AgentLabel
	}
	if record.AgentType != "" {
		f.AgentType = record.AgentType
	}
	f.ReceivedAt = record.ReceivedAt
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		next := entries[name]
		if len(next.Value) == 0 {
			next.Value = json.RawMessage("null")
		}
		if prev, have := f.Collectors[name]; have {
			if next.stamp().measuredAt().Before(prev.stamp().measuredAt()) {
				continue
			}
		} else if len(f.Collectors) >= agentLatestMaxCollectors {
			log.Printf("WARN: agent_latest: too many collectors agent=%s; ignoring new names", record.AgentID)
			break
		}
		f.Collectors[name] = next
	}
	total := 0
	values := make(map[string]json.RawMessage, len(f.Collectors))
	for name, e := range f.Collectors {
		total += len(e.Value)
		values[name] = e.Value
	}
	for total > agentLatestMaxBytes {
		name := largestCollector(values)
		e := f.Collectors[name]
		log.Printf("WARN: agent_latest: values are too large agent=%s; dropping %q (%d bytes)", record.AgentID, name, len(e.Value))
		total -= len(e.Value) - len(agentLatestDropped)
		e.DroppedBytes, e.Value = len(e.Value), agentLatestDropped
		f.Collectors[name], values[name] = e, e.Value
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// 報告の中身を含むので、報告の JSONL と同じく本人だけが読める権限にする。
	return replaceFile(path, data)
}

// replaceFile は一時ファイルに書いてから置き換える。読んでいる最中のファイルを置き換えられない
// OS（Windows）では少し待ってやり直す。
func replaceFile(path string, data []byte) error {
	var err error
	for i := 0; i < 5; i++ {
		if err = alerts.WriteFileAtomic(path, data, 0o600); err == nil || !errors.Is(err, os.ErrPermission) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

// ---- 読み出し ----

// agentLatestSnapshot は agentID の collector ごとの一番新しい値を、時刻つきで返す。
// 報告を受けているプロセスはメモリから、そうでないプロセスはファイルから読む。
func agentLatestSnapshot(agentID string) (map[string]json.RawMessage, map[string]collectorStamp) {
	agentLastSeenMu.RLock()
	cols := agentLatestCollectors[agentID]
	if len(cols) > 0 {
		values := make(map[string]json.RawMessage, len(cols))
		stamps := make(map[string]collectorStamp, len(cols))
		for name, raw := range cols {
			values[name] = raw
			if s, ok := agentLatestStamps[agentID][name]; ok {
				stamps[name] = s
			}
		}
		agentLastSeenMu.RUnlock()
		return values, stamps
	}
	agentLastSeenMu.RUnlock()

	f, ok := loadAgentLatestFile(agentID)
	if !ok || len(f.Collectors) == 0 {
		return nil, nil
	}
	values := make(map[string]json.RawMessage, len(f.Collectors))
	stamps := make(map[string]collectorStamp, len(f.Collectors))
	for name, e := range f.Collectors {
		values[name] = e.Value
		stamps[name] = e.stamp()
	}
	return values, stamps
}

// loadMergedAgentRecord は、collector ごとの一番新しい値を集めた報告 1 通分を返す。
// 集めた値が無い（ファイルを作る前の記録しか無い）ときは、最新の報告 1 通を返す。
func loadMergedAgentRecord(agentID string) (*agentReportRecord, map[string]collectorStamp) {
	if !isValidAgentID(agentID) {
		return nil, nil
	}
	values, stamps := agentLatestSnapshot(agentID)
	if len(values) == 0 {
		return loadLatestAgentRecord(agentID), nil
	}
	rec := &agentReportRecord{AgentID: agentID, Collectors: values}
	if seen := GetAgentLastSeenByID(agentID); seen != nil {
		rec.AgentLabel, rec.AgentType, rec.ReceivedAt = seen.AgentLabel, seen.AgentType, seen.ReceivedAt
	} else if f, ok := loadAgentLatestFile(agentID); ok {
		rec.AgentLabel, rec.AgentType, rec.ReceivedAt = f.AgentLabel, f.AgentType, f.ReceivedAt
	}
	return rec, stamps
}

// hasNewerCollector は、record に入っている collector の値より新しい値を、もう持っているかを返す。
func hasNewerCollector(record agentReportRecord, collector string) bool {
	agentLastSeenMu.RLock()
	defer agentLastSeenMu.RUnlock()
	newest, ok := agentLatestStamps[record.AgentID][collector]
	return ok && newCollectorStamp(record.ReceivedAt, record.ReportedAt).measuredAt().Before(newest.measuredAt())
}

// collectorShownAt は collector の値の「いつの値か」を返す。分からなければ ok=false。
func collectorShownAt(agentID, collector string) (time.Time, bool) {
	agentLastSeenMu.RLock()
	stamp, ok := agentLatestStamps[agentID][collector]
	if _, have := agentLatestCollectors[agentID][collector]; !have {
		ok = false
	}
	agentLastSeenMu.RUnlock()
	if !ok || stamp.ReceivedAt.IsZero() {
		return time.Time{}, false
	}
	return stamp.shownAt(), true
}

// collectorReceivedAt は画面に出す「更新」の時刻（JST）を返す。collector の時刻が分からないときは、
// 最後の報告の時刻にする。
func collectorReceivedAt(agentID, collector string) string {
	if at, ok := collectorShownAt(agentID, collector); ok {
		return heartdesk.FormatDatetime(at.In(heartdesk.JST()))
	}
	return reportReceivedAt(agentID)
}

// staleValueMargin は、値が最後の報告よりこれだけ古ければ「いつの値か」を画面に添える境目。
const staleValueMargin = 15 * time.Minute

// staleValueNote は、collector の値が最後の報告より古いときに「3時間前の値」の形の一言を返す。
// 最後の報告と同じころの値なら空（最終連絡の表示が、そのまま値の時刻になる）。
func staleValueNote(agentID string, now time.Time, collectors ...string) string {
	seen := GetAgentLastSeenByID(agentID)
	if seen == nil {
		return ""
	}
	lastSeen, err := time.Parse(time.RFC3339, seen.ReceivedAt)
	if err != nil {
		return ""
	}
	for _, name := range collectors {
		at, ok := collectorShownAt(agentID, name)
		if !ok {
			continue
		}
		if lastSeen.Sub(at) < staleValueMargin {
			return ""
		}
		return formatElapsedAgo(int64(now.Sub(at).Seconds())) + "の値"
	}
	return ""
}

// overviewMetricsNote は CPU・メモリ・ディスクの値についての staleValueNote。
func overviewMetricsNote(agentID string, now time.Time) string {
	return staleValueNote(agentID, now, "system", "cpu", "memory", "disk")
}

// latestCollectorForAlerts は、通知の評価に使う collector の一番新しい値を返す。
// agentLatestAlertMaxAge より古い値は、無いものとして扱う（報告の記録までさかのぼって探さない）。
// 記録を読むのは、Agent ごとのファイルにまだ入っていない collector だけ。
func latestCollectorForAlerts(agentID, collector string, now time.Time) (json.RawMessage, bool, error) {
	if f, ok := loadAgentLatestFile(agentID); ok {
		if e, ok := f.Collectors[collector]; ok {
			if at := e.stamp().measuredAt(); now.Sub(at) > agentLatestAlertMaxAge {
				return nil, false, nil
			}
			return e.Value, true, nil
		}
	}
	return latestCollectorFromStore(agentID, collector)
}

// latestCollectorFromStore は、保存した値から collector の一番新しい値を返す（メモリは見ない）。
// 通知の評価はスケジューラだけのプロセスでも動くので、ファイル → 報告の記録の順に読む。
func latestCollectorFromStore(agentID, collector string) (json.RawMessage, bool, error) {
	if f, ok := loadAgentLatestFile(agentID); ok {
		if e, ok := f.Collectors[collector]; ok {
			return e.Value, true, nil
		}
	}
	rows, _, err := collectorHistory(agentID, collector, 1)
	if err != nil || len(rows) == 0 {
		return nil, false, err
	}
	return rows[0], true, nil
}

// ---- 起動時の復元 ----

// restoreAgentLatest は起動時に、Agent ごとのファイルの値をメモリへ足す。
// 報告の記録から復元した Agent だけを対象にし、記録が消えた Agent を画面へ戻さない。
// 逆に、ファイルに無い collector（この仕組みを入れる前に届いた値）はファイルへ書いておく。
func restoreAgentLatest() {
	agentLastSeenMu.RLock()
	ids := make([]string, 0, len(agentLastSeen))
	for id := range agentLastSeen {
		if isValidAgentID(id) {
			ids = append(ids, id)
		}
	}
	agentLastSeenMu.RUnlock()

	for _, id := range ids {
		f, _ := loadAgentLatestFile(id)
		agentLastSeenMu.Lock()
		for name, e := range f.Collectors {
			mergeLatestCollectorsLocked(id, map[string]json.RawMessage{name: e.Value}, e.stamp())
		}
		seen := AgentLastSeen{AgentID: id}
		if cur := agentLastSeen[id]; cur != nil {
			seen = *cur
		}
		missing := map[string]agentLatestEntry{}
		for name, raw := range agentLatestCollectors[id] {
			if _, have := f.Collectors[name]; have {
				continue
			}
			s := agentLatestStamps[id][name]
			if s.ReceivedAt.IsZero() {
				continue
			}
			e := agentLatestEntry{ReceivedAt: s.ReceivedAt.Format(time.RFC3339), Value: raw}
			if !s.ReportedAt.IsZero() {
				e.ReportedAt = s.ReportedAt.Format(time.RFC3339)
			}
			missing[name] = e
		}
		agentLastSeenMu.Unlock()

		record := agentReportRecord{AgentID: id, AgentLabel: seen.AgentLabel, AgentType: seen.AgentType, ReceivedAt: seen.ReceivedAt}
		if err := mergeAgentLatestFile(record, missing); err != nil {
			log.Printf("WARN: agent_latest: save at startup failed agent=%s: %v", id, err)
		}
	}
}
