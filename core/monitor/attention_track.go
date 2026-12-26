package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// 悪い状態が「いつから」続いているかの記録（「いま手を打つこと」の材料）。
//
// 報告を受けるたびに動かし、変わったときだけ data/json/attention_track.json に書く。何を始まりとし、いつ終わりとするかは
// internal/attention の history.go にあり、ここは、報告から材料を作る・覚える・保存することだけをする。
// 知らせの状態（wall_alert_state.json）とは別の物で、知らせには触らない。
//
// 手元の値が正本で、ファイルは見張りを起動し直したあとのための物。壊れていれば退避して空から始め、書けなくても手元の値で続ける。

const attentionTrackVersion = 1

// attentionTrackMaxBytes より大きいファイルは、壊れた物として読まない。
const attentionTrackMaxBytes = 32 << 20

type attentionTrackFile struct {
	Version int                           `json:"version"`
	Agents  map[string]*attention.History `json:"agents"`
}

// attentionTracks は、台ごとの記録。
var attentionTracks attentionTracker

type attentionTracker struct {
	mu      sync.Mutex
	path    string                        // agents を読んだファイル。空なら、まだ読んでいない
	agents  map[string]*attention.History // mu で守る
	started *config.AppConfig             // 起動したときの自分の設定（見張りの本体の台を決める）
	unsaved bool                          // まだファイルに書いていない変化があるか
	failed  map[string]bool               // 最後の報告を記録に入れられなかった台

	saving   sync.Mutex // ファイルに書くのは 1 つずつ。mu を持ったまま書かない（報告の受け取りと返事を待たせない）
	failedAt time.Time  // 最後に書けなかった時刻。書けたらゼロ値（saving で守る）
}

// attentionTrackRetry は、書けなかったあと、次に書いてみるまでの長さ。書けない間、報告のたびに待たせない。
const attentionTrackRetry = time.Minute

func attentionTrackPath() string { return heartdesk.Path("data/json/attention_track.json") }

// StartAttentionTrack は、最後の値を復元したあと、報告を受け始める前に 1 回呼ぶ。cfg は起動したときの自分の設定。
func StartAttentionTrack(cfg *config.AppConfig) {
	t := &attentionTracks
	t.mu.Lock()
	defer t.mu.Unlock()
	t.started, t.path = cfg, ""
	t.load()
}

// load は、まだなら記録をファイルから読む（mu を持って呼ぶ）。
func (t *attentionTracker) load() {
	path := attentionTrackPath()
	if t.path == path {
		return
	}
	t.path, t.agents, t.unsaved, t.failed = path, readAttentionTracks(path), false, nil
	for _, id := range receivedAgentIDs() {
		if t.agents[id] == nil {
			t.agents[id] = &attention.History{}
		}
	}
	for id, history := range t.agents {
		history.Tidy()
		_, last := attentionLastReport(id)
		history.Seed(latestSamples(id), last)
	}
}

// ReadPastDiskUse は、前の日のディスクの量をまだ読んでいない台について、報告の記録から、増え方を見る日数の分だけを 1 回読む。
// 記録を始めた直後（版を上げたとき・記録のファイルが壊れていたとき）に、何日も「分からない」と出さないため。記録は大きい
// ことがあるので、報告の受け取りを待たせずに、裏で 1 台ずつ読む。読み切れなければ、次に起動したときにまた読む。
func ReadPastDiskUse(ctx context.Context) {
	t := &attentionTracks
	t.mu.Lock()
	t.load()
	var ids []string
	for id, history := range t.agents {
		if !history.PastRead {
			ids = append(ids, id)
		}
	}
	t.mu.Unlock()
	slices.Sort(ids)
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		t.readPast(ctx, id)
	}
}

// readPast は、台 1 つの前の日の分を読んで、記録に足す。途中で落ちても、見張りの本体は続ける。
func (t *attentionTracker) readPast(ctx context.Context, id string) {
	defer func() {
		if err := recover(); err != nil {
			log.Printf("ERROR: attention_track: past reports of agent=%s: %v", id, err)
		}
	}()
	past, complete := readPastUses(ctx, id, time.Now())
	if ctx.Err() != nil || !complete && len(past.Uses) == 0 {
		return
	}
	now := time.Now() // 読んでいる間に届いた値を、先の時刻の物とみなさない
	t.merge(id, past, complete, now)
	t.save(now)
}

func (t *attentionTracker) merge(id string, past *attention.History, complete bool, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if history := t.agents[id]; history != nil {
		history.MergePast(past, complete, now)
		t.unsaved = true
	}
}

// readPastUses は、台 1 つの報告の記録を新しい方から読む。壊れた行は飛ばす。complete は、ファイルがあって、全部読めたか
// （1 つも無ければ、置き場がまだ見えないだけかもしれないので、次の起動でまた見る。無い間は、読む手間も無い）。
func readPastUses(ctx context.Context, id string, now time.Time) (past *attention.History, complete bool) {
	past = &attention.History{}
	from := now.Add(-attention.PastUses)
	found, incomplete := scanAgentReportsTail(id, from, func(line []byte, tooLarge bool) bool {
		if ctx.Err() != nil {
			return false
		}
		var rec reportSystemRecord
		if tooLarge || json.Unmarshal(line, &rec) != nil {
			return true
		}
		stamp := newCollectorStamp(rec.ReceivedAt, rec.ReportedAt)
		if stamp.ReceivedAt.IsZero() {
			return true
		}
		if rec.appendedBefore(from, stamp.ReceivedAt) {
			return false
		}
		past.AddUses(rec.Collectors.System, stamp.measuredAt(), now)
		return true
	})
	if incomplete {
		log.Printf("WARN: attention_track: could not read all past reports of agent=%s", id)
	}
	return past, found && !incomplete && ctx.Err() == nil
}

func readAttentionTracks(path string) map[string]*attention.History {
	file := attentionTrackFile{}
	err := errors.New("too large")
	if info, statErr := os.Stat(path); statErr != nil {
		err = statErr
	} else if info.Size() <= attentionTrackMaxBytes {
		var raw []byte
		if raw, err = os.ReadFile(path); err == nil {
			err = json.Unmarshal(raw, &file)
		}
		if err == nil && file.Version != attentionTrackVersion {
			err = errors.New("unknown version")
		}
	}
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("WARN: attention_track: starting without the record: %v", err)
			// 1 つだけ残す。何度壊れても、退避したファイルは増えない。
			if err := os.Rename(path, path+".broken"); err != nil {
				log.Printf("WARN: attention_track: could not move the file aside: %v", err)
			}
		}
		return map[string]*attention.History{}
	}
	agents := make(map[string]*attention.History, len(file.Agents))
	for id, history := range file.Agents {
		if history != nil {
			agents[id] = history
		}
	}
	return agents
}

// attentionObserve は、報告 1 通を記録に入れる（試験で、途中で落ちる物に替える）。
var attentionObserve = (*attention.History).Observe

// trackAttentionOnReport は、受け付けた報告 1 通を記録に入れる。cfg は、受け口がその報告に使った設定。
// 途中で落ちても、報告の受け取りと知らせは続ける。その台は、次に入れられるまで正常と言わない（TrackFailed）。
func trackAttentionOnReport(cfg *config.AppConfig, record agentReportRecord) {
	id := record.AgentID
	stamp := newCollectorStamp(record.ReceivedAt, record.ReportedAt)
	if stamp.ReceivedAt.IsZero() || !agentRegistered(cfg, id) {
		return // 登録のある台だけ（送られてきた ID で記録を増やさない）
	}
	t := &attentionTracks
	done := false
	defer func() {
		if done {
			return
		}
		log.Printf("ERROR: attention_track: agent=%s: %v", id, recover())
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.failed == nil {
			t.failed = map[string]bool{}
		}
		t.failed[id] = true
	}()

	watch := t.settings(cfg)
	arrival := attention.NewArrival(record.Collectors, attention.Sample{
		ReceivedAt: stamp.ReceivedAt, MeasuredAt: stamp.measuredAt(), ReportedAt: stamp.ReportedAt,
	}, securityPackages(id, cfg, watch.own))
	arrival.Line = watch.silence(cfg.EffectiveAgentType(id, record.AgentType))
	arrival.AlertLine = agentSilenceThreshold(cfg.EffectiveAgentType(id, record.AgentType), cfg)
	if arrival.HasSystem() {
		files := resourceRuleFiles{}
		arrival.Levels = attentionLevels(files.of(cfg), files.of(watch.own), id, watch.host(id))
	}
	if t.observe(record, arrival) {
		t.save(stamp.ReceivedAt)
	}
	done = true
}

// observe は、記録を進め、まだファイルに書いていない変化があるかを返す。
func (t *attentionTracker) observe(record agentReportRecord, arrival attention.Arrival) (unsaved bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.load()
	history := t.agents[record.AgentID]
	if history == nil {
		history = &attention.History{}
		t.agents[record.AgentID] = history
	}
	// 古い報告かは、鍵の中で見る。2 通が同時に来ても、古い方があとから記録を動かさない。
	if attentionObserve(history, arrival, func(collector string) bool { return hasNewerCollector(record, collector) }) {
		t.unsaved = true
	}
	delete(t.failed, record.AgentID)
	return t.unsaved
}

// monitorSettings は、見張り自身の設定。
type monitorSettings struct {
	started, own *config.AppConfig // 起動したときの物と、いまの物
	company      string
	ownAll       bool
}

// settings は、見張り自身の設定を返す。cfg は、いまの設定を読めないときに代わりに使う物。
func (t *attentionTracker) settings(cfg *config.AppConfig) monitorSettings {
	t.mu.Lock()
	started := t.started
	t.mu.Unlock()
	if started == nil {
		started = &config.AppConfig{}
	}
	company := monitorTenantID(started)
	own, err := config.CachedAppConfigForTenant(company)
	if err != nil {
		own = cfg
	}
	if started.Agents == nil {
		started = own
	}
	return monitorSettings{started: started, own: own, company: company, ownAll: ownsEveryServer(len(routing.AllTenants()) == 0, company)}
}

// host は、id を見張りの本体の台の線で見るか。
func (m monitorSettings) host(id string) bool {
	return isMonitorHost(m.started, id, m.ownAll) || isMonitorHost(m.own, id, m.ownAll)
}

// silence は、台が黙っているとみなす長さ。2 つの設定で違えば短い方（place と同じ）。
func (m monitorSettings) silence(agentType string) time.Duration {
	return min(agentSilenceThreshold(agentType, m.started), agentSilenceThreshold(agentType, m.own))
}

// forgettable は、長く報告が無く、どの設定にも鍵にも無くなった台を返す。設定に残っている台の記録は、黙っている間も残す。
// 捨てると、止まったまま黙った台の「最後に見た答え」が正常に変わる。
func (t *attentionTracker) forgettable(now time.Time) []string {
	t.mu.Lock()
	ids := slices.Collect(maps.Keys(t.agents))
	t.mu.Unlock()
	var watch *monitorSettings
	return slices.DeleteFunc(ids, func(id string) bool {
		if !attentionLongSilent(id, now) {
			return true
		}
		company := agentCompany(id)
		receiver, err := agentReportConfigForTenant(company)
		if err != nil {
			return true // 読めない。設定から消えたとは言えない
		}
		if watch == nil {
			w := t.settings(receiver)
			watch = &w
		}
		return agentRegistered(receiver, id) || agentRegistered(watch.started, id) || agentRegistered(watch.own, id)
	})
}

func attentionLongSilent(id string, now time.Time) bool {
	seen, last := attentionLastReport(id)
	return seen != attention.SeenYes || now.Sub(last) > attention.KeepWatching
}

// save は、記録をファイルに書く。書けなければ、あとの報告のときにまた書く。
func (t *attentionTracker) save(now time.Time) {
	t.saving.Lock()
	defer t.saving.Unlock()
	if wait := now.Sub(t.failedAt); !t.failedAt.IsZero() && wait >= 0 && wait < attentionTrackRetry {
		return
	}
	path, data, err := t.pack(now, t.forgettable(now))
	if path == "" {
		return // 待っている間に、ほかの報告が書いた
	}
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = replaceFile(path, data)
		}
	}
	if err == nil {
		t.failedAt = time.Time{}
		return
	}
	if t.failedAt.IsZero() {
		log.Printf("WARN: attention_track: save failed: %v", err)
	}
	t.failedAt = now
	t.mu.Lock()
	t.unsaved = true
	t.mu.Unlock()
}

// pack は、ファイルに書く中身を作る。書く物が無ければ path は空。forget の台は捨てる。
// 1 台の記録が JSON に書けなくても、ほかの台は書く。
func (t *attentionTracker) pack(now time.Time, forget []string) (path string, data []byte, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.unsaved {
		return "", nil, nil
	}
	for _, id := range forget {
		if attentionLongSilent(id, now) { // 調べている間に、報告が届いていなければ
			delete(t.agents, id)
		}
	}
	agents := make(map[string]json.RawMessage, len(t.agents))
	for id, history := range t.agents {
		raw, err := json.Marshal(history)
		if err != nil {
			log.Printf("WARN: attention_track: agent=%s is left out of the file: %v", id, err)
			continue
		}
		agents[id] = raw
	}
	data, err = json.Marshal(struct {
		Version int                        `json:"version"`
		Agents  map[string]json.RawMessage `json:"agents"`
	}{attentionTrackVersion, agents})
	t.unsaved = false
	return t.path, data, err
}

// fillAttentionTrack は、1 台の記録を判定の材料に入れる。線が決まっていなければ、最後の報告を受けたときの線にする。
func fillAttentionTrack(m *attention.Machine) {
	t := &attentionTracks
	t.mu.Lock()
	defer t.mu.Unlock()
	t.load()
	if history := t.agents[m.ID]; history != nil {
		history.Fill(m)
		if m.Levels == nil {
			m.Levels = history.Levels
		}
	}
	m.TrackFailed = t.failed[m.ID]
}
