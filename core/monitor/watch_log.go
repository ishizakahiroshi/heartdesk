package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 端末の見張り（外へ出た通信 = egress_*.go、家の網 = lan_*.go）に共通の、置き場と取り込みの決まり。
//
// 置き場は data/<名前>/<agent_id>/:
//   - current.json       覚えたこと・気づいたこと（知らせの材料）。消さない
//   - <年-月-日>.jsonl   届いた出来事（届いた日ごと）。90 日で消す
//   - arrivals.json      ほかの報告は届いているのに、この見張りだけが来なくなったかを見るための時刻
//
// 判定は報告を受けた時に済ませ、結果を current.json に残す。知らせる係は別のプロセスで、current.json を
// 読むだけ。書くのは報告を受けるプロセスだけ。
//
// 書く順番は「記録へ足す → current.json を置き換える」。判定に使うのは current.json だけなので、間で
// 落ちても、端末の送り直しでちょうど 1 回数える（記録のほうには、同じ id の行が 2 つ残ることがある）。

const (
	// watchMaxEvents は報告 1 つから読む出来事の数。ふつうは 400 件まで、止まっていた分を追いかけるときは
	// 1,500 件まで届く。
	watchMaxEvents = 3000
	// watchMaxLate より前の時刻は信じない。heartpost が届かなかった報告を取っておくのは 7 日まで。
	watchMaxLate = 8 * 24 * time.Hour
	// watchSeenKeep は、もう数えた出来事の id を覚えておく数（届いた順）。
	watchSeenKeep = 20000
	// watchMaxNotices・watchNoticeKeep は、気づいたことを持っておく数と長さ。知らせるのは 24 時間以内の分だが、
	// 1 日に送る数の上限（internal/alerts/digest_pace.go）で待たせている間は、送れるまで持っておく。
	watchMaxNotices = 2000
	watchNoticeKeep = 14 * 24 * time.Hour
	// watchMaxLogBytesPerDay は、1 台が 1 日に足せる記録の量。watchLogDays を過ぎた日の記録は消す。
	watchMaxLogBytesPerDay = 10 << 20
	watchLogDays           = 90
	// watchAbsentAfter は、ほかの報告は届いているのにこの見張りだけが来ないままを、知らせるまでの時間。
	// 送る側は、出来事が無くても 10 分に 1 回は送る。
	watchAbsentAfter = time.Hour
)

// watchTable は、見張り 1 種類の今の状態（current.json の形 T）が持つ働き。R は記録 1 行の形。
type watchTable[T, R any] interface {
	*T
	// parts は、どの見張りにも共通の所。
	parts() (*watchState, *watchNotes)
	// ready は、読んだばかり・作ったばかりの表を、使える形にする。
	ready()
	// apply は報告 1 通を取り込み、記録に足す行を返す。first は、この端末の初めての報告か。
	apply(raw json.RawMessage, learnDays int, first bool, reported, received time.Time) []R
	// trim は、持っておく数と長さを超えた分を落とす。
	trim(received time.Time)
}

// watchLog は、見張り 1 種類の置き場。
type watchLog struct {
	collector string // 報告の中の名前
	name      string // data/ の下の名前。ログの頭にも使う
	// take は報告 1 通を取り込む。absent は、この見張りだけが来なくなったことを残す。どちらも鍵を持って呼ぶ。
	take   func(cfg *config.AppConfig, p watchPaths, agentID string, raw json.RawMessage, reported, received time.Time) error
	absent func(p watchPaths, agentID string, received time.Time) (noted bool, err error)
}

func newWatchLog[T, R any, P watchTable[T, R]](collector, name string, settings func(*config.AppConfig, P) (learnDays int)) *watchLog {
	return &watchLog{collector: collector, name: name,
		take: func(cfg *config.AppConfig, p watchPaths, agentID string, raw json.RawMessage, reported, received time.Time) error {
			cur, first, err := loadWatchTable[T, R, P](p, name, agentID, received)
			if err != nil {
				return fmt.Errorf("load learned peers: %w", err)
			}
			_, notes := cur.parts()
			notes.status = sync.OnceValue(func() alerts.DigestStatus { return alerts.ReadDigestStatus(cfg) })
			if err := appendWatchLog(p, notes, cur.apply(raw, settings(cfg, cur), first, reported, received), received); err != nil {
				return fmt.Errorf("append records: %w", err)
			}
			cur.trim(received)
			if err := saveWatchTable(p, cur); err != nil {
				return fmt.Errorf("save learned peers: %w", err)
			}
			return nil
		},
		absent: func(p watchPaths, agentID string, received time.Time) (bool, error) {
			cur, err := readWatchTable[T, R, P](p, agentID)
			if err != nil {
				return false, fmt.Errorf("read learned peers: %w", err) // 次の報告でもう一度見る
			}
			if cur == nil {
				return false, nil
			}
			state, notes := cur.parts()
			if !state.absent(notes, received) {
				return false, nil
			}
			if err := saveWatchTable(p, cur); err != nil {
				return false, fmt.Errorf("save learned peers: %w", err)
			}
			return true, nil
		},
	}
}

// ---- 置き場 ----

type watchPaths struct{ dir, current, arrivals string }

func (p watchPaths) day(day string) string { return filepath.Join(p.dir, day+".jsonl") }

func (w *watchLog) root() string { return heartdesk.Path("data/" + w.name) }

func (w *watchLog) paths(agentID string) (watchPaths, error) {
	if len(agentID) > agentIDMaxLen || strings.TrimSpace(agentID) != agentID || !isValidAgentID(agentID) {
		return watchPaths{}, fmt.Errorf("invalid agent_id")
	}
	dir, err := safeAgentPathJoin(w.root(), agentID)
	if err != nil {
		return watchPaths{}, err
	}
	return watchPaths{dir: dir, current: filepath.Join(dir, "current.json"), arrivals: filepath.Join(dir, "arrivals.json")}, nil
}

// recorded は、この端末からこの見張りの報告が 1 度でも届いたか。
func (w *watchLog) recorded(agentID string) bool {
	p, err := w.paths(agentID)
	if err != nil {
		return false
	}
	_, err = os.Stat(p.current)
	return err == nil
}

// watchLocks は dir → *sync.Mutex（同じ端末の報告を 1 つずつ取り込む）。
var watchLocks sync.Map

func lockWatch(p watchPaths) func() {
	v, _ := watchLocks.LoadOrStore(p.dir, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// errWatchCorrupt は、current.json が読めない形だったこと。
var errWatchCorrupt = errors.New("the table of learned peers is corrupt")

// readWatchTable は今の状態を読む。無ければ nil。
func readWatchTable[T, R any, P watchTable[T, R]](p watchPaths, agentID string) (P, error) {
	raw, err := os.ReadFile(p.current)
	for i := 0; i < 5 && err != nil && !os.IsNotExist(err); i++ {
		time.Sleep(20 * time.Millisecond) // 置き換えている最中のファイルを読めない OS（Windows）がある
		raw, err = os.ReadFile(p.current)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	cur := P(new(T))
	state, notes := cur.parts()
	if err := json.Unmarshal(raw, cur); err != nil || state.SchemaVersion != 1 || state.AgentID != agentID || state.FirstAt.IsZero() {
		return nil, errWatchCorrupt
	}
	notes.Notices = slices.DeleteFunc(notes.Notices, func(n *watchNotice) bool { return n == nil })
	cur.ready()
	return cur, nil
}

// loadWatchTable は、報告を取り込むために今の状態を読む。first は、この端末の初めての報告か。
func loadWatchTable[T, R any, P watchTable[T, R]](p watchPaths, name, agentID string, received time.Time) (cur P, first bool, err error) {
	cur, err = readWatchTable[T, R, P](p, agentID)
	lost := errors.Is(err, errWatchCorrupt)
	if lost {
		// 壊れたファイルで報告を受けられなくしない。別名へ移して覚え直す。黙って覚え直すと、その間の
		// 初めての相手を知らせないことに気づけないので、抜けとして残す。
		aside := p.current + ".corrupt-" + time.Now().Format("20060102-150405")
		log.Printf("ERROR: %s: unreadable table agent=%s; moving it to %s and learning again", name, agentID, filepath.Base(aside))
		cur, err = nil, os.Rename(p.current, aside)
	}
	if err != nil {
		return nil, false, err
	}
	if cur != nil {
		return cur, false, nil
	}
	cur = P(new(T))
	state, notes := cur.parts()
	state.SchemaVersion, state.AgentID, state.FirstAt = 1, agentID, received
	cur.ready()
	if lost {
		notes.tally(watchTableLost, 1, received)
	}
	return cur, true, nil
}

func saveWatchTable(p watchPaths, cur any) error {
	data, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return err
	}
	return replaceFile(p.current, data)
}

// appendWatchLog は行をその日の記録へ足す。1 日の量の上限を超える分は足さず、抜けとして残す。
func appendWatchLog[R any](p watchPaths, notes *watchNotes, rows []R, received time.Time) error {
	if len(rows) == 0 {
		return nil
	}
	data, err := stateRowsJSON(rows)
	if err != nil {
		return err
	}
	path := p.day(stateDay(received))
	size := int64(0)
	if st, err := os.Stat(path); err == nil {
		size = st.Size()
	} else if !os.IsNotExist(err) {
		return err
	}
	if size+int64(len(data)) > watchMaxLogBytesPerDay {
		notes.tally(watchLogFull, int64(len(rows)), received)
		return nil
	}
	_, err = appendLines(path, data)
	return err
}

var watchDayFile = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\.jsonl$`)

// watchPruned は、古い記録を最後に片付けた日（置き場ごと。1 日に 1 回だけ見る）。
var watchPruned = struct {
	sync.Mutex
	at map[string]string
}{at: map[string]string{}}

// prune は、watchLogDays を過ぎた日の記録を消す。報告をやめた端末の分も消す。current.json は消さない。
func (w *watchLog) prune(now time.Time) {
	root := w.root()
	watchPruned.Lock()
	defer watchPruned.Unlock()
	if watchPruned.at[root] == stateDay(now) {
		return
	}
	watchPruned.at[root] = stateDay(now)
	oldest := stateDay(now.AddDate(0, 0, -watchLogDays))
	agents, err := os.ReadDir(root)
	if err != nil {
		log.Printf("WARN: %s: list old records: %v", w.name, err)
		return
	}
	for _, agent := range agents {
		dir := filepath.Join(root, agent.Name())
		files, _ := os.ReadDir(dir) // 読めないものは飛ばす
		for _, f := range files {
			if m := watchDayFile.FindStringSubmatch(f.Name()); m != nil && m[1] < oldest {
				if err := os.Remove(filepath.Join(dir, f.Name())); err != nil {
					log.Printf("WARN: %s: remove an old record: %v", w.name, err)
				}
			}
		}
	}
}

// ---- 入口 ----

// save は報告 1 通を取り込む。この見張りの無い報告は、「何も無かった」とも「止まった」とも読まない（新しい
// 出来事が無い回は送られてこない）。長く続いたときだけ、来なくなったことを残す（noteOther）。
// 中身が読めない報告・読めない出来事は、エラーにせず抜けとして残す。エラーを返すのは読み書きに失敗したとき
// だけで、呼び出し側が 500 を返せば、Agent がもう一度送る。
func (w *watchLog) save(cfg *config.AppConfig, record agentReportRecord) error {
	received := parseStateTime(record.ReceivedAt)
	if received.IsZero() {
		received = time.Now()
	}
	received = received.UTC()
	raw, ok := record.Collectors[w.collector]
	if !ok {
		silence := agentSilenceThreshold(cfg.EffectiveAgentType(record.AgentID, record.AgentType), cfg)
		if err := w.noteOther(record.AgentID, silence, received); err != nil {
			log.Printf("WARN: %s: agent=%s: %v", w.name, record.AgentID, err) // ほかの collector の受け取りは止めない
		}
		return nil
	}
	p, err := w.paths(record.AgentID)
	if err != nil {
		return err
	}
	reported, ok := agentStateTime(record.ReportedAt, received)
	if !ok {
		reported = received
	}
	defer lockWatch(p)()
	if err := w.take(cfg, p, record.AgentID, raw, reported.UTC(), received); err != nil {
		return err
	}
	if err := saveWatchArrivals(p, watchArrivals{From: received, Last: received}); err != nil {
		return fmt.Errorf("save arrivals: %w", err)
	}
	w.prune(received)
	return nil
}

// watchArrivals は、この見張りの最後の報告のあとに、ほかの報告が続けて届いている様子（arrivals.json。
// 時刻は中央の時計）。
type watchArrivals struct {
	// From は続きの始まり。この見張りが最後に届いた時刻か、端末が黙ったあとに、報告が戻った時刻。
	From time.Time `json:"from"`
	Last time.Time `json:"last"` // 最後に報告（どの collector でも）が届いた時刻
	// Noted は、来なくなったことをもう残したか。次に届くまで、この途切れについては何もしない。
	Noted bool `json:"noted,omitempty"`
}

func saveWatchArrivals(p watchPaths, a watchArrivals) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return replaceFile(p.arrivals, data)
}

// noteOther は、この見張りの無い報告が届いたことを取り込む。前に届いたことのある端末で、ほかの報告は届き続けて
// いるのにこれだけが 60 分来なければ、1 回の途切れにつき 1 回だけ残す。
//
// 端末そのものが黙っていた間は数えない（agent_silent の役目）。黙ったあとに戻ったばかりの報告や、中央が
// 止まっていた間の報告がまとめて届いた時に鳴らさないように、報告が戻った時から数え直す。
func (w *watchLog) noteOther(agentID string, silence time.Duration, received time.Time) error {
	if !w.recorded(agentID) {
		return nil // この見張りを送っていない端末には、何も置かない
	}
	p, err := w.paths(agentID)
	if err != nil {
		return err
	}
	defer lockWatch(p)()
	a := watchArrivals{}
	if raw, err := os.ReadFile(p.arrivals); err == nil {
		_ = json.Unmarshal(raw, &a) // 読めなければ、この報告から数え始める
	}
	if a.Noted {
		return nil
	}
	if a.From.IsZero() || received.Sub(a.Last) > min(silence, watchAbsentAfter/2) {
		a.From = received
	}
	a.Last = received
	if received.Sub(a.From) >= watchAbsentAfter {
		if a.Noted, err = w.absent(p, agentID, received); err != nil {
			return err
		}
	}
	return saveWatchArrivals(p, a)
}
