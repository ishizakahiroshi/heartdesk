package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/filelock"
)

// 仕事の状態のファイル（scheduler_state.json）。スケジューラと、画面からの手動の実行が書き、画面が読む。
//
// 続いている失敗の始まり・最後の成功は、ファイルにある前の値から決める（手動の実行は毎回新しいプロセスの記録から始まるので、
// 手元の値からは決められない）。読んで直して書く間は、ファイルの鍵を持つ。
//
// 動かす計画（Plan）は、スケジューラが動き始めるときに自分の仕事の分だけを書く。計画の無い仕事は、いまは動かしていない仕事か、
// 手で動かす仕事。

type persistedState struct {
	JobID        string    `json:"job_id"`
	LastStarted  time.Time `json:"last_started"`
	LastFinished time.Time `json:"last_finished"`
	LastDuration int64     `json:"last_duration_ns"`
	LastError    string    `json:"last_error"`
	Running      bool      `json:"running"`

	LastSucceeded time.Time `json:"last_succeeded,omitzero"`
	SucceededIn   int64     `json:"succeeded_in_ns,omitempty"` // 最後に成功した回にかかった長さ
	FailingSince  time.Time `json:"failing_since,omitzero"`    // 続いている失敗の、最初の回が始まった時刻
	Failures      int       `json:"failures,omitempty"`        // 続けて失敗した回数
	// Missed は、続けて最後まで動けなかった回数（スケジューラが止まっていて動く時刻を過ぎた・終わる前に止められた）。成功したら 0。
	Missed      int       `json:"missed,omitempty"`
	MissedSince time.Time `json:"missed_since,omitzero"`
	// CountedAt は、間隔だけで動く仕事の、動けなかった回を最後に数えた時刻（同じ間をもう 1 度数えない）。
	CountedAt   time.Time `json:"counted_at,omitzero"`
	Interrupted bool      `json:"interrupted,omitempty"` // 最後の回は、終わる前に止められた（失敗に数えない）
	NothingToDo bool      `json:"nothing_to_do,omitempty"`
	Plan        *jobPlan  `json:"plan,omitempty"`
}

// jobPlan は、スケジューラがその仕事をどう動かすか。
type jobPlan struct {
	Label     string        `json:"label"`
	Schedule  string        `json:"schedule,omitempty"` // 時刻の指定（cron の形）。間隔で動かす仕事は空
	Every     time.Duration `json:"every_ns"`           // 間隔。時刻で動く仕事では使わない
	OnStart   bool          `json:"on_start,omitempty"` // スケジューラが動き始めたときにも 1 回動かす
	PlannedAt time.Time     `json:"planned_at"`         // スケジューラが動き始めた時刻
}

func (p persistedState) runtime(id string) RuntimeState {
	return RuntimeState{
		JobID: id, LastStarted: p.LastStarted, LastFinished: p.LastFinished, LastDuration: time.Duration(p.LastDuration),
		LastError: p.LastError, Running: p.Running,
	}
}

// begin は、動き始めたことを入れる。
func (p *persistedState) begin(at time.Time) { p.Running, p.LastStarted = true, at }

// finish は、終わったことを入れる。stopped は、終わる前に止められたか。
func (p *persistedState) finish(started, finished time.Time, err error, stopped bool) {
	p.Running, p.LastStarted, p.LastFinished = false, started, finished
	p.LastDuration, p.LastError = int64(finished.Sub(started)), ""
	if err != nil {
		p.LastError = err.Error()
	}
	p.Interrupted, p.NothingToDo = err != nil && stopped, errors.Is(err, ErrNothingToDo)
	if err == nil || p.NothingToDo {
		p.Missed, p.MissedSince = 0, time.Time{}
	}
	switch {
	case p.Interrupted:
	case err == nil:
		p.LastSucceeded, p.SucceededIn, p.FailingSince, p.Failures = finished, p.LastDuration, time.Time{}, 0
	case p.NothingToDo:
		p.FailingSince, p.Failures = time.Time{}, 0
	default:
		if p.Failures++; p.FailingSince.IsZero() {
			p.FailingSince = started
		}
	}
}

func (p *persistedState) miss(at time.Time) {
	if p.Missed++; p.MissedSince.IsZero() {
		p.MissedSince = at
	}
}

// restart は、スケジューラが動き始めるときに、前の回の計画と記録を見て、動けなかった回を数える。running は、手動の実行などで、いま
// 動いているか。
func (p *persistedState) restart(now time.Time, running bool) {
	if p.Running && !running {
		p.Running, p.Interrupted = false, true
		p.miss(p.LastStarted)
		return
	}
	if p.Plan == nil {
		p.Missed, p.MissedSince = 0, time.Time{} // 切ってあった仕事を、また動かし始めた
		return
	}
	if p.Interrupted && p.LastFinished.After(p.Plan.PlannedAt) {
		return // その回は、止められたときに数えた
	}
	if p.Plan.Schedule == "" && !p.Plan.OnStart {
		p.restartInterval(now)
		return
	}
	if due, _ := p.Plan.next(p.LastStarted, p.LastFinished); !p.Running && due.Before(now) {
		p.miss(due)
	}
}

// restartInterval は、時刻の指定が無く、起動したときにも動かさない仕事の分。間隔は、起動し直すたびに数え直しになるので、計画の
// 次の時刻ではなく、最後に動いてからの長さで見る（毎日起動し直すと、24 時間ごとの仕事は 1 度も動かない）。
func (p *persistedState) restartInterval(now time.Time) {
	from := p.CountedAt
	for _, t := range []time.Time{p.LastStarted, p.LastFinished} {
		if t.After(from) {
			from = t
		}
	}
	if from.IsZero() {
		from = p.Plan.PlannedAt // まだ 1 度も動いていない
		p.CountedAt = from
	}
	if due := from.Add(p.Plan.Every); !p.Running && due.Before(now) {
		p.miss(due)
		p.CountedAt = now
	}
}

// fill は、前の版が書いた記録（成功・失敗の始まりが無い）に、最後の 1 回から分かる分を足す。
func (p *persistedState) fill() {
	if strings.HasSuffix(p.LastError, context.Canceled.Error()) && p.Failures == 0 {
		p.Interrupted = true // 前の版は、止められた回も失敗と書いた
	}
	if p.LastFinished.IsZero() || p.Interrupted || p.NothingToDo {
		return
	}
	if p.LastError != "" && p.Failures == 0 {
		p.FailingSince, p.Failures = p.LastFinished, 1
	}
	if p.LastError == "" && p.LastSucceeded.IsZero() {
		p.LastSucceeded, p.SucceededIn = p.LastFinished, p.LastDuration
	}
}

// ErrStateBroken は、状態のファイルの中身を読めないとき。
var ErrStateBroken = errors.New("scheduler state is broken")

// readStateFile は状態のファイルを読む。無ければ os.ErrNotExist、中身が壊れていれば ErrStateBroken。
func readStateFile(path string) (map[string]persistedState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var items map[string]persistedState
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStateBroken, err)
	}
	for id, item := range items {
		item.fill()
		items[id] = item
	}
	return items, nil
}

func loadStateFile(path string) map[string]RuntimeState {
	items, err := readStateFile(path)
	if err != nil || items == nil {
		return nil
	}
	out := make(map[string]RuntimeState, len(items))
	for id, item := range items {
		out[id] = item.runtime(item.JobID)
	}
	return out
}

// saving は、状態のファイルの書き方。
type saving struct {
	wait time.Duration // 鍵を待つ長さ。鍵を持つのは、読んで書く間だけ
	sync bool          // 電源が切れても残るように、書き終えるのを待つか
}

var (
	quickly = saving{wait: 500 * time.Millisecond}      // 始まりの記録。仕事（知らせも）を待たせない
	surely  = saving{wait: 5 * time.Second, sync: true} // 終わりの記録と計画
)

// updateStateFile は、状態のファイルを読み、change で直して書く。壊れていれば退避して、空から始める。
func updateStateFile(path string, how saving, change func(items map[string]persistedState)) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	for deadline := time.Now().Add(how.wait); ; time.Sleep(10 * time.Millisecond) {
		unlock, err := filelock.Acquire(path + ".lock")
		if err == nil {
			defer unlock()
			break
		}
		locked := errors.Is(err, filelock.ErrLocked)
		if locked && !how.sync && time.Now().After(deadline) {
			return err // 始まりの記録は、終わりの記録と一緒に書く。鍵なしで書くと、相手の記録を消すことがある
		}
		// 鍵のファイルを開けない（ほかの利用者の物）か、鍵を持ったまま固まっている。記録を止めないで、鍵なしで書く。
		if !locked || time.Now().After(deadline) {
			if _, logged := loggedLock.LoadOrStore(path, true); !logged {
				log.Printf("[scheduler] WARN: writing %s without its lock: %v", path, err)
			}
			break
		}
	}
	items, err := readStateFile(path)
	switch {
	case errors.Is(err, ErrStateBroken):
		if err := os.Rename(path, path+".broken"); err != nil {
			return err
		}
	case err != nil && !os.IsNotExist(err):
		return err // 読めないだけの記録を、消さない
	}
	if items == nil {
		items = map[string]persistedState{}
	}
	change(items)
	buf, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return writeStateFile(path, buf, how.sync)
}

var loggedLock sync.Map

// 一時ファイルの名前。鍵を使えない構成で、同じ番号のプロセス（別々のコンテナなど）が同時に書いても、混ざらないようにする。
var (
	processMark = rand.Uint64()
	temporaries atomic.Uint64
)

// writeStateFile は、別の名前で書いてから置き換える。途中で落ちても、前の中身が残る。
func writeStateFile(path string, buf []byte, flush bool) error {
	tmp := fmt.Sprintf("%s.%x-%d.tmp", path, processMark, temporaries.Add(1))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(buf)
	if err == nil && flush {
		err = f.Sync()
	}
	if closed := f.Close(); err == nil {
		err = closed
	}
	for i := 0; err == nil; i++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		if i < 5 && errors.Is(err, os.ErrPermission) {
			err = nil
			time.Sleep(20 * time.Millisecond) // Windows では、読まれている間は置き換えられない
		}
	}
	_ = os.Remove(tmp)
	return err
}

// removeOldTemporaries は、前の回が書いている途中で落ちて残した物を消す。
func removeOldTemporaries(path string, now time.Time) {
	left, _ := filepath.Glob(path + ".*.tmp")
	for _, name := range left {
		if info, err := os.Stat(name); err == nil && now.Sub(info.ModTime()) > time.Hour {
			_ = os.Remove(name)
		}
	}
}

// pendingChange は、まだファイルに書けていない変更 1 つ。started は、その回が始まった時刻。
type pendingChange struct {
	started time.Time
	change  func(*persistedState)
}

// maxPending は、書けない間に覚えておく変更の数（仕事ごと）。古い物から捨てる。
const maxPending = 200

// record は、started に始まった回の変更を、手元とファイルの記録に入れる。
//
// 書けなかった変更は覚えておき、次にどれかの記録を書けたときに、ファイルの値へ順に当てる。手元の値で上書きしないのは、起動し直した
// 直後と手動の実行では、手元に前の記録が無いため。
func (s *Scheduler) record(id string, how saving, started time.Time, change func(*persistedState)) {
	s.stateFileSaveMu.Lock()
	defer s.stateFileSaveMu.Unlock()
	if s.pending == nil {
		s.pending = map[string][]pendingChange{}
	}
	s.pending[id] = append(s.pending[id], pendingChange{started, change})
	if over := len(s.pending[id]) - maxPending; over > 0 {
		s.pending[id] = s.pending[id][over:]
	}
	latest, pending := s.memory(), maps.Clone(s.pending)
	written := map[string]persistedState{}
	err := updateStateFile(s.stateFile, how, func(items map[string]persistedState) {
		for other, item := range latest {
			if _, kept := items[other]; kept || item.LastStarted.IsZero() {
				continue
			}
			// ファイルが消えたか壊れた。手元の記録から始める。手元には、いまの変更のほかはもう入っている。
			items[other] = item
			changes := pending[other]
			delete(pending, other)
			if other == id {
				pending[id] = changes[len(changes)-1:]
			}
		}
		now := time.Now()
		for other, changes := range pending {
			item := items[other]
			item.JobID = other
			for _, c := range changes {
				// 前の回の変更は、ほかのプロセスがあとから動かしていれば、当てない。いまの回は、仕事の鍵を持っているので、いつも
				// いちばん新しい（時計が進んでいた間の、先の時刻の記録があっても当てる）。
				current := other == id && c.started.Equal(started)
				if current || !item.LastStarted.After(c.started) || item.LastStarted.After(now) {
					c.change(&item)
				}
			}
			items[other], written[other] = item, item
		}
		s.applyPlan(items)
	})
	s.noteSaved(err)
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if err == nil {
		s.pending = nil
		for id, item := range written {
			s.jobState[id] = item
		}
		return
	}
	state := s.jobState[id]
	state.JobID = id
	change(&state)
	s.jobState[id] = state
}

// memory は、手元の記録の写し。
func (s *Scheduler) memory() map[string]persistedState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return maps.Clone(s.jobState)
}

// noteSaved は、書けなくなったことを 1 回だけログに残す（stateFileSaveMu を持って呼ぶ）。
func (s *Scheduler) noteSaved(err error) {
	if errors.Is(err, filelock.ErrLocked) {
		return // 終わりの記録と一緒に書く
	}
	if err != nil && !s.saveFailed {
		s.logger.Printf("[scheduler] WARN: state file %s: %v", s.stateFile, err)
	}
	s.saveFailed = err != nil
}

// writePlan は、動き始めるときに 1 回、これから動かす仕事の計画を書く。前の回が終わる前に止まった仕事の、実行中の印も落とす。
func (s *Scheduler) writePlan(now time.Time) {
	plan := map[string]jobPlan{}
	for _, def := range s.daemonJobs() {
		p := jobPlan{Label: def.ID, Every: def.Interval, OnStart: def.RunOnStartup, PlannedAt: now}
		for _, label := range []string{def.Summary, def.Label} {
			if label = strings.TrimSpace(label); label != "" {
				p.Label = label
				break
			}
		}
		if spec, ok := parseCronSpec(def.DefaultCronSchedule); ok && spec.isWallClock() {
			p.Schedule = def.DefaultCronSchedule
		}
		plan[def.ID] = p
	}
	s.stateFileSaveMu.Lock()
	defer s.stateFileSaveMu.Unlock()
	s.plan = plan
	removeOldTemporaries(s.stateFile, now)
	s.noteSaved(updateStateFile(s.stateFile, surely, func(items map[string]persistedState) {
		for id, item := range items {
			item.restart(now, item.Running && jobRunning(id))
			items[id] = item
		}
		s.applyPlan(items)
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		for id := range plan {
			s.jobState[id] = items[id] // ファイルが消えても、手元から戻せるように
		}
	}))
}

// applyPlan は、記録に自分の計画を入れ、計画に無い仕事からは消す。計画を持たない（手動の実行の）ときは、何もしない。
func (s *Scheduler) applyPlan(items map[string]persistedState) {
	if s.plan == nil {
		return
	}
	for id, item := range items {
		if _, planned := s.plan[id]; !planned && item.Plan != nil {
			item.Plan = nil
			items[id] = item
		}
	}
	for id, plan := range s.plan {
		item := items[id]
		item.JobID, item.Plan = id, &plan
		items[id] = item
	}
}

// jobRunning は、その仕事をいま動かしているプロセスがあるか。
func jobRunning(id string) bool {
	unlock, err := filelock.Acquire(jobLockPath(id))
	if err == nil {
		unlock()
	}
	return errors.Is(err, filelock.ErrLocked)
}

// PlannedJob は、スケジューラが計画に書いた仕事 1 つの記録。エラーの文は入れない。
type PlannedJob struct {
	ID, Label                          string
	Every                              time.Duration // 続けて動く 2 回の間
	PlannedAt                          time.Time     // 計画を書いた時刻
	DueAt                              time.Time     // 次に動くはずの時刻（実行中なら、動き始めた時刻）
	StartedAt, FinishedAt, SucceededAt time.Time
	Took                               time.Duration // 最後に成功した回にかかった長さ
	FailingSince                       time.Time
	MissedSince                        time.Time // 続けて最後まで動けなかった、最初の回の時刻
	Missed                             int
	Failures                           int
	Running, Interrupted, NothingToDo  bool
}

// ErrNoPlan は、記録はあるのに、計画が書かれていないとき（スケジューラが、計画を書く版でまだ動いていない）。
var ErrNoPlan = errors.New("no plan in the scheduler state")

// ReadPlannedJobs は、計画に書いてある仕事の記録を、ID の順に返す。configured は [scheduler] state_file。
// ファイルが無ければ os.ErrNotExist、壊れていれば ErrStateBroken、計画が無ければ ErrNoPlan。
func ReadPlannedJobs(configured string) ([]PlannedJob, error) {
	items, err := readStateFile(resolveStateFilePath(configured))
	if err != nil {
		return nil, err
	}
	var jobs []PlannedJob
	for id, item := range items {
		if item.Plan == nil {
			continue
		}
		job := PlannedJob{
			ID: id, Label: item.Plan.Label, Every: item.Plan.Every, PlannedAt: item.Plan.PlannedAt,
			StartedAt: item.LastStarted, FinishedAt: item.LastFinished, SucceededAt: item.LastSucceeded,
			Took: time.Duration(item.SucceededIn), FailingSince: item.FailingSince, Failures: item.Failures,
			Running: item.Running, Interrupted: item.Interrupted, NothingToDo: item.NothingToDo, Missed: item.Missed, MissedSince: item.MissedSince,
		}
		job.DueAt, job.Every = item.Plan.next(item.LastStarted, item.LastFinished)
		if item.Running {
			job.DueAt = item.LastStarted
		}
		jobs = append(jobs, job)
	}
	if len(jobs) == 0 {
		return nil, ErrNoPlan
	}
	slices.SortFunc(jobs, func(a, b PlannedJob) int { return strings.Compare(a.ID, b.ID) })
	return jobs, nil
}

// next は、最後に started に動き始め、finished に終わった仕事が、次に動くはずの時刻と、続けて動く 2 回の間。
func (p jobPlan) next(started, finished time.Time) (due time.Time, every time.Duration) {
	spec, wallClock := parseCronSpec(p.Schedule)
	from := p.PlannedAt
	if started.After(from) {
		from = started
	}
	if wallClock {
		from = from.Add(time.Minute) // 少し早く動いた回の、同じ時刻を次の回と数えない
	}
	if finished.After(from) {
		from = finished // 動いている間に過ぎた時刻の回は、飛ばされる
	}
	due, every = from.Add(p.Every), p.Every
	if wallClock {
		due = spec.next(from)
		every = spec.next(due).Sub(due)
	}
	if p.OnStart && started.Before(p.PlannedAt) {
		due = p.PlannedAt
	}
	return due, every
}
