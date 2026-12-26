package monitor

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartpost/liveness"
)

// [[watch_files]]: 報告を送る係を入れられない相手を、ファイルの新しさで見る。中身は読まず、更新時刻だけを見る。
//
// 画面（監視ボード）と知らせ（agent_silent）の両方が checkWatchFile を使い、境目をずらさない。

const (
	fileWatchOK         = "ok"
	fileWatchStale      = "stale"      // 更新が止まっている
	fileWatchUnreadable = "unreadable" // ファイルが無い・見られない・時刻が先
	fileWatchStarting   = "starting"   // 中央の機械が起動したばかりで、まだ判定しない

	// fileWatchFuture より先の更新時刻は、読めないものとして扱う。いつまでも古くならないため。
	fileWatchFuture = 2 * time.Minute
	// 中央の機械が起動してから判定を待つ長さは、止まったとみなす長さの半分で、この間に収める。止まっていた間は、
	// 相手も書き出せていない。
	fileWatchMinGrace = 30 * time.Minute
	fileWatchMaxGrace = 90 * time.Minute
)

// fileWatchIDPrefix は、知らせの状態を覚える名前の頭。":" は agent_id に使えないので、本物の端末と重ならない。
const fileWatchIDPrefix = "file:"

// fileWatchUptime は、この機械が起動してからの長さを返す（試験で差し替える）。分からなければ ok=false。
var fileWatchUptime = func() (time.Duration, bool) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	first, _, _ := strings.Cut(string(raw), " ")
	sec, err := strconv.ParseFloat(first, 64)
	if err != nil || sec < 0 {
		return 0, false
	}
	return time.Duration(sec * float64(time.Second)), true
}

// checkWatchFile は 1 件の様子と、最後の更新時刻を返す。読めなければ、時刻はゼロ値で、problem がその理由
// （ログ用。ファイルの場所は入れない）。
func checkWatchFile(w config.WatchFileConfig, now time.Time) (status string, last time.Time, problem string) {
	status = fileWatchUnreadable
	info, err := os.Stat(w.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		problem = "it does not exist, or this process cannot see it"
	case errors.Is(err, fs.ErrPermission):
		problem = "no permission"
	case err != nil:
		problem = "it cannot be read"
	case info.ModTime().Sub(now) > fileWatchFuture:
		problem = "its modification time is in the future"
	default:
		last = info.ModTime()
		if !liveness.Decide(liveness.Input{LastSeen: last, Threshold: w.StaleAfter(), Now: now}).Down {
			return fileWatchOK, last, ""
		}
		status = fileWatchStale
	}
	if up, ok := fileWatchUptime(); ok && up < min(max(w.StaleAfter()/2, fileWatchMinGrace), fileWatchMaxGrace) {
		status = fileWatchStarting
	}
	return status, last, problem
}

// fileWatchProblems は、前に見た時の、ファイルを読めない理由（ID ごと）。
var fileWatchProblems sync.Map

// fileLivenessForAlerts は、[[watch_files]] の分の判定の材料を返す。
func fileLivenessForAlerts(cfg *config.AppConfig, now time.Time) []alerts.AgentLiveness {
	var out []alerts.AgentLiveness
	for _, w := range cfg.WatchFiles {
		status, last, problem := checkWatchFile(w, now)
		// 画面のプロセスには読めて、知らせを出すこのプロセスには読めないことがある（利用者や service の守りの違い）。
		// 画面では正常に見えるので、理由が変わった時にログへ残す。
		if before, _ := fileWatchProblems.Swap(w.ID, problem); problem != "" && before != problem {
			log.Printf("WARN: watch_files: %q cannot be read, so agent_silent may not be sent for it: %s", w.ID, problem)
		}
		threshold := w.StaleAfter()
		if status == fileWatchStarting {
			threshold = 0 // 0 は判定しない（知らせ済みの印は変わらない）
		}
		out = append(out, alerts.AgentLiveness{
			AgentID: fileWatchIDPrefix + w.ID, Label: w.Name(), LastSeen: last, Threshold: threshold,
			File: true, Hint: strings.TrimSpace(w.Hint),
		})
	}
	return out
}

// WallFileWatch は、監視ボードに出す [[watch_files]] の 1 件。ファイルの場所は返さない。
type WallFileWatch struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // "ok" | "stale" | "unreadable" | "starting"
	Text   string `json:"text"`
}

func (f WallFileWatch) bad() bool {
	return f.Status == fileWatchStale || f.Status == fileWatchUnreadable
}

// wallFileWatches は、監視ボードに出す [[watch_files]] の様子を、設定に書いた順に返す（書いていなければ nil）。
func wallFileWatches(cfg *config.AppConfig, now time.Time) []WallFileWatch {
	if cfg == nil {
		return nil
	}
	var out []WallFileWatch
	for _, w := range cfg.WatchFiles {
		status, last, _ := checkWatchFile(w, now)
		wrote := "最後の書き出しは分かりません"
		if !last.IsZero() {
			wrote = "最後の書き出しは " + last.In(heartdesk.JST()).Format("01/02 15:04") + "・" + formatElapsedAgo(int64(now.Sub(last).Seconds()))
		}
		text := ""
		switch status {
		case fileWatchOK:
			text = formatElapsedAgo(max(int64(now.Sub(last).Seconds()), 0)) + "に更新"
		case fileWatchStale:
			text = "止まっています（" + wrote + "）"
		case fileWatchUnreadable:
			text = "記録を読めません"
		case fileWatchStarting:
			text = "この中央が起動したばかりのため、まだ判定していません（" + wrote + "）"
		}
		out = append(out, WallFileWatch{ID: w.ID, Label: w.Name(), Status: status, Text: text})
	}
	return out
}
