package config

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 報告を送る係を入れられない相手（外の仕事が置いていく書き出しなど）を、ファイルの新しさで見る設定。
// 判定は core/monitor/file_watch.go、知らせは agent_silent。

const (
	// maxWatchFiles は [[watch_files]] に書ける数の上限。
	maxWatchFiles = 32
	// defaultWatchStaleMinutes は stale_after_minutes を書かないときの値。maxWatchStaleMinutes は上限（1 年）。
	defaultWatchStaleMinutes = 180
	maxWatchStaleMinutes     = 366 * 24 * 60
)

var watchFileIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// WatchFileConfig は [[watch_files]] の 1 件。
type WatchFileConfig struct {
	ID string `toml:"id"`
	// Label は画面と知らせに出す名前。空なら ID。
	Label string `toml:"label"`
	// Path は見るファイルの絶対パス。中身は読まず、更新時刻だけを見る。
	Path string `toml:"path"`
	// StaleAfterMinutes は、更新がこの分数を超えて無ければ止まったとみなす長さ。0 以下（書かないとき）は 180。
	StaleAfterMinutes int `toml:"stale_after_minutes"`
	// Hint は、止まったときの知らせに足す 1 行。
	Hint string `toml:"hint"`
}

// Name は画面と知らせに出す名前を返す。
func (w WatchFileConfig) Name() string {
	if label := strings.TrimSpace(w.Label); label != "" {
		return label
	}
	return w.ID
}

// StaleAfter は、止まったとみなすまでの長さを返す。
func (w WatchFileConfig) StaleAfter() time.Duration {
	if w.StaleAfterMinutes <= 0 {
		return defaultWatchStaleMinutes * time.Minute
	}
	return time.Duration(min(w.StaleAfterMinutes, maxWatchStaleMinutes)) * time.Minute
}

// CheckWatchFiles は [[watch_files]] の書き間違いを返す（無ければ nil）。起動のときと heartdesk-doctor が断る。
// 見張りのつもりで書いた物が、黙って見られないままにならないように。
func (cfg *AppConfig) CheckWatchFiles() error {
	if cfg == nil {
		return nil
	}
	var problems []error
	add := func(i int, format string, args ...any) {
		problems = append(problems, fmt.Errorf("[[watch_files]] number %d: "+format, append([]any{i + 1}, args...)...))
	}
	if n := len(cfg.WatchFiles); n > maxWatchFiles {
		problems = append(problems, fmt.Errorf("[[watch_files]]: %d entries, at most %d are allowed", n, maxWatchFiles))
	}
	seen := map[string]bool{}
	for i, w := range cfg.WatchFiles {
		_, agent := cfg.Agents[w.ID]
		switch {
		case !watchFileIDPattern.MatchString(w.ID):
			add(i, "id %q must be 1 to 64 characters of a-z, 0-9, _ and -", w.ID)
		case seen[w.ID]:
			add(i, "id %q is used twice", w.ID)
		case agent:
			add(i, "id %q is the name of an agent", w.ID)
		}
		seen[w.ID] = true
		if !path.IsAbs(w.Path) && !filepath.IsAbs(w.Path) {
			add(i, "path must be an absolute path")
		}
	}
	return errors.Join(problems...)
}
