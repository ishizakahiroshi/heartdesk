package monitor

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// 名前の無い切断。
//
// sshd は、鍵やパスワードが合わずに切れた相手の切断も、入っていた人の出室と同じ形（利用者の名前が無い）で
// 書く。総当たりを受けている台では 1 日に何千件にもなり、入室の記録（activity.jsonl）に足していくと、
// 画面と判定が読む末尾の範囲が、外の相手の切断だけで埋まってしまう。
//
// そこで、入室の記録には足さず、日ごとの数だけを別のファイルに残す。ただし、同じ元からの入室を先に見ていれば、
// その人の出室なので、今までどおり足す。

const (
	unnamedLogoutDays    = 31             // 数を残す日数
	unnamedLogoutSources = 200            // 覚えておく入室の元の数
	unnamedLogoutOpen    = 48 * time.Hour // 入室の元を覚えておく長さ
)

type unnamedLogoutFile struct {
	// Days は日付（日本時間）→ その日に届いた、名前の無い切断の数（送り直された分も数える）。
	Days map[string]int `json:"days"`
	// LoginSources は、入室のあった元（IP か端末名）→ 最後の入室の時刻。
	LoginSources map[string]string `json:"login_sources"`
}

var unnamedLogoutMu sync.Mutex

func unnamedLogoutPath(agentID string) string {
	return filepath.Join(agentEventDirPath(agentID), "unnamed_logouts.json")
}

func readUnnamedLogouts(path string) unnamedLogoutFile {
	var f unnamedLogoutFile
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &f) // 壊れていたら数え直す
	}
	if f.Days == nil {
		f.Days = map[string]int{}
	}
	if f.LoginSources == nil {
		f.LoginSources = map[string]string{}
	}
	return f
}

// unnamedLogouts は、now の日に届いた「名前の無い切断」の数を返す。
func unnamedLogouts(agentID string, now time.Time) int {
	unnamedLogoutMu.Lock()
	defer unnamedLogoutMu.Unlock()
	return readUnnamedLogouts(unnamedLogoutPath(agentID)).Days[stateDay(now)]
}

// dropUnnamedLogouts は、入室・出室の記録（activity・ssh）に足す分から、入室を見ていない元の
// 名前の無い切断を除き、数だけを残す。
func dropUnnamedLogouts(agentID string, records []agentEventRecord) []agentEventRecord {
	source := func(rec agentEventRecord) string {
		return nonEmpty(eventString(rec, "ip"), normalizeHostForMatch(eventString(rec, "host")))
	}
	interesting := false
	for _, rec := range records {
		switch eventString(rec, "event") {
		case "ssh_login", "accepted":
			interesting = true
		case "ssh_logout", "disconnect":
			interesting = interesting || eventString(rec, "user") == ""
		}
	}
	if !interesting {
		return records
	}

	unnamedLogoutMu.Lock()
	defer unnamedLogoutMu.Unlock()
	path := unnamedLogoutPath(agentID)
	f := readUnnamedLogouts(path)
	now := agentEventNow()
	for _, rec := range records {
		if ev := eventString(rec, "event"); ev != "ssh_login" && ev != "accepted" {
			continue
		}
		at, from := agentEventTime(rec, now), source(rec)
		if from != "" && at.After(parseStateTime(f.LoginSources[from])) {
			f.LoginSources[from] = formatStateTime(at)
		}
	}
	kept := make([]agentEventRecord, 0, len(records))
	dropped := 0
	for _, rec := range records {
		ev := eventString(rec, "event")
		if (ev == "ssh_logout" || ev == "disconnect") && eventString(rec, "user") == "" {
			if _, open := f.LoginSources[source(rec)]; !open {
				dropped++
				continue
			}
		}
		kept = append(kept, rec)
	}

	day := stateDay(now)
	f.Days[day] += dropped
	oldest := stateDay(now.AddDate(0, 0, -unnamedLogoutDays))
	for d := range f.Days {
		if d < oldest {
			delete(f.Days, d)
		}
	}
	sources := make([]string, 0, len(f.LoginSources))
	for from, at := range f.LoginSources {
		if now.Sub(parseStateTime(at)) > unnamedLogoutOpen {
			delete(f.LoginSources, from)
			continue
		}
		sources = append(sources, from)
	}
	if over := len(sources) - unnamedLogoutSources; over > 0 {
		sort.Slice(sources, func(i, j int) bool {
			return parseStateTime(f.LoginSources[sources[i]]).Before(parseStateTime(f.LoginSources[sources[j]]))
		})
		for _, from := range sources[:over] {
			delete(f.LoginSources, from)
		}
	}
	data, err := json.Marshal(f)
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = replaceFile(path, data)
		}
	}
	if err != nil {
		log.Printf("WARN: agent_events: save the count of unnamed disconnects failed agent=%s: %v", agentID, err)
	}
	return kept
}
