package monitor

// Agent が報告するビルド情報（heartpost の agent_build）を読み、Monitor 自身のビルドと比べる。
// 配り漏れの Agent（Monitor と違う commit で動いているもの、版を報告しない古いもの）を
// Vendor Console の「Agent 一覧」で見つけるために使う。

import (
	"encoding/json"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
)

const agentBuildCollector = "agent_build"

// Agent の版の状態。
const (
	agentBuildSame           = "same"            // Monitor と同じ commit
	agentBuildDifferent      = "different"       // Monitor と違う commit
	agentBuildUnknown        = "unknown"         // 報告が無い・commit が埋め込まれていない・形が読めない
	agentBuildMonitorUnknown = "monitor_unknown" // Monitor 自身の commit が分からないので比べられない
)

var (
	// Agent から届く値は、形を確かめてから画面へ出す（乗っ取られた台が任意の文字列を送れるため）。
	agentRevisionPattern = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	agentVersionPattern  = regexp.MustCompile(`^[0-9A-Za-z.+~()_-]{1,64}$`)
)

type agentBuildData struct {
	Revision  string `json:"revision"`
	Modified  bool   `json:"modified"`
	Heartpost string `json:"heartpost_version"`
}

// agentBuildView は、1 つの Agent について画面に出す値。
type agentBuildView struct {
	Revision  string // 先頭 12 桁（形を確かめた値だけ）
	Modified  bool
	Heartpost string // 形を確かめた値だけ。読めなければ空
	State     string
}

// monitorRevisionFunc はテストで差し替える。
var monitorRevisionFunc = monitorBuildRevision

var (
	monitorRevisionOnce  sync.Once
	monitorRevisionValue string
)

// monitorBuildRevision は、動いている Monitor のバイナリに埋め込まれた commit を返す。分からなければ空。
func monitorBuildRevision() string {
	monitorRevisionOnce.Do(func() {
		info, ok := debug.ReadBuildInfo()
		if !ok || info == nil {
			return
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && agentRevisionPattern.MatchString(s.Value) {
				monitorRevisionValue = s.Value
			}
		}
	})
	return monitorRevisionValue
}

func shortRevision(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}

// sameRevision は、長さの違う commit（短縮形）も先頭の一致で同じとみなす。
func sameRevision(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	return strings.HasPrefix(b, a)
}

func agentBuildFromRaw(raw json.RawMessage, monitorRev string) agentBuildView {
	v := agentBuildView{State: agentBuildUnknown}
	if len(raw) == 0 || string(raw) == "null" {
		return v
	}
	var d agentBuildData
	if err := json.Unmarshal(raw, &d); err != nil {
		return v
	}
	if agentVersionPattern.MatchString(d.Heartpost) {
		v.Heartpost = d.Heartpost
	}
	if !agentRevisionPattern.MatchString(d.Revision) {
		return v
	}
	v.Revision = shortRevision(d.Revision)
	v.Modified = d.Modified
	switch {
	case monitorRev == "":
		v.State = agentBuildMonitorUnknown
	case sameRevision(d.Revision, monitorRev):
		v.State = agentBuildSame
	default:
		v.State = agentBuildDifferent
	}
	return v
}

// agentBuildForAgent は、その Agent の最新の報告にある agent_build を読む。
func agentBuildForAgent(agentID, monitorRev string) agentBuildView {
	raw, ok := GetAgentLatestCollector(agentID, agentBuildCollector)
	if !ok {
		return agentBuildView{State: agentBuildUnknown}
	}
	return agentBuildFromRaw(raw, monitorRev)
}
