package monitor

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

const (
	stateChangesDefaultLimit = 200
	stateChangesMaxLimit     = 1000
	// stateChangesReadBudget は、画面の一覧のために 1 台の記録を末尾から読む量の上限。
	stateChangesReadBudget = 8 << 20
)

// StateChangeView は変化の一覧 1 行（表示用の文つき）。
type StateChangeView struct {
	StateChange
	AgentLabel      string `json:"agent_label"`
	ObservedDisplay string `json:"observed_display"`
	WindowDisplay   string `json:"window_display,omitempty"` // 前に見た時刻
	ReceivedDisplay string `json:"received_display,omitempty"`
	SectionLabel    string `json:"section_label"`
	KindLabel       string `json:"kind_label"`
	AttendanceLabel string `json:"attendance_label"`
	// CountsText は、多すぎて中身を並べていない変化の、節ごとの件数。
	CountsText []string `json:"counts_text,omitempty"`
}

// clean は、端末から届いた文字列を画面に出してよい形にする（知らせの文と同じ処理。記録の中身は変えない）。
func (row StateChange) clean() StateChange {
	row.Collector, row.Section = cleanStateText(row.Collector, 64), cleanStateText(row.Section, 64)
	row.Name = cleanStateText(row.Name, stateMaxNameBytes)
	row.Before, row.After = cleanStateText(row.Before, stateMaxValueBytes), cleanStateText(row.After, stateMaxValueBytes)
	return row
}

func (row StateChange) countsText() []string {
	names := make([]string, 0, len(row.Counts))
	for name := range row.Counts {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := stateSectionRank(row.Collector, names[i]), stateSectionRank(row.Collector, names[j])
		if a != b {
			return a < b
		}
		return names[i] < names[j]
	})
	var out []string
	for _, name := range names {
		out = append(out, fmt.Sprintf("%s %d 件", stateSectionLabel(row.Collector, name), row.Counts[name]))
	}
	return out
}

// StateChangesResponse は GET ?api=state_changes の返事（新しい順）。
type StateChangesResponse struct {
	GeneratedAt string            `json:"generated_at"`
	Changes     []StateChangeView `json:"changes"`
	// Limited は、これより古い変化が記録に残っているか。
	Limited bool `json:"limited"`
	// Unreadable は、記録を読めなかった台（「変化なし」に見せない）。
	Unreadable []string `json:"unreadable"`
	// NoDestination は、この記録から出す知らせのうち、有効なのに知らせ先が無いもの（最後の評価の時点）。
	NoDestination []string `json:"no_destination"`
}

// StateSectionView は今の状態の節 1 つ。
type StateSectionView struct {
	Collector      string            `json:"collector"`
	CollectorLabel string            `json:"collector_label"`
	Section        string            `json:"section"`
	Label          string            `json:"label"`
	Status         string            `json:"status"`
	StatusLabel    string            `json:"status_label"`
	Source         string            `json:"source,omitempty"`
	ErrorCode      string            `json:"error_code,omitempty"`
	OmittedItems   int               `json:"omitted_items,omitempty"`
	ObservedAt     string            `json:"observed_at,omitempty"`      // 中身を最後に読めた時刻
	ObservedText   string            `json:"observed_display,omitempty"` // 同（表示用）
	ConfirmedText  string            `json:"confirmed_display,omitempty"`
	Items          map[string]string `json:"items"`
}

// StateCurrentResponse は GET ?api=state_current&agent=<id> の返事。
type StateCurrentResponse struct {
	AgentID    string             `json:"agent_id"`
	AgentLabel string             `json:"agent_label"`
	Status     string             `json:"status"` // ok / none（まだ届いていない）/ error（読めない）
	UpdatedAt  string             `json:"updated_at,omitempty"`
	Updated    string             `json:"updated_display,omitempty"`
	Sections   []StateSectionView `json:"sections"`
	// Failing は、写しそのものが取れていない collector（まだ 30 分たっていないものも含む）。
	Failing []string `json:"failing"`
	Gaps    []string `json:"gaps"`
	Pending int64    `json:"pending"`
	Dropped int64    `json:"dropped"`
	// UnnamedLogouts は、今日あった「名前の無い切断」（入れなかった相手の切断）の数。
	UnnamedLogouts int `json:"unnamed_logouts"`
}

func stateStatusLabel(status string) string {
	switch status {
	case stateStatusOK:
		return "取れている"
	case "partial":
		return "一部しか取れていない"
	case stateStatusError:
		return "取れていない"
	case stateStatusUnsupported:
		return "この台には無い"
	case stateStatusMissing:
		return "取れていない（最新の写しに入っていない）"
	}
	return cleanStateText(status, 32)
}

func attendanceLabel(row StateChange) string {
	if !row.judgeable() {
		return ""
	}
	switch row.Attendance {
	case attendanceStranger:
		return "知らない端末から入っていた"
	case attendanceAttended:
		return "人が入っていた"
	case attendanceAutomatic:
		return "自動更新"
	case attendanceUnattended:
		return "だれも入っていない"
	}
	return "分からない"
}

// stateChangesFor は、指定した台の変化を新しい順（見た時刻）に最大 limit 件返す。
func stateChangesFor(labels map[string]string, limit int) StateChangesResponse {
	resp := StateChangesResponse{GeneratedAt: time.Now().In(heartdesk.JST()).Format(time.RFC3339), Changes: []StateChangeView{}, Unreadable: []string{}, NoDestination: []string{}}
	missing, _ := alerts.NoDestination()
	for _, id := range missing {
		if slices.Contains(StateAlertRuleIDs, id) {
			resp.NoDestination = append(resp.NoDestination, alerts.RuleLabel(id))
		}
	}
	ids := make([]string, 0, len(labels))
	for id := range labels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p, err := statePathsFor(id)
		if err != nil {
			continue
		}
		rows, complete, err := readJSONLinesTail(p.log, stateChangesReadBudget, func(rows []StateChange) bool { return len(rows) > limit })
		var judged map[string]stateJudgement
		if err == nil && len(rows) > 0 {
			judged, err = readStateJudgements(p)
		}
		if err != nil {
			log.Printf("WARN: state_log: read for the list failed agent=%s: %v", id, err)
			resp.Unreadable = append(resp.Unreadable, id)
			continue
		}
		if !complete || len(rows) > limit {
			resp.Limited = true
		}
		for _, row := range rows[max(0, len(rows)-limit):] {
			row.applyJudgement(judged[row.ID].attendanceResult)
			v := StateChangeView{
				StateChange: row.clean(), AgentLabel: nonEmpty(labels[id], id),
				ObservedDisplay: displayStateTime(row.ObservedAt),
				SectionLabel:    stateSectionLabel(row.Collector, row.Section),
				KindLabel:       stateKindLabel(row.Kind),
				AttendanceLabel: attendanceLabel(row),
				CountsText:      row.countsText(),
			}
			if row.WindowFrom != "" {
				v.WindowDisplay = displayStateTime(row.WindowFrom)
			}
			if parseStateTime(row.ReceivedAt).Sub(parseStateTime(row.ObservedAt)) > staleValueMargin {
				v.ReceivedDisplay = displayStateTime(row.ReceivedAt)
			}
			resp.Changes = append(resp.Changes, v)
		}
	}
	sort.SliceStable(resp.Changes, func(i, j int) bool {
		a, b := parseStateTime(resp.Changes[i].ObservedAt), parseStateTime(resp.Changes[j].ObservedAt)
		return a.After(b)
	})
	if len(resp.Changes) > limit {
		resp.Changes = resp.Changes[:limit]
		resp.Limited = true
	}
	return resp
}

func stateCurrentFor(cfg *config.AppConfig, agentID, label string, now time.Time) StateCurrentResponse {
	resp := StateCurrentResponse{AgentID: agentID, AgentLabel: nonEmpty(label, agentID), Status: "none", Sections: []StateSectionView{}, Failing: []string{}, Gaps: []string{}}
	p, err := statePathsFor(agentID)
	if err != nil {
		return resp
	}
	cur, err := readStateCurrent(p, agentID)
	if err != nil {
		log.Printf("WARN: state_log: read of the current state failed agent=%s: %v", agentID, err)
		resp.Status = "error"
		return resp
	}
	if cur == nil {
		return resp
	}
	resp.Status, resp.UpdatedAt, resp.Updated = "ok", cur.UpdatedAt, displayStateTime(cur.UpdatedAt)
	for _, name := range stateCollectors {
		col := cur.Collectors[name]
		if cur.Signal != nil && cur.Signal.States[name] != nil && cur.Signal.States[name].FailingSince != "" {
			st := cur.Signal.States[name]
			resp.Failing = append(resp.Failing, fmt.Sprintf("%s（%s から。%s）", stateCollectorLabel(name), displayStateTime(st.FailingSince), st.Error))
		} else if col != nil && col.FailingSince != "" {
			resp.Failing = append(resp.Failing, fmt.Sprintf("%s（%s から。%s）", stateCollectorLabel(name), displayStateTime(col.FailingSince), cleanStateText(col.FailCode, 64)))
		}
		if col == nil {
			continue
		}
		keys := make([]string, 0, len(col.Sections))
		for key := range col.Sections {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := stateSectionRank(name, keys[i]), stateSectionRank(name, keys[j])
			if a != b {
				return a < b
			}
			return keys[i] < keys[j]
		})
		for _, key := range keys {
			sec := col.Sections[key]
			v := StateSectionView{
				Collector: name, CollectorLabel: stateCollectorLabel(name), Section: key, Label: stateSectionLabel(name, key),
				Status: sec.Status, StatusLabel: stateStatusLabel(sec.Status), Source: cleanStateText(sec.Source, 200), ErrorCode: cleanStateText(sec.ErrorCode, 64),
				OmittedItems: sec.OmittedItems, ObservedAt: sec.ObservedAt, Items: cleanStateItems(sec.Items),
			}
			if sec.ObservedAt != "" {
				v.ObservedText = displayStateTime(sec.ObservedAt)
			}
			if n := len(sec.Seen); n > 0 {
				v.ConfirmedText = displayStateTime(sec.Seen[n-1])
			}
			resp.Sections = append(resp.Sections, v)
		}
	}
	for _, gap := range stateGaps(cur, stateGapNow(cfg, cur, now)) {
		resp.Gaps = append(resp.Gaps, gap.text)
	}
	if cur.Signal != nil {
		resp.Pending, resp.Dropped = cur.Signal.Pending, cur.Signal.Dropped
	}
	resp.UnnamedLogouts = unnamedLogouts(agentID, now)
	return resp
}

// cleanStateItems は、名前と値を画面に出してよい形にする。直した結果が同じ名前になっても、項目を落とさない。
func cleanStateItems(items map[string]string) map[string]string {
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]string, len(items))
	same := map[string]int{}
	for _, name := range names {
		shown := cleanStateText(name, stateMaxNameBytes)
		if same[shown]++; same[shown] > 1 {
			shown = fmt.Sprintf("%s [%d]", shown, same[shown])
		}
		out[shown] = cleanStateText(items[name], stateMaxValueBytes)
	}
	return out
}

// serveStateAPI は state_changes / state_current に答える。
//
// カードの権限（requireAPICard）と、?agent= の形・テナントの境界は、呼ぶ前に dispatchAPI が確かめている
// （inventory と同じ所）。?agent= の無い一覧は、サーバーの一覧と同じ絞り込みで見える台だけを集める。
func (h *Handler) serveStateAPI(w http.ResponseWriter, r *http.Request, api, rawAgentID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	labels := map[string]string{}
	for _, item := range h.agentOverviewForRequest(r) {
		labels[item.AgentID] = item.AgentLabel
	}
	if api == "state_current" {
		if rawAgentID == "" {
			http.Error(w, `{"error":"agent required"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(stateCurrentFor(h.appCfg, rawAgentID, labels[rawAgentID], time.Now()))
		return
	}
	if rawAgentID != "" {
		labels = map[string]string{rawAgentID: labels[rawAgentID]}
	}
	limit := parseIntParam(r.URL.Query().Get("limit"), stateChangesDefaultLimit)
	if limit < 1 || limit > stateChangesMaxLimit {
		limit = stateChangesDefaultLimit
	}
	_ = json.NewEncoder(w).Encode(stateChangesFor(labels, limit))
}
