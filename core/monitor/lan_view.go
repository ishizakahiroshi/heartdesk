package monitor

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

const (
	lanEventsDefaultLimit = 100
	lanEventsMaxLimit     = 1000
	// lanDevicesShown は、画面に並べる機器の数。
	lanDevicesShown = 500
	// lanMaxReadBytes は、1 台の一覧を作るために読む記録の量（新しい方から）。
	lanMaxReadBytes = 20 << 20
)

// LanEventView は出来事 1 件（表示用の文つき）。
type LanEventView struct {
	AgentID    string `json:"agent_id"`
	AgentLabel string `json:"agent_label"`
	TS         string `json:"ts"`
	TSDisplay  string `json:"ts_display"`
	Text       string `json:"text"`
}

// LanDeviceView は、出来事のあった機器 1 台。
type LanDeviceView struct {
	AgentID    string `json:"agent_id"`
	AgentLabel string `json:"agent_label"`
	Device     string `json:"device"`
	Kind       string `json:"kind"` // 種類の呼び名
	Unlisted   bool   `json:"unlisted"`
	First      string `json:"first"` // 初めて出来事があった日
	Sweeps     int64  `json:"sweeps"`
	Knocks     int64  `json:"knocks"`
}

// LanAgentView は、見張っているサーバー 1 台の様子。
type LanAgentView struct {
	AgentID    string   `json:"agent_id"`
	AgentLabel string   `json:"agent_label"`
	Status     string   `json:"status"` // ok（数えられている）/ それ以外（端末の答え）
	Reason     string   `json:"reason,omitempty"`
	Received   string   `json:"received_display"`
	Quiet      bool     `json:"quiet"` // 長く届いていないか（その間に何も無かったという意味ではない）
	Learning   bool     `json:"learning"`
	LearnUntil string   `json:"learn_until_display,omitempty"` // まだ 1 度も数えられていなければ空
	Listed     int64    `json:"listed"`
	Unlisted   int64    `json:"unlisted"`
	Gaps       []string `json:"gaps"`    // いま続いている抜け
	Notices    []string `json:"notices"` // この 24 時間に気づいたこと（新しい順）
}

// LanWatchResponse は GET ?api=lan_watch の返事。出来事は新しい順、機器は、台帳に無い物・初めて出来事が
// あった日の新しい順。
type LanWatchResponse struct {
	GeneratedAt  string          `json:"generated_at"`
	Agents       []LanAgentView  `json:"agents"`
	Events       []LanEventView  `json:"events"`
	Devices      []LanDeviceView `json:"devices"`
	DevicesTotal int             `json:"devices_total"`
	// Cut は、記録が多くて、古い分を調べていない台があるか。
	Cut bool `json:"cut"`
	// Unreadable は、記録を読めなかった台（「何も無い」に見せない）。
	Unreadable []string `json:"unreadable"`
	// NoDestination は、この記録から出す知らせのうち、有効なのに知らせ先が無いもの。
	NoDestination []string `json:"no_destination"`
}

func lanWatchFor(labels map[string]string, limit int, now time.Time) LanWatchResponse {
	resp := LanWatchResponse{GeneratedAt: now.In(heartdesk.JST()).Format(time.RFC3339), Agents: []LanAgentView{}, Events: []LanEventView{},
		Devices: []LanDeviceView{}, Unreadable: []string{}, NoDestination: watchNoDestination(LanAlertRuleIDs)}
	ids := make([]string, 0, len(labels))
	for id := range labels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p, err := lanWatch.paths(id)
		if err != nil {
			continue
		}
		cur, err := readWatchTable[lanCurrent, lanLogRow](p, id)
		var events []lanLogRow
		if err == nil && cur != nil {
			var cut bool
			events, cut, err = readLanEvents(p, limit)
			resp.Cut = resp.Cut || cut
		}
		if err != nil {
			log.Printf("WARN: %s: read for the screen failed agent=%s: %v", lanLogName, id, err)
			resp.Unreadable = append(resp.Unreadable, id)
			continue
		}
		if cur == nil {
			continue // lan_watch を送っていない端末
		}
		label := nonEmpty(labels[id], id)
		resp.Agents = append(resp.Agents, cur.view(label, now))
		for _, ev := range events {
			ts, notice := formatStateTime(ev.TS), ev.notice()
			resp.Events = append(resp.Events, LanEventView{AgentID: id, AgentLabel: label, TS: ts, TSDisplay: displayStateTime(ts), Text: lanNoticeText(&notice)})
		}
		for name, d := range cur.Devices {
			resp.Devices = append(resp.Devices, LanDeviceView{AgentID: id, AgentLabel: label, Device: egressName(name, 32), Kind: lanKindLabel(name, d.Kind),
				Unlisted: lanUnlisted(name), First: cleanStateText(d.First, 10), Sweeps: d.Sweeps, Knocks: d.Knocks})
		}
	}
	sort.SliceStable(resp.Events, func(i, j int) bool { return resp.Events[i].TS > resp.Events[j].TS })
	resp.Events = resp.Events[:min(len(resp.Events), limit)]
	sort.Slice(resp.Devices, func(i, j int) bool {
		a, b := resp.Devices[i], resp.Devices[j]
		switch {
		case a.Unlisted != b.Unlisted:
			return a.Unlisted
		case a.First != b.First:
			return a.First > b.First
		}
		return a.AgentID+"|"+a.Device < b.AgentID+"|"+b.Device
	})
	resp.DevicesTotal = len(resp.Devices)
	resp.Devices = resp.Devices[:min(len(resp.Devices), lanDevicesShown)]
	return resp
}

// readLanEvents は、機器の出来事を、届いた日の新しい方から limit 件まで返す。読むのは lanMaxReadBytes までで、
// そのために古い分を調べていなければ cut=true。
func readLanEvents(p watchPaths, limit int) (out []lanLogRow, cut bool, err error) {
	files, err := os.ReadDir(p.dir)
	if err != nil {
		return nil, false, err
	}
	seen := map[string]bool{}
	left := int64(lanMaxReadBytes)
	for i := len(files) - 1; i >= 0 && len(out) < limit && !cut; i-- {
		m := watchDayFile.FindStringSubmatch(files[i].Name())
		if m == nil {
			continue
		}
		info, err := os.Stat(p.day(m[1]))
		if err != nil {
			return nil, false, err
		}
		size := min(info.Size(), left)
		if cut = size < info.Size(); size == 0 {
			continue
		}
		left -= size
		raw, err := readFileRange(p.day(m[1]), info.Size()-size, size) // 途中から読んだ時の初めの行は、読めずに飛ばされる
		if err != nil {
			return nil, false, err
		}
		rows := decodeJSONLines[lanLogRow](raw)
		slices.Reverse(rows)
		for _, row := range rows {
			if row.Event == watchEventStatus || row.Event == lanEventCounting || seen[row.ID] { // 抜けは、上に文で出す
				continue
			}
			seen[row.ID] = true
			out = append(out, row)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.After(out[j].TS) })
	return out[:min(len(out), limit)], cut, nil
}

func (c *lanCurrent) view(label string, now time.Time) LanAgentView {
	v := c.watchView(&c.watchNotes, now, lanReason, lanNoticeText)
	return LanAgentView{
		AgentID: c.AgentID, AgentLabel: label, Status: v.status, Reason: v.reason, Received: v.received, Quiet: v.quiet,
		Learning: v.learning, LearnUntil: v.learnUntil, Listed: c.Listed, Unlisted: c.unlisted(), Gaps: v.gaps, Notices: v.notices,
	}
}

func (h *Handler) serveLanAPI(w http.ResponseWriter, r *http.Request, rawAgentID string) {
	if labels, limit, ok := h.watchScope(w, r, rawAgentID, lanEventsDefaultLimit, lanEventsMaxLimit); ok {
		_ = json.NewEncoder(w).Encode(lanWatchFor(labels, limit, time.Now()))
	}
}
