package monitor

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

const (
	egressPeersDefaultLimit = 200
	egressPeersMaxLimit     = 1000
)

// EgressPeerView は覚えた相手 1 組（表示用の文つき）。
type EgressPeerView struct {
	AgentID    string `json:"agent_id"`
	AgentLabel string `json:"agent_label"`
	// Address は最後に見えた番地、Peer は覚える単位（203.0.113.0/24 など。番地と同じなら空）。
	Address string `json:"address"`
	Peer    string `json:"peer,omitempty"`
	Inside  bool   `json:"inside"`
	Proto   string `json:"proto"`
	Port    string `json:"port"`
	// PortWord は、よく使う番号の、何のための番号か（分からなければ空）。
	PortWord string `json:"port_word,omitempty"`
	User     string `json:"user"`
	Program  string `json:"program,omitempty"`

	First        string `json:"first"`
	FirstDisplay string `json:"first_display"`
	LastDisplay  string `json:"last_display"`
	MaxBytes     int64  `json:"max_bytes"`
	MaxDisplay   string `json:"max_display,omitempty"`
	// SpanDisplay は、何時間分かがまとめて届いた量（1 時間の最大には入れていない）。
	SpanDisplay string `json:"span_display,omitempty"`
}

// EgressAgentView は 1 台の様子。
type EgressAgentView struct {
	AgentID    string `json:"agent_id"`
	AgentLabel string `json:"agent_label"`
	Status     string `json:"status"` // ok（数えられている）/ それ以外（端末の答え）
	Reason     string `json:"reason,omitempty"`
	Received   string `json:"received_display"`
	// Quiet は、長く届いていないか（その間に通信が無かったという意味ではない）。egress だけが来ないと
	// 分かっているときは、Gaps のほうに出す。
	Quiet      bool     `json:"quiet"`
	Learning   bool     `json:"learning"`
	LearnUntil string   `json:"learn_until_display,omitempty"` // まだ 1 度も数えられていなければ空
	Peers      int      `json:"peers"`
	Gaps       []string `json:"gaps"`    // いま続いている抜け
	Notices    []string `json:"notices"` // この 24 時間に気づいたこと（新しい順）
}

// EgressPeersResponse は GET ?api=egress_peers の返事。相手は、初めて見た時刻の新しい順。
type EgressPeersResponse struct {
	GeneratedAt string            `json:"generated_at"`
	Agents      []EgressAgentView `json:"agents"`
	Peers       []EgressPeerView  `json:"peers"`
	Total       int               `json:"total"`
	Limited     bool              `json:"limited"`
	// Unreadable は、記録を読めなかった台（「通信なし」に見せない）。
	Unreadable []string `json:"unreadable"`
	// NoDestination は、この記録から出す知らせのうち、有効なのに知らせ先が無いもの。
	NoDestination []string `json:"no_destination"`
}

func egressPeersFor(labels map[string]string, limit int, now time.Time) EgressPeersResponse {
	resp := EgressPeersResponse{GeneratedAt: now.In(heartdesk.JST()).Format(time.RFC3339), Agents: []EgressAgentView{}, Peers: []EgressPeerView{}, Unreadable: []string{}, NoDestination: watchNoDestination(EgressAlertRuleIDs)}
	ids := make([]string, 0, len(labels))
	for id := range labels {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	type row struct {
		agentID string
		peer    *egressPeer
	}
	var rows []row
	for _, id := range ids {
		p, err := egressPathsFor(id)
		if err != nil {
			continue
		}
		cur, err := readEgressCurrent(p, id)
		if err != nil {
			log.Printf("WARN: egress_log: read for the screen failed agent=%s: %v", id, err)
			resp.Unreadable = append(resp.Unreadable, id)
			continue
		}
		if cur == nil {
			continue // egress を送っていない端末
		}
		resp.Agents = append(resp.Agents, cur.view(nonEmpty(labels[id], id), now))
		for _, peer := range cur.Peers {
			rows = append(rows, row{id, peer})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if !a.peer.First.Equal(b.peer.First) {
			return a.peer.First.After(b.peer.First)
		}
		return a.agentID+"|"+a.peer.sortKey() < b.agentID+"|"+b.peer.sortKey()
	})
	resp.Total, resp.Limited = len(rows), len(rows) > limit
	for _, r := range rows[:min(len(rows), limit)] {
		resp.Peers = append(resp.Peers, r.peer.view(r.agentID, nonEmpty(labels[r.agentID], r.agentID)))
	}
	return resp
}

func (p *egressPeer) sortKey() string {
	return p.Proto + "|" + strconv.Itoa(p.Port) + "|" + p.Peer + "|" + p.User + "|" + p.Program
}

func (p *egressPeer) view(agentID, label string) EgressPeerView {
	v := EgressPeerView{
		AgentID: agentID, AgentLabel: label, Address: p.IP, Inside: p.Inside, Proto: p.Proto, Port: "-",
		User: egressUserName(p.User, egressMaxNameBytes), Program: cleanStateText(p.Program, egressMaxNameBytes),
		First: formatStateTime(p.First), FirstDisplay: displayStateTime(formatStateTime(p.First)), LastDisplay: displayStateTime(formatStateTime(p.Last)),
		MaxBytes: p.max(),
	}
	if p.IP == "" {
		v.Address, v.Program = egressGroupLabel(p.Program), ""
		if p.User == "" {
			v.User = "-"
		}
	}
	if p.Peer != p.IP {
		v.Peer = p.Peer
	}
	if p.Port > 0 {
		v.Port, v.PortWord = strconv.Itoa(p.Port), egressPortWords[p.Proto][p.Port]
	}
	if p.Max > 0 || len(p.Hours) > 0 {
		v.MaxDisplay = egressSize(v.MaxBytes)
	}
	if p.Span != nil {
		v.SpanDisplay = fmt.Sprintf("%s から %s 時間分をまとめて %s", egressWhen(p.Span.At), egressNumber(p.Span.Hours), egressSize(p.Span.Bytes))
	}
	return v
}

func (c *egressCurrent) view(label string, now time.Time) EgressAgentView {
	v := c.watchView(&c.watchNotes, now, egressReason, egressNoticeText)
	return EgressAgentView{
		AgentID: c.AgentID, AgentLabel: label, Status: v.status, Reason: v.reason, Received: v.received, Quiet: v.quiet,
		Learning: v.learning, LearnUntil: v.learnUntil, Peers: c.known(), Gaps: v.gaps, Notices: v.notices,
	}
}

func (h *Handler) serveEgressAPI(w http.ResponseWriter, r *http.Request, rawAgentID string) {
	if labels, limit, ok := h.watchScope(w, r, rawAgentID, egressPeersDefaultLimit, egressPeersMaxLimit); ok {
		_ = json.NewEncoder(w).Encode(egressPeersFor(labels, limit, time.Now()))
	}
}
