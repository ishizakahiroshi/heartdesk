package monitor

import (
	"encoding/json"
	"maps"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 家の網の見張り。
//
// 家電とスマホには報告する部品を入れられない。家の網につながっている 1 台のサーバー（heartpost）が、自分に
// 届く呼びかけを数えて collectors.lan_watch で送る。ここで記録し、ほかの機器を調べて回る動き・使っていない
// 入り口をたたいた機器・台帳に無い機器・見張りの抜けを見つける。
//
// 置き場は data/lan_log/<agent_id>/。置き方・取り込む順番・抜けの見つけ方は、外へ出た通信と同じ
// （watch_log.go・watch_state.go）。
//
// 機器の固有番号は、受け取っても残さない。形に無い項目は読まない。何も起こしていない機器は出てこないが、出来事には
// 時刻が付くので、その時にその機器がいたことは分かる。機器ごとに残すのは、初めて出来事があった日と、種類ごとの数
// だけ。出来事は、報告の丸ごとの控えからも外す（withoutLanEvents）。

const (
	lanCollector = "lan_watch"
	lanLogName   = "lan_log"

	lanEventSweep     = "lan_sweep"      // 多くの番地を探した
	lanEventKnock     = "lan_knock"      // この端末の、だれも待ち受けていない番号へつなごうとした
	lanEventNewDevice = "lan_new_device" // 台帳に無い機器
	lanEventCounting  = "lan_counting"   // 数え始めた・作り直した

	// lanMaxHosts・lanMaxMinutes・lanMaxCount は、探した番地・その時間・機器の台数の上限。超えたら読めない記録とみなす。
	lanMaxHosts   = 1 << 24
	lanMaxMinutes = 24 * 60
	lanMaxCount   = 100000
	// lanMaxPorts は、1 件に並ぶ番号の数。
	lanMaxPorts = 16

	// lanMaxDevices は、1 台のサーバーについて覚える機器の数。超えたら、台帳に無い機器を、初めて出来事が
	// あった日の古い順に lanEvict 台まで忘れる（スマホが番号を変えるたびに増えるため）。
	lanMaxDevices = 2000
	lanEvict      = 100

	// lanManyPorts 個以上の番号をたたいたら、どの番号でも知らせる。
	lanManyPorts = 3
)

// lanRiskyPorts は、乗っ取りに使われやすい番号。1 つでもたたいたら知らせる。
var lanRiskyPorts = []int{22, 23, 135, 139, 445, 1433, 2323, 3306, 3389, 5432, 5555, 5900, 5985, 6379, 7547}

// lanWatch は、家の網の見張りの置き場。
var lanWatch = newWatchLog[lanCurrent, lanLogRow](lanCollector, lanLogName, func(cfg *config.AppConfig, _ *lanCurrent) int {
	if cfg == nil {
		return config.DefaultLanLearnDays
	}
	return cfg.LanWatch.Days()
})

// saveAgentLan は報告 1 通の lan_watch を取り込む（watch_log.go の save）。
func saveAgentLan(cfg *config.AppConfig, record agentReportRecord) error {
	return lanWatch.save(cfg, record)
}

// withoutLanEvents は、報告の丸ごとの控えに残す collectors を返す。家の網の出来事だけを外す（出来事は lan_log に
// あり、90 日で消える。控えは、もっと長く残ることがある）。lan_watch の無い報告は、そのまま返す。
func withoutLanEvents(collectors map[string]json.RawMessage) map[string]json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(collectors[lanCollector], &fields) != nil || fields["events"] == nil {
		return collectors
	}
	delete(fields, "events")
	raw, err := json.Marshal(fields)
	if err != nil {
		return collectors
	}
	kept := maps.Clone(collectors)
	kept[lanCollector] = raw
	return kept
}

// ---- 今の状態 ----

// lanCurrent は 1 台のサーバーの、家の網で気づいたこと（current.json）。
type lanCurrent struct {
	watchState

	// Listed は台帳にある機器の数（端末が最後に答えた数）。
	Listed  int64                 `json:"listed"`
	Devices map[string]*lanDevice `json:"devices"`
	// Grouped は、多すぎて 1 件にまとめて届いた、台帳に無い機器の台数。
	Grouped int64 `json:"grouped,omitempty"`

	watchNotes
}

// lanDevice は、出来事のあった機器 1 台。
type lanDevice struct {
	Kind   string `json:"kind,omitempty"`
	First  string `json:"first"` // 初めて出来事があった日
	Sweeps int64  `json:"sweeps,omitempty"`
	Knocks int64  `json:"knocks,omitempty"`
	News   int64  `json:"news,omitempty"`
}

func (c *lanCurrent) parts() (*watchState, *watchNotes) { return &c.watchState, &c.watchNotes }

func (c *lanCurrent) ready() {
	if c.Devices == nil {
		c.Devices = map[string]*lanDevice{}
	}
	for name, d := range c.Devices {
		if d == nil {
			delete(c.Devices, name)
		}
	}
}

func (c *lanCurrent) trim(received time.Time) { c.watchNotes.trim(received) }

// lanUnlisted は、台帳に無い機器の名前か。
func lanUnlisted(device string) bool { return strings.HasPrefix(device, "unknown-") }

// unlisted は、出来事のあった、台帳に無い機器の台数。
func (c *lanCurrent) unlisted() int64 {
	n := c.Grouped
	for name := range c.Devices {
		if lanUnlisted(name) {
			n++
		}
	}
	return n
}

// ---- 届く形 ----

// lanLogRow は出来事 1 件（記録 1 行）。event が status の行は、数えられているかが変わったこと。
type lanLogRow struct {
	ReceivedAt time.Time `json:"received_at"`
	ID         string    `json:"id,omitempty"`
	TS         time.Time `json:"ts"`
	Event      string    `json:"event"`
	Device     string    `json:"device,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	Hosts      int64     `json:"hosts,omitempty"`
	Minutes    int64     `json:"minutes,omitempty"`
	Ports      []int     `json:"ports,omitempty"`
	PortCount  int64     `json:"port_count,omitempty"`
	Random     bool      `json:"random,omitempty"`
	Count      int64     `json:"count,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Status     string    `json:"status,omitempty"`
}

var (
	lanDevicePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	lanKindPattern   = regexp.MustCompile(`^[a-z]{1,16}$`)
	// lanHardwarePattern は、機器の固有番号の形。名前の代わりに届いても、残さずに読めない記録とみなす。
	lanHardwarePattern = regexp.MustCompile(`(?i)^([0-9a-f]{2}[-_]?){5}[0-9a-f]{2}$`)
)

// decodeLanEvent は出来事 1 件を確かめて読む。形や範囲が合わなければ ok=false。
func decodeLanEvent(raw json.RawMessage, received time.Time) (ev lanLogRow, ok bool) {
	var w struct {
		ID        string `json:"id"`
		TS        string `json:"ts"`
		Event     string `json:"event"`
		Device    string `json:"device"`
		Kind      string `json:"kind"`
		Hosts     int64  `json:"hosts"`
		Minutes   int64  `json:"minutes"`
		Ports     []int  `json:"ports"`
		PortCount int64  `json:"port_count"`
		Random    bool   `json:"random"`
		Count     int64  `json:"count"`
		Reason    string `json:"reason"`
	}
	if json.Unmarshal(raw, &w) != nil {
		return ev, false
	}
	at, ok := watchEventTime(w.ID, w.TS, received)
	if !ok {
		return ev, false
	}
	ev = lanLogRow{ReceivedAt: received, ID: w.ID, TS: at, Event: w.Event}
	if w.Event == lanEventCounting {
		ev.Reason = cleanStateText(w.Reason, 32)
		return ev, true
	}
	if w.Event == lanEventNewDevice && w.Device == "" { // 多すぎて、台数だけが届いた
		ev.Count = w.Count
		return ev, w.Count >= 1 && w.Count <= lanMaxCount
	}
	if !lanDevicePattern.MatchString(w.Device) || lanHardwarePattern.MatchString(w.Device) || (w.Kind != "" && !lanKindPattern.MatchString(w.Kind)) {
		return ev, false
	}
	ev.Device, ev.Kind = w.Device, w.Kind
	switch w.Event {
	case lanEventSweep:
		ev.Hosts, ev.Minutes = w.Hosts, w.Minutes
		return ev, w.Hosts >= 1 && inRange(lanMaxHosts, w.Hosts) && inRange(lanMaxMinutes, w.Minutes)
	case lanEventKnock:
		slices.Sort(w.Ports)
		ev.Ports, ev.PortCount = slices.Compact(w.Ports), w.PortCount
		n := len(ev.Ports)
		return ev, n >= 1 && n <= lanMaxPorts && ev.Ports[0] >= 0 && ev.Ports[n-1] <= math.MaxUint16 && w.PortCount >= int64(n) && w.PortCount <= math.MaxUint16
	case lanEventNewDevice:
		ev.Random = w.Random
		return ev, true
	}
	return ev, false
}

// ---- 取り込み ----

// apply は報告 1 通を取り込み、記録に足す行を返す。結果は、報告と出来事の届く順番によらない。
func (c *lanCurrent) apply(raw json.RawMessage, learnDays int, first bool, reported, received time.Time) []lanLogRow {
	c.watchNotes.room = c.makeRoom()
	r, items, fields := decodeWatch(raw, reported, received)
	var events []lanLogRow
	for _, item := range items {
		if ev, ok := decodeLanEvent(item, received); ok {
			events = append(events, ev)
		} else {
			r.broken++
		}
	}
	if r.status == stateStatusOK {
		var listed int64
		if json.Unmarshal(fields["listed"], &listed) != nil || !inRange(lanMaxCount, listed) {
			r.broken++
		} else if !r.observed.Before(c.ObservedAt) {
			c.Listed = listed
		}
	}

	var rows []lanLogRow
	if c.begin(&c.watchNotes, r, learnDays, first, reported, received, func(n *watchNotice) { n.Listed, n.Count = c.Listed, c.unlisted() }) {
		rows = append(rows, lanLogRow{ReceivedAt: received, TS: r.observed, Event: watchEventStatus, Status: r.status, Reason: r.code})
	}
	isNew := c.unseen()
	counted := 0
	for _, ev := range events {
		if !isNew(ev.ID) {
			continue
		}
		counted++
		rows = append(rows, ev)
		if ev.Event == lanEventCounting && ev.Reason == "full" {
			// 数える組が埋まりそうなので空けた。報告の full の印と同じ 1 つにまとめる（印は、次の回に消えることがある）。
			n := c.note(c.fullNotice(ev.TS), received)
			if ev.TS.Before(n.Since) {
				n.Since = ev.TS
			}
			continue
		}
		if ev.Event == lanEventCounting {
			c.recounted(ev.ID, ev.Reason, ev.TS, received, "interface") // 家の網につながる口が変わった
			continue
		}
		c.count(ev, received)
		if ev.notable() && (ev.Event != lanEventNewDevice || !c.learning(ev.TS)) {
			c.note(ev.notice(), received)
		}
	}
	c.skipped(lanLogName, c.AgentID, r.broken, len(events), counted, received)
	return rows
}

// count は、機器ごとの「初めて出来事があった日」と、種類ごとの数を足す。
func (c *lanCurrent) count(ev lanLogRow, received time.Time) {
	if ev.Device == "" {
		c.Grouped += ev.Count
		return
	}
	day := stateDay(ev.TS)
	d := c.Devices[ev.Device]
	if d == nil {
		if len(c.Devices) >= lanMaxDevices && !c.forget() {
			c.tally(watchTableFull, 1, received)
			return
		}
		d = &lanDevice{First: day}
		c.Devices[ev.Device] = d
	}
	d.First = min(d.First, day)
	d.Kind = nonEmpty(ev.Kind, d.Kind)
	switch ev.Event {
	case lanEventSweep:
		d.Sweeps++
	case lanEventKnock:
		d.Knocks++
	case lanEventNewDevice:
		d.News++
	}
}

// forget は、台帳に無い機器を、初めて出来事があった日の古い順に忘れて、場所を空ける。
func (c *lanCurrent) forget() bool {
	var old []string
	for name := range c.Devices {
		if lanUnlisted(name) {
			old = append(old, name)
		}
	}
	sort.Slice(old, func(i, j int) bool {
		if a, b := c.Devices[old[i]].First, c.Devices[old[j]].First; a != b {
			return a < b
		}
		return old[i] < old[j]
	})
	for _, name := range old[:min(len(old), lanEvict)] {
		delete(c.Devices, name)
	}
	return len(old) > 0
}

// makeRoom は、気づいたことがいっぱいの時に、新しい n を入れる場所を空ける関数を返す（空けられなければ false）。
//
// 固有番号は作れるので、騒ぐ機器が 1 台あれば、台帳に無い機器の分はいくらでも増える。もう知らせない分、台帳に
// 無い機器の古い分の順に落とし、まだ知らせていない分を落とした数は残す。台帳にある機器の分と抜けは、台帳に無い
// 機器の分のためには落とさない。
func (c *lanCurrent) makeRoom() func(n *watchNotice, received time.Time) bool {
	unlisted := func(n *watchNotice) bool { return n.Kind == lanEventNewDevice || lanUnlisted(n.Device) }
	var over map[*watchNotice]bool // もう知らせない分。報告 1 通に 1 回だけ調べる
	return func(n *watchNotice, received time.Time) bool {
		if over == nil {
			over = map[*watchNotice]bool{}
			done := watchOver(c.AgentID, lanGroup(c.AgentID), received, c.status(), LanAlertRuleIDs)
			for _, old := range c.Notices {
				over[old] = done(lanRule(old), old)
			}
		}
		before := len(c.Notices)
		c.Notices = slices.DeleteFunc(c.Notices, func(old *watchNotice) bool { return over[old] && unlisted(old) })
		if len(c.Notices) == before && !unlisted(n) {
			c.Notices = slices.DeleteFunc(c.Notices, func(old *watchNotice) bool { return over[old] })
		}
		if len(c.Notices) < before {
			return true
		}
		i := slices.IndexFunc(c.Notices, unlisted)
		if i < 0 {
			return false
		}
		c.Notices = slices.Delete(c.Notices, i, i+1)
		c.tally(watchTooMany, 1, received)
		return true
	}
}

// notable は、知らせる出来事か。たたかれた番号が、乗っ取りに使われやすい物でも、いくつもでもなければ、
// 記録と画面だけにする。
func (ev lanLogRow) notable() bool {
	return ev.Event != lanEventKnock || ev.PortCount >= lanManyPorts ||
		slices.ContainsFunc(ev.Ports, func(port int) bool { return slices.Contains(lanRiskyPorts, port) })
}

func (ev lanLogRow) notice() watchNotice {
	return watchNotice{ID: ev.Event + "|" + ev.ID, Kind: ev.Event, Since: ev.TS, Device: ev.Device, DeviceKind: ev.Kind,
		Hosts: ev.Hosts, Minutes: ev.Minutes, PortList: ev.Ports, Ports: ev.PortCount, Random: ev.Random, Count: ev.Count}
}
