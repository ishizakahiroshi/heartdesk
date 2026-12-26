package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// 届いた出来事から相手を覚え、気づいたこと（egress_events.go の知らせの材料）を作る。
//
// 数えられているか・覚える期間・抜けの扱いは、家の網の見張りと同じ（watch_state.go）。

const (
	egressEventNew      = "egress_new"
	egressEventTotal    = "egress_total"
	egressEventBurst    = "egress_burst"
	egressEventCounting = "egress_counting"

	// 1 時間の量が、これまでの最大の egressVolumeTimes 倍と egressVolumeFloor の大きい方を超えたら知らせる。
	egressVolumeTimes = 5
	egressVolumeFloor = 50 << 20

	// egressSweepWindow のうちに、1 人の利用者で網の中の初めての相手が egressSweepPeers を超えたら、
	// 調べて回る動きとみなす。
	egressSweepWindow = 10 * time.Minute
	egressSweepPeers  = 20

	// egressMildHosts は、外の相手だけの egress_burst を、調べて回る動きと言わないでおく、違う相手の数の上限。
	egressMildHosts = 500
)

// egressMildPorts は、ふつうのプログラムが、一度に多くの外の相手へつなぐことのある番号（名前引き・Web・時刻合わせ）。
var egressMildPorts = []int{53, 80, 123, 443}

// egressWebPorts は、Web の番号。[[egress.web_crawlers]] に書いた利用者は、外のこの番号へなら、いくつつないでも知らせない。
var egressWebPorts = []int{80, 443}

// egressInsideNets は「中」（家や会社の網の中）の相手。ほかは「外」。
var egressInsideNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), // secrets-scan: allow（範囲の決まりで、実在の番地ではない）
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// egressGroups は、相手を分けずに量だけが届く行の、まとまりの名前と、画面と知らせでの呼び名。
var egressGroups = map[string]string{
	"tailscale": "tailscale（相手をまとめた分）",
	"overflow":  "数えきれず、相手を分けていない分", // 端末の数える表がいっぱいで、相手ごとには数えられなかった
	"unowned":   "持ち主の分からない分",       // プログラムが閉じたあとの後始末や、来た客への遅れた送り直し
}

func egressGroupLabel(name string) string {
	if label, ok := egressGroups[name]; ok {
		return label
	}
	return egressName(name, 24) + "（相手をまとめた分）"
}

// egressPeerOf は、覚える単位の相手を返す。外の相手は、大きなサービスが番地をよく変えるので、IPv4 は /24、
// IPv6 は /48 でまとめる。中の相手は 1 台ずつ。
func egressPeerOf(ip netip.Addr) (peer string, inside bool) {
	for _, n := range egressInsideNets {
		if n.Contains(ip) {
			return ip.String(), true
		}
	}
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	net, err := ip.Prefix(bits)
	if err != nil {
		return ip.String(), false
	}
	return net.String(), false
}

// ---- 届く形 ----

type egressReport struct {
	watchReport
	events []egressEvent
}

// egressEvent は読めた出来事 1 件。
type egressEvent struct {
	egressLogRow
	at     time.Time // 出来事の時刻。合計では、その 1 時間の終わり
	key    string    // 覚える単位（相手のある出来事だけ）
	peer   string
	inside bool
	old    bool // 古すぎる合計。数えずに捨てる
}

func decodeEgress(raw json.RawMessage, reported, received time.Time) egressReport {
	common, items, _ := decodeWatch(raw, reported, received)
	r := egressReport{watchReport: common}
	for _, item := range items {
		if ev, ok := decodeEgressEvent(item, received); !ok {
			r.broken++
		} else if !ev.old {
			r.events = append(r.events, ev)
		}
	}
	// 相手の初めての出来事を、その 1 時間の合計より先に見る。同じ種類の中では時刻の順。
	rank := map[string]int{egressEventCounting: 0, egressEventBurst: 1, egressEventNew: 2, egressEventTotal: 3}
	sort.SliceStable(r.events, func(i, j int) bool {
		if a, b := rank[r.events[i].Event], rank[r.events[j].Event]; a != b {
			return a < b
		}
		return r.events[i].at.Before(r.events[j].at)
	})
	return r
}

var egressProtoPattern = regexp.MustCompile(`^(tcp|udp|icmp|icmpv6|proto-\d{1,3})$`)

// decodeEgressEvent は出来事 1 件を確かめて読む。形や範囲が合わなければ ok=false。
func decodeEgressEvent(raw json.RawMessage, received time.Time) (ev egressEvent, ok bool) {
	var w struct {
		ID       string `json:"id"`
		TS       string `json:"ts"`
		Event    string `json:"event"`
		Hour     string `json:"hour"`
		Hours    int64  `json:"hours"`
		User     string `json:"user"`
		Proto    string `json:"proto"`
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Program  string `json:"program"`
		Packets  int64  `json:"packets"`
		Bytes    int64  `json:"bytes"`
		Peers    int64  `json:"peers"`
		NewPeers int64  `json:"new_peers"`
		Hosts    int64  `json:"hosts"`
		Ports    int64  `json:"ports"`
		Inside   int64  `json:"inside"`
		Users    int64  `json:"users"`
		Reason   string `json:"reason"`
	}
	if json.Unmarshal(raw, &w) != nil {
		return ev, false
	}
	at, ok := watchEventTime(w.ID, w.TS, received)
	if !ok {
		return ev, false
	}
	ev = egressEvent{at: at, egressLogRow: egressLogRow{ReceivedAt: received, ID: w.ID, TS: at, Event: w.Event, User: egressShorten(w.User)}}

	switch w.Event {
	case egressEventCounting:
		ev.User, ev.Reason = "", cleanStateText(w.Reason, 32)
		return ev, true
	case egressEventBurst:
		ev.NewPeers, ev.Hosts, ev.Ports, ev.Inside = w.NewPeers, w.Hosts, w.Ports, w.Inside
		if ev.User == "" {
			ev.Users = w.Users // 何人もの利用者の分を合わせた 1 件
		}
		return ev, w.NewPeers > 0 && inRange(math.MaxInt32, w.NewPeers, w.Hosts, w.Ports, w.Inside, w.Users)
	case egressEventTotal:
		hour, ok := agentStateTime(w.Hour, received)
		if !ok || w.Hours < 0 {
			return ev, false
		}
		if ev.old = w.Hours > int64(egressMaxLate/time.Hour); ev.old { // 8 日より長く止まっていた分
			return ev, true
		}
		ev.Hour = hour.UTC().Truncate(time.Hour)
		if w.Hours > 1 { // 数える係が止まっていて、何時間分かが 1 件になった物
			ev.Hours = w.Hours
		}
		if ev.at = ev.Hour.Add(time.Duration(max(ev.Hours, 1)) * time.Hour); ev.at.After(received) {
			ev.at = received
		}
		if ev.old = received.Sub(ev.at) > egressMaxLate; ev.old {
			return ev, true
		}
	case egressEventNew:
	default:
		return ev, false
	}

	if !egressProtoPattern.MatchString(w.Proto) || w.Port < 0 || w.Port > math.MaxUint16 ||
		!inRange(egressMaxAmount, w.Packets, w.Bytes) || !inRange(math.MaxInt32, w.Peers) {
		return ev, false
	}
	ev.Proto, ev.Program = w.Proto, egressShorten(w.Program)
	ev.Packets, ev.Bytes, ev.Peers = w.Packets, w.Bytes, w.Peers
	if w.Proto == "tcp" || w.Proto == "udp" {
		ev.Port = w.Port
	}
	unit := ""
	if w.IP == "" {
		// 相手を分けない、量だけの行。プログラムの名前が、まとまりの名前になる（egressGroups）。
		if ev.Program == "" {
			return ev, false
		}
		unit = strconv.Quote(ev.Program)
	} else {
		ip, err := netip.ParseAddr(w.IP)
		if err != nil {
			return ev, false
		}
		ip = ip.Unmap().WithZone("")
		ev.IP = ip.String()
		ev.peer, ev.inside = egressPeerOf(ip)
		unit = ev.peer
	}
	// 利用者の名前は何でも入りうるので、最後に置く（ほかの組と同じ形を作れないように）。
	ev.key = fmt.Sprintf("%s|%d|%s|%s", ev.Proto, ev.Port, unit, ev.User)
	return ev, true
}

// egressShorten は、長すぎる名前を短くする。違う名前が同じ名前にならないように、元の名前の印を付ける。
func egressShorten(name string) string {
	if len(name) <= egressMaxNameBytes {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	cut := egressMaxNameBytes - 13
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + "~" + hex.EncodeToString(sum[:6])
}

// ---- 取り込み ----

// apply は報告 1 通を取り込み、記録に足す行を返す。
func (c *egressCurrent) apply(raw json.RawMessage, learnDays int, first bool, reported, received time.Time) []egressLogRow {
	r := decodeEgress(raw, reported, received)
	c.noRoom = map[string]bool{}
	var rows []egressLogRow
	if c.begin(&c.watchNotes, r.watchReport, learnDays, first, reported, received, func(n *watchNotice) { n.Count = int64(c.known()) }) {
		rows = append(rows, egressLogRow{ReceivedAt: received, TS: r.observed, Event: watchEventStatus, Status: r.status, Reason: r.code})
	}

	isNew := c.unseen()
	users := map[string]int{} // 利用者ごとの、覚えた相手の数
	for _, p := range c.Peers {
		users[p.User]++
	}
	var news []egressEvent
	fresh, counted := len(c.Fresh), 0
	for _, ev := range r.events {
		if !isNew(ev.ID) {
			continue
		}
		counted++
		rows = append(rows, ev.egressLogRow)
		switch ev.Event {
		case egressEventCounting:
			c.recounted(ev.ID, ev.Reason, ev.at, received)
		case egressEventBurst:
			c.burst(ev, r.burstPorts(ev), received)
		default:
			if c.meet(ev, users, received) && !(!ev.inside && c.crawls(ev.User, ev.Port)) {
				news = append(news, ev)
			}
		}
	}
	c.noteNews(news, received)
	c.sweeps(fresh, received)
	c.skipped(egressLogName, c.AgentID, r.broken, len(r.events), counted, received)
	return rows
}

// meet は相手のある出来事 1 件を取り込む。覚え終わったあとの、初めての相手なら true を返す。
// 相手を分けない行（IP が空）は、ふつうに現れるので、初めてでも知らせない。量だけを比べる。
//
// 初めてかどうかは、出来事の種類によらず、表に無いことで決める。egress_new が届かなかった・まとめられた
// （egress_burst）相手も、1 時間の合計で分かる。
func (c *egressCurrent) meet(ev egressEvent, users map[string]int, received time.Time) bool {
	p := c.Peers[ev.key]
	first := p == nil
	if ev.Event == egressEventNew && ev.inside && (first || ev.at.Before(p.First)) {
		c.Fresh = append(c.Fresh, egressFresh{At: ev.at, User: ev.User, IP: ev.IP})
	}
	if first {
		if !c.hasRoom(ev, users, received) {
			c.tally(egressTableFull, 1, received)
			return false
		}
		p = &egressPeer{User: ev.User, Proto: ev.Proto, Port: ev.Port, Peer: ev.peer, Inside: ev.inside, First: ev.at}
		c.Peers[ev.key] = p
		users[ev.User]++
	}
	if ev.at.Before(p.First) {
		p.First = ev.at
	}
	switch {
	case ev.at.After(p.Last):
		p.Last, p.IP = ev.at, ev.IP
		p.Program = nonEmpty(ev.Program, p.Program)
	case ev.at.Equal(p.Last): // 同じ 1 時間の合計が、いくつかの番地に分かれている。届いた順で変わらないように選ぶ
		p.IP, p.Program = max(p.IP, ev.IP), max(p.Program, ev.Program)
	}
	p.Program = nonEmpty(p.Program, ev.Program)
	switch {
	case ev.Event != egressEventTotal:
	case ev.Hours > 1: // 1 時間の量ではないので、比べず、最大にも入れない
		if p.Span == nil || ev.Hour.After(p.Span.At) || (ev.Hour.Equal(p.Span.At) && ev.Bytes > p.Span.Bytes) {
			p.Span = &egressSpan{At: ev.Hour, Hours: ev.Hours, Bytes: ev.Bytes}
		}
	default:
		c.addHour(p, ev, received)
	}
	return first && ev.IP != "" && !c.learning(ev.at)
}

// hasRoom は、ev の相手を覚える場所があるか。上限に当たっていたら、長く使っていない相手を消して空ける。
// Web を見て回るのが仕事の利用者の Web の相手は、新しくても消してよい（また来ても知らせない）。残すと、その人が
// 枠を使い切ったあと、ほかの番号や網の中への初めての相手と量を知らせられなくなる。
func (c *egressCurrent) hasRoom(ev egressEvent, users map[string]int, received time.Time) bool {
	_, group := egressGroups[ev.Program]
	if group = group && ev.IP == ""; group && len(c.Peers) < egressMaxPeers+egressMaxGroups {
		return true
	}
	mine := !group && users[ev.User] >= egressMaxPeersPerUser // その人の分だけが上限なら、その人の相手だけを消す
	if !mine && len(c.Peers) < egressMaxPeers {
		return true
	}
	table := "all"
	if mine {
		table = "user " + ev.User
	}
	if c.noRoom[table] {
		return false
	}
	var stale []string
	for key, p := range c.Peers {
		old := received.Sub(p.Last) > egressStaleAfter || !p.Inside && c.crawls(p.User, p.Port)
		if old && !p.grouped() && (!mine || p.User == ev.User) {
			stale = append(stale, key)
		}
	}
	if len(stale) == 0 {
		c.noRoom[table] = true
		return false
	}
	sort.Slice(stale, func(i, j int) bool {
		if a, b := c.Peers[stale[i]].Last, c.Peers[stale[j]].Last; !a.Equal(b) {
			return a.Before(b)
		}
		return stale[i] < stale[j]
	})
	stale = stale[:min(len(stale), egressEvict)]
	for _, key := range stale {
		users[c.Peers[key].User]--
		delete(c.Peers, key)
	}
	log.Printf("INFO: egress_log: the table is full agent=%s; forgot %d peers (not seen for %d days, or web servers visited by a known crawler)", c.AgentID, len(stale), int(egressStaleAfter.Hours()/24))
	return true
}

// addHour は 1 時間の合計を足し、いつもより多ければ残す。同じ 1 時間の分は、いくつに分かれて届いても足し合わせる。
func (c *egressCurrent) addHour(p *egressPeer, ev egressEvent, received time.Time) {
	sum, before := ev.Bytes, p.Max
	p.Hours = slices.DeleteFunc(p.Hours, func(h egressHour) bool {
		if h.At.Equal(ev.Hour) {
			sum += h.Bytes
			return true
		}
		before = max(before, h.Bytes)
		return false
	})
	sum = min(sum, egressMaxAmount)
	p.Hours = append(p.Hours, egressHour{At: ev.Hour, Bytes: sum})
	if len(p.Hours) > egressHoursKeep {
		p.Max = max(p.Max, p.Hours[0].Bytes)
		p.Hours = append([]egressHour(nil), p.Hours[1:]...)
	}
	if sum <= max(before*egressVolumeTimes, egressVolumeFloor) || c.learning(ev.at) {
		return
	}
	key := sha256.Sum256([]byte(ev.key))
	n := c.note(egressNotice{
		ID: fmt.Sprintf("%s|%x|%d", egressVolume, key[:8], ev.Hour.Unix()), Kind: egressVolume, Since: ev.Hour, Before: before,
		Peers: []egressNoticePeer{ev.noticePeer()},
	}, received)
	n.Bytes = sum
}

// noteNews は、報告 1 通で分かった初めての相手を 1 つにまとめて残す。並べるのは、外の相手・量の多い順に 5 つまで。
func (c *egressCurrent) noteNews(news []egressEvent, received time.Time) {
	if len(news) == 0 {
		return
	}
	n := egressNotice{ID: egressNews + "|" + news[0].ID, Kind: egressNews, Count: int64(len(news)), Since: news[0].at}
	for _, ev := range news {
		n.Peers = append(n.Peers, ev.noticePeer())
	}
	sortEgressNews(n.Peers)
	n.Peers = append([]egressNoticePeer(nil), n.Peers[:min(len(n.Peers), egressNoticePeers)]...)
	c.note(n, received)
	c.foldNews()
}

// foldNews は、初めての相手の気づきが多すぎるときに、古い 2 つを 1 つにまとめる。知らせる時はまだの分を全部
// 1 通にするので、もう知らせた物は、いつも古い方にかたまっている。新しい方の印を残せば、まだの分は消えない。
func (c *egressCurrent) foldNews() {
	var news []*egressNotice
	for _, n := range c.Notices {
		if n.Kind == egressNews {
			news = append(news, n)
		}
	}
	for ; len(news) > egressMaxNews; news = news[1:] {
		old, n := news[0], news[1]
		n.Count += old.Count
		if old.Since.Before(n.Since) {
			n.Since = old.Since
		}
		peers := append(append([]egressNoticePeer(nil), old.Peers...), n.Peers...)
		sortEgressNews(peers)
		n.Peers = append([]egressNoticePeer(nil), peers[:min(len(peers), egressNoticePeers)]...)
		c.Notices = slices.DeleteFunc(c.Notices, func(x *egressNotice) bool { return x == old })
	}
}

func (ev egressEvent) noticePeer() egressNoticePeer {
	return egressNoticePeer{User: ev.User, Proto: ev.Proto, Port: ev.Port, IP: ev.IP, Program: ev.Program, Inside: ev.inside,
		Packets: ev.Packets, Bytes: ev.Bytes, At: ev.at}
}

// burstPorts は、まとめて送られた 1 件の番号を返す。その 1 件には番号の種類の数しか入っていないが、同じ回に、
// 同じ人の相手の初めの 40 組が 1 組ずつ届く。その番号の種類の数が同じなら、番号も同じ。分からなければ nil。
func (r *egressReport) burstPorts(burst egressEvent) []int {
	var ports []int
	for _, ev := range r.events {
		if ev.Event == egressEventNew && ev.User == burst.User && ev.at.Equal(burst.at) && !slices.Contains(ports, ev.Port) {
			ports = append(ports, ev.Port)
		}
	}
	if burst.Users > 0 || int64(len(ports)) != burst.Ports || slices.Contains(ports, 0) {
		return nil
	}
	slices.Sort(ports)
	return ports
}

// burst は、端末が「短い時間に新しい相手が多すぎる」とまとめて送った分を残す。続いている間は 1 つにまとめる。
//
// 外の相手だけで、番号が egressMildPorts のうちの 2 種類までだと確かめられて、相手が egressMildHosts までなら、
// 一度に多くの相手とやり取りするふつうのプログラムでも起きる。「調べて回る動き」とは言わず、初めての相手の側で
// 知らせる（覚えている間と、Web を見て回るのが仕事の利用者の分は知らせない）。番号が分からない時は、この扱いにしない。
func (c *egressCurrent) burst(ev egressEvent, ports []int, received time.Time) {
	kind := egressBurst
	odd := slices.ContainsFunc(ports, func(port int) bool { return !slices.Contains(egressMildPorts, port) })
	if ev.Inside == 0 && ev.Hosts > 0 && ev.Hosts <= egressMildHosts && len(ports) > 0 && len(ports) <= 2 && !odd {
		if kind = egressWide; c.learning(ev.at) || c.crawls(ev.User, ports...) {
			return
		}
	}
	n := c.same(ev.at, func(n *egressNotice) bool {
		return n.Kind == kind && n.User == ev.User && (n.Users > 0) == (ev.Users > 0)
	})
	if n == nil {
		n = c.note(egressNotice{ID: kind + "|" + ev.ID, Kind: kind, User: ev.User, Since: ev.at}, received)
	}
	if kind == egressWide {
		n.PortList = slices.Compact(slices.Sorted(slices.Values(append(n.PortList, ports...))))
	}
	n.Times++
	n.Count += ev.NewPeers
	n.Inside += ev.Inside
	n.Hosts, n.Ports, n.Users = max(n.Hosts, ev.Hosts), max(n.Ports, ev.Ports), max(n.Users, ev.Users)
}

// crawls は、user が Web を見て回るのが仕事の利用者で、ports がどれも Web の番号か。
func (c *egressCurrent) crawls(user string, ports ...int) bool {
	web := !slices.ContainsFunc(ports, func(port int) bool { return !slices.Contains(egressWebPorts, port) })
	return web && c.crawler != nil && c.crawler(user)
}

// sweeps は、この報告で増えた初めての相手（c.Fresh の from より後ろ）を含む 10 分の中に、網の中の
// 初めての相手が多すぎる利用者がいないかを見る。
func (c *egressCurrent) sweeps(from int, received time.Time) {
	type look struct {
		egressFresh
		added bool
	}
	byUser := map[string][]look{}
	for _, f := range c.Fresh[from:] {
		byUser[f.User] = nil
	}
	if len(byUser) == 0 {
		return
	}
	for i, f := range c.Fresh {
		if _, ok := byUser[f.User]; ok {
			byUser[f.User] = append(byUser[f.User], look{f, i >= from})
		}
	}
	names := make([]string, 0, len(byUser))
	for name := range byUser {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, user := range names {
		looks := byUser[user]
		sort.SliceStable(looks, func(i, j int) bool { return looks[i].At.Before(looks[j].At) })
		hosts := map[string]int{}
		left, added, most := 0, 0, 0
		var since time.Time
		for _, l := range looks {
			hosts[l.IP]++
			if l.added {
				added++
			}
			for ; l.At.Sub(looks[left].At) > egressSweepWindow; left++ {
				if hosts[looks[left].IP]--; hosts[looks[left].IP] == 0 {
					delete(hosts, looks[left].IP)
				}
				if looks[left].added {
					added--
				}
			}
			if added > 0 && len(hosts) > most {
				most, since = len(hosts), looks[left].At
			}
		}
		if most <= egressSweepPeers {
			continue
		}
		// 同じ動きを、端末がまとめて送っていたら（egress_burst）、もう 1 つ残さない。
		if n := c.same(since, func(n *egressNotice) bool {
			return (n.Kind == egressSweep || n.Kind == egressBurst) && n.User == user
		}); n != nil {
			if n.Kind == egressSweep {
				n.Hosts = max(n.Hosts, int64(most))
			}
			continue
		}
		c.note(egressNotice{ID: fmt.Sprintf("%s|%s|%d", egressSweep, user, since.UnixNano()), Kind: egressSweep, User: user, Since: since, Hosts: int64(most)}, received)
	}
}

// sortEgressNews は、並べる順（外の相手・量の多い順・早い順）にする。
func sortEgressNews(peers []egressNoticePeer) {
	sort.SliceStable(peers, func(i, j int) bool {
		a, b := peers[i], peers[j]
		switch {
		case a.Inside != b.Inside:
			return b.Inside
		case a.Bytes != b.Bytes:
			return a.Bytes > b.Bytes
		}
		return a.At.Before(b.At)
	})
}

// egressUserName・egressProgramName は、端末から届いた名前を、知らせの文のかっこの中に入れてよい形にする。
// 区切りやかっこを使って、別の知らせに見える文を作れないようにする。
func egressUserName(user string, limit int) string {
	if user == "" {
		return "利用者は不明"
	}
	return egressName(user, limit)
}

func egressName(s string, limit int) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("（）()［］[]{}｛｝〈〉《》<>、。，．,;；：・･　 ", r) {
			return '_'
		}
		return r
	}, cleanStateText(s, limit))
}
