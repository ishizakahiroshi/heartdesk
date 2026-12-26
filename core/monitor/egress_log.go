package monitor

import (
	"slices"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 外へ出た通信の記録。
//
// 端末（heartpost）は、外へ出た通信の相手・番号・量を collectors.egress で送る。ここで相手を覚え、
// 初めての相手・いつもより多い量・多くの相手を調べて回る動き・数える仕組みの抜けを見つける（egress_learn.go）。
//
// 置き場は data/egress_log/<agent_id>/。置き方と取り込む順番は、家の網の見張りと同じ（watch_log.go）。
//
// 端末は乗っ取られうるので、件数・長さ・数・時刻のどれにも上限を置く。上限を超えたときは黙って捨てず、
// 抜け（egress_gap）として知らせる。

const (
	egressCollector = "egress"
	egressLogName   = "egress_log"

	egressMaxEvents = watchMaxEvents
	// egressMaxNameBytes は利用者とプログラムの名前の長さ。
	egressMaxNameBytes = 64
	// egressMaxAmount は、1 時間の量と回数の上限（1 PiB）。これより大きい数は、読めない記録とみなす。
	egressMaxAmount = 1 << 50
	egressMaxLate   = watchMaxLate

	// egressMaxPeers は、1 台について覚える相手の数。1 人の利用者で埋めて、ほかの利用者の初めての相手を
	// 隠せないように、1 人の分にも上限を置く。
	egressMaxPeers        = 10000
	egressMaxPeersPerUser = 5000
	// 上限に当たった時だけ、egressStaleAfter より長く使っていない相手を、古い順に egressEvict 組まで消す。
	egressStaleAfter = 30 * 24 * time.Hour
	egressEvict      = 250
	// egressMaxGroups は、相手を分けない行（egressGroups）のために、相手の数とは別に空けておく数。
	// 相手の表が埋まっていても、「数えきれなかった分」の量は見続ける。
	egressMaxGroups = 1000
	// egressHoursKeep は、相手ごとに分けて持つ 1 時間の量の数。同じ 1 時間の合計は、いくつかの報告や
	// 相手に分かれて届くので、足し合わせている途中の時間だけを分けて持つ。
	egressHoursKeep = 4
	egressSeenKeep  = watchSeenKeep
	// egressFreshKeep は、調べて回る動きを見るために覚えておく「網の中の初めての相手」の数。
	egressFreshKeep = 1000

	egressMaxNotices  = watchMaxNotices
	egressNoticeKeep  = watchNoticeKeep
	egressNoticePeers = 5
	// egressMaxNews は、初めての相手の気づき（報告 1 通に 1 つ）を分けて持つ数。超えたら、古い物からまとめる。
	egressMaxNews = 300

	egressMaxLogBytesPerDay = watchMaxLogBytesPerDay
)

// egressWatch は、外へ出た通信の見張りの置き場。
var egressWatch = newWatchLog[egressCurrent, egressLogRow](egressCollector, egressLogName, func(cfg *config.AppConfig, c *egressCurrent) int {
	if cfg == nil {
		return config.DefaultEgressLearnDays
	}
	c.crawler = func(user string) bool { return cfg.Egress.WebCrawler(c.AgentID, user) }
	return cfg.Egress.Days()
})

// ---- 今の状態 ----

// egressCurrent は 1 台の、覚えた相手と気づいたこと（current.json）。
type egressCurrent struct {
	watchState

	Peers map[string]*egressPeer `json:"peers"`
	Fresh []egressFresh          `json:"fresh,omitempty"`

	watchNotes

	// noRoom は、上限に当たっていて、消してよい相手も無いと分かった表（この報告の間だけ覚えておく）。
	noRoom map[string]bool
	// crawler は、Web のページを見て回るのが仕事だと設定に書いてある利用者か。nil なら、だれも書いていない。
	crawler func(user string) bool
}

func (c *egressCurrent) parts() (*watchState, *watchNotes) { return &c.watchState, &c.watchNotes }

func (c *egressCurrent) ready() {
	if c.Peers == nil {
		c.Peers = map[string]*egressPeer{}
	}
	for key, peer := range c.Peers {
		if peer == nil {
			delete(c.Peers, key)
		}
	}
}

// egressPeer は覚えた相手 1 組（利用者・種類・番号・相手）。時刻は端末の時計。
type egressPeer struct {
	User  string `json:"user"`
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	// Peer は覚える単位の相手（外は 203.0.113.0/24 の形、中は番地そのもの）。相手ごとに分けずに届く分では空。
	Peer string `json:"peer"`
	// IP・Program は、最後に見えた番地とプログラムの名前。
	IP      string `json:"ip,omitempty"`
	Program string `json:"program,omitempty"`
	Inside  bool   `json:"inside,omitempty"`

	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Max は、Hours に無い時間の中での 1 時間の最大（バイト）。
	Max   int64        `json:"max,omitempty"`
	Hours []egressHour `json:"hours,omitempty"`
	// Span は、何時間分かが 1 件になって届いた量のうち、一番新しい物。1 時間の最大とは比べない。
	Span *egressSpan `json:"span,omitempty"`
}

// grouped は、相手ごとに分けずに量だけを数えた行か。
func (p *egressPeer) grouped() bool { return p.Peer == "" }

// egressSpan は、At から Hours 時間分の量。
type egressSpan struct {
	At    time.Time `json:"at"`
	Hours int64     `json:"hours"`
	Bytes int64     `json:"bytes"`
}

// egressHour は、ある 1 時間に出た量。Hours には届いた順に並べる。
type egressHour struct {
	At    time.Time `json:"at"`
	Bytes int64     `json:"bytes"`
}

// max は、これまでに見た 1 時間の最大。
func (p *egressPeer) max() int64 {
	most := p.Max
	for _, h := range p.Hours {
		most = max(most, h.Bytes)
	}
	return most
}

// known は、覚えている相手の数（相手を分けない行は数えない）。
func (c *egressCurrent) known() int {
	n := 0
	for _, p := range c.Peers {
		if !p.grouped() {
			n++
		}
	}
	return n
}

// egressFresh は、網の中の初めての相手を見た時刻。
type egressFresh struct {
	At   time.Time `json:"at"`
	User string    `json:"user"`
	IP   string    `json:"ip"`
}

// ---- 置き場 ----

type egressPaths = watchPaths

func egressRoot() string { return egressWatch.root() }

func egressPathsFor(agentID string) (egressPaths, error) { return egressWatch.paths(agentID) }

func readEgressCurrent(p egressPaths, agentID string) (*egressCurrent, error) {
	return readWatchTable[egressCurrent, egressLogRow](p, agentID)
}

func (c *egressCurrent) save(p egressPaths) error { return saveWatchTable(p, c) }

// ---- 記録 ----

// egressLogRow は記録 1 行。event が status の行は、数えられているかが変わったこと。
type egressLogRow struct {
	ReceivedAt time.Time `json:"received_at"`
	ID         string    `json:"id,omitempty"`
	TS         time.Time `json:"ts"`
	Event      string    `json:"event"`
	Hour       time.Time `json:"hour,omitzero"`
	Hours      int64     `json:"hours,omitempty"`
	User       string    `json:"user,omitempty"`
	Proto      string    `json:"proto,omitempty"`
	IP         string    `json:"ip,omitempty"`
	Port       int       `json:"port,omitempty"`
	Program    string    `json:"program,omitempty"`
	Packets    int64     `json:"packets,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	Peers      int64     `json:"peers,omitempty"`
	NewPeers   int64     `json:"new_peers,omitempty"`
	Hosts      int64     `json:"hosts,omitempty"`
	Ports      int64     `json:"ports,omitempty"`
	Inside     int64     `json:"inside,omitempty"`
	Users      int64     `json:"users,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Status     string    `json:"status,omitempty"`
}

// saveAgentEgress は報告 1 通の egress を取り込む（watch_log.go の save）。
func saveAgentEgress(cfg *config.AppConfig, record agentReportRecord) error {
	return egressWatch.save(cfg, record)
}

// trim は、持っておく数と長さを超えた分を落とす。
func (c *egressCurrent) trim(received time.Time) {
	c.Fresh = slices.DeleteFunc(c.Fresh, func(f egressFresh) bool { return received.Sub(f.At) > egressMaxLate })
	if over := len(c.Fresh) - egressFreshKeep; over > 0 {
		c.Fresh = append([]egressFresh(nil), c.Fresh[over:]...)
	}
	c.watchNotes.trim(received)
}
