package monitor

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 外へ出た通信の記録から出す通知の rule ID。
const (
	ruleEgressNewPeer = "egress_new_peer"
	ruleEgressVolume  = "egress_volume"
	ruleEgressScan    = "egress_scan"
	ruleEgressGap     = "egress_gap"
)

// EgressAlertRuleIDs は EgressAlertDigests が出す rule ID（登録に使う）。1 通の中でも、この順に並べる。
var EgressAlertRuleIDs = []string{ruleEgressScan, ruleEgressVolume, ruleEgressNewPeer, ruleEgressGap}

// 気づいたことの種類。
const (
	egressNews    = "new_peers" // 覚え終わったあとの、初めての相手（報告 1 通で 1 つ）
	egressLearned = watchLearned
	egressWide    = "wide"   // 端末がまとめて送ったが、外の、ふつうの番号の相手だけ（egress_learn.go の burst）
	egressVolume  = "volume" // いつもより多い
	egressBurst   = "burst"  // 端末が、多すぎてまとめて送った
	egressSweep   = "sweep"  // 網の中の初めての相手が、短い時間に多い

	// ここから下は抜け（watch_state.go）。
	egressRecount    = watchRecount
	egressBlind      = watchBlind
	egressAbsent     = watchAbsent
	egressFull       = watchFull
	egressOmitted    = watchOmitted
	egressUnreadable = watchUnreadable
	egressTableFull  = watchTableFull
	egressTableLost  = watchTableLost
	egressTooMany    = watchTooMany
)

const (
	// egressNotifyPeers は、1 通に並べる相手の数。
	egressNotifyPeers  = 5
	egressMessageRunes = watchMessageRunes
)

type egressNotice = watchNotice

type egressNoticePeer struct {
	User    string    `json:"user,omitempty"`
	Proto   string    `json:"proto"`
	Port    int       `json:"port,omitempty"`
	IP      string    `json:"ip,omitempty"`
	Program string    `json:"program,omitempty"`
	Inside  bool      `json:"inside,omitempty"`
	Packets int64     `json:"packets,omitempty"`
	Bytes   int64     `json:"bytes,omitempty"`
	At      time.Time `json:"at"`
}

func egressRule(n *egressNotice) string {
	switch n.Kind {
	case egressNews, egressWide, egressLearned:
		return ruleEgressNewPeer
	case egressVolume:
		return ruleEgressVolume
	case egressBurst, egressSweep:
		return ruleEgressScan
	}
	return ruleEgressGap
}

// EgressAlertDigests は、外へ出た通信で気づいたことから、端末 1 台につき 1 通の知らせを作る。
//
//   - egress_new_peer: 覚え終わったあとの、初めての相手。覚え終わったことも 1 回知らせる
//   - egress_volume: 1 時間の量が、その相手のこれまでの最大の 5 倍と 50 MB の大きい方を超えた
//   - egress_scan: 短い時間に、多くの新しい相手へつなごうとした。覚えている間も知らせる
//   - egress_gap: 数える仕組みや記録に抜けがある。覚えている間も知らせる
//
// 気づくのは報告を受けた時（egress_learn.go）で、ここは残っている物を読んで文にするだけ。
func EgressAlertDigests(cfg *config.AppConfig, status alerts.DigestStatus) ([]alerts.Digest, error) {
	return watchDigests(cfg, egressLogName, func(agentID string, now time.Time) (alerts.Digest, error) {
		p, err := egressPathsFor(agentID)
		if err != nil {
			return alerts.Digest{}, err
		}
		var notices []*egressNotice
		peers := 0
		cur, err := readEgressCurrent(p, agentID)
		switch {
		case errors.Is(err, errWatchCorrupt):
			notices = []*egressNotice{watchLostNotice(now)}
		case err != nil:
			return alerts.Digest{}, err
		case cur == nil:
			return alerts.Digest{}, nil // egress を送っていない端末
		default:
			notices, peers = append(cur.Notices, cur.ongoing(now)...), cur.known()
		}
		// 1 時間に送る数は、設定の変化の知らせ（Group = 端末の ID）と別に数える。どちらかであふれさせて、
		// もう片方（鍵の変化など）を待たせられないように。
		return watchDigest(cfg, agentID, agentID+" egress", now, status, notices, EgressAlertRuleIDs, egressRule,
			func(label string, tell []*egressNotice, waited bool) string {
				return watchMessage(tell, waited, func(shown int) string { return egressDigestText(label, peers, tell, shown) })
			}), nil
	})
}

// ---- 文 ----
// egressDigestText は、相手を shown 組まで並べた 1 通を作る。
func egressDigestText(label string, peers int, notices []*egressNotice, shown int) string {
	var scans, volumes, news, wides, learned, gaps []*egressNotice
	for _, n := range notices {
		switch n.Kind {
		case egressBurst, egressSweep:
			scans = append(scans, n)
		case egressVolume:
			volumes = append(volumes, n)
		case egressNews:
			news = append(news, n)
		case egressWide:
			wides = append(wides, n)
		case egressLearned:
			learned = append(learned, n)
		default:
			gaps = append(gaps, n)
		}
	}
	// 並べる相手は、量の多い相手と初めての相手を合わせて shown 組まで。
	volumesShown := min(len(volumes), shown)
	if len(news) > 0 {
		volumesShown = min(volumesShown, max(shown/2, 1))
	}
	lines := min(watchNotifyLines, shown)

	var parts []string
	from := func(particle string) string { // どの端末かは、1 通の初めにだけ書く
		if len(parts) == 0 {
			return label + particle
		}
		return ""
	}
	if len(scans) > 0 {
		parts = append(parts, from("で、")+"ほかの機械を調べて回るような動きがあります: "+egressLines(scans, lines))
	}
	if len(volumes) > 0 {
		sort.SliceStable(volumes, func(i, j int) bool { return volumes[i].Bytes > volumes[j].Bytes })
		parts = append(parts, from("から、")+"いつもより多い通信が出ました: "+egressLines(volumes, volumesShown))
	}
	if len(learned) > 0 { // 設定で期間を何度も変えたときだけ、2 つ以上になる
		parts = append(parts, from("の、")+egressNoticeText(learned[len(learned)-1]))
	}
	if len(news) > 0 {
		parts = append(parts, egressNewsText(from("から、"), peers, news, max(shown-volumesShown, 1)))
	}
	if len(wides) > 0 {
		parts = append(parts, from("で、")+egressLines(wides, lines))
	}
	if len(gaps) > 0 {
		parts = append(parts, from("の、")+"外へ出た通信の記録に抜けがあります: "+egressLines(gaps, lines))
	}
	return strings.Join(parts, "。")
}

func egressLines(notices []*egressNotice, shown int) string {
	return watchLines(notices, shown, egressNoticeText)
}

// egressNewsText は、いくつかの報告に分かれて分かった初めての相手を、1 つの文にする。
func egressNewsText(from string, known int, news []*egressNotice, shown int) string {
	total := int64(0)
	var peers []egressNoticePeer
	late := false
	since := news[0].Since
	for _, n := range news {
		total += n.Count
		peers = append(peers, n.Peers...)
		late = late || n.At.Sub(n.Since) > staleValueMargin
		if n.Since.Before(since) {
			since = n.Since
		}
	}
	sortEgressNews(peers)
	text := ""
	if total == 1 && len(peers) == 1 {
		text = fmt.Sprintf("%s初めての相手に通信が出ました: %s（%s）。%s", from, peers[0].address(), peers[0].who(), peers[0].amount())
	} else {
		var lines []string
		for _, p := range peers[:min(len(peers), shown)] {
			lines = append(lines, fmt.Sprintf("%s（%s、%s）", p.address(), p.who(), p.amount()))
		}
		text = fmt.Sprintf("%s初めての相手 %s 組に通信が出ました: %s", from, egressNumber(total), strings.Join(lines, "、"))
		if rest := total - int64(len(lines)); rest > 0 {
			text += fmt.Sprintf("、ほか %s 組", egressNumber(rest))
		}
	}
	text += fmt.Sprintf("。覚えている相手は %s 組です", egressNumber(int64(known)))
	if late {
		text += "。見た時刻は " + egressWhen(since) + " からで、この報告はあとから届きました"
	}
	return text
}

// egressNoticeText は、気づいたこと 1 つの文（どの端末かは入れない。知らせと画面の両方が使う）。
func egressNoticeText(n *egressNotice) string {
	at := egressWhen(n.Since)
	switch n.Kind {
	case egressNews:
		var lines []string
		for _, p := range n.Peers {
			lines = append(lines, fmt.Sprintf("%s（%s、%s）", p.address(), p.who(), p.amount()))
		}
		text := fmt.Sprintf("初めての相手 %s 組: %s", egressNumber(n.Count), strings.Join(lines, "、"))
		if rest := n.Count - int64(len(lines)); rest > 0 {
			text += fmt.Sprintf("、ほか %s 組", egressNumber(rest))
		}
		return text
	case egressLearned:
		return fmt.Sprintf("外へ出る通信の相手を覚え終わりました（%s 組）。ここからは、初めての相手に通信が出たら知らせます", egressNumber(n.Count))
	case egressVolume:
		before := "これまでは、量の記録がありません"
		if n.Before > 0 {
			before = "これまでの最大は " + egressSize(n.Before)
		}
		text := ""
		for _, p := range n.Peers {
			text = fmt.Sprintf("%s（%s）へ ", p.address(), p.who())
			if p.IP == "" {
				text = p.group() + "が、"
			}
		}
		return fmt.Sprintf("%s%s からの 1 時間に %s（%s）", text, at, egressSize(n.Bytes), before)
	case egressBurst:
		who := egressUserName(n.User, 24) + " が "
		if n.Users > 0 {
			who = egressNumber(n.Users) + " 人の利用者を合わせて、"
		}
		text := fmt.Sprintf("%s1 分のうちに、新しい相手 %s 組へつなごうとしました（", who, egressNumber(n.Count))
		if n.Times > 1 {
			text = fmt.Sprintf("%s%s 回くり返して、新しい相手、合わせて %s 組へつなごうとしました（", who, egressNumber(n.Times), egressNumber(n.Count))
		}
		if n.Inside > 0 {
			text += fmt.Sprintf("うち家や会社の網の中が %s 組、", egressNumber(n.Inside))
		}
		return text + fmt.Sprintf("違う相手 %s・番号 %s 種類、%s）", egressNumber(n.Hosts), egressNumber(n.Ports), at)
	case egressWide:
		who := egressUserName(n.User, 24) + " が"
		if n.Users > 0 {
			who = egressNumber(n.Users) + " 人の利用者を合わせて、"
		}
		text := fmt.Sprintf("%s短い時間に、外の %s の相手へつなぎました", who, egressNumber(n.Hosts))
		if n.Times > 1 {
			text = fmt.Sprintf("%s短い時間に、%s 回くり返して、外の新しい相手、合わせて %s 組へつなぎました", who, egressNumber(n.Times), egressNumber(n.Count))
		}
		return fmt.Sprintf("%s（%s、%s）", text, egressPorts(n.PortList), at)
	case egressSweep:
		return fmt.Sprintf("%s が 10 分のうちに、家や会社の網の中の新しい相手 %s 台へつなごうとしました（%s から）", egressUserName(n.User, 24), egressNumber(n.Hosts), at)
	}
	return egressWords.gapText(n)
}

var egressWords = watchWords{
	counted:   "通信",
	report:    "通信の報告",
	full:      "端末の数える表がいっぱいになり、一部は相手が分からず、量だけを数えました",
	tableFull: "覚えられる相手の数がいっぱいです。覚えられなかった通信が %s 件あり、初めての相手でも知らせられません",
	tableLost: "覚えた相手の表が読めなくなったので、初めから覚え直します。覚え終わるまで、初めての相手を知らせられません",
	tooMany:   "。画面で、最近の相手を確かめてください",
	reason:    egressReason,
}

// egressReasons は、送る係が記録のファイルを読めなかった時の文（の始まり）と、その説明。
var egressReasons = watchReasons{
	{"vps.egress_file is not set", "端末の設定に、数えた記録の置き場が書いてありません"},
	{"egress file is not usable", "数えた記録のファイルが無いか、持ち主や権限が違います"},
	{"egress file", "数えた記録のファイルを読めません"},
}

func egressReason(code string) string { return egressReasons.text(code) }

// egressPortWords は、よく使う番号の、何のための番号か。udp は、書いてある物だけ。
var egressPortWords = map[string]map[int]string{
	"tcp": {
		22: "遠隔操作", 53: "名前引き", 80: "Web", 443: "Web", 25: "メール", 465: "メール", 587: "メール",
		445: "ファイル共有", 3306: "データベース", 5432: "データベース", 3389: "遠隔画面",
	},
	"udp": {53: "名前引き", 123: "時刻合わせ", 443: "Web", 3389: "遠隔画面"},
}

// egressPorts は、「番号は 443（Web）だけ」の形。
func egressPorts(ports []int) string {
	var names []string
	for _, port := range ports {
		word := nonEmpty(egressPortWords["tcp"][port], egressPortWords["udp"][port])
		names = append(names, fmt.Sprintf("%d（%s）", port, word))
	}
	if len(names) == 1 {
		return "番号は " + names[0] + "だけ"
	}
	return "番号は " + strings.Join(names, "と ")
}

// address は「203.0.113.5 の 443 番」の形。
func (p egressNoticePeer) address() string {
	host := p.IP
	switch {
	case host == "":
		return egressGroupLabel(p.Program)
	case p.Inside:
		host += "（家や会社の網の中）"
	}
	switch {
	case p.Proto == "icmp" || p.Proto == "icmpv6":
		return host + " への ping など"
	case p.Proto != "tcp" && p.Proto != "udp":
		return host + "（" + p.Proto + "）"
	case p.Port == 0:
		return host + " の番号が分からない口"
	case egressPortWords[p.Proto][p.Port] != "":
		return fmt.Sprintf("%s の %d 番（%s）", host, p.Port, egressPortWords[p.Proto][p.Port])
	case p.Proto == "udp":
		return fmt.Sprintf("%s の %d 番（UDP）", host, p.Port)
	}
	return fmt.Sprintf("%s の %d 番", host, p.Port)
}

// group は、相手を分けない行の呼び名（利用者が分かれば添える）。
func (p egressNoticePeer) group() string {
	if p.User == "" {
		return p.address()
	}
	return p.address() + "（" + p.who() + "）"
}

// who は「利用者・プログラム」。
func (p egressNoticePeer) who() string {
	who := egressUserName(p.User, 24)
	if p.Program != "" && p.IP != "" {
		who += "・" + egressName(p.Program, 24)
	}
	return who
}

func (p egressNoticePeer) amount() string {
	return egressNumber(p.Packets) + " 回・" + egressSize(p.Bytes)
}

// egressWhen は、端末で起きた時刻の短い形（日本時間）。
func egressWhen(t time.Time) string {
	if t.IsZero() {
		return "時刻不明"
	}
	return t.In(heartdesk.JST()).Format("1/2 15:04")
}

// egressMinutes は、長さを「60 分」「3 時間」「2 日」の形にする。
func egressMinutes(n int64) string {
	switch {
	case n < 180:
		return egressNumber(n) + " 分"
	case n < 72*60:
		return egressNumber(n/60) + " 時間"
	}
	return egressNumber(n/(24*60)) + " 日"
}

// egressSize は、量を人が読む形にする（3 KB・320 MB・1.5 GB）。
func egressSize(n int64) string {
	const kb, mb, gb, tb = int64(1) << 10, int64(1) << 20, int64(1) << 30, int64(1) << 40
	switch {
	case n < kb:
		return fmt.Sprintf("%d バイト", n)
	case n < mb:
		return fmt.Sprintf("%d KB", n/kb)
	case n < gb:
		return fmt.Sprintf("%d MB", n/mb)
	case n < tb:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	}
	return egressNumber(n/tb) + " TB"
}

// egressNumber は、3 桁ごとに区切った数。
func egressNumber(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
