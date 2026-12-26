package monitor

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 家の網の記録から出す通知の rule ID。
const (
	ruleLanSweep     = "lan_sweep"
	ruleLanKnock     = "lan_knock"
	ruleLanNewDevice = "lan_new_device"
	ruleLanGap       = "lan_gap"
)

// LanAlertRuleIDs は LanAlertDigests が出す rule ID（登録に使う）。1 通の中でも、この順に並べる。
var LanAlertRuleIDs = []string{ruleLanSweep, ruleLanKnock, ruleLanNewDevice, ruleLanGap}

// lanGroup は、家の網の知らせの、前の 1 通からあける時間などを数える単位。
func lanGroup(agentID string) string { return agentID + " " + lanCollector }

func lanRule(n *watchNotice) string {
	switch n.Kind {
	case lanEventSweep:
		return ruleLanSweep
	case lanEventKnock:
		return ruleLanKnock
	case lanEventNewDevice, watchLearned:
		return ruleLanNewDevice
	}
	return ruleLanGap
}

// LanAlertDigests は、家の網で気づいたことから、サーバー 1 台につき 1 通の知らせを作る。
//
//   - lan_sweep: 1 台の機器が、15 分か 1 日のうちに、多くの番地を探した
//   - lan_knock: 1 台の機器が、このサーバーの使っていない入り口をたたいた（乗っ取りに使われやすい番号か、3 つ以上）
//   - lan_new_device: 覚え終わったあとの、台帳に無い機器。覚え終わったことも 1 回知らせる
//   - lan_gap: 数える仕組みや記録に抜けがある
func LanAlertDigests(cfg *config.AppConfig, status alerts.DigestStatus) ([]alerts.Digest, error) {
	return watchDigests(cfg, lanLogName, func(agentID string, now time.Time) (alerts.Digest, error) {
		p, err := lanWatch.paths(agentID)
		if err != nil {
			return alerts.Digest{}, err
		}
		var notices []*watchNotice
		cur, err := readWatchTable[lanCurrent, lanLogRow](p, agentID)
		switch {
		case errors.Is(err, errWatchCorrupt):
			notices = []*watchNotice{watchLostNotice(now)}
		case err != nil:
			return alerts.Digest{}, err
		case cur == nil:
			return alerts.Digest{}, nil // lan_watch を送っていない端末
		default:
			notices = append(cur.Notices, cur.ongoing(now)...)
		}
		return watchDigest(cfg, agentID, lanGroup(agentID), now, status, notices, LanAlertRuleIDs, lanRule,
			func(label string, tell []*watchNotice, waited bool) string {
				return watchMessage(tell, waited, func(shown int) string { return lanDigestText(label, tell, shown) })
			}), nil
	})
}

// ---- 文 ----

// lanDigestText は、機器を shown 台まで並べた 1 通を作る。
func lanDigestText(label string, notices []*watchNotice, shown int) string {
	byRule := map[string][]*watchNotice{}
	var learned *watchNotice
	for _, n := range notices {
		if n.Kind == watchLearned { // 設定で期間を何度も変えたときだけ、2 つ以上になる
			learned = n
			continue
		}
		byRule[lanRule(n)] = append(byRule[lanRule(n)], n)
	}
	lines := min(watchNotifyLines, shown)
	var parts []string
	from := func(particle string) string { // どのサーバーかは、1 通の初めにだけ書く
		if len(parts) == 0 {
			return label + particle
		}
		return ""
	}
	if list := lanMerge(byRule[ruleLanSweep]); len(list) > 0 {
		parts = append(parts, from("の")+"家の網で、ほかの機器を調べて回るような動きがあります: "+watchLines(list, lines, lanNoticeText))
	}
	if list := lanMerge(byRule[ruleLanKnock]); len(list) > 0 {
		parts = append(parts, from("の、")+"使っていない入り口をたたいた機器があります: "+watchLines(list, lines, lanNoticeText))
	}
	if learned != nil {
		parts = append(parts, from("の、")+lanNoticeText(learned))
	}
	if list := lanMerge(byRule[ruleLanNewDevice]); len(list) > 0 {
		parts = append(parts, from("の")+"家の網に、"+lanNewDevicesText(list, shown))
	}
	if list := lanFullOnce(byRule[ruleLanGap]); len(list) > 0 {
		parts = append(parts, from("の、")+"家の網の見張りに抜けがあります: "+watchLines(list, lines, lanNoticeText))
	}
	return strings.Join(parts, "。")
}

// lanMerge は、同じ機器の気づきを 1 つにまとめる（1 通の中に、同じ機器を何度も並べない）。名前の無い物
// （台数だけが届いた、台帳に無い機器）は、台数を足す。台帳にある機器を先に並べる（うその固有番号が多い時に、
// 「ほか ◯ 件」に隠れないように）。
func lanMerge(notices []*watchNotice) []*watchNotice {
	var out []*watchNotice
	for _, n := range notices {
		i := slices.IndexFunc(out, func(old *watchNotice) bool { return old.Device == n.Device })
		if i < 0 {
			one := *n
			one.Times, one.PortList = 1, slices.Clone(n.PortList)
			out = append(out, &one)
			continue
		}
		old := out[i]
		old.Times++
		if n.Since.Before(old.Since) {
			old.Since = n.Since
		}
		if n.Hosts > old.Hosts {
			old.Hosts, old.Minutes = n.Hosts, n.Minutes
		}
		old.DeviceKind = nonEmpty(old.DeviceKind, n.DeviceKind)
		old.PortList = append(old.PortList, n.PortList...)
		slices.Sort(old.PortList)
		old.PortList = slices.Compact(old.PortList)
		old.Ports = max(old.Ports, n.Ports, int64(len(old.PortList)))
		old.Count += n.Count
		old.Random = old.Random || n.Random
	}
	slices.SortStableFunc(out, func(a, b *watchNotice) int {
		switch ua, ub := lanUnlisted(a.Device), lanUnlisted(b.Device); {
		case ua == ub:
			return 0
		case ub:
			return -1
		}
		return 1
	})
	return out
}

// lanFullOnce は、「数えきれなかった」を 1 つだけ残す（日をまたいで続くと、日ごとに 1 つずつある）。
func lanFullOnce(notices []*watchNotice) []*watchNotice {
	told := false
	return slices.DeleteFunc(slices.Clone(notices), func(n *watchNotice) bool {
		again := told && n.Kind == watchFull
		told = told || n.Kind == watchFull
		return again
	})
}

// lanNewDevicesText は、いくつかの出来事に分かれて届いた、台帳に無い機器を 1 つの文にする。
func lanNewDevicesText(notices []*watchNotice, shown int) string {
	total, names, random := int64(0), []string{}, false
	since := notices[0].Since
	for _, n := range notices {
		total += max(n.Count, 1)
		if n.Since.Before(since) {
			since = n.Since
		}
		if n.Device != "" && len(names) < shown {
			names = append(names, egressName(n.Device, 32))
			random = random || n.Random
		}
	}
	text := "台帳に無い機器がつながりました"
	if total > 1 {
		text = fmt.Sprintf("台帳に無い機器が %s 台つながりました", egressNumber(total))
	}
	if len(names) > 0 {
		text += ": " + strings.Join(names, "、")
		if rest := total - int64(len(names)); rest > 0 {
			text += fmt.Sprintf("、ほか %s 台", egressNumber(rest))
		}
	}
	text += "（" + egressWhen(since) + "）"
	if random {
		text += "。" + lanRandomNote
	}
	return text
}

const lanRandomNote = "スマホが番号を変えただけのことがあります"

// lanNoticeText は、気づいたこと 1 つの文（どのサーバーかは入れない。知らせと画面の両方が使う）。
func lanNoticeText(n *watchNotice) string {
	at := egressWhen(n.Since)
	who := lanDeviceName(n.Device, n.DeviceKind)
	switch n.Kind {
	case lanEventSweep:
		in := egressNumber(n.Minutes) + " 分のうちに"
		switch n.Minutes {
		case 0:
			in = "短い間に"
		case 24 * 60: // ゆっくりした動き
			in = "1 日のうちに"
		}
		if n.Times > 1 {
			return fmt.Sprintf("%s が、多い時は%s、家の網の %s の番地を探しました（%s から %s 回）", who, in, egressNumber(n.Hosts), at, egressNumber(n.Times))
		}
		return fmt.Sprintf("%s が、%s、家の網の %s の番地を探しました（%s）", who, in, egressNumber(n.Hosts), at)
	case lanEventKnock:
		return fmt.Sprintf("%s が、%sへつなごうとしました（%s）", who, lanPorts(n.PortList, n.Ports), at)
	case lanEventNewDevice:
		return lanNewDevicesText([]*watchNotice{n}, 1)
	case watchLearned:
		return fmt.Sprintf("家の網の機器を覚え終わりました（台帳 %s 台・台帳に無い %s 台）。ここからは、台帳に無い機器がつながったら知らせます", egressNumber(n.Listed), egressNumber(n.Count))
	}
	return lanWords.gapText(n)
}

var lanWords = watchWords{
	counted:   "家の網の動き",
	report:    "家の網の報告",
	full:      "数えきれなかった分があります。その間の動きは、一部が見えていません",
	tableFull: "覚えられる機器の数がいっぱいです。機器ごとの数に入れられなかった出来事が %s 件あります",
	tableLost: "家の網の記録が読めなくなったので、初めから覚え直します。覚え終わるまで、台帳に無い機器を知らせられません",
	reason:    lanReason,
}

// lanReasons は、家の網の見張りだけの、数えられていない理由。
var lanReasons = watchReasons{
	{"no_interface", "家の網につながる口が見つかりません"},
	{"devices_failed", "機器の台帳を読めないので、どの機器の動きも知らせられません"},
	{"vps.lan_file is not set", "端末の設定に、数えた記録の置き場が書いてありません"},
	{"LAN file is not usable", "数えた記録のファイルが無いか、持ち主や権限が違います"},
	{"LAN file", "数えた記録のファイルを読めません"},
}

func lanReason(code string) string { return lanReasons.text(code) }

var lanKindLabels = map[string]string{"appliance": "家電", "phone": "スマホ", "pc": "PC", "router": "ルーター"}

// lanKindLabel は、機器の種類の呼び名。知らない種類は、届いたまま添える。
func lanKindLabel(device, kind string) string {
	switch {
	case lanUnlisted(device):
		return "台帳に無い機器"
	case lanKindLabels[kind] != "":
		return lanKindLabels[kind]
	case kind != "":
		return "機器（" + egressName(kind, 16) + "）"
	}
	return "機器"
}

func lanDeviceName(device, kind string) string {
	return lanKindLabel(device, kind) + " " + egressName(device, 32)
}

// lanPortWords は、家の網でたたかれやすい番号の、何のための番号か。ここに無い番号は、外へ出た通信と同じ言葉を使う。
var lanPortWords = map[int]string{
	23: "古い遠隔操作", 2323: "古い遠隔操作", 135: "Windows の遠隔管理", 139: "ファイル共有", 1433: "データベース",
	5555: "Android の遠隔操作", 5900: "遠隔画面", 5985: "Windows の遠隔操作", 6379: "データベース", 7547: "ルーターの遠隔管理",
}

// lanPorts は、「23 番（古い遠隔操作）と 3389 番（遠隔画面）」の形。total は、並べていない分も入れた数。
func lanPorts(ports []int, total int64) string {
	var names []string
	for _, port := range ports[:min(len(ports), egressNotifyPeers)] {
		name := fmt.Sprintf("%d 番", port)
		if word := nonEmpty(lanPortWords[port], egressPortWords["tcp"][port]); word != "" {
			name += "（" + word + "）"
		}
		names = append(names, name)
	}
	if rest := total - int64(len(names)); rest > 0 {
		names = append(names, fmt.Sprintf("ほか %s 個の番号", egressNumber(rest)))
	}
	return strings.Join(names, "・")
}
