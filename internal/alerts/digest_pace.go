package alerts

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// 1 日に送る数に、全部のサーバーを合わせた上限のある知らせ。
//
// LINE の公式アカウントの無料の枠は、月に 200 通。外へ出た通信と家の網の知らせで使い切ると、鍵の変化の知らせ
// まで届かなくなる。そこで、合わせて 1 日 5 通（月に 155 通）までにして、残りを空けておく。
//
// 上限で送れなかった分は捨てず、次に送れる時の 1 通へ入れる。知らせの種類が違っても、長く待った分から先に送る。
//
// 2 台の中央では、控える側も、控えた 1 通を「送った」と数える（数え方がそろう）。それでも、評価する時刻の
// 違いで、片方が「送った」、もう片方が「上限で待たせている」になることがある。そのままだと、相手が止まった
// ときにどちらからも届かないので、待たせている知らせの印を /healthz/duty で渡し、控えた側が見分ける（peer.go）。

// digestPace は、送る数を合わせて数えるルールの組。
type digestPace struct {
	name  string
	rules []string
	// every は、同じ端末（Group）の前の 1 通からあける時間。perDay は、全部の端末を合わせて 1 日に送る数。
	every  time.Duration
	perDay int
	// perServer は、そのうち 1 台で使える数（外へ出た通信と家の網を合わせて）、perSide は、片方の側（sides）だけの通に使える数（0 なら決めない）。
	// 入り込まれた 1 台が騒いで、ほかの端末の知らせを次の日に回せないように、また「抜け」やメモリ・ディスクの
	// 知らせが続いて「調べて回る動き」を次の日に回さないように、perDay より小さくする。側を 3 つ以上に分けると、
	// 「調べて回る動き」でない側だけで perDay を使い切れてしまう。
	perServer, perSide int
	sides              [][]string // 初めの側が「調べて回る動き」（openSide を見る）
}

var digestPaces = []digestPace{
	{name: "quiet", rules: []string{"egress_new_peer", "egress_volume", "lan_new_device"}, every: 12 * time.Hour, perDay: 2},
	{name: "urgent", rules: []string{"egress_scan", "egress_gap", "lan_sweep", "lan_knock", "lan_gap", RuleAgentResourceHigh}, perDay: 3, perServer: 2, perSide: 2,
		sides: [][]string{{"egress_scan", "lan_sweep", "lan_knock"}, {"egress_gap", "lan_gap", RuleAgentResourceHigh}}},
}

// side は、ruleIDs が全部同じ側の物なら、その側の名前（初めのルール）を返す。両方が入っていれば空。
func (p digestPace) side(ruleIDs []string) string {
	for _, side := range p.sides {
		if len(ruleIDs) > 0 && !slices.ContainsFunc(ruleIDs, func(id string) bool { return !slices.Contains(side, id) }) {
			return side[0]
		}
	}
	return ""
}

const (
	// paceDayStarts は、1 日の区切り（日本の時刻の朝 8 時）。待たせた分が、夜中に届かないように。
	paceDayStarts = 8 * time.Hour
	// paceTagsPerRule は、待たせている 1 台のルールごとに覚える印の数（早い方から）。2 台の中央に届く順番が
	// 入れ替わっても見分けられるように、1 つだけにしない。
	paceTagsPerRule = 5
	// paceTagsMax は、/healthz/duty で渡す印の数の上限（返事が、相手の読む量を超えないように）。
	paceTagsMax = 100
)

// paceOf は、ルールの組を返す。上限の無いルールなら false。
func paceOf(ruleID string) (digestPace, bool) {
	for _, p := range digestPaces {
		if slices.Contains(p.rules, ruleID) {
			return p, true
		}
	}
	return digestPace{}, false
}

// PaceState は、1 つの組の、送った数と待たせている端末。
type PaceState struct {
	// Day は数えている日（paceDay）、Sent はその日に送った数。Groups はそのうちの端末ごとの数（端末の ID）、Alone は、
	// 片方の側だけだった通の、側ごとの数（名前は、その側の初めのルール）。
	Day    string         `json:"day,omitempty"`
	Sent   int            `json:"sent,omitempty"`
	Groups map[string]int `json:"groups,omitempty"`
	Alone  map[string]int `json:"alone,omitempty"`
	// Last は端末ごとの、前に送った時刻。Waiting は端末ごとの、待たせている分。
	Last    map[string]time.Time `json:"last,omitempty"`
	Waiting map[string]PaceWait  `json:"waiting,omitempty"`
}

// PaceWait は、上限のために待たせている 1 台分。Tags は、待たせている観測の印（早い方からいくつか）。
type PaceWait struct {
	Since time.Time `json:"since"`
	Tags  []string  `json:"tags,omitempty"`
}

// digestTag は観測の印の短い形（もう 1 台の中央と比べるだけに使う）。
func digestTag(item DigestItem) string { return digestKey(item.RuleID, item.ID)[:12] }

// paceDay は、now が入る日を返す。
func paceDay(now time.Time) string {
	return now.In(heartdesk.JST()).Add(-paceDayStarts).Format("2006-01-02")
}

func (s *AlertState) pace(name string) *PaceState {
	p := s.DigestPaces[name]
	if p == nil {
		p = &PaceState{}
		s.DigestPaces[name] = p
	}
	if p.Groups == nil {
		p.Groups = map[string]int{}
	}
	for group, n := range p.Groups { // 前の版は「<端末の ID> egress」の名前で数えていた
		if server, old := strings.CutSuffix(group, " egress"); old {
			delete(p.Groups, group)
			p.Groups[server] += n
		}
	}
	if p.Alone == nil {
		p.Alone = map[string]int{}
	}
	if p.Last == nil {
		p.Last = map[string]time.Time{}
	}
	if p.Waiting == nil {
		p.Waiting = map[string]PaceWait{}
	}
	return p
}

// waitingSince は、ruleID の知らせを、group がいつから待たされているかを返す（待っていなければゼロ値）。
func (s *AlertState) waitingSince(ruleID, group string) time.Time {
	if p, ok := paceOf(ruleID); ok && s.DigestPaces[p.name] != nil {
		return s.DigestPaces[p.name].Waiting[group].Since
	}
	return time.Time{}
}

// open は、d のうち ruleIDs の 1 通をいま送ってよいか。
func (s *PaceState) open(p digestPace, d Digest, ruleIDs []string, now time.Time) bool {
	if s.Day == paceDay(now) {
		if s.Sent >= p.perDay || (p.perServer > 0 && s.Groups[d.server()] >= p.perServer) {
			return false
		}
		if side := p.side(ruleIDs); side != "" && s.Alone[side] >= p.perSide && !s.openSide(p, side, d) {
			return false
		}
	}
	last, sent := s.Last[d.Group]
	since := now.Sub(last)
	return !sent || since < 0 || since >= p.every // 時計が戻っていたら待たせない
}

// openSide は、側の上限を見ないでよいか。「調べて回る動き」の、その日まだ 1 通も出していないサーバーの 1 通目。
// 家の機器が何度か騒いだだけで、ほかのサーバーの同じ知らせが次の日に回らないように。
func (s *PaceState) openSide(p digestPace, side string, d Digest) bool {
	return side == p.sides[0][0] && s.Groups[d.server()] == 0
}

func (s *PaceState) sent(p digestPace, d Digest, ruleIDs []string, now time.Time) {
	if day := paceDay(now); s.Day != day {
		s.Day, s.Sent, s.Groups, s.Alone = day, 0, map[string]int{}, map[string]int{}
	}
	s.Sent++
	s.Groups[d.server()]++
	if side := p.side(ruleIDs); side != "" {
		s.Alone[side]++
	}
	s.Last[d.Group] = now
	delete(s.Waiting, d.Group)
}

// duePaces は、d のルールのうち、いま送ってよい物を返す。上限で送れない物は、待たせていると残す。
// waited は、送ってよい物の中に、待たせていた分があるか。reaches は、そのルールに送り先があるか。
func (s *AlertState) duePaces(d Digest, now time.Time, reaches func(ruleID string) bool) (due []string, waited bool) {
	due = digestRules(d.Items)
	for _, p := range digestPaces {
		mine := slices.DeleteFunc(slices.Clone(due), func(id string) bool { return !slices.Contains(p.rules, id) })
		if len(mine) == 0 {
			continue
		}
		reached := slices.DeleteFunc(slices.Clone(mine), func(id string) bool { return !reaches(id) })
		st := s.pace(p.name)
		wait, waiting := st.Waiting[d.Group]
		if st.open(p, d, reached, now) {
			waited = waited || waiting
			continue
		}
		due = slices.DeleteFunc(due, func(id string) bool { return slices.Contains(mine, id) })
		if !waiting && len(reached) == 0 {
			continue
		}
		if !waiting {
			wait.Since = now
		}
		wait.Tags = nil
		taken := map[string]int{}
		for _, item := range d.Items {
			if slices.Contains(mine, item.RuleID) && taken[item.RuleID] < paceTagsPerRule {
				taken[item.RuleID]++
				wait.Tags = append(wait.Tags, digestTag(item))
			}
		}
		st.Waiting[d.Group] = wait
	}
	return due, waited
}

// paceSent は、d のうち ruleIDs の 1 通を送ったことを、組ごとに 1 回ずつ数える。
func (s *AlertState) paceSent(d Digest, ruleIDs []string, now time.Time) {
	for _, p := range digestPaces {
		if mine := slices.DeleteFunc(slices.Clone(ruleIDs), func(id string) bool { return !slices.Contains(p.rules, id) }); len(mine) > 0 {
			s.pace(p.name).sent(p, d, mine, now)
		}
	}
}

// sendingOrder は、送る順番に並べる。1 日の上限の無い物（鍵や設定の変化）が先で、その順番は変えない。上限の
// ある物は、長く待たせている分から。
func (s *AlertState) sendingOrder(digests []Digest) {
	free := func(d Digest) bool {
		return !slices.ContainsFunc(digestRules(d.Items), func(id string) bool { _, paced := paceOf(id); return paced })
	}
	since := func(d Digest) (first time.Time) {
		for _, id := range digestRules(d.Items) {
			if at := s.waitingSince(id, d.Group); !at.IsZero() && (first.IsZero() || at.Before(first)) {
				first = at
			}
		}
		return first
	}
	sort.SliceStable(digests, func(i, j int) bool {
		if fi, fj := free(digests[i]), free(digests[j]); fi || fj {
			return fi && !fj
		}
		a, b := since(digests[i]), since(digests[j])
		return !a.IsZero() && (b.IsZero() || a.Before(b))
	})
}

// cleanPaces は、もう要らない記録を消す。pending は、この評価でまだ知らせていない分があった端末
// （組の名前と Group）。nil なら、分からなかったので待ちの記録には触らない。
func (s *AlertState) cleanPaces(pending map[string]bool, now time.Time) {
	for _, p := range digestPaces {
		st := s.DigestPaces[p.name]
		if st == nil {
			continue
		}
		for group, at := range st.Last {
			if now.Sub(at) >= p.every {
				delete(st.Last, group)
			}
		}
		for group := range st.Waiting {
			if pending != nil && !pending[p.name+"\x00"+group] {
				delete(st.Waiting, group)
			}
		}
	}
}

// waitingTags は、待たせている知らせの印を返す。多すぎれば、どの端末の分も少しずつ残るように選ぶ。
func (s *AlertState) waitingTags() []string {
	var waits []PaceWait
	for _, p := range digestPaces {
		if st := s.DigestPaces[p.name]; st != nil {
			for _, w := range st.Waiting {
				waits = append(waits, w)
			}
		}
	}
	sort.Slice(waits, func(i, j int) bool {
		if !waits[i].Since.Equal(waits[j].Since) {
			return waits[i].Since.Before(waits[j].Since)
		}
		return slices.Compare(waits[i].Tags, waits[j].Tags) < 0
	})
	var tags []string
	for i := range paceTagsPerRule * len(digestPaces) {
		for _, w := range waits {
			if i < len(w.Tags) {
				tags = append(tags, w.Tags[i])
			}
		}
	}
	return tags[:min(len(tags), paceTagsMax)]
}
