package alerts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// まとめて送る知らせ。
//
// Event は 1 件ずつ送る。端末の報告から作る観測は、1 回の評価でいくつも出ることがあり、1 件ずつ送ると
// 端末 1 台が知らせをあふれさせられる。そこで、同じ端末のまだ届いていない観測を 1 通にまとめ、
// 1 時間に送る数にも上限を置く。上限を超えた観測は捨てず、次に送れる 1 通へ入れる。
// 外へ出た通信の知らせには、1 日に送る数の上限もある（digest_pace.go）。

const (
	// digestPerHour は、1 つの Group（端末 1 台）へ 1 時間に送る数の上限。
	digestPerHour = 6
	// digestReceiptKeep は、届いた印を、最後に聞かれてから持っておく長さ。
	// 出どころが並べなくなった観測の印だけが、この長さで消える。
	digestReceiptKeep = 48 * time.Hour
)

// DigestItem は、1 通に入れた観測 1 つ。ID は同じ観測なら変わらない。
type DigestItem struct{ RuleID, ID string }

// Digest は 1 つの Group のまだ届いていない観測をまとめた 1 通。
type Digest struct {
	// Group は、1 時間に送る数と、前の 1 通からあける時間を数える単位（端末の ID と、知らせの種類）。
	Group string
	// Server は、1 台で 1 日に使える数を数える単位（端末の ID）。空なら Group と同じ。
	Server string
	// Items は、この 1 通で知らせる観測。先頭のルールが知らせの題名になる。同じルールの中では、早い物から並べる。
	Items []DigestItem
	// Message は本文を作る。waited は、上限のために待たせていた分を含むか。
	Message func(waited bool) string
	// MessageFor は、Items のうち ruleIDs の分だけの本文を作る。送り先が一部のルールだけを受け取るときに使う。
	// 無ければ、どの送り先にも Message をそのまま送る。
	MessageFor func(ruleIDs []string, waited bool) string
}

func (d Digest) server() string {
	if d.Server == "" {
		return d.Group
	}
	return d.Server
}

func (d Digest) text(ruleIDs []string, waited bool) string {
	if d.MessageFor == nil {
		return d.Message(waited)
	}
	return d.MessageFor(ruleIDs, waited)
}

// DigestStatus は、出どころが「何をまだ知らせていないか」を確かめるためのもの。
type DigestStatus struct {
	Enabled func(ruleID string) bool
	Done    func(ruleID, id string) bool
	// Waiting は、group のこのルールの知らせを、1 日の数の上限のためにいつから待たせているか（digest_pace.go）。
	// 待たせていなければゼロ値。古い観測を知らせなくする期限で、待たせている分を落とさないために使う。
	Waiting func(ruleID, group string) time.Time
}

// DigestSource は、まだ届いていない観測を Group ごとに 1 つの Digest にして返す。
type DigestSource func(*config.AppConfig, DigestStatus) ([]Digest, error)

type registeredDigestSource struct {
	collect DigestSource
	rules   []string
}

var digestSources []registeredDigestSource

// RegisterDigestSource は、まとめて送る観測の出どころを登録する。起動時（Run を呼ぶ前）に呼ぶ。
func RegisterDigestSource(source DigestSource, ruleIDs ...string) {
	if source == nil {
		return
	}
	sourcesMu.Lock()
	digestSources = append(digestSources, registeredDigestSource{collect: source, rules: append([]string(nil), ruleIDs...)})
	sourcesMu.Unlock()
}

func digestKey(ruleID, id string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + id))
	return hex.EncodeToString(sum[:16])
}

func evaluateDigests(cfg *config.AppConfig, rules AlertRules, state *AlertState) ([]string, error) {
	sourcesMu.RLock()
	sources := append([]registeredDigestSource(nil), digestSources...)
	sourcesMu.RUnlock()
	now := nowFn()
	status := DigestStatus{
		Enabled: func(ruleID string) bool { return rules.Rules[ruleID].Enabled },
		Done: func(ruleID, id string) bool {
			key := digestKey(ruleID, id)
			if _, done := state.DigestReceipts[key]; !done {
				return false
			}
			state.DigestReceipts[key] = now
			return true
		},
		Waiting: state.waitingSince,
	}
	// 控えている間は、送り先を持つのは相手。こちらの設定では数え方を変えない。
	reaches := func(ruleID string) bool {
		return currentPeerHold != nil || destinationFor(rules, ruleID) != DestinationNone
	}
	var digests []Digest
	sourceFailed := false
	for _, source := range sources {
		enabled := len(source.rules) == 0
		for _, id := range source.rules {
			enabled = enabled || rules.Rules[id].Enabled
		}
		if !enabled {
			continue
		}
		some, err := source.collect(cfg, status)
		if err != nil {
			sourceFailed = true
		}
		digests = append(digests, some...)
	}
	// 出どころが違っても 1 日の数は分け合うので、全部を集めてから並べる。
	state.sendingOrder(digests)
	var fired []string
	failed := map[string]bool{}  // この評価で届かなかった送り先
	pending := map[string]bool{} // まだ知らせていない分があった、数の上限の組と端末
	for _, d := range digests {
		if len(d.Items) == 0 || d.Message == nil {
			continue
		}
		for _, id := range digestRules(d.Items) {
			if p, ok := paceOf(id); ok {
				pending[p.name+"\x00"+d.Group] = true
			}
		}
		due, waited := state.duePaces(d, now, reaches)
		if len(due) == 0 {
			continue
		}
		if !digestSlot(state, d.Group, now) {
			state.DigestWaiting[d.Group] = true
			log.Printf("alerts: %s has sent %d messages in an hour; the rest waits for the next slot", d.Group, digestPerHour)
			continue
		}
		waited = waited || state.DigestWaiting[d.Group]
		l := letter{rules: due, digest: &d, text: func(ruleIDs []string) string { return d.text(ruleIDs, waited) }}
		arrived, result := post(rules, l, failed)
		if len(arrived) == 0 {
			log.Printf("alerts: observation delivery pending rule=%s attempted=%t", due[0], result.Attempted)
			continue
		}
		// 送り先の無いルールの分は、済みにせずに残す。送り先ができたら、次の評価で送る。
		for _, item := range d.Items {
			if slices.Contains(arrived, item.RuleID) {
				state.DigestReceipts[digestKey(item.RuleID, item.ID)] = now
			}
		}
		state.DigestSent[d.Group] = append(state.DigestSent[d.Group], now)
		delete(state.DigestWaiting, d.Group)
		state.paceSent(d, arrived, now)
		fired = append(fired, l.text(arrived))
	}
	for key, at := range state.DigestReceipts {
		if now.Sub(at) > digestReceiptKeep {
			delete(state.DigestReceipts, key)
		}
	}
	for group := range state.DigestSent {
		if digestSlot(state, group, now); len(state.DigestSent[group]) == 0 {
			delete(state.DigestSent, group)
		}
	}
	if sourceFailed {
		pending = nil
	}
	state.cleanPaces(pending, now)
	if sourceFailed {
		return fired, fmt.Errorf("observation source unavailable")
	}
	return fired, nil
}

// ReadDigestStatus は、いまの状態のファイルから答える DigestStatus を返す（評価の外から、読むだけ）。
func ReadDigestStatus(cfg *config.AppConfig) DigestStatus {
	st := ReadState(StatePath(cfg))
	return DigestStatus{
		Enabled: func(string) bool { return true },
		Done:    func(ruleID, id string) bool { _, done := st.DigestReceipts[digestKey(ruleID, id)]; return done },
		Waiting: st.waitingSince,
	}
}

// digestSlot は、group へいま送ってよいかを返す（1 時間より前の記録は消す）。
func digestSlot(state *AlertState, group string, now time.Time) bool {
	recent := state.DigestSent[group][:0]
	for _, at := range state.DigestSent[group] {
		if now.Sub(at) < time.Hour {
			recent = append(recent, at)
		}
	}
	state.DigestSent[group] = recent
	return len(recent) < digestPerHour
}

func digestRules(items []DigestItem) []string {
	var out []string
	for _, item := range items {
		seen := false
		for _, id := range out {
			seen = seen || id == item.RuleID
		}
		if !seen {
			out = append(out, item.RuleID)
		}
	}
	return out
}

// ---- 送る ----

// letter は送る 1 通。送り先によって受け取るルールが違うので、本文はルールの組ごとに作る。
type letter struct {
	rules  []string // 先頭が題名になる
	text   func(ruleIDs []string) string
	digest *Digest // まとめて送る観測なら、その中身
}

// posting は、letter 1 つを送っている間の様子。
type posting struct {
	letter
	// failed は、届かなかった送り先。同じ送り先へ何度も試して、残りの評価を待たせない（次の評価で送る）。
	failed map[string]bool
	// tried・arrived は、どこかへ送ってみた（か、送り先が落ちていて見送った）ルールと、どこかへ届いたルール。
	tried, arrived map[string]bool
}

// to は、送り先 1 つへ ruleIDs の分だけを書いて送り、送ってみたかを返す。
func (p *posting) to(where string, ruleIDs []string, send func(ruleID, message string) DeliveryResult) bool {
	where += "\x00" + ruleIDs[0]
	r := DeliveryResult{Attempted: true}
	if !p.failed[where] {
		r = send(ruleIDs[0], p.text(ruleIDs))
	}
	for _, id := range ruleIDs {
		p.tried[id] = p.tried[id] || r.Attempted
		p.arrived[id] = p.arrived[id] || (r.Attempted && r.Delivered)
	}
	p.failed[where] = r.Attempted && !r.Delivered
	return r.Attempted
}

// post は l を送り先ごとに、その送り先が受け取るルールの分だけを書いて送る。返すのは、どこかへ届いたルールと、
// 全体の結果。failed は、同じ評価の中で使い回す。
func post(rules AlertRules, l letter, failed map[string]bool) (arrived []string, result DeliveryResult) {
	p := &posting{letter: l, failed: failed, tried: map[string]bool{}, arrived: map[string]bool{}}
	h := currentPeerHold
	held := h != nil && heldForPeer(l.rules[0])
	if held {
		p.to("held", l.rules, func(string, string) DeliveryResult { return h.hold(l) })
	} else {
		p.mail(rules)
		p.notify()
	}
	missed := false
	for _, id := range l.rules {
		result.Attempted = result.Attempted || p.tried[id]
		if p.arrived[id] {
			arrived, result.Delivered = append(arrived, id), true
		} else if p.tried[id] {
			missed = true
		}
	}
	if !held { // 送ってみて届かなかったルールが残れば、知らせる役としては「届かなかった」（duty.go）
		noteDelivery(DeliveryResult{Attempted: result.Attempted, Delivered: !missed})
	}
	return arrived, result
}

// notify は、メール以外の通知経路へ送る。送り先を答えられる経路には、受け取るルールの分だけを書く。
// 答えられない経路には先頭のルールから順に渡し、受け取られたところで終える。
func (p *posting) notify() {
	for i, n := range registeredNotifiers() {
		where := fmt.Sprintf("notifier %d", i)
		if reporter, ok := n.(DestinationReporter); ok {
			if want := slices.DeleteFunc(slices.Clone(p.rules), func(id string) bool { return !reporter.HasDestination(id) }); len(want) > 0 {
				p.to(where, want, n.Notify)
			}
			continue
		}
		for from := range p.rules {
			if p.to(where, p.rules[from:], n.Notify) {
				break
			}
		}
	}
}

// ---- 送り先があるか ----

// DestinationReporter は、送り先が設定されているかを答えられる通知経路（Notifier が任意で持つ）。
// Prepare のあとに呼ばれる。持たない経路は「分からない」として扱い、実際に届いたことがあるかで見る。
type DestinationReporter interface {
	HasDestination(ruleID string) bool
}

// Destination は、ルールの知らせ先があるか。
type Destination int

const (
	DestinationNone    Destination = iota // 無い
	DestinationUnknown                    // 答えられない通知経路だけがある
	DestinationSet                        // ある
)

func destinationFor(rules AlertRules, ruleID string) Destination {
	mail := len(mailRecipients(rules, ruleID)) > 0
	for _, key := range []string{"smtp_host", "smtp_user", "smtp_pass", "smtp_from"} {
		mail = mail && strings.TrimSpace(rules.SMTP[key]) != ""
	}
	if mail {
		return DestinationSet
	}
	out := DestinationNone
	for _, n := range registeredNotifiers() {
		reporter, ok := n.(DestinationReporter)
		if !ok {
			out = DestinationUnknown
		} else if reporter.HasDestination(ruleID) {
			return DestinationSet
		}
	}
	return out
}
