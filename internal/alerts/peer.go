package alerts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 中央を 2 台で動かすときの役。
//
// 2 台は同じ報告を受け、記録・画面・評価をどちらも同じだけ行う。違うのは知らせを送るかどうかだけ。
//   - notify_when = "always"（既定）: いつも送る
//   - notify_when = "peer_down": 相手が知らせる役をしている間は送らない。していなければ送る
//
// 「知らせる役をしている」は、相手の /healthz/duty（duty.go）で確かめる。役が always・評価が 15 分以内に
// 成功している・知らせ先がある・自分自身でない、の全部を満たすときだけ控える。普通の /healthz を指す設定では、
// どれも確かめられないので控えない。
//
// 控えるのは、両方の中央から見える観測（端末の報告から作る知らせ）だけ。自分の機械のことだけを見るルールと
// agent_silent は、相手には分からない・相手と答えが違うことがあるので、いつも送る（heldForPeer）。
//
// 送らない側も、評価の状態（発報中・cooldown・送信済み）は送ったときと同じだけ進める。だから相手が
// 止まっても、相手がもう送った古い知らせを一斉に送り直すことは無く、復旧の知らせもつながる。
// その代わり、送らなかった知らせは少しの間控えておく。相手が止まったと分かるまでには数分かかり、
// その間に起きたことは、どちらからも送られていないため。
//
// 控えるのは、相手が動いていると確かめられている間だけ。相手の様子が分からない（まだ見ていない・
// 見る係が止まっている・設定が誤っている）ときは、いつもどおり送る。

// RulePeerMonitorDown は「もう 1 台の中央が止まった」を知らせるルールの ID。
const RulePeerMonitorDown = "peer_monitor_down"

const (
	notifyAlways   = "always"
	notifyPeerDown = "peer_down"

	peerUp   = "up"
	peerDown = "down"

	// peerProbeTimeout は 1 回の確認の上限（接続から返事を読み終えるまで）。
	peerProbeTimeout = 10 * time.Second
	// peerBodyLimit は相手の返事を読む量の上限。/healthz/duty の返事は 200 文字ほど。
	peerBodyLimit = 4 << 10
	// peerStateFresh より前に確かめたきりなら、相手が動いているとはみなさない。
	peerStateFresh = 10 * time.Minute

	// peerHoldFor は、相手が止まったと分かった時からさかのぼって送る長さ。
	peerHoldFor = 10 * time.Minute
	// peerRetryFor は、控えから送ろうとして届かなかった知らせを、送り直す長さ。
	peerRetryFor = 24 * time.Hour
)

// runMu は、評価（Run）と相手の確認（CheckPeer）が、控えと通知の経路を同時に使わないようにする。
var runMu sync.Mutex

// PeerState は相手の様子（data/json/peer_state.json）。スケジューラが書き、画面のプロセスも読む。
type PeerState struct {
	// Target は、どの相手を見た結果か（URL の指紋）。設定の相手を変えたら、前の結果を使わない。
	Target        string    `json:"target"`
	Status        string    `json:"status"` // "up" / "down" / ""（まだ分からない）
	FailCount     int       `json:"fail_count"`
	LastCheckedAt time.Time `json:"last_checked_at,omitzero"`
	LastOKAt      time.Time `json:"last_ok_at,omitzero"`
	// DownSince は、止まったとみなした時刻。動いている間はゼロ値。
	DownSince time.Time `json:"down_since,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	// Notified は、どちらを知らせ済みか（"" / "down" / "up"）。再起動しても知らせ直さない。
	Notified string `json:"notified,omitempty"`

	// Duty より下は、最後に応答があったときに相手が答えた役（/healthz/duty でなければ空）。
	Duty            string    `json:"duty,omitempty"`
	EvaluatedAt     time.Time `json:"evaluated_at,omitzero"`
	Destination     bool      `json:"destination,omitempty"`
	WallDestination bool      `json:"wall_destination,omitempty"`
	// Waiting は、相手が数の上限のために待たせている知らせの印（Duty.Waiting）。
	Waiting []string `json:"waiting,omitempty"`
	// Other は、相手が自分自身でないと確かめられたか。
	Other bool `json:"other,omitempty"`
	// NotHolding は、notify_when = "peer_down" なのに控えていない理由（控えているときは空）。
	NotHolding string `json:"not_holding,omitempty"`
}

func peerStatePath() string { return heartdesk.PathOrDefault("data/json/peer_state.json") }
func heldPath() string      { return heartdesk.PathOrDefault("data/json/peer_held_alerts.jsonl") }

func peerTarget(p config.PeerConfig) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(p.HealthzURL)))
	return hex.EncodeToString(sum[:8])
}

func peerName(p config.PeerConfig) string {
	if name := strings.TrimSpace(p.Name); name != "" {
		return "もう 1 台の中央（" + name + "）"
	}
	return "もう 1 台の中央"
}

// ReadPeerState は設定の相手についての様子を返す。無い・壊れている・別の相手の結果なら、
// 「まだ分からない」を返す。
func ReadPeerState(cfg *config.AppConfig) PeerState {
	if cfg == nil || !cfg.Peer.Configured() {
		return PeerState{}
	}
	target := peerTarget(cfg.Peer)
	raw, err := os.ReadFile(peerStatePath())
	if err != nil {
		return PeerState{Target: target}
	}
	var st PeerState
	if err := json.Unmarshal(raw, &st); err != nil || st.Target != target {
		return PeerState{Target: target}
	}
	return st
}

func savePeerState(st PeerState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(peerStatePath()), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(peerStatePath(), data, 0o600)
}

// peerDownRole は、相手が止まったときだけ知らせる役かを返す。
func peerDownRole(cfg *config.AppConfig) bool {
	if cfg == nil {
		return false
	}
	switch when := strings.ToLower(strings.TrimSpace(cfg.Alerts.NotifyWhen)); when {
	case "", notifyAlways:
		return false
	case notifyPeerDown:
		if !cfg.Peer.Configured() {
			log.Printf("alerts: notify_when is %q but [peer] healthz_url is not set; sending alerts as usual", when)
			return false
		}
		return true
	default:
		log.Printf("alerts: unknown notify_when %q (use %q or %q); sending alerts as usual", when, notifyAlways, notifyPeerDown)
		return false
	}
}

// localRules は、もう 1 台の中央からは見えない（自分の機械だけを見る）か、2 台で答えが違うことのある
// ルール。相手が動いていても控えずに送る。Nextcloud の監査ログを直接読むルール（ncFARuleOrder）も同じ。
var localRules = map[string]bool{
	"memory_high": true, "disk_high": true, "service_down_nginx": true, "service_down_mariadb": true,
	"threat_score_critical": true, "account_lockout": true,
	RuleAgentSilent: true, RulePeerMonitorDown: true,
}

// heldForPeer は、ruleID の知らせが、相手に任せて控えてよい種類かを返す。
func heldForPeer(ruleID string) bool {
	return !localRules[ruleID] && !slices.Contains(ncFARuleOrder, ruleID)
}

// HoldForPeer は、いま（控えてよい種類の）知らせを送らずに控えるかを返す。
func HoldForPeer(cfg *config.AppConfig, now time.Time) bool {
	return peerDownRole(cfg) && peerHolds(ReadPeerState(cfg), now)
}

// HoldWallForPeer は、監視ボードの ntfy を送らずに控えるかを返す。
func HoldWallForPeer(cfg *config.AppConfig, now time.Time) bool {
	if !peerDownRole(cfg) {
		return false
	}
	st := ReadPeerState(cfg)
	return peerAnswers(st, now) && st.WallDestination
}

// peerAnswers は、相手が「役が always の、自分とは別の中央」として答えているか。
func peerAnswers(st PeerState, now time.Time) bool {
	age := now.Sub(st.LastCheckedAt)
	return st.Status == peerUp && age <= peerStateFresh && age >= -peerStateFresh && st.Other && st.Duty == notifyAlways
}

// peerHolds は、相手に任せて控えてよいか。1 つでも欠けたら控えない（二重に届くほうを選ぶ）。
func peerHolds(st PeerState, now time.Time) bool {
	evaluated := now.Sub(st.EvaluatedAt)
	return peerAnswers(st, now) && st.Destination && evaluated <= dutyFresh && evaluated >= -dutyFuture
}

// notHolding は、控える役なのに控えていない理由を返す（ログと peer_state.json で、設定の誤りに気づけるように）。
func notHolding(cfg *config.AppConfig, st PeerState, now time.Time) string {
	switch {
	case !peerDownRole(cfg) || peerHolds(st, now):
		return ""
	case st.Status != peerUp:
		return "the other monitor does not answer"
	case st.Duty == "":
		return "no duty in the answer (point healthz_url at /healthz/duty; the other monitor must have evaluated alerts once)"
	case !st.Other:
		return "could not confirm that the answer comes from another monitor"
	case st.Duty != notifyAlways:
		return "the other monitor is not set to notify_when = \"always\""
	case !st.Destination:
		return "the other monitor has no destination for its alerts, or its last alert was not delivered"
	default:
		return "the other monitor has not evaluated its alerts recently"
	}
}

// HeldSince は、控えた監視ボードの知らせのうち、送る物の始まりの時刻を返す。これより前の物は捨てる
// （相手がもう送っている）。
//
// ふだんは、相手が止まったとみなした時（まだなら now）の 10 分前。止まったとみなすまでの回数を
// 多くした設定では、最後に応答があった時刻のほうが前になるので、そちらを使う。
func HeldSince(cfg *config.AppConfig, now time.Time) time.Time {
	return peerGoneSince(ReadPeerState(cfg), now)
}

func peerGoneSince(st PeerState, now time.Time) time.Time {
	base := now
	if st.Status == peerDown && !st.DownSince.IsZero() {
		base = st.DownSince
	}
	start := base.Add(-peerHoldFor)
	if !st.LastOKAt.IsZero() && st.LastOKAt.Before(start) && st.Status != "" {
		start = st.LastOKAt
	}
	return start
}

// heldSince は、控えた知らせのうち、送る物の始まりの時刻。相手の評価が先に止まっていたら、
// 最後に成功した評価のあとの分は、相手も送っていない。
func heldSince(st PeerState, now time.Time) time.Time {
	start := peerGoneSince(st, now)
	if !st.EvaluatedAt.IsZero() && st.EvaluatedAt.Before(start) {
		start = st.EvaluatedAt
	}
	return start
}

// ---- 控え ----

type heldAlert struct {
	At      time.Time `json:"at"`
	RuleIDs []string  `json:"rule_ids"` // 先頭が題名になるルール
	Message string    `json:"message"`
	// Parts は、いくつかのルールにまたがる 1 通の、ルールごとの本文（送り先が一部のルールだけを受け取るときに使う）。
	Parts map[string]string `json:"parts,omitempty"`
	// Tags は、1 日の数に上限のある知らせの、組と端末ごとの観測の印（digest_pace.go）。相手がまだ送っていない
	// 物を見分けるのに使う。
	Tags map[string][]string `json:"tags,omitempty"`
	// Released は、送ると決めたがまだ届いていない物。ReleasedAt は、そう決めた時刻。
	Released   bool      `json:"released,omitempty"`
	ReleasedAt time.Time `json:"released_at,omitzero"`
}

// text は、ruleIDs の分だけの本文を返す。ルールごとの本文が無ければ、控えた本文をそのまま返す。
func (a heldAlert) text(ruleIDs []string) string {
	var parts []string
	for _, id := range ruleIDs {
		if part := a.Parts[id]; part != "" {
			parts = append(parts, part)
		}
	}
	if len(ruleIDs) == len(a.RuleIDs) || len(parts) == 0 {
		return a.Message
	}
	return strings.Join(parts, "。")
}

// loadHeld は控えを古い順に返す。1 行 1 件で、書きかけの行は飛ばす。
func loadHeld() []heldAlert {
	raw, err := os.ReadFile(heldPath())
	if err != nil {
		return nil
	}
	var out []heldAlert
	bad := 0
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var item heldAlert
		if json.Unmarshal(line, &item) != nil || len(item.RuleIDs) == 0 {
			bad++
			continue
		}
		out = append(out, item)
	}
	if bad > 0 {
		log.Printf("alerts: skipped %d unreadable held alerts", bad)
	}
	return out
}

// saveHeld は控えを丸ごと書き直す（評価 1 回につき 1 回まで）。
func saveHeld(items []heldAlert) error { return writeHeld(items) }

// writeHeld は控えの全体を書き直す。試験で、書き直した回数を数えるために差し替える。
var writeHeld = func(items []heldAlert) error {
	if len(items) == 0 {
		if err := os.Remove(heldPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, item := range items {
		if err := enc.Encode(item); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(heldPath()), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(heldPath(), buf.Bytes(), 0o600)
}

// peerHold は、評価 1 回の間の「送らずに控える」状態。
type peerHold struct{ file *os.File }

// currentPeerHold は、控えている評価の間だけ入る（runMu で守る）。
var currentPeerHold *peerHold

// hold は知らせを 1 件、控えの末尾へ足す。控えられたら「届いた」と返し、評価の状態を送ったときと同じに進める。
// 控えられなかったら「届かなかった」と返し、次の評価でもう一度決まるようにする。
func (h *peerHold) hold(l letter) DeliveryResult {
	item := heldAlert{At: nowFn(), RuleIDs: l.rules, Message: l.text(l.rules)}
	if len(l.rules) > 1 {
		item.Parts = map[string]string{}
		for _, id := range l.rules {
			item.Parts[id] = l.text([]string{id})
		}
	}
	if l.digest != nil {
		for _, seen := range l.digest.Items {
			if p, ok := paceOf(seen.RuleID); ok && slices.Contains(l.rules, seen.RuleID) {
				if item.Tags == nil {
					item.Tags = map[string][]string{}
				}
				key := p.name + "\x00" + l.digest.Group
				item.Tags[key] = append(item.Tags[key], digestTag(seen))
			}
		}
	}
	if err := h.append(item); err != nil {
		log.Printf("alerts: could not hold an alert for %s: %v", l.rules[0], err)
		return DeliveryResult{Attempted: true}
	}
	log.Printf("alerts: held (the other monitor is on duty) %s: %s", l.rules[0], item.Message)
	return DeliveryResult{Attempted: true, Delivered: true}
}

func (h *peerHold) append(item heldAlert) error {
	line, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if h.file == nil {
		if err := os.MkdirAll(filepath.Dir(heldPath()), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(heldPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		h.file = f
	}
	// 前の書き込みが途中で切れていても、行がつながらないように改行から始める。
	_, err = h.file.Write(append(append([]byte{'\n'}, line...), '\n'))
	return err
}

func (h *peerHold) close() {
	if h.file == nil {
		return
	}
	if err := errors.Join(h.file.Sync(), h.file.Close()); err != nil {
		log.Printf("alerts: held alerts file: %v", err)
	}
}

// beginPeerHold は評価の始めに呼ぶ（runMu を持って呼ぶ）。前に控えた分のうち送る物を先に送り、
// その文を返す。控える役で相手が知らせていれば、戻り値の関数を呼ぶまでの間、知らせを控える。
func beginPeerHold(cfg *config.AppConfig, rules AlertRules, state *AlertState) (fired []string, end func()) {
	// 画面の「発報中」は、相手が止まっている間だけ立てる（[peer] を書いていなければ、印そのものを作らない）。
	down := cfg != nil && cfg.Peer.Configured() && rules.Rules[RulePeerMonitorDown].Enabled && ReadPeerState(cfg).Status == peerDown
	if down || state.Active[RulePeerMonitorDown] {
		state.Active[RulePeerMonitorDown] = down
	}
	if HoldForPeer(cfg, nowFn()) {
		fired = releaseHeld(cfg, rules, true)
		h := &peerHold{}
		currentPeerHold = h
		return fired, func() { currentPeerHold = nil; h.close() }
	}
	return releaseHeld(cfg, rules, false), func() {}
}

// releaseHeld は控えた知らせを送る。送るのは heldSince からあとの物だけで、それより前の物は捨てる。
// holding（相手が知らせている）のときは、前に送ると決めて届かなかった物だけを送り直し、控えは古い物を消す。
// 相手が数の上限のために待たせている知らせは、古くても相手は送っていないので、捨てずに持っておいて送る。
func releaseHeld(cfg *config.AppConfig, rules AlertRules, holding bool) []string {
	items := loadHeld()
	if len(items) == 0 {
		return nil
	}
	now := nowFn()
	st := ReadPeerState(cfg)
	start := heldSince(st, now)
	why := "もう 1 台の中央が知らせる役をしていないため"
	if st.Status == peerDown {
		why = "もう 1 台の中央が止まったため"
	}
	var fired []string
	var left []heldAlert
	failed := map[string]bool{} // この回に届かなかった送り先（何度も試さない）
	behind := map[string]bool{} // 相手がまだ送っていない、数の上限の組と端末（見つかった物からあとは全部）
	dropped, tried := 0, false
	for _, item := range items {
		unsent := false
		for key, tags := range item.Tags {
			behind[key] = behind[key] || slices.ContainsFunc(tags, func(tag string) bool { return slices.Contains(st.Waiting, tag) })
			unsent = unsent || behind[key]
		}
		if !item.Released && !unsent && item.At.Before(start) {
			dropped++
			continue
		}
		if holding && !item.Released {
			left = append(left, item)
			continue
		}
		wanted := slices.DeleteFunc(slices.Clone(item.RuleIDs), func(id string) bool {
			rule, defined := rules.Rules[id]
			return defined && !rule.Enabled
		})
		if len(wanted) == 0 {
			dropped++
			continue
		}
		text := func(ruleIDs []string) string {
			return fmt.Sprintf("%s（%s、こちらから送ります。%s の分）",
				item.text(ruleIDs), why, heartdesk.FormatDatetime(item.At.In(heartdesk.JST())))
		}
		tried = true
		arrived, _ := post(rules, letter{rules: wanted, text: text}, failed)
		if len(arrived) > 0 {
			fired = append(fired, text(arrived))
		}
		rest := slices.DeleteFunc(wanted, func(id string) bool { return slices.Contains(arrived, id) })
		if len(rest) == 0 {
			continue
		}
		if item.Message = item.text(rest); item.ReleasedAt.IsZero() {
			item.ReleasedAt = now
		}
		item.RuleIDs, item.Released = rest, true
		if now.Sub(item.At) > peerRetryFor && now.Sub(item.ReleasedAt) > peerRetryFor {
			log.Printf("alerts: giving up on a held alert for %s after %s", rest[0], peerRetryFor)
			continue
		}
		left = append(left, item)
	}
	if dropped > 0 {
		log.Printf("alerts: dropped %d held alerts that the other monitor had time to send", dropped)
	}
	if dropped > 0 || tried || !holding {
		if err := saveHeld(left); err != nil {
			log.Printf("alerts: save held alerts: %v", err)
		}
	}
	return fired
}

// ---- 相手の確認 ----

// ValidatePeerURL は [peer] healthz_url に使える形かを確かめる。
func ValidatePeerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("[peer] healthz_url must be an http or https URL")
	}
	if u.User != nil {
		return errors.New("[peer] healthz_url must not contain a user name or password")
	}
	return nil
}

var peerHTTPClient = &http.Client{
	Timeout: peerProbeTimeout,
	// 転送先の返事を「相手が動いている」と読まない。
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	},
}

// probePeer は相手の /healthz/duty（か /healthz）を 1 回見る。動いていれば理由は空文字、そうでなければ
// 短い理由を返す（理由に URL や返事の中身を入れない）。/healthz の返事では、役は空のまま。
func probePeer(ctx context.Context, rawURL string) (Duty, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return Duty{}, "invalid_url"
	}
	req.Header.Set("Accept", "application/json")
	resp, err := peerHTTPClient.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return Duty{}, "timeout"
		}
		return Duty{}, "unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Duty{}, fmt.Sprintf("http_%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, peerBodyLimit+1))
	if err != nil {
		return Duty{}, "read_failed"
	}
	if len(body) > peerBodyLimit {
		return Duty{}, "too_large"
	}
	// 200 を返すだけの別の画面（代理サーバーの案内など）を、相手の中央と取り違えない。
	var health Duty
	if json.Unmarshal(body, &health) != nil || health.Status != "ok" {
		return Duty{}, "unexpected_body"
	}
	return health, ""
}

// CheckPeer は相手の中央を 1 回見て、様子を残す。止まった・戻ったを、それぞれ 1 回だけ知らせる
// （notify_when に関係なく、両方の側で）。相手が止まっていれば、控えた知らせも送る。
// [peer] を書いていなければ何もしない。
func CheckPeer(ctx context.Context, cfg *config.AppConfig) error {
	if cfg == nil || !cfg.Peer.Configured() {
		return nil
	}
	if err := ValidatePeerURL(cfg.Peer.HealthzURL); err != nil {
		return err // 様子を書かないので「まだ分からない」のまま。知らせは止めない
	}
	duty, reason := probePeer(ctx, cfg.Peer.HealthzURL)
	if reason != "" && ctx.Err() != nil {
		return ctx.Err() // こちらが終わるところ。相手の失敗に数えない
	}
	now := nowFn()

	runMu.Lock()
	defer runMu.Unlock()
	st := ReadPeerState(cfg)
	st.LastCheckedAt, st.LastError = now, reason
	if reason == "" {
		st.Status, st.FailCount, st.LastOKAt, st.DownSince = peerUp, 0, now, time.Time{}
		local := localInstance()
		st.Duty, st.EvaluatedAt = duty.Duty, duty.EvaluatedAt
		st.Destination, st.WallDestination = duty.Destination, duty.WallDestination
		st.Waiting = duty.Waiting[:min(len(duty.Waiting), paceTagsMax)]
		st.Other = local != "" && duty.Instance != "" && duty.Instance != local
	} else {
		st.FailCount++
		if st.FailCount >= cfg.Peer.FailLimit() && st.Status != peerDown {
			st.Status, st.DownSince = peerDown, now
		}
	}
	if note := notHolding(cfg, st, now); note != st.NotHolding {
		st.NotHolding = note
		if note != "" {
			log.Printf("alerts: not holding alerts for the other monitor: %s", note)
		}
	}
	if err := savePeerState(st); err != nil {
		return fmt.Errorf("save peer state: %w", err)
	}

	pending := (st.Status == peerDown && st.Notified != peerDown) || (st.Status == peerUp && st.Notified == peerDown)
	holding, release := peerDownRole(cfg) && peerHolds(st, now), false
	for _, item := range loadHeld() {
		release = release || !holding || item.Released
	}
	if !pending && !release {
		return nil
	}
	rules, err := loadAlertRules(rulesPath(cfg))
	if err != nil {
		return fmt.Errorf("load alert rules: %w", err)
	}
	prepareNotifiers(cfg)
	if pending {
		if notified := notifyPeer(cfg, rules, st); notified != st.Notified {
			st.Notified = notified
			if err := savePeerState(st); err != nil {
				return fmt.Errorf("save peer state: %w", err)
			}
		}
	}
	if release {
		for _, msg := range releaseHeld(cfg, rules, holding) {
			log.Printf("[alerts] %s", msg)
		}
	}
	return nil
}

// notifyPeer は止まった・戻ったを知らせ、進めた Notified を返す。届かなければ進めず、次の確認で試す。
func notifyPeer(cfg *config.AppConfig, rules AlertRules, st PeerState) string {
	rule := rules.Rules[RulePeerMonitorDown]
	if !rule.Enabled {
		return st.Notified
	}
	name := peerName(cfg.Peer)
	var message string
	switch {
	case st.Status == peerDown:
		message = name + "が止まりました。"
		if st.LastOKAt.IsZero() {
			message += "この中央が見始めてから、1 度も応答がありません"
		} else {
			message += "最後に応答があったのは " + heartdesk.FormatDatetime(st.LastOKAt.In(heartdesk.JST())) + " です"
		}
		if peerDownRole(cfg) {
			message += "。ここからは、こちらの中央が知らせを送ります"
		}
	case !rule.NotifyRecovery:
		return peerUp // 戻った知らせを送らない設定でも、次に止まったときに知らせられるよう進める
	default:
		message = name + "が戻りました"
		if peerDownRole(cfg) {
			if peerHolds(st, nowFn()) {
				message += "。知らせは、また向こうから送られます"
			} else {
				message += "。向こうが知らせる役をしているとまだ確かめられないので、こちらからも送り続けます"
			}
		}
	}
	// 知らせ先が 1 つも無いときも「知らせ済み」にしない（知らせ先ができたら、次の確認で送る）。
	if result := sendAlertResult(rules, RulePeerMonitorDown, message); !result.Attempted || !result.Delivered {
		log.Printf("alerts: delivery failed for %s; will retry on the next check", RulePeerMonitorDown)
		return st.Notified
	}
	log.Printf("[alerts] %s", message)
	return st.Status
}
