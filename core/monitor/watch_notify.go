package monitor

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
)

// 端末の見張りに共通の、知らせと文の作り方。

const (
	// watchNotifyLines は、1 通に並べる動き・抜けの数。
	watchNotifyLines = 3
	// watchMessageRunes は 1 通の長さの目安。LINE へは 1,000 文字までで、後ろから切れるので、超えそうなら
	// 並べる数を減らす。
	watchMessageRunes = 900
	// watchNoticesShown は、画面に並べる「気づいたこと」の数（1 台につき）。
	watchNoticesShown = 20
)

// watchDigests は、端末 1 台につき 1 通の知らせを作る。1 台の記録を読めなくても、ほかの台は止めない。
func watchDigests(cfg *config.AppConfig, name string, one func(agentID string, now time.Time) (alerts.Digest, error)) ([]alerts.Digest, error) {
	if cfg == nil {
		return nil, nil
	}
	ids := make([]string, 0, len(cfg.Agents))
	for id := range cfg.Agents {
		if isValidAgentID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	now := stateEventsNow()
	var digests []alerts.Digest
	failed := false
	for _, id := range ids {
		digest, err := one(id, now)
		if err != nil {
			log.Printf("WARN: %s: read for alerts failed agent=%s: %v", name, id, err)
			failed = true
		}
		if len(digest.Items) > 0 {
			digests = append(digests, digest)
		}
	}
	if failed {
		return digests, errors.New(strings.ReplaceAll(name, "_", " ") + " unavailable")
	}
	return digests, nil
}

// watchLostNotice は、current.json が読めなかったことの気づき。次の報告で覚え直すまで、黙らない。
func watchLostNotice(now time.Time) *watchNotice {
	return &watchNotice{ID: watchTableLost + "|" + stateDay(now), Kind: watchTableLost, At: now, Since: now, Count: 1}
}

// watchOver は、気づいたことが、もう知らせない物（知らせ終わったか、古い）かを答える関数を返す。
func watchOver(agentID, group string, now time.Time, status alerts.DigestStatus, ruleIDs []string) func(ruleID string, n *watchNotice) bool {
	// 知らせるのは 24 時間以内に気づいた分。1 日に送る数の上限で待たせているなら、待ち始めた時からさかのぼる。
	oldest := map[string]time.Time{}
	for _, id := range ruleIDs {
		oldest[id] = now
		if status.Waiting != nil {
			if since := status.Waiting(id, group); !since.IsZero() && since.Before(now) {
				oldest[id] = since
			}
		}
	}
	return func(ruleID string, n *watchNotice) bool {
		return oldest[ruleID].Sub(n.At) >= stateNotifyLookback || status.Done(ruleID, agentID+"\x00"+n.ID)
	}
}

// watchDigest は、気づいたことのうち、いま知らせる物から 1 通を作る。group は、送る数を数える単位、order は
// 1 通の中に並べるルールの順、rule は気づきのルール、text は本文の作り方。
func watchDigest(cfg *config.AppConfig, agentID, group string, now time.Time, status alerts.DigestStatus, notices []*watchNotice,
	order []string, rule func(*watchNotice) string, text func(label string, tell []*watchNotice, waited bool) string) alerts.Digest {
	digest := alerts.Digest{Group: group, Server: agentID}
	over := watchOver(agentID, group, now, status, order)
	seen := map[string]bool{}
	var tell []*watchNotice
	for _, n := range notices {
		id := rule(n)
		if seen[n.ID] || over(id, n) || !status.Enabled(id) {
			continue
		}
		seen[n.ID] = true
		tell = append(tell, n)
	}
	sort.SliceStable(tell, func(i, j int) bool { return slices.Index(order, rule(tell[i])) < slices.Index(order, rule(tell[j])) })
	for _, n := range tell {
		digest.Items = append(digest.Items, alerts.DigestItem{RuleID: rule(n), ID: agentID + "\x00" + n.ID})
	}
	label := agentNoticeLabel(cfg, agentID, 40)
	digest.Message = func(waited bool) string { return text(label, tell, waited) }
	digest.MessageFor = func(ruleIDs []string, waited bool) string {
		some := slices.DeleteFunc(slices.Clone(tell), func(n *watchNotice) bool { return !slices.Contains(ruleIDs, rule(n)) })
		return text(label, some, waited)
	}
	return digest
}

// ---- 文 ----
// 読むのは、専門の言葉を知らない人。端末から届いた名前は、1 行の短い文に直してから入れる（egressName）。

// watchMessage は、body（並べる数を決めて本文を作る関数）から、長すぎない 1 通を作る。
func watchMessage(notices []*watchNotice, waited bool, body func(shown int) string) string {
	tail := ""
	if waited && len(notices) > 0 {
		first := notices[0].At
		for _, n := range notices {
			if n.At.Before(first) {
				first = n.At
			}
		}
		tail = "。知らせの数を抑えるため、" + egressWhen(first) + " から待たせていた分を含みます"
	}
	for n := egressNotifyPeers; ; n-- {
		text := body(n) + tail
		if n <= 1 || utf8.RuneCountInString(text) <= watchMessageRunes {
			return text
		}
	}
}

// watchLines は、shown 個までを並べ、残りは件数にする。
func watchLines(notices []*watchNotice, shown int, text func(*watchNotice) string) string {
	var lines []string
	for _, n := range notices[:min(len(notices), shown)] {
		lines = append(lines, text(n))
	}
	if rest := len(notices) - len(lines); rest > 0 {
		lines = append(lines, fmt.Sprintf("ほか %d 件", rest))
	}
	return strings.Join(lines, "、")
}

// watchWords は、抜けの文の中の、見張りごとに違う言葉。
type watchWords struct {
	counted   string // 数えている物
	report    string // 報告の呼び名
	full      string
	tableFull string // %s は件数
	tableLost string
	tooMany   string // 「残せませんでした」の続き
	reason    func(code string) string
}

// gapText は、抜け 1 つの文。
func (w watchWords) gapText(n *watchNotice) string {
	at := egressWhen(n.Since)
	switch n.Kind {
	case watchRecount:
		what := w.counted + "の数え直しがありました"
		switch n.Code {
		case "missing":
			what = "端末の、" + w.counted + "を数える表が消えていました"
		case "changed":
			what = "端末の、" + w.counted + "を数える表が書き換えられたか、作り直されていました"
		case "cleared":
			what = "端末の、" + w.counted + "を数える表は残っていますが、数が消されていました"
		case "interface":
			what = "家の網につながる口が変わったので、" + w.counted + "を初めから数え直しています"
		case "unreadable":
			what = "端末が、" + w.counted + "を数える表を続けて読めなかったので、表を作り直しました"
		}
		if n.Times > 1 {
			return fmt.Sprintf("%s（%s から %s 回）", what, at, egressNumber(n.Times))
		}
		return fmt.Sprintf("%s（%s）", what, at)
	case watchBlind:
		if !n.Until.IsZero() {
			return fmt.Sprintf("%s から %s まで、端末が%sを数えられていませんでした（%s）", at, egressWhen(n.Until), w.counted, w.reason(n.Code))
		}
		return fmt.Sprintf("%s から、端末が%sを数えられていません（%s）", at, w.counted, w.reason(n.Code))
	case watchAbsent:
		if !n.Until.IsZero() {
			return fmt.Sprintf("%s から %s まで、端末から%sだけが届いていませんでした（ほかの報告は届いていました）", at, egressWhen(n.Until), w.report)
		}
		return fmt.Sprintf("%sだけが、%s届いていません（端末のほかの報告は届いています。最後に届いたのは %s）", w.report, egressMinutes(n.Count), at)
	case watchFull:
		return fmt.Sprintf("%s（%s）", w.full, at)
	case watchOmitted:
		return fmt.Sprintf("端末が、多すぎて送れなかった記録を捨てました（合わせて %s 件）", egressNumber(n.Count))
	case watchUnreadable:
		return fmt.Sprintf("端末から届いた記録のうち、%s 件が読めませんでした", egressNumber(n.Count))
	case watchTableFull:
		return fmt.Sprintf(w.tableFull, egressNumber(n.Count))
	case watchTableLost:
		return w.tableLost
	case watchLogFull:
		return fmt.Sprintf("記録が 1 日の上限（%d MB）を超えたので、%s 件を残していません", watchMaxLogBytesPerDay>>20, egressNumber(n.Count))
	case watchTooMany:
		return fmt.Sprintf("知らせることが多すぎて、%s 件を残せませんでした%s", egressNumber(n.Count), w.tooMany)
	}
	return cleanStateText(n.Kind, 32)
}

// watchReasons は、数えられていない理由の印（かその始まり）と、その説明。
type watchReasons []struct{ code, text string }

var watchCommonReasons = watchReasons{
	{"nft_missing", "数える道具 nftables がありません"},
	{"nft_failed", "数える表を読めません。権限が足りない時も、こうなります"},
	{"nft_format", "数える表に、読み取れない形の組があります"},
	{"permission_denied", "数える表を読む権限がありません"},
	{"track_failed", "端末が、数えた分を保存できません。ディスクがいっぱいの時などに、こうなります"},
	{"stale_snapshot", "数える係が止まっているかもしれません"},
	{"unreadable", "端末の答えが、読めない形でした"},
	{"collector_error", "端末が、理由を書かずに失敗を答えました"},
}

// text は、code の説明。知らない理由の時だけ、届いた印を添える。長い始まりを先に置いてあること。
func (own watchReasons) text(code string) string {
	for _, r := range slices.Concat(own, watchCommonReasons) {
		if strings.HasPrefix(code, r.code) {
			return r.text
		}
	}
	return "理由は分かりません。端末の答えは " + egressName(code, 64)
}

// ---- 画面 ----

// watchView は、1 台の様子の、どの見張りのカードにも出す所。
type watchView struct {
	status, reason, received string
	quiet, learning          bool
	learnUntil               string
	gaps, notices            []string
}

func (s *watchState) watchView(notes *watchNotes, now time.Time, reason func(string) string, text func(*watchNotice) string) watchView {
	v := watchView{
		status: s.Status, received: displayStateTime(formatStateTime(s.ReceivedAt)),
		quiet: s.AbsentAt.IsZero() && now.Sub(s.ReceivedAt) > watchAbsentAfter, learning: s.learning(now), gaps: []string{}, notices: []string{},
	}
	if s.Status != stateStatusOK {
		v.reason = reason(s.ErrorCode)
	}
	if v.learning && !s.LearnUntil.IsZero() {
		v.learnUntil = displayStateTime(formatStateTime(s.LearnUntil))
	}
	shown := map[string]bool{}
	for _, n := range s.ongoing(now) {
		shown[n.ID] = true
		v.gaps = append(v.gaps, text(n))
	}
	for i := len(notes.Notices) - 1; i >= 0 && len(v.notices) < watchNoticesShown; i-- {
		if n := notes.Notices[i]; !shown[n.ID] && now.Sub(n.At) < stateNotifyLookback {
			v.notices = append(v.notices, egressWhen(n.At)+" "+text(n))
		}
	}
	return v
}

// watchNoDestination は、ruleIDs のうち、有効なのに知らせ先が無いルールの呼び名を返す。
func watchNoDestination(ruleIDs []string) []string {
	out := []string{}
	missing, _ := alerts.NoDestination()
	for _, id := range missing {
		if slices.Contains(ruleIDs, id) {
			out = append(out, alerts.RuleLabel(id))
		}
	}
	return out
}

// watchScope は、見張りの API の依頼から、見てよい端末（ID → 呼び名）と、並べる数を返す。
//
// カードの権限・?agent= の形・テナントの境界は、state_changes と同じ所で確かめてある。?agent= の無い一覧は、
// サーバーの一覧と同じ絞り込みで見える台だけを集める。
func (h *Handler) watchScope(w http.ResponseWriter, r *http.Request, rawAgentID string, defaultLimit, maxLimit int) (labels map[string]string, limit int, ok bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, 0, false
	}
	labels = map[string]string{}
	for _, item := range h.agentOverviewForRequest(r) {
		labels[item.AgentID] = item.AgentLabel
	}
	if rawAgentID != "" {
		labels = map[string]string{rawAgentID: labels[rawAgentID]}
	}
	limit = parseIntParam(r.URL.Query().Get("limit"), defaultLimit)
	if limit < 1 || limit > maxLimit {
		limit = defaultLimit
	}
	return labels, limit, true
}

// serverCards は、その台の画面に出すカードと、そのための JS を返す。
// 見張りのカードは、その台から 1 度でも届いたときだけ出す（送っていない台の画面は、足す前と同じ）。
func serverCards(agentID string, cfg *config.AppConfig) (cards []navmeta.MonitorCardMeta, modules []string) {
	cards, modules = navmeta.VisibleCards(agentID, "monitor", cfg), navmeta.VisibleJSModules(agentID, "monitor", cfg)
	hidden := func(card navmeta.MonitorCardMeta) bool {
		return (card.ID == navmeta.CardSecEgress && !egressWatch.recorded(agentID)) || (card.ID == navmeta.CardSecLanWatch && !lanWatch.recorded(agentID))
	}
	for _, card := range cards {
		if hidden(card) {
			modules = slices.DeleteFunc(modules, func(m string) bool { return m == card.JSModule })
		}
	}
	return slices.DeleteFunc(cards, hidden), modules
}
