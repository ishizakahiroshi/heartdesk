package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 変化の記録から出す通知の rule ID。
const (
	ruleAccessChanged          = "access_changed"
	ruleStateChangedUnattended = "state_changed_unattended"
	ruleStateGap               = "state_gap"
)

// StateAlertRuleIDs は StateAlertDigests が出す rule ID（登録に使う）。
var StateAlertRuleIDs = []string{ruleAccessChanged, ruleStateChangedUnattended, ruleStateGap}

const (
	// stateNotifyDelay は、変化が届いてから知らせるまでに待つ時間。入室の記録は別の報告で
	// 少し遅れて届くので、待ってからもう一度判定する。
	stateNotifyDelay = 3 * time.Minute
	// stateNotifyLookback より前に届いた変化は知らせない（記録と画面には残る）。
	// 通知を後から有効にしたときに、昔の変化を一斉に知らせない。
	stateNotifyLookback = 24 * time.Hour
	// stateNotifyItems・stateNotifySections・stateNotifyGaps は、1 通の本文に並べる変化・節・抜けの数。
	stateNotifyItems    = 5
	stateNotifySections = 12
	stateNotifyGaps     = 5
	// stateGapAfter は、写しが取れていない・合図と写しが違ったまま、を知らせるまでの時間。
	stateGapAfter = 30 * time.Minute
	// stateGapCheckStale は、端末で最後に見た時刻が、報告の時刻よりこれだけ古ければ
	// 「見る係が止まっている」とみなす時間。1 時間ごとに見る設定でも、1 回の遅れでは鳴らさない。
	stateGapCheckStale = 2 * time.Hour
	// stateActivityQuiet は、入室の様子がこれだけ届いていなければ、本文にそのことを添える時間。
	stateActivityQuiet = 24 * time.Hour
)

// stateEventsNow は通知の評価の時計（テストで差し替える）。
var stateEventsNow = time.Now

func stateCollectorLabel(collector string) string {
	switch collector {
	case stateCollectorAccess:
		return "入れる人・鍵・受け口"
	case stateCollectorHost:
		return "定時と常駐の仕事・決まりのファイル"
	}
	return cleanStateText(collector, 64)
}

// stateSectionLabels は、知っている節の呼び名。知らない節も、そのまま比べて・記録して・知らせる
// （名前に頼るのは表示だけ）。
var stateSectionLabels = map[string]string{
	"access_state/listeners":      "受け口",
	"access_state/accounts":       "入れる人",
	"access_state/ssh_keys":       "鍵",
	"access_state/sudoers":        "管理者の権限",
	"access_state/sshd":           "SSH の入り口の決まり",
	"access_state/remote_desktop": "遠隔操作", // Windows のリモートデスクトップ
	"access_state/pam":            "ログインの決まり（PAM）",
	"host_state/units":            "常駐と定時の仕事",
	"host_state/cron":             "定時の仕事",
	"host_state/watched_files":    "決まりのファイル",
	"host_state/user_units":       "利用者ごとの常駐と定時の仕事",
	"host_state/user_crontabs":    "利用者ごとの定時の仕事",
	"host_state/user_login_files": "ログインの時に動くファイル",
	"host_state/boot_files":       "起動の時に動くファイル",
	"host_state/at_jobs":          "1 回だけの予約",
}

func stateSectionLabel(collector, section string) string {
	if label, ok := stateSectionLabels[collector+"/"+section]; ok {
		return label
	}
	return stateCollectorLabel(collector) + "（" + cleanStateText(section, 64) + "）"
}

func stateKindLabel(kind string) string {
	switch kind {
	case stateKindAdded:
		return "増えた"
	case stateKindRemoved:
		return "消えた"
	case stateKindChanged:
		return "変わった"
	case stateKindFirstSeen:
		return "初めて見た"
	case stateKindTooMany:
		return "変化が多すぎる"
	case stateKindStopped:
		return "この日の記録を止めた"
	}
	return cleanStateText(kind, 32)
}

// StateAlertDigests は変化の記録から、端末 1 台につき 1 通の知らせを作る。
//
//   - access_changed: 鍵・入れる人・管理者の権限・SSH の決まり・遠隔操作の変化。だれがいたかに関係なく必ず知らせ、
//     その時に入っていた人を添える
//   - state_changed_unattended: それ以外の変化のうち、だれも入っていない・知らない端末からだけ入っていた・
//     だれがいたか分からない、もの。人が直接触る機械（intermittent）では知らせない（記録と画面には残る）
//   - state_gap: 写しが取れていない・見る係が止まっている・端末が報告を捨てた・多すぎて残せなかった・
//     多すぎて読み切れない
//
// 1 つの変化は、どちらか 1 つのルールでだけ知らせる。access_changed を切ってあれば、その変化は
// ほかの変化と同じに state_changed_unattended で見る。判定は、届いてから 3 分以上たった今の材料でやり直す。
func StateAlertDigests(cfg *config.AppConfig, status alerts.DigestStatus) ([]alerts.Digest, error) {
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
		digest, err := stateAlertDigestFor(cfg, id, now, status)
		if err != nil {
			log.Printf("WARN: state_log: read for alerts failed agent=%s: %v", id, err)
			failed = true
		}
		if len(digest.Items) > 0 {
			digests = append(digests, digest)
		}
	}
	if failed {
		return digests, errors.New("state log unavailable")
	}
	return digests, nil
}

func stateAlertDigestFor(cfg *config.AppConfig, agentID string, now time.Time, status alerts.DigestStatus) (alerts.Digest, error) {
	digest := alerts.Digest{Group: agentID}
	p, err := statePathsFor(agentID)
	if err != nil {
		return digest, err
	}
	if _, err := os.Stat(p.current); os.IsNotExist(err) {
		return digest, nil // 写しを送っていない Agent
	}
	label := agentID
	if l := configuredAgentLabel(cfg, agentID, ""); l != "" && l != agentID {
		label = cleanStateText(l, 64) + "（" + agentID + "）"
	}
	label = markRevoked(agentID, label)

	if cfg.IsIntermittentAgent(agentID) {
		// 手元で直接触る機械は、入室の記録からは「だれもいない」が分からない。
		enabled := status.Enabled
		status.Enabled = func(ruleID string) bool { return ruleID != ruleStateChangedUnattended && enabled(ruleID) }
	}
	access, others, ev, complete, rowsErr := stateRowsToNotify(p, agentID, now, status)
	var gaps []stateGap
	cur, curErr := readStateCurrent(p, agentID)
	if status.Enabled(ruleStateGap) {
		if curErr == nil && cur != nil {
			gaps = stateGaps(cur, stateGapNow(cfg, cur, now))
		}
		if rowsErr == nil && !complete {
			gaps = append(gaps, stateGapUnread(now))
		}
		gaps = slices.DeleteFunc(gaps, func(g stateGap) bool { return status.Done(ruleStateGap, agentID+"\x00"+g.identity) })
	}

	seen := map[alerts.DigestItem]bool{}
	add := func(rule, id string) {
		if item := (alerts.DigestItem{RuleID: rule, ID: id}); !seen[item] {
			seen[item] = true
			digest.Items = append(digest.Items, item)
		}
	}
	for _, row := range access {
		add(ruleAccessChanged, row.batchID())
	}
	for _, row := range others {
		add(ruleStateChangedUnattended, row.batchID())
	}
	for _, gap := range gaps {
		add(ruleStateGap, agentID+"\x00"+gap.identity)
	}
	digest.Message = func(waited bool) string {
		return stateDigestMessage(label, access, others, gaps, ev, now, waited)
	}
	digest.MessageFor = func(ruleIDs []string, waited bool) string {
		a, o, g := access, others, gaps
		if !slices.Contains(ruleIDs, ruleAccessChanged) {
			a = nil
		}
		if !slices.Contains(ruleIDs, ruleStateChangedUnattended) {
			o = nil
		}
		if !slices.Contains(ruleIDs, ruleStateGap) {
			g = nil
		}
		return stateDigestMessage(label, a, o, g, ev, now, waited)
	}
	return digest, errors.Join(rowsErr, curErr)
}

// batchID は、同じ報告で分かった変化に共通の ID（知らせたかどうかは、報告ごとに覚える）。
func (row StateChange) batchID() string { return row.AgentID + "\x00" + nonEmpty(row.Batch, row.ID) }

// stateRowsToNotify は、まだ知らせていない変化を、必ず知らせる物（access）とそれ以外（others）に分けて返す。
func stateRowsToNotify(p statePaths, agentID string, now time.Time, status alerts.DigestStatus) (access, others []StateChange, ev *attendanceEvidence, complete bool, err error) {
	accessOn, othersOn := status.Enabled(ruleAccessChanged), status.Enabled(ruleStateChangedUnattended)
	rows, complete, err := readStateRowsSince(p, now.Add(-stateNotifyLookback))
	if err != nil || len(rows) == 0 || (!accessOn && !othersOn) {
		return nil, nil, nil, complete, err
	}
	judged, err := readStateJudgements(p)
	if err != nil {
		return nil, nil, nil, complete, err
	}
	done := map[string]bool{} // 報告ごとに 1 回だけ聞く
	for _, row := range rows {
		if !row.judgeable() || now.Sub(parseStateTime(row.ReceivedAt)) < stateNotifyDelay {
			continue
		}
		rule := ruleStateChangedUnattended
		if accessOn && row.critical() {
			rule = ruleAccessChanged
		} else if !othersOn {
			continue
		}
		id := row.batchID()
		told, asked := done[rule+id]
		if !asked {
			told = status.Done(rule, id) || (rule == ruleStateChangedUnattended && !accessOn && status.Done(ruleAccessChanged, id))
			done[rule+id] = told
		}
		if told {
			continue
		}
		if ev == nil {
			ev = loadAttendanceEvidence(p, agentID)
		}
		row.applyJudgement(judged[row.ID].attendanceResult)
		row.applyJudgement(ev.judge(parseStateTime(row.WindowFrom), parseStateTime(row.WindowTo)))
		switch {
		case rule == ruleAccessChanged:
			access = append(access, row)
		case row.Kind == stateKindTooMany, // 中身を並べていないので、だれかがいても知らせる
			row.Attendance != attendanceAttended && row.Attendance != attendanceAutomatic:
			others = append(others, row)
		}
	}
	return access, others, ev, complete, nil
}

// stateDigestMessage は 1 台の、まだ知らせていない変化と抜けを 1 通の文にする。
// 前後の値は書かない（画面で見る）。名前は Agent から届いた文字列なので、1 行の短い文に直す。
func stateDigestMessage(label string, access, others []StateChange, gaps []stateGap, ev *attendanceEvidence, now time.Time, waited bool) string {
	rows := append(append([]StateChange(nil), access...), others...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].order() < rows[j].order() })
	var parts []string
	if len(rows) > 0 {
		parts = append(parts, stateChangesText(label, access, rows, ev, now))
	}
	if len(gaps) > 0 {
		text := "変化の記録に抜けがあります: "
		if len(rows) == 0 {
			text = "変化の記録に抜けがあります: " + label + "。"
		}
		var lines []string
		for _, gap := range gaps[:min(len(gaps), stateNotifyGaps)] {
			lines = append(lines, gap.text)
		}
		if rest := len(gaps) - len(lines); rest > 0 {
			lines = append(lines, fmt.Sprintf("ほか %d 件", rest))
		}
		parts = append(parts, text+strings.Join(lines, "。"))
	}
	if waited {
		parts = append(parts, "知らせが続いたため待たせていた分を含みます")
	}
	return strings.Join(parts, "。")
}

// order は、本文に並べる順（鍵・入れる人・管理者の権限・SSH の決まり・受け口・それ以外）。
func (row StateChange) order() int {
	if row.Kind == stateKindTooMany {
		return -1
	}
	return stateSectionRank(row.Collector, row.Section)
}

func stateChangesText(label string, access, rows []StateChange, ev *attendanceEvidence, now time.Time) string {
	// 節ごとの件数。1 通に並べきれない変化があっても、どの節が変わったかは必ず分かるようにする。
	type section struct {
		collector, name string
		count           int
	}
	var sections []*section
	total := 0
	count := func(collector, name string, n int) {
		total += n
		for _, s := range sections {
			if s.collector == collector && s.name == name {
				s.count += n
				return
			}
		}
		sections = append(sections, &section{collector, name, n})
	}
	var listed []string
	single := 0 // 中身のある行の数
	for _, row := range rows {
		if row.Kind == stateKindTooMany {
			for name, n := range row.Counts {
				count(row.Collector, name, n)
			}
			continue
		}
		count(row.Collector, row.Section, 1)
		if single++; len(listed) < stateNotifyItems {
			listed = append(listed, fmt.Sprintf("%s「%s」が%s", stateSectionLabel(row.Collector, row.Section), cleanStateText(row.Name, 80), stateKindLabel(row.Kind)))
		}
	}
	sort.SliceStable(sections, func(i, j int) bool {
		a, b := stateSectionRank(sections[i].collector, sections[i].name), stateSectionRank(sections[j].collector, sections[j].name)
		if a != b {
			return a < b
		}
		return sections[i].collector+sections[i].name < sections[j].collector+sections[j].name
	})
	var counts []string
	rest := 0
	for i, s := range sections {
		if i < stateNotifySections {
			counts = append(counts, fmt.Sprintf("%s %d 件", stateSectionLabel(s.collector, s.name), s.count))
		} else {
			rest += s.count
		}
	}
	if rest > 0 {
		counts = append(counts, fmt.Sprintf("ほか %d 個の節 %d 件", len(sections)-stateNotifySections, rest))
	}

	what := "設定"
	if len(access) > 0 {
		var names []string
		for _, s := range sections {
			if stateCritical(s.collector, s.name) {
				names = append(names, stateSectionLabel(s.collector, s.name))
			}
		}
		what = strings.Join(names, "・")
	}
	msg := fmt.Sprintf("%sが変わりました: %s（%s）", what, label, strings.Join(counts, "、"))
	switch {
	case len(listed) == 0:
		msg += "。変化が多すぎるため、中身は記録していません"
	default:
		msg += "。" + strings.Join(listed, "、")
		if rest := total - len(listed); rest > 0 {
			msg += fmt.Sprintf("、ほか %d 件", rest)
		}
		if single < total {
			msg += "（変化が多すぎて、中身を記録していない分を含みます）"
		}
	}
	about := access
	if len(about) == 0 {
		about = rows
	}
	msg += "。" + stateWhoText(about)
	first, last := about[0], about[0]
	reports := map[string]bool{}
	for _, row := range about {
		reports[row.batchID()] = true
		if parseStateTime(row.ObservedAt).Before(parseStateTime(first.ObservedAt)) {
			first = row
		}
		if parseStateTime(row.ObservedAt).After(parseStateTime(last.ObservedAt)) {
			last = row
		}
	}
	if len(reports) > 1 {
		msg += fmt.Sprintf("。%d 回の報告の分です（見た時刻は %s から %s）", len(reports), displayStateTime(first.ObservedAt), displayStateTime(last.ObservedAt))
	} else {
		msg += fmt.Sprintf("。見た時刻は %s、その前に見たのは %s", displayStateTime(first.ObservedAt), displayStateTime(first.WindowFrom))
	}
	if parseStateTime(last.ReceivedAt).Sub(parseStateTime(last.ObservedAt)) > staleValueMargin {
		msg += "。この報告は、あとから届きました"
	}
	if ev != nil && !ev.lastAt.IsZero() && now.Sub(ev.lastAt) > stateActivityQuiet {
		msg += "。入室の様子は " + displayStateTime(formatStateTime(ev.lastAt)) + " を最後に届いていません"
	}
	return msg
}

// stateWhoText は「その時に入っていた人」の文。
func stateWhoText(rows []StateChange) string {
	var by, strangers, reasons []string
	have := map[string]bool{}
	for _, row := range rows {
		have[row.Attendance] = true
		by, strangers = appendNew(by, row.By...), appendNew(strangers, row.Strangers...)
		if row.Attendance == attendanceUnknown {
			reasons = appendNew(reasons, attendanceReasonLabel(row.Reason))
		}
	}
	var out []string
	if len(by) > 0 {
		out = append(out, "その時に入っていた人: "+strings.Join(by[:min(len(by), attendanceNames)], "、"))
	}
	if len(strangers) > 0 {
		out = append(out, "知らない端末から入っていました: "+strings.Join(strangers[:min(len(strangers), attendanceNames)], "、"))
	}
	if have[attendanceAutomatic] {
		out = append(out, "その時に自動更新が動いていました（人は入っていません）")
	}
	if have[attendanceUnattended] {
		out = append(out, "その時はだれも入っていません")
	}
	if len(reasons) > 0 {
		out = append(out, "だれがいたか分かりません（"+strings.Join(reasons, "・")+"）")
	}
	return strings.Join(out, "。")
}

func appendNew(list []string, more ...string) []string {
	for _, s := range more {
		if !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	return list
}

func attendanceReasonLabel(reason string) string {
	switch reason {
	case reasonNoWindow:
		return "前に見た時刻が分からないため"
	case reasonLogShort:
		return "入室の記録が多く、その時間まで読めないため"
	}
	return "入室の様子が届いていないため"
}

func displayStateTime(s string) string {
	t := parseStateTime(s)
	if t.IsZero() {
		return "不明"
	}
	return heartdesk.FormatDatetime(t.In(heartdesk.JST()))
}

// stateGap は「見張りに抜けがある」こと 1 つ。identity が同じ間は 1 回だけ知らせる。
type stateGap struct{ identity, text string }

// stateGapUnread は、記録が多すぎて評価で読み切れなかったこと（1 日 1 回）。
func stateGapUnread(now time.Time) stateGap {
	return stateGap{
		identity: "unread\x00" + stateDay(now),
		text:     "変化の記録が多すぎて、知らせる前に読み切れていません。画面で確かめてください",
	}
}

// stateGapNow は、抜けの長さを数える「今」を返す。ふだん電源を切る機械では、最後に報告を受け取った時刻までに
// する（眠っている時間を「取れていない」に数えない）。
func stateGapNow(cfg *config.AppConfig, cur *stateCurrent, now time.Time) time.Time {
	if !cfg.IsIntermittentAgent(cur.AgentID) {
		return now
	}
	last := parseStateTime(cur.UpdatedAt) // 写しか合図の入った報告
	if rec := loadLatestAgentRecord(cur.AgentID); rec != nil {
		if at := parseStateTime(rec.ReceivedAt); at.After(last) {
			last = at
		}
	}
	if last.IsZero() || last.After(now) {
		return now
	}
	return last
}

// stateGaps は今の状態から、抜けを並べる（通知と画面の両方が使う）。
func stateGaps(cur *stateCurrent, now time.Time) []stateGap {
	var out []stateGap
	add := func(text string, identity ...string) {
		out = append(out, stateGap{identity: strings.Join(identity, "\x00"), text: text})
	}
	lasting := func(since string) bool {
		t := parseStateTime(since)
		return !t.IsZero() && now.Sub(t) >= stateGapAfter
	}
	recent := func(at string) bool {
		t := parseStateTime(at)
		return !t.IsZero() && now.Sub(t) < stateNotifyLookback
	}
	for _, name := range stateCollectors {
		label := stateCollectorLabel(name)
		col := cur.Collectors[name]
		var st *stateSignalState
		if cur.Signal != nil {
			st = cur.Signal.States[name]
		}

		// 写しそのものが取れていない（端末が合図でそう答えている・写しの代わりに失敗が届いた）。
		failing := false
		if st != nil && lasting(st.FailingSince) {
			failing = true
			add(fmt.Sprintf("%sを、端末が %s から取れていません（%s）", label, displayStateTime(st.FailingSince), st.Error), "failing", name, st.FailingSince)
		} else if col != nil && lasting(col.FailingSince) {
			failing = true
			add(fmt.Sprintf("%sが %s から取れていません（%s）", label, displayStateTime(col.FailingSince), cleanStateText(col.FailCode, 64)), "failing", name, col.FailingSince)
		}

		if col != nil {
			if text, identity := stateSectionGap(name, col, lasting); text != "" {
				add(text, "sections", name, identity)
			}
			if recent(col.RefusedAt) {
				add(fmt.Sprintf("%sの節が多すぎる・大きすぎるため、%d 個を記録していません", label, col.Refused), "refused", name, stateDay(parseStateTime(col.RefusedAt)))
			}
		}
		if st == nil || failing {
			continue
		}
		if lasting(st.MismatchSince) {
			add(fmt.Sprintf("%sの写しが届いておらず、端末で見た状態と %s から違ったままです", label, displayStateTime(st.MismatchSince)), "mismatch", name, st.MismatchSince)
		}
		// 長く止まっていた機械が動き出した時、初めの合図は、設定を見直す前に届く。続いた時だけ知らせる。
		if lasting(st.StaleSince) {
			add(fmt.Sprintf("端末で設定を見る係が止まっているかもしれません。報告は届いていますが、%sを最後に見たのは %s です", label, displayStateTime(st.CheckedAt)), "stale", name, st.CheckedAt)
		}
	}
	if d := cur.Day; recent(d.StoppedAt) {
		add(fmt.Sprintf("変化が多すぎるため、%s に %s の記録を止めました（1 日の上限 %d MB。残していない変化 %d 件）。日付が変わると再開します",
			displayStateTime(d.StoppedAt), d.Day, stateMaxLogBytesPerDay>>20, d.Lost), "stopped", d.Day)
	}
	if m := cur.Missed; m != nil && recent(m.At) {
		add(fmt.Sprintf("あとから届いた古い写しのうち %d 個を、記録に並べられませんでした", m.Count), "missed", stateDay(parseStateTime(m.At)))
	}
	if sig := cur.Signal; sig != nil && recent(sig.DroppedAt) {
		add(fmt.Sprintf("端末が、届けられなかった報告を捨てました。%s に %d 通増えました。その間の変化は記録に無いかもしれません",
			displayStateTime(sig.DroppedAt), sig.DroppedBy), "dropped", sig.DroppedAt, fmt.Sprint(sig.Dropped))
	}
	return out
}

// stateSectionGap は、取れていないまま時間がたった節をまとめて 1 つの抜けにする。
// 初めから「この台には無い」と答えている節は数えない。
func stateSectionGap(collector string, col *stateCollectorCurrent, lasting func(string) bool) (text, identity string) {
	var names []string
	for name, sec := range col.Sections {
		if sec.Status != stateStatusOK && lasting(sec.NotOKSince) && !(sec.Status == stateStatusUnsupported && sec.ObservedAt == "") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "", ""
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := stateSectionRank(collector, names[i]), stateSectionRank(collector, names[j])
		if a != b {
			return a < b
		}
		return names[i] < names[j]
	})
	var parts []string
	hash := sha256.New()
	for i, name := range names {
		sec := col.Sections[name]
		fmt.Fprintf(hash, "%s\x00%s\x00", name, sec.NotOKSince)
		if i < stateNotifySections {
			why := stateStatusLabel(sec.Status)
			if sec.ErrorCode != "" {
				why += ": " + cleanStateText(sec.ErrorCode, 64)
			}
			parts = append(parts, fmt.Sprintf("%s（%s。%s から）", stateSectionLabel(collector, name), why, displayStateTime(sec.NotOKSince)))
		}
	}
	if rest := len(names) - len(parts); rest > 0 {
		parts = append(parts, fmt.Sprintf("ほか %d 個", rest))
	}
	return "取れていない節があります: " + strings.Join(parts, "、"), hex.EncodeToString(hash.Sum(nil)[:12])
}
