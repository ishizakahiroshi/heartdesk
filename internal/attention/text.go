package attention

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// 画面に出す文。判定が返す文は、ここと text_*.go だけに書く。

// checkLabels は、項目の画面での名前。
var checkLabels = map[string]string{
	CheckReport:   "報告",
	CheckServices: "サービス",
	CheckMemory:   "メモリ",
	CheckDisk:     "ディスク",
	CheckDiskFull: "空きの見込み",
	CheckLoad:     "動きの重さ",
	CheckUpdates:  "セキュリティ更新",
	CheckReboot:   "再起動待ち",
	CheckCert:     "証明書",
	CheckBackup:   "バックアップ",
	CheckJobs:     "定時の仕事",
}

// rentalReasons は、レンタルサーバーで報告のほかを対象外にする理由。
var rentalReasons = map[string]string{
	CheckServices: rentalByHost,
	CheckMemory:   rentalShared,
	CheckDisk:     rentalShared,
	CheckDiskFull: rentalShared,
	CheckLoad:     rentalShared,
	CheckUpdates:  rentalByHost,
	CheckReboot:   rentalByHost,
	CheckCert:     rentalByHost,
	CheckBackup:   rentalByHost,
}

const (
	rentalShared = "共用サーバー全体の値しか取れません"
	rentalByHost = "レンタルサーバーの会社が行います"
)

// refusalReasons は、断った理由の短い言葉。
var refusalReasons = map[Refusal]string{
	RefusedKey:     "鍵が合わない",
	RefusedAddress: "許可していない接続元",
	RefusedLicense: "ライセンスが合わない",
	RefusedBody:    "中身を読めない",
	RefusedOld:     "時刻が古い",
}

// 1 マスの上の段。
const (
	cellUnknown = "分からない"
	cellOK      = "正常"
	cellOff     = "対象外"
	cellAct     = "手を打つ"
	cellStopped = "止まっている"
	cellSilent  = "報告なし"
	cellRefused = "報告を断っている"
)

// 1 マスの下の段（理由）。
const (
	noteNoReason     = "この台では測っていません（理由は書いてありません）"
	noteJobsMainOnly = "定時の仕事は、見張りの本体の台だけで見ます"
	notePoweredOff   = "電源が切れています"
	noteUnlisted     = "見張りの設定に無い台から、報告が届いています"
	noteSilent       = "報告が止まっています"
	noteNever        = "1 度も報告が届いていません"
	noteOld          = "いまの値が届いていません"
	noteUnread       = "報告を調べられませんでした"
	noteJudgeFailed  = "判定できませんでした"
	noteNoEvidence   = "確かめた時刻が分かりません"
	noteNoTime       = "最後の報告の時刻が分かりません"
	noteStarting     = "見張りが起動した直後で、まだ届いていません"
	noteNotSaved     = "届いた報告を保存できていません"
	noteClockOff     = "時計がずれています"
	noteConfig       = "見張り側の設定を読めません"
	noteRevoked      = "失効しているため、この台からの報告を受け付けていません"
	noteMissing      = "値が届いていません"
	noteNoLine       = "線（何 % で知らせるか）が分かりません"
	noteLoadOff      = "動きの重さの知らせを、全部切ってあります"
	noteLoadNone     = "知らせが入になっている物が、この台にはありません"
)

// 見張りの、報告を受ける側の文。
const (
	receiveOK        = "報告を受け取っています"
	receiveUnknown   = "報告を受け取れているか分かりません"
	receiveSilent    = "どのサーバーからも、報告が届いていません"
	receiveStarting  = "見張りが起動した直後で、まだ報告が届いていません"
	receiveNotSaved  = "届いた報告を保存できていません"
	receivePartially = "一部の報告を保存できていません"
	receiveHidden    = "この画面では見せていません"
)

// receiveRefused は、受ける側が分からないときに、届いた報告を断っていることの文。
func receiveRefused(reasons []string) string {
	text := "サーバーの名前で届いた報告を断っています"
	if len(reasons) > 0 {
		text += "（" + strings.Join(reasons, "・") + "）"
	}
	return text
}

const (
	actionDetail = "サーバーのページを見る"
	actionList   = "サーバーの一覧を見る"
)

// hiddenPrefix は、見えない項目がある人の、「ありません」と言い切る文の頭に付ける。
const hiddenPrefix = "見えている範囲では、"

func cellText(s State) string {
	switch s {
	case OK:
		return cellOK
	case Off:
		return cellOff
	case Act:
		return cellAct
	case Stopped:
		return cellStopped
	}
	return cellUnknown
}

// whenText は、件の左の札の文。
func whenText(s State, u Urgency) string {
	if s == Stopped {
		return "止まっている"
	}
	switch u {
	case Soon:
		return "数日のうちに"
	case Later:
		return "それより先"
	}
	return "今日中に"
}

// clock は t を、now と同じ日なら「9:05」、違う日なら「12月22日 9:05」と書く（now の時差で書く）。
func clock(now, t time.Time) string {
	t = t.In(now.Location())
	text := fmt.Sprintf("%d:%02d", t.Hour(), t.Minute())
	if now.YearDay() == t.YearDay() && now.Year() == t.Year() {
		return text
	}
	text = fmt.Sprintf("%d月%d日 %s", int(t.Month()), t.Day(), text)
	if now.Year() != t.Year() {
		text = fmt.Sprintf("%d年%s", t.Year(), text)
	}
	return text
}

func reportedAt(now, t time.Time) string { return clock(now, t) + " に報告" }

// lastReport は「最後の報告は 9:05 です。」の文。
func lastReport(now, t time.Time) string {
	if t.IsZero() {
		return "最後の報告の時刻は分かりません。"
	}
	return "最後の報告は " + clock(now, t) + " です。"
}

func lastAt(now, t time.Time) string {
	if t.IsZero() {
		return "最後の時刻は分かりません"
	}
	return "最後は " + clock(now, t)
}

// refusedText は、断っていることの一文。
func refusedText(r Refusal) string {
	reason := refusalReasons[r]
	if reason == "" {
		return "この台の名前で届いた報告を断っています。"
	}
	return "この台の名前で届いた報告を断っています（" + reason + "）。"
}

// 見出し。
func headlineStopped(services, reports int) string {
	switch {
	case services > 0 && reports > 0:
		return fmt.Sprintf("いま %d 台でサービスが止まり、%d 台から報告が止まっています", services, reports)
	case services > 0:
		return fmt.Sprintf("いま %d 台で、サービスが止まっています", services)
	}
	return fmt.Sprintf("いま %d 台から、報告が止まっています", reports)
}

func headlineAct(items int) string {
	return fmt.Sprintf("いま手を打つことは %d 件です", items)
}

const (
	headlineNoMachines = "見られるサーバーがありません"
	headlineAllOff     = "動いているサーバーはありません"
	headlineStale      = "いまの状態は分かりません"
	headlineNotifyDown = "知らせが止まっています"
	headlineQuiet      = "手を打つことはありません"
)

func headlineQuietUnknown(machines int) string {
	return fmt.Sprintf("手を打つことはありません。分からない所が %d 台あります", machines)
}

// headlineQuietElsewhere は、台でない所（組み込むアプリの項目）も分からないときの見出し。台と合わせて「つ」で数える。
func headlineQuietElsewhere(places int) string {
	return fmt.Sprintf("手を打つことはありません。分からない所が %d つあります", places)
}

// okText は、正常だった項目の名前だけを並べた文。見ていない項目まで正常と書かないため。無ければ空。
func okText(labels []string) string {
	if len(labels) == 0 {
		return ""
	}
	return strings.Join(labels, "・") + "は正常です"
}

// ---- サービス ----

// serviceWords は、systemctl の状態の言葉の言い換え。知らない言葉は出さない。
var serviceWords = map[string]string{
	"inactive":     "停止しています",
	"failed":       "異常終了しています",
	"activating":   "起動の途中のままです",
	"deactivating": "停止の途中のままです",
}

// shownNames は、文に並べる名前の数の上限。残りは数で書く。
const shownNames = 3

// joinNames は名前を並べる。多ければ、残りを数で書く。
func joinNames(names []string) string {
	if len(names) <= shownNames {
		return strings.Join(names, "・")
	}
	return strings.Join(names[:shownNames], "・") + fmt.Sprintf(" ほか %d つ", len(names)-shownNames)
}

func serviceNames(services []badServiceSeen) string {
	names := make([]string, len(services))
	for i, b := range services {
		names[i] = shown(b.name)
	}
	return joinNames(names)
}

func titleServices(machine string, stopped []badServiceSeen) string {
	names := serviceNames(stopped)
	if len(stopped) <= shownNames {
		names += " "
	}
	return machine + "の " + names + "が止まっています"
}

// detailServices は「nginx は 9:05 から異常終了しています。」の文。
func detailServices(now time.Time, stopped []badServiceSeen, seenAt time.Time, fresh bool) string {
	var text strings.Builder
	for i, b := range stopped {
		if i == shownNames {
			break
		}
		word := serviceWords[b.status]
		if word == "" {
			word = "動いていません"
		}
		text.WriteString(shown(b.name) + " は、" + sinceText(now, b.Since, b.AtLeast) + word + "。")
	}
	return text.String() + lastSeenText(now, seenAt, fresh)
}

func noteStopped(now time.Time, stopped []badServiceSeen, seenAt time.Time, fresh bool) string {
	return serviceNames(stopped) + valueTime(now, seenAt, fresh)
}

func noteLooking(services []badServiceSeen) string {
	return serviceNames(services) + " を確かめています"
}

func noteServiceUnread(name string) string { return shown(name) + " の状態を読めません" }

func noteRunning(services int) string {
	if services == 1 {
		return "1 つ見ていて、動いています"
	}
	return fmt.Sprintf("%d つとも動いています", services)
}

// ---- メモリ・ディスク・動きの重さ ----

// usageKinds は、使用率 1 つで決まる項目の件を、まとめて 1 行にするときの題。
var usageKinds = map[string]string{
	CheckMemory: "メモリが残りわずかです",
	CheckDisk:   "ディスクが残りわずかです",
}

// metricNames と metricUnits は、指標の画面での名前と単位。
var (
	metricNames = map[string]string{
		MetricMemory: "メモリ", MetricDisk: "ディスク", MetricCPU: "CPU", MetricSwap: "スワップ", MetricLoad: "負荷", MetricTemp: "温度",
	}
	metricUnits = map[string]string{
		MetricMemory: "%", MetricDisk: "%", MetricCPU: "%", MetricSwap: "%", MetricLoad: " 倍", MetricTemp: "°C",
	}
)

// amount は値を、小数 1 桁まで（負荷は 2 桁まで）で書く。
func amount(metric string, value float64) string {
	scale := 10.0
	if metric == MetricLoad {
		scale = 100 // コア 1 つあたりの待ちの数
	}
	return strconv.FormatFloat(math.Round(value*scale)/scale, 'f', -1, 64) + metricUnits[metric]
}

// noteValue は、マスの下の段の値。線を超えていて、まだ件にしていないなら、続いた長さを添える（「93%（3 分前から）」）。
func noteValue(now time.Time, r reading) string {
	text := amount(r.metric, r.value)
	switch {
	case r.due:
		return text + valueTime(now, r.measuredAt, r.fresh)
	case r.over:
		return text + "（" + agoText(now.Sub(r.since), r.atLeast) + "）"
	}
	return text
}

// joinNotes は「CPU 93%（3 分前から）・スワップ 60%」の形。
func joinNotes(now time.Time, readings []reading) string {
	notes := make([]string, len(readings))
	for i, r := range readings {
		notes[i] = metricNames[r.metric] + " " + noteValue(now, r)
	}
	return strings.Join(notes, "・")
}

func titleUsage(machine, check string, r reading) string {
	place := ""
	if r.place != "" {
		place = "（" + shown(r.place) + "）"
	}
	return machine + "の" + checkLabels[check] + place + "が、" + amount(r.metric, r.value) + " まで使われています"
}

func detailUsage(now time.Time, r reading) string {
	return lineText(now, r) + lastSeenText(now, r.measuredAt, r.fresh)
}

// lineText は「9:05 から、線の 90% を超えています。」の文。戻る線を待っている間は、それを書く。
func lineText(now time.Time, r reading) string {
	since, line := sinceText(now, r.since, r.atLeast), amount(r.metric, r.level.Threshold)
	if r.value < r.level.Threshold {
		return since + "線の " + line + " を超え、まだ " + amount(r.metric, r.level.Recovery) + " を下回っていません。"
	}
	return since + "線の " + line + " を超えています。"
}

func titleLoad(machine string, due []reading) string {
	names := make([]string, len(due))
	for i, r := range due {
		names[i] = metricNames[r.metric]
	}
	return machine + "の" + strings.Join(names, "・") + "が高いままです"
}

func detailLoad(now time.Time, due []reading) string {
	var text strings.Builder
	for _, r := range due {
		text.WriteString(metricNames[r.metric] + "は " + amount(r.metric, r.value) + " です。" + detailUsage(now, r))
	}
	return text.String()
}

// ---- 届いていない ----

func titleMissing(machine string, checks []string) string {
	labels := make([]string, len(checks))
	for i, check := range checks {
		labels[i] = checkLabels[check]
	}
	return machine + "の、" + strings.Join(labels, "・") + "の情報が届いていません"
}

// detailMissing は、項目ごとの最後に届いた時刻（last。1 度も無ければゼロ値）を書く。全部が同じなら 1 つにまとめる。
func detailMissing(now time.Time, checks []string, last []time.Time) string {
	text := "サーバーは報告していますが、この値だけが読めません。"
	var never []string
	var times []string             // 時刻の文（出てきた順）
	names := map[string][]string{} // 時刻の文 → 項目
	for i, check := range checks {
		label := checkLabels[check]
		if last[i].IsZero() {
			never = append(never, label)
			continue
		}
		at := clock(now, last[i])
		if names[at] == nil {
			times = append(times, at)
		}
		names[at] = append(names[at], label)
	}
	for _, at := range times {
		if len(names[at]) < len(checks) {
			text += strings.Join(names[at], "・") + "が"
		}
		text += "最後に届いたのは " + at + " です。"
	}
	if len(never) == 0 {
		return text
	}
	if len(never) < len(checks) {
		text += strings.Join(never, "・") + "は、1 度も届いていません。"
	}
	return text + "わざと測っていなければ、設定の not_measured に理由を書きます。"
}

// ---- 時刻と名前 ----

// sinceText は「9:05 から、」。始まりを見ていなければ「少なくとも」を付ける。
func sinceText(now, since time.Time, atLeast bool) string {
	text := clock(now, since) + " から、"
	if atLeast {
		return "少なくとも " + text
	}
	return text
}

// agoText は「3 分前から」。
func agoText(d time.Duration, atLeast bool) string {
	minutes := int(d / time.Minute)
	text := fmt.Sprintf("%d 分前から", minutes)
	switch {
	case minutes < 1:
		return "1 分以内から"
	case minutes >= 60:
		text = fmt.Sprintf("%d 時間 %d 分前から", minutes/60, minutes%60)
	}
	if atLeast {
		return "少なくとも " + text
	}
	return text
}

// lastSeenText は、いまの値ではないときに添える「最後に見たのは 9:05 です。」の文。
func lastSeenText(now, at time.Time, fresh bool) string {
	if fresh || at.IsZero() {
		return ""
	}
	return "最後に見たのは " + clock(now, at) + " です。"
}

// valueTime は、マスの下の段で、いまの値ではないときに添える「（9:05 の値）」。
func valueTime(now, at time.Time, fresh bool) string {
	if fresh || at.IsZero() {
		return ""
	}
	return "（" + clock(now, at) + " の値）"
}

// shownLength は、端末が送ってきた名前を文に入れる長さの上限（文字）。
const shownLength = 40

// shown は、端末が送ってきた名前（サービス・ディスクの場所）を、文に入れてよい形にする。見えない文字・向きを変える文字と、
// 文の区切りに見える文字を「?」にして、別の文に見せられないようにする。
func shown(name string) string {
	var text strings.Builder
	n := 0
	for _, r := range name {
		if n == shownLength {
			text.WriteString("…")
			break
		}
		if !unicode.IsPrint(r) || strings.ContainsRune("「」（）、。・", r) {
			r = '?'
		}
		text.WriteRune(r)
		n++
	}
	if n == 0 {
		return "名前の無い物"
	}
	return text.String()
}
