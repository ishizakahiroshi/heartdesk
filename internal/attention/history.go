package attention

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"
)

// 「いつから」の記録。報告を受けるたびに Observe を呼び、判定の材料（Machine の Tracks・Usable・MissingSince）を Fill で渡す。
// ここも、ファイルと時計に触らない（保存は core/monitor の attention_track.go）。
//
// 資源の指標の数え始め・数え直し・終わりは、報告ごとの知らせの判定（core/monitor の evaluateResourceThresholdsOnReport）と
// 同じにする。違うと、知らせが鳴っているのに「手を打つことはありません」と出る。始まりを、測った時刻でなく受け取った時刻に
// するのも、同じにするため（溜まっていた報告がまとめて届いたときも、同じ時刻に線を超えたと言う）。
// 知らせと違うのは、知らせの入・切を見ないことと、読めない値を 0 と読まないこと。

// History は、1 台分の記録。
type History struct {
	Checks map[string]CheckHistory `json:"checks,omitempty"` // 項目の名前 → 使える値が届いているか
	Tracks map[string]TrackHistory `json:"tracks,omitempty"` // 続いている悪い状態（TrackKey.name → 記録）
	// Lines は、最後に値を見たときの線（指標の名前 → 線）。線を変えた直後は、始まりを見たと言えない。
	Lines map[string]float64 `json:"lines,omitempty"`
	// Levels は、資源の値が入った最後の報告を受けたときの線の全部。その台の会社の設定を読めない間は、これで判定する
	// （ほかの会社の線で代わりをしない）。中身は書き換えず、丸ごと替える。
	Levels map[string]Level `json:"levels,omitempty"`

	// Auto は、守りの更新が自動で入る台かの、最後に確かめられた答え。1 度も無ければ nil。
	Auto *bool `json:"auto,omitempty"`
	// ListUnheard は、最後に読めた更新の一覧を測ってから、報告を聞いていなかった長さ（一覧が古くて答えに使えないときも数える）。
	ListUnheard time.Duration `json:"list_unheard,omitempty"`
	// ListRefused は、端末が一覧を読めなかったと言ってから、読めた一覧がまだ届いていないか。
	ListRefused bool `json:"list_refused,omitempty"`

	// Uses は、ディスクの場所（短くした名前）ごとの、測った日ごとの量（古い順）。新しい日の点ができたときだけ保存し、その日の
	// 続きは、起動したときに Seed が入れる。PastRead は、記録を始める前の日の分を、報告の記録から読み終えたか。
	Uses     map[string][]DayUse `json:"uses,omitempty"`
	PastRead bool                `json:"past_read,omitempty"`

	// list は、最後に読めた更新の一覧。listed は、いまの数え方（listedBy の部品の名前）で数えて、記録に入れたか。保存しない
	// （起動したときは Seed が入れる）。
	list     Sample
	listed   bool
	listedBy []string

	// heardAt は、最後の報告を受けた時刻。保存しない（報告のたびに変わる）。起動したときは Seed が入れる。
	heardAt time.Time
}

// CheckHistory は、項目 1 つに使える値が届いているか。
type CheckHistory struct {
	UsableAt     time.Time `json:"usable_at,omitzero"`     // 使える値を最後に測った時刻
	MissingSince time.Time `json:"missing_since,omitzero"` // 届いていないと気づいた時刻。届いたら消す
	// Unheard は、UsableAt（無ければ MissingSince）から、報告を聞いていなかった長さ（Machine の Unheard）。
	Unheard time.Duration `json:"unheard,omitempty"`
	// Value は、UsableAt の値を読んだ中身（reboot・cert・backup だけ）。そのあとに収集が失敗しても、悪いと分かった件を残す。
	Value json.RawMessage `json:"value,omitempty"`
}

// TrackHistory は、続いている悪い状態 1 つ。
type TrackHistory struct {
	Track
	ReportedAt  time.Time `json:"reported_at,omitzero"`  // 最後に数えた報告に、端末が書いた時刻（送り直しを見分ける）
	UnreadSince time.Time `json:"unread_since,omitzero"` // 件にする前に、測れなくなった時刻。測れたら消す
	GoneSince   time.Time `json:"gone_since,omitzero"`   // ディスクの一覧から消えた時刻（外したドライブ）。戻ったら消す
	GoneUnread  bool      `json:"gone_unread,omitempty"` // GoneSince が、使用率を 1 つも読めない報告の物か
}

// Arrival は、受け付けた報告 1 通のうち、記録に使う分。値は NewArrival で先に読んでおく（記録の鍵を持っている間に読まない）。
type Arrival struct {
	ReceivedAt, MeasuredAt, ReportedAt time.Time
	Levels                             map[string]Level // system が入っている報告で使う
	Line                               time.Duration    // これを超えて報告が来なければ、台が黙っていた（ReportFacts.Line と同じ）
	// AlertLine は、報告ごとの知らせの判定が使う Line。ディスクを場所ごとに知らせる設定（[alerts] agent_resources）では、
	// 読めない間がこれより短ければ、続いていたとみなす。
	AlertLine time.Duration

	system   *systemReading // 入っていなければ nil
	services *servicesReading
	updates  *updatesReading
	list     Sample                  // updates のもとの値
	packages []string                // 守りの更新に数える部品の名前
	daily    map[string]dailyReading // 項目の名前 → 読んだ物。もとの収集が入っていなければ無い
	onChange bool                    // 変わったときだけ送る設定の台の報告か
}

type servicesReading struct {
	states map[string]string
	ok     bool
}

// NewArrival は、報告に入っている収集の値を読む。at は、その報告の時刻（日時を読む時差にも使う。値は見ない）。
func NewArrival(values map[string]json.RawMessage, at Sample, securityPackages []string) Arrival {
	a := Arrival{ReceivedAt: at.ReceivedAt, MeasuredAt: at.MeasuredAt, ReportedAt: at.ReportedAt, packages: securityPackages, daily: map[string]dailyReading{}}
	if raw := values[collectorSystem]; raw != nil {
		r := readSystem(raw)
		a.system = &r
	}
	if raw := values[collectorServices]; raw != nil {
		r := servicesReading{}
		r.states, r.ok = readServices(raw)
		a.services = &r
	}
	if raw := values[collectorUpdates]; raw != nil {
		at.Raw = raw
		r := readUpdates(at, securityPackages)
		a.updates, a.list = &r, at
	}
	for _, c := range historyChecks {
		if raw := values[c.collector]; raw != nil && daily(c.check) {
			at.Raw = raw
			a.daily[c.check] = readDaily(c.check, at, securityPackages)
		}
	}
	a.onChange = CollectorObject(values[collectorSchedule])
	return a
}

// HasSystem は、この報告に資源の値が入っているか（線を調べるのは、そのときだけでよい）。
func (a Arrival) HasSystem() bool { return a.system != nil }

// historyChecks は、使える値が届いているかを記録する項目と、そのもとになる収集。
var historyChecks = []historyCheck{
	{CheckServices, collectorServices},
	{CheckMemory, collectorSystem},
	{CheckDisk, collectorSystem},
	{CheckDiskFull, collectorSystem},
	{CheckLoad, collectorSystem},
	{CheckUpdates, collectorUpdates},
	{CheckReboot, collectorUpdates},
	{CheckCert, collectorSSL},
	{CheckBackup, collectorBackup},
}

type historyCheck struct{ check, collector string }

// staleAfter は、項目の値を「古い」とみなす長さ。
func staleAfter(check string, onChange bool) time.Duration {
	if daily(check) || check == CheckDiskFull {
		return staleDaily
	}
	if check == CheckServices && onChange {
		return staleOnChange
	}
	return staleResource
}

func (k TrackKey) name() string { return k.Check + "|" + shortSubject(k.Subject) }

// shortSubject は、長すぎる名前を、ほかと混ざらない短い名前にする。
func shortSubject(name string) string {
	if len(name) <= maxSubject {
		return name
	}
	sum := fnv.New64a()
	_, _ = sum.Write([]byte(name))
	return strings.ToValidUTF8(name[:maxSubject-20], "") + fmt.Sprintf("#%016x", sum.Sum64())
}

// observer は、報告 1 通を記録に入れる間に使う物。
type observer struct {
	*History
	a       Arrival
	moved   map[string]bool // 前に値を見たときから、線が変わった指標
	full    map[string]bool // 相手の数が上限に届いた項目（この報告では、もう足さない）
	changed bool
}

// Observe は、報告 1 通を記録に入れる。newer は、その収集のもっと新しい値をもう持っているか（遅れて届いた古い報告では、
// 記録を動かさない）。保存する物が変わったら true を返す。値が少し動いただけなら変わったとは言わない（報告のたびに書かない）。
func (h *History) Observe(a Arrival, newer func(collector string) bool) bool {
	h.ready()
	a.ReceivedAt, a.MeasuredAt, a.ReportedAt = storable(a.ReceivedAt), storable(a.MeasuredAt), storable(a.ReportedAt)
	o := observer{History: h, a: a, moved: map[string]bool{}, full: map[string]bool{}}
	o.recount()
	o.silence()
	late := func(collector string) bool { return newer != nil && newer(collector) }
	if o.a.system != nil { // 遅れて届いた値も、測った日の点には入れる
		o.changed = o.addUses(o.a.system.disk, o.a.MeasuredAt, o.a.ReceivedAt) || o.changed
		if !late(collectorSystem) {
			o.fills(o.a.system.disk)
		}
	}
	if late(collectorSystem) {
		o.a.system = nil
	}
	if late(collectorServices) {
		o.a.services = nil
	}
	if late(collectorUpdates) {
		o.a.updates = nil
	}
	o.a.daily = maps.Clone(o.a.daily)
	for _, c := range historyChecks {
		if late(c.collector) {
			delete(o.a.daily, c.check)
		}
	}
	// 悪い状態を先に見る。始まりを見ていたかは、この報告より前の値で決めるため。
	if o.a.system != nil {
		o.system()
	}
	if o.a.services != nil && o.a.services.ok {
		o.services(o.a.services.states)
	}
	if u := o.a.updates; u != nil {
		o.auto(*u)
		if u.ok {
			o.updates(*u)
			o.list, o.listed, o.listedBy = o.a.list, true, o.a.packages
			late := o.a.ReceivedAt.Sub(o.a.MeasuredAt)
			if late < futureMargin {
				late = 0 // ふつうの遅れ。報告のたびに違う長さを保存しない
			}
			if o.ListUnheard != late {
				o.ListUnheard = late
				o.changed = true // 0 に戻したことも保存する。起動し直したときに、前の沈黙が戻らないように
			}
		}
		if refused := u.refused || o.ListRefused && !u.ok; refused != o.ListRefused {
			o.ListRefused = refused
			o.changed = true
		}
	}
	if r := o.a.daily[CheckReboot]; r.usable {
		o.reboot(r.value)
	}
	for _, c := range historyChecks {
		o.check(c.check, c.collector)
	}
	return o.changed
}

// storable は、記録に入れる時刻をそろえる。端末が書いた時差（+24:00 など）や年のままでは、JSON に書けない時刻がある。
func storable(t time.Time) time.Time {
	if t = t.UTC(); t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}
	}
	return t
}

// auto は、守りの更新が自動で入る台かの答えを入れる。端末が確かめられなかった報告では、前の答えのまま。
func (o *observer) auto(r updatesReading) {
	if r.asked && (o.Auto == nil || *o.Auto != r.auto) {
		o.Auto = &r.auto
		o.changed = true
	}
}

// recount は、最後に読めた更新の一覧を、いまの数え方で数え直して、記録に入れる。起動した直後（記録のファイルが無いことがある）と、
// 数える部品の名前（security_packages）が変わったときだけ。返事は、届いている値をその場で数える。記録が同じでないと、次の収集が
// 失敗した時に、出ていた件が消えたり、消えていた件が出たりする。
func (o *observer) recount() {
	if len(o.list.Raw) == 0 || o.listed && slices.Equal(o.listedBy, o.a.packages) {
		return
	}
	o.listed, o.listedBy = true, o.a.packages
	name, measured := TrackKey{Check: CheckUpdates}.name(), storable(o.list.MeasuredAt)
	t, tracked := o.Tracks[name]
	r := readUpdates(o.list, o.a.packages)
	if !r.ok || measured.IsZero() || measured.Before(t.MeasuredAt) {
		return
	}
	if r.pending == 0 {
		o.end(name)
		return
	}
	if !tracked {
		t.Since, t.AtLeast, t.Count, t.ReportedAt = measured, true, 1, storable(o.list.ReportedAt)
		if o.ListUnheard > 0 {
			t.WaitFrom = measured.Add(o.ListUnheard) // 一覧を測ったあとに、もう黙っていた間は、待った長さに入れない
		}
		if t.ReportedAt.IsZero() {
			t.ReportedAt = measured
		}
	}
	t.MeasuredAt, t.Value, t.Held = measured, float64(r.pending), r.held(o.Auto)
	o.Tracks[name] = t
	o.changed = true
}

// unheard は、前の報告から gap だけ空いたとき、そのうち聞いていなかった長さ。台が黙っているとみなす長さ line までは、報告の
// 間隔のうち。
func unheard(gap, line time.Duration) time.Duration {
	if line <= 0 || gap <= line {
		return 0
	}
	return gap - min(line, missingNotice)
}

// silence は、前の報告から、台が黙っているとみなす長さを超えて空いたときに、その間を、値が来なかった長さと、自動で入る更新を
// 待った長さから除き、まだ止まったと決めていないサービスを数え直す。
// 黙っていた間（見張りが止まっていた間も）は見ていないので、続けて止まっていたとは言えない。10 分の数え始めは今にし、
// UnreadLimit より長く空いたら、前に見た 1 回も数えない。もう止まったと決めた物は、直った値が届くまで残す。
func (o *observer) silence() {
	at, heard := o.a.ReceivedAt, o.heardAt
	if at.After(heard) {
		o.heardAt = at
	}
	gap := at.Sub(heard)
	missed := unheard(gap, o.a.Line)
	if heard.IsZero() || missed <= 0 {
		return
	}
	for name, c := range o.Checks {
		c.Unheard += missed
		o.Checks[name] = c
		o.changed = true
	}
	o.ListUnheard += missed
	updates := TrackKey{Check: CheckUpdates}.name()
	if t, tracked := o.Tracks[updates]; tracked && t.seenFor() < autoUpdateWait { // もう 48 時間見た物は、直った値が届くまで残す
		t.WaitFrom = t.waitFrom().Add(missed)
		o.Tracks[updates] = t
		o.changed = true
	}
	for _, name := range o.subjects(CheckServices) {
		t := o.Tracks[name]
		if t.Count >= serviceTimes || heard.Sub(t.waitFrom()) >= serviceWait {
			continue
		}
		t.WaitFrom = at
		if gap > max(UnreadLimit, o.a.Line) {
			t.Count = 0
		}
		o.Tracks[name] = t
		o.changed = true
	}
}

func (h *History) ready() {
	if h.Checks == nil {
		h.Checks = map[string]CheckHistory{}
	}
	if h.Tracks == nil {
		h.Tracks = map[string]TrackHistory{}
	}
	if h.Lines == nil {
		h.Lines = map[string]float64{}
	}
}

func (h *History) known(name string) bool { _, ok := h.Tracks[name]; return ok }

func (o *observer) end(name string) {
	if o.known(name) {
		delete(o.Tracks, name)
		o.changed = true
	}
}

// see は、悪い値を 1 回見たことを入れる。続きなら回数を足し（同じ報告の送り直しは数えない）、初めてなら始まりにする。
func (o *observer) see(key TrackKey, value float64, atLeast bool) (TrackHistory, bool) {
	name := key.name()
	t, tracked := o.Tracks[name]
	// 黙ったあとに数え直しているサービスを、また見た。10 分過ぎてもう止まったと決めていれば、始まりを動かさない。
	recount := tracked && key.Check == CheckServices && t.Count == 0 && o.a.ReceivedAt.Sub(t.waitFrom()) < serviceWait
	if !tracked || recount {
		if !tracked && key.Subject != "" && (o.full[key.Check] || len(o.subjects(key.Check)) >= maxTracks) {
			o.full[key.Check] = true
			return t, false
		}
		t.Since, t.AtLeast, t.WaitFrom = o.a.ReceivedAt, atLeast || recount, time.Time{}
		o.changed = true
	}
	measured := o.a.ReportedAt
	if measured.IsZero() {
		measured = o.a.MeasuredAt
	}
	if !measured.Equal(t.ReportedAt) {
		t.ReportedAt = measured
		if t.Count < serviceTimes { // ここから先は数えない。数え続けると、報告のたびに保存することになる
			t.Count++
			o.changed = true
		}
	}
	t.MeasuredAt, t.Value = o.a.MeasuredAt, value
	o.Tracks[name] = t
	return t, true
}

// subjects は、項目の記録にある相手の、記録の名前を返す。
func (h *History) subjects(check string) []string {
	var names []string
	for name := range h.Tracks {
		if c, subject, _ := strings.Cut(name, "|"); c == check && subject != "" {
			names = append(names, name)
		}
	}
	return names
}

// watched は、この報告の直前まで、項目の値を続けて見ていたか。見ていなければ、始まりを見たと言えない。
func (o *observer) watched(check string) bool {
	return recent(o.a.ReceivedAt, o.Checks[check].UsableAt, staleAfter(check, o.a.onChange))
}

func (o *observer) system() {
	r := *o.a.system
	for metric, level := range o.a.Levels {
		o.moved[metric] = o.Lines[metric] != level.Threshold
	}
	if !maps.Equal(o.Levels, o.a.Levels) {
		o.Levels = o.a.Levels
		o.changed = true
	}
	value, read := r.metrics[MetricMemory]
	o.metric(TrackKey{Check: CheckMemory}, MetricMemory, value, read)
	for _, name := range loadMetrics {
		key := TrackKey{CheckLoad, name}
		if r.absent[name] {
			o.end(key.name()) // スワップをやめた。直った値はもう来ない
			continue
		}
		value, read = r.metrics[name]
		o.metric(key, name, value, read)
	}
	o.disk(r.disk)
}

// disk は、ディスクの値を入れる。いつ件にするかは、どれかの場所が線を超えている間を 1 つの指標として数える（いちばん
// 埋まった場所の値で見る、知らせの判定と同じ）。戻る線を待つかは、場所ごとに決める。1 つの場所を件にしたからと、線を
// 超えたことの無い場所まで、戻る線で見ない。
//
// 外したドライブの記録は GoneDiskKeep の間だけ残し、判定には渡さない（Fill）。戻ったら続きから数える。ディスクを場所ごとに
// 知らせる設定の知らせ（core/monitor の noteGoneDisks）がそうするので、捨てると、抜き差しのあと、知らせが鳴っているのに
// 「手を打つことはありません」と出る。
func (o *observer) disk(disk diskReading) {
	all, level := TrackKey{Check: CheckDisk}, o.a.Levels[MetricDisk]
	place, over, _ := disk.answer(level, o.heldPlace)
	unread := map[string]bool{}
	for name := range disk.unread {
		unread[placeKey(name).name()] = true
	}
	read := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(disk.places)) {
		key := placeKey(name).name()
		read[key] = true
		o.back(key)
		o.metric(placeKey(name), MetricDisk, disk.places[name], true)
	}
	waiting := len(disk.places) == 0 || level.Threshold <= 0 // 1 つも読めない報告は、測れなかっただけ。知らせの判定と同じ
	for _, name := range o.subjects(CheckDisk) {
		switch {
		case read[name]:
		case unread[name] || !disk.listed():
			if unread[name] {
				o.back(name)
			}
			o.unread(name)
			waiting = true
		default:
			o.gone(name, len(disk.places) > 0) // 一覧から消えた。外した場所
		}
	}
	if len(disk.places) > 0 {
		o.forgetGone()
	}
	switch {
	case over:
		o.metric(all, MetricDisk, disk.places[place], true)
		for name := range read {
			o.resume(all.name(), name)
		}
	case waiting:
		o.unread(all.name())
	default:
		o.end(all.name())
	}
	if !o.Tracks[all.name()].Held {
		return
	}
	for name, value := range disk.places { // いま線を超えている場所は、もう件の中にある
		key := placeKey(name).name()
		if t, tracked := o.Tracks[key]; tracked && !t.Held && value >= level.Threshold {
			t.Held = true
			o.Tracks[key] = t
			o.changed = true
		}
	}
}

// gone は、一覧から消えた場所の記録に、消えた時刻を付ける。read は、使用率を読めた場所があるか。1 つも読めない報告で消えた
// 物は、次に読めた報告で時刻を付け直す（報告ごとの知らせは、読めた報告だけで消えたと数える）。
func (o *observer) gone(name string, read bool) {
	o.unread(name)
	if t := o.Tracks[name]; t.GoneSince.IsZero() || t.GoneUnread && read {
		t.GoneSince, t.GoneUnread = o.a.ReceivedAt, !read
		o.Tracks[name] = t
		o.changed = true
	}
}

// back は、消えていた場所が一覧に戻ったら、消えた時刻を消す。
func (o *observer) back(name string) {
	if t, tracked := o.Tracks[name]; tracked && !t.GoneSince.IsZero() {
		t.GoneSince, t.GoneUnread = time.Time{}, false
		o.Tracks[name] = t
		o.changed = true
	}
}

// resume は、いま線を超えている場所の始まりと「もう件にした」を、どれかの場所が線を超えている間の記録 all に引き継ぐ。
// ふだんは all のほうが早い。外していたドライブが戻ったあとや、読めない間を挟んだあとは、場所の記録のほうが早いことがある。
func (o *observer) resume(all, name string) {
	t, over := o.Tracks[name]
	whole, running := o.Tracks[all]
	if !over || !running || !t.Since.Before(whole.Since) && (whole.Held || !t.Held) {
		return
	}
	if t.Since.Before(whole.Since) {
		whole.Since, whole.AtLeast = t.Since, t.AtLeast
	}
	whole.Held = whole.Held || t.Held
	o.Tracks[all] = whole
	o.changed = true
}

// forgetGone は、消えてから長い場所の記録を捨てる。端末が名前を変え続けても増えないよう、新しい物から maxGone 件だけ残す。
func (o *observer) forgetGone() {
	var gone []string
	for _, name := range o.subjects(CheckDisk) {
		if !o.Tracks[name].GoneSince.IsZero() {
			gone = append(gone, name)
		}
	}
	slices.SortFunc(gone, func(a, b string) int {
		return cmp.Or(o.Tracks[b].GoneSince.Compare(o.Tracks[a].GoneSince), cmp.Compare(a, b))
	})
	for i, name := range gone {
		if i >= maxGone || o.a.ReceivedAt.Sub(o.Tracks[name].GoneSince) >= GoneDiskKeep {
			o.end(name)
		}
	}
}

func placeKey(place string) TrackKey { return TrackKey{CheckDisk, shortSubject(place)} }

func (h *History) heldPlace(place string) bool { return h.Tracks[placeKey(place).name()].Held }

// unread は、測れなかったことを入れる。続いているかは、次に測れたときに決める。もう件にした物は、直った値が届くまで残す。
func (o *observer) unread(name string) {
	if t, tracked := o.Tracks[name]; tracked && !t.Held && t.UnreadSince.IsZero() {
		t.UnreadSince = o.a.ReceivedAt
		o.Tracks[name] = t
		o.changed = true
	}
}

// metric は、資源の指標 1 つの値を入れる。
func (o *observer) metric(key TrackKey, metric string, value float64, read bool) {
	name, level := key.name(), o.a.Levels[metric]
	if !read || level.Threshold <= 0 {
		o.unread(name)
		return
	}
	atLeast := !o.watched(key.Check) || o.moved[metric]
	if o.Lines[metric] != level.Threshold {
		o.Lines[metric] = level.Threshold
		o.changed = true
	}
	if t := o.Tracks[name]; !t.UnreadSince.IsZero() {
		limit := max(UnreadLimit, level.Sustain, level.Bridge)
		if key.Check == CheckDisk {
			limit = max(limit, o.a.AlertLine)
		}
		if o.a.ReceivedAt.Sub(t.UnreadSince) >= limit {
			// 長く測れなかったら、数え直す。残すと、測れない日が続いたあとの 1 回目で「3 日前から」と出してしまう。
			// 短い失敗では数え直さない。数え直すと、ときどき失敗する台で、いつまでも件にならない。
			o.end(name)
			atLeast = true
		} else {
			t.UnreadSince = time.Time{}
			o.Tracks[name] = t
			o.changed = true
		}
	}
	if !level.over(value, o.Tracks[name].Held) {
		o.end(name)
		return
	}
	if t, kept := o.see(key, value, atLeast); kept && !t.Held && level.due(key.Check, value, o.a.ReceivedAt.Sub(t.Since)) {
		t.Held = true
		o.Tracks[name] = t
		o.changed = true
	}
}

// due は、線を超えて length だけ続いた値を、件にするか。
func (l Level) due(check string, value float64, length time.Duration) bool {
	full := (check == CheckMemory || check == CheckDisk) && value >= fullPercent
	return full || length+sustainSlack >= l.Sustain
}

func (o *observer) services(states map[string]string) {
	atLeast := !o.watched(CheckServices)
	listed := make(map[string]string, len(states))
	for name, status := range states {
		listed[TrackKey{CheckServices, name}.name()] = status
	}
	for _, name := range o.subjects(CheckServices) {
		// 見る一覧から外したサービスは、もう待たない。unknown は、直った証拠にならない。
		if status, ok := listed[name]; !ok || status == serviceActive {
			o.end(name)
		}
	}
	for _, service := range slices.Sorted(maps.Keys(states)) {
		if badService(states[service]) && service != "" {
			o.see(TrackKey{CheckServices, service}, 0, atLeast)
		}
	}
}

// updates は、守りの更新が 1 件以上残っている状態の始まりと終わりを入れる。0 件の一覧は、古くても終わりとする（次の守りの
// 更新が出たかは分からないので、答えは「分からない」になる）。
func (o *observer) updates(r updatesReading) {
	key := TrackKey{Check: CheckUpdates}
	if r.pending == 0 {
		o.end(key.name())
		return
	}
	// 直前まで見ていなければ、始まりは見ていない（初めて見た一覧にもう残っていたときも）。
	held := r.held(o.Auto)
	if t, kept := o.see(key, float64(r.pending), !o.watched(CheckUpdates)); kept && t.Held != held {
		t.Held = held
		o.Tracks[key.name()] = t
		o.changed = true
	}
}

// reboot は、再起動待ちの始まりと終わりを入れる。
func (o *observer) reboot(value json.RawMessage) {
	key, kernel := TrackKey{Check: CheckReboot}, kernelReading{}
	if json.Unmarshal(value, &kernel) == nil && kernel.Pending {
		o.see(key, 0, !o.watched(CheckReboot))
	} else {
		o.end(key.name())
	}
}

// check は、項目に使える値が届いているかを入れる。
func (o *observer) check(check, collector string) {
	c := o.Checks[check]
	before := c
	arrived, usable := false, false
	switch {
	case collector == collectorServices && o.a.services != nil:
		arrived, usable = true, o.a.services.ok && allKnown(o.a.services.states)
	case collector == collectorSystem && o.a.system != nil:
		arrived, usable = true, o.a.system.answers(check, o.a.Levels, o.heldPlace)
	}
	if r, ok := o.a.daily[check]; ok {
		arrived, usable = true, r.usable
		if value := follow(check, c.Value, r.value); usable && !o.a.MeasuredAt.Before(c.UsableAt) && !bytes.Equal(c.Value, value) {
			c.Value = value
			o.changed = true
		}
	}
	if usable && o.a.MeasuredAt.After(c.UsableAt) {
		c.UsableAt, c.Unheard = o.a.MeasuredAt, max(0, o.a.ReceivedAt.Sub(o.a.MeasuredAt))
	}
	missing := arrived && !usable || !recent(o.a.ReceivedAt, c.UsableAt, staleAfter(check, o.a.onChange))
	switch {
	case usable && !missing:
		c.MissingSince = time.Time{}
	case missing && c.MissingSince.IsZero():
		c.MissingSince = o.a.ReceivedAt
	}
	o.Checks[check] = c
	o.changed = o.changed || c.MissingSince != before.MissingSince || before.UsableAt.IsZero() && !c.UsableAt.IsZero()
}

// answers は、system の値が、項目の答えに使えるか。held は、そのディスクの場所がもう件になっているか。
func (r systemReading) answers(check string, levels map[string]Level, held func(place string) bool) bool {
	switch check {
	case CheckMemory:
		_, ok := r.metrics[MetricMemory]
		return ok
	case CheckDisk:
		_, _, ok := r.disk.answer(levels[MetricDisk], held)
		return ok
	case CheckLoad:
		return loadAnswers(r.metrics, levels)
	case CheckDiskFull:
		return r.disk.measured()
	}
	return false
}

// Seed は、起動したときに、保存してある最後の値で記録を進める。記録は変わったときしか保存しないので、ファイルの時刻と値は古い。
// 進めないと、起動の直後に収集が失敗したとき、何日も前から届いていなかったことになる。heardAt は、最後の報告を受けた時刻。
func (h *History) Seed(latest map[string]Sample, heardAt time.Time) {
	h.ready()
	h.heardAt = heardAt
	h.seedDaily(latest)
	latest = maps.Clone(latest)
	for name, s := range latest {
		s.MeasuredAt = storable(s.MeasuredAt)
		latest[name] = s
	}
	system := latest[collectorSystem]
	r := readSystem(system.Raw)
	limit := storable(heardAt) // 最後の値の控えが古くても、それより新しい点を捨てない
	for _, days := range h.Uses {
		if at := days[len(days)-1].MeasuredAt; at.After(limit) {
			limit = at
		}
	}
	h.addUses(r.disk, system.MeasuredAt, limit)
	states, _ := readServices(latest[collectorServices].Raw)
	for _, c := range historyChecks {
		s, usable := latest[c.collector], false
		if daily(c.check) {
			continue // seedDaily
		} else if c.check == CheckServices {
			usable = allKnown(states)
		} else {
			usable = r.answers(c.check, nil, h.heldPlace)
		}
		if usable && s.MeasuredAt.After(h.Checks[c.check].UsableAt) {
			entry := h.Checks[c.check]
			entry.UsableAt, entry.Unheard = s.MeasuredAt, h.unheardSince(s, entry.UsableAt.IsZero())
			h.Checks[c.check] = entry
		}
	}
	bad := map[string]bool{}
	for name, status := range states {
		bad[shortSubject(name)] = badService(status)
	}
	for name, t := range h.Tracks {
		check, subject, _ := strings.Cut(name, "|")
		value, read, measured := 0.0, false, system.MeasuredAt
		switch check {
		case CheckServices:
			read, measured = bad[subject], latest[collectorServices].MeasuredAt
		case CheckMemory:
			value, read = r.metrics[MetricMemory]
		case CheckLoad:
			value, read = r.metrics[subject]
		case CheckDisk:
			// 全体（subject が空）には、記録のある場所のうち、いちばん埋まった物の値を入れる。
			for place, v := range r.disk.places {
				if key := placeKey(place); key.Subject == subject || subject == "" && h.known(key.name()) {
					value, read = max(value, v), true
				}
			}
		}
		if read && measured.After(t.MeasuredAt) {
			t.Value, t.MeasuredAt = value, measured
			h.Tracks[name] = t
		}
	}
}

// unheardSince は、値 s を測ってから、報告を聞いていなかった長さ。lost なら、記録が無く、測ってから最後の報告までの間に黙って
// いたかが分からないので、全部を聞いていなかったことにする。
func (h *History) unheardSince(s Sample, lost bool) time.Duration {
	until := s.ReceivedAt
	if lost && h.heardAt.After(until) {
		until = h.heardAt
	}
	return max(0, until.Sub(s.MeasuredAt))
}

// seedDaily は、守りの更新・再起動待ち・証明書・控えの分の Seed。日時を読む時差が要るので、時刻をそろえる前の値で読む。
// 数える部品の名前（security_packages）は分からないので、守りの更新の数は、配布元の印の付いた物だけで直す。部品の名前で数える分と、
// 記録に無い分は、次の報告のときに直す（recount）。
func (h *History) seedDaily(latest map[string]Sample) {
	lost := h.Checks[CheckUpdates].UsableAt.IsZero() && h.Checks[CheckUpdates].MissingSince.IsZero()
	for _, c := range historyChecks {
		s, entry := latest[c.collector], h.Checks[c.check]
		measured := storable(s.MeasuredAt)
		if !daily(c.check) || measured.IsZero() || measured.Before(entry.UsableAt) {
			continue
		}
		if r := readDaily(c.check, s, nil); r.usable {
			if measured.After(entry.UsableAt) {
				entry.Unheard = h.unheardSince(s, entry.UsableAt.IsZero())
			}
			entry.UsableAt, entry.Value = measured, follow(c.check, entry.Value, r.value)
			h.Checks[c.check] = entry
		}
	}
	s := latest[collectorUpdates]
	h.list, h.listed = s, false
	if lost {
		h.ListUnheard = h.unheardSince(s, true)
	}
	r := readUpdates(s, nil)
	h.ListRefused = !r.ok && (h.ListRefused || r.refused)
	if r.asked {
		h.Auto = &r.auto
	} else if t, tracked := h.Tracks[TrackKey{Check: CheckUpdates}.name()]; tracked && h.Auto == nil {
		auto := !t.Held // 前の形の記録
		h.Auto = &auto
	}
	measured := storable(s.MeasuredAt)
	updates, reboot := TrackKey{Check: CheckUpdates}.name(), TrackKey{Check: CheckReboot}.name()
	if t, tracked := h.Tracks[updates]; tracked && measured.After(t.MeasuredAt) {
		switch r := readUpdates(s, nil); {
		case !r.ok:
		case r.total == 0:
			delete(h.Tracks, updates)
		default:
			t.MeasuredAt, t.Held = measured, r.held(h.Auto)
			if r.pending > 0 {
				t.Value = float64(r.pending)
			}
			h.Tracks[updates] = t
		}
	}
	if t, tracked := h.Tracks[reboot]; tracked && measured.After(t.MeasuredAt) {
		switch kernel, ok := readKernel(s); {
		case !ok:
		case kernel.Pending:
			t.MeasuredAt = measured
			h.Tracks[reboot] = t
		default:
			delete(h.Tracks, reboot)
		}
	}
}

// Tidy は、ファイルから読んだ記録のうち、使えない物を捨てる。
func (h *History) Tidy() {
	h.ready()
	for name, t := range h.Tracks {
		if check, _, ok := strings.Cut(name, "|"); !ok || !Known(check) || t.Since.IsZero() {
			delete(h.Tracks, name)
		}
	}
	maps.DeleteFunc(h.Checks, func(name string, _ CheckHistory) bool { return !Known(name) })
	h.tidyUses()
}

// Fill は、記録を判定の材料に写す。
func (h *History) Fill(m *Machine) {
	var missed time.Duration // 戻った台の最初の報告が、まだ記録に入っていないときの、聞いていなかった長さ
	if !h.heardAt.IsZero() {
		missed = unheard(m.Report.LastAt.Sub(h.heardAt), m.Report.Line)
	}
	m.Tracks = make(map[TrackKey]Track, len(h.Tracks))
	for name, t := range h.Tracks {
		if !t.GoneSince.IsZero() {
			continue // 外したドライブ
		}
		check, subject, _ := strings.Cut(name, "|")
		if check == CheckUpdates && missed > 0 && t.seenFor() < autoUpdateWait {
			t.WaitFrom = t.waitFrom().Add(missed)
		}
		m.Tracks[TrackKey{check, subject}] = t.Track
	}
	m.AutoUpdates, m.ListRefused = h.Auto, h.ListRefused
	m.Uses = maps.Clone(h.Uses)
	m.Usable, m.MissingSince, m.Unheard = map[string]Sample{}, map[string]time.Time{}, map[string]time.Duration{}
	for check, c := range h.Checks {
		m.Unheard[check] = c.Unheard + missed
		if !c.UsableAt.IsZero() {
			m.Usable[check] = Sample{Raw: c.Value, MeasuredAt: c.UsableAt}
		}
		if !c.MissingSince.IsZero() {
			m.MissingSince[check] = c.MissingSince
		}
	}
}

// oldest は、ゼロでない時刻のうち、いちばん早い物。
func oldest(times ...time.Time) time.Time {
	times = slices.DeleteFunc(times, time.Time.IsZero)
	if len(times) == 0 {
		return time.Time{}
	}
	return slices.MinFunc(times, time.Time.Compare)
}
