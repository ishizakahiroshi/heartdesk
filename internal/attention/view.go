package attention

import (
	"cmp"
	"net/url"
	"slices"
	"time"
)

// Report は、会社で絞る前の材料と、「いまの状態は分かりません」に当たるか。
// 見せる物は For が作る。台ごとの判定・件のまとめ・見出し・「すべて正常」は、どれも会社と非表示で絞ったあとに作る。
// 先に作ると、数や時刻から、ほかの会社のようすが漏れる。
type Report struct {
	in    Input
	table table
	stale staleness
}

// Examine は材料を受け取る。
func Examine(in Input) Report { return examine(in, built) }

func examine(in Input, t table) Report {
	return Report{in: in, table: t, stale: in.staleness()}
}

// Viewer は、見る人に見せてよい範囲。最初の値は、何も見せない。
type Viewer struct {
	All     bool   // 全部の会社の台を見せる
	Extra   bool   // All の人に、見張り自身の設定に無い台（Machine.Extra）も見せる
	Company string // All でない人の会社。完全に同じ台だけを見せる。空なら 1 台も見せない
	// Hidden は、この人には出さない項目（カードの非表示）。
	Hidden map[string]bool
	// Watcher は、知らせる側の故障を見せるか。Unlisted は、設定に無い台の数を返すか。
	Watcher, Unlisted bool
	// CanOpen は、その台のページを開けるか。開けない台の行き先は、一覧にする。nil は全部開けない。
	CanOpen func(machineID string) bool
}

func (v Viewer) sees(m *Machine) bool {
	if v.All {
		return v.Extra || !m.Extra
	}
	return m.Company.ID != "" && m.Company.ID == v.Company
}

// Headline は見出し。
type Headline struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	// AllClear は「すべて正常」と言ってよいか。
	AllClear bool `json:"all_clear"`
}

// 見出しの種類。上から見て、最初に当たった物にする。
const (
	KindNoMachines   = "no_machines"
	KindAllOff       = "all_off"
	KindStale        = "stale"
	KindStopped      = "stopped"
	KindAct          = "act"
	KindNotifyDown   = "notify_down"
	KindQuietUnknown = "quiet_unknown"
	KindQuiet        = "quiet"
)

// WatchState は、見張りの片側のようす。State は ok・unknown（確かめ中など）・stopped（故障）・off（知らせを
// 切ってある構成。故障ではない）。
type WatchState struct {
	State State  `json:"state"`
	Text  string `json:"text"`
}

// fine は、「すべて正常」と言うのを妨げないか。
func (w *WatchState) fine() bool { return w == nil || w.State == OK || w.State == Off }

// Watch は、報告を受ける側と、知らせる側のようす。
type Watch struct {
	Receive WatchState  `json:"receive"`
	Notify  *WatchState `json:"notify,omitempty"` // 見せる人だけ
}

// Counts は、見せた物の数。
type Counts struct {
	Machines int `json:"machines"` // 台
	Items    int `json:"items"`    // 件
	Stopped  int `json:"stopped"`  // 止まっている所のある台
	Unknown  int `json:"unknown"`  // 分からない所のある台
	// Elsewhere は、組み込むアプリが足した項目の、分からない所の数（台に数えない）。
	Elsewhere int `json:"elsewhere,omitempty"`
}

// MachineRef は、件の相手の台。
type MachineRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Action は、件から押して移る先。Href は、Monitor のページからの相対。
type Action struct {
	Label string `json:"label"`
	Href  string `json:"href"`
}

// Item は、手を打つこと 1 件。
type Item struct {
	Key          string       `json:"key"`
	Checks       []string     `json:"checks"`
	KindTitle    string       `json:"kind_title"`
	State        State        `json:"state"`
	Urgency      Urgency      `json:"urgency"`
	When         string       `json:"when"`
	Due          string       `json:"due,omitempty"`
	Since        string       `json:"since,omitempty"`
	SinceAtLeast bool         `json:"since_at_least,omitempty"`
	Title        string       `json:"title"`
	Detail       string       `json:"detail"`
	Machines     []MachineRef `json:"machines"`
	Companies    []Company    `json:"companies"`
	MeasuredAt   string       `json:"measured_at,omitempty"`
	Actions      []Action     `json:"actions"`
	AlertRules   []string     `json:"alert_rules"`

	rank int
	due  time.Time
}

// UnknownPlace は、分からない所 1 つ。
type UnknownPlace struct {
	Machine  MachineRef `json:"machine"`
	Check    string     `json:"check"`
	Label    string     `json:"label"`
	Note     string     `json:"note"`
	LastText string     `json:"last_text,omitempty"`
	LastAt   string     `json:"last_at,omitempty"`
}

// Cell は 1 マス。
type Cell struct {
	Check      string  `json:"check"`
	Label      string  `json:"label"`
	State      State   `json:"state"`
	Urgency    Urgency `json:"urgency,omitempty"`
	Text       string  `json:"text"`
	Note       string  `json:"note"`
	MeasuredAt string  `json:"measured_at,omitempty"`
	LastText   string  `json:"last_text,omitempty"`
	LastAt     string  `json:"last_at,omitempty"`
	ItemKey    string  `json:"item_key,omitempty"`
}

// MachineView は 1 台の行。
type MachineView struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Company Company `json:"company"`
	Type    string  `json:"type"`
	// LastReport は、この行の値がいつの物か。報告の項目を隠した人にも返す（checked_at・as_of も同じ）。
	// 返さないと、古い値の行を、いまの物と読み違える。
	LastReport string `json:"last_report,omitempty"`
	Order      int    `json:"order"` // 並び順（1 から）
	Cells      []Cell `json:"cells"`

	rank int
}

// Scope は、見せていない物の数。名前は返さない。
type Scope struct {
	HiddenChecks int  `json:"hidden_checks"`
	Unlisted     *int `json:"unlisted,omitempty"` // 設定に無く、報告も来ていない台の数（見せる人だけ）
}

// View は、見る人 1 人への返事。
type View struct {
	GeneratedAt string         `json:"generated_at"`
	ValidSec    int            `json:"valid_sec"`
	CheckedAt   string         `json:"checked_at,omitempty"` // 線の内の台のうち、いちばん古い最後の報告
	CheckedLate bool           `json:"checked_late"`         // 線の内の台が無く、いちばん新しい最後の報告を入れた
	AsOf        string         `json:"as_of,omitempty"`      // stale のときだけ。下の件と台は、この時点の物
	Headline    Headline       `json:"headline"`
	Watch       Watch          `json:"watch"`
	Counts      Counts         `json:"counts"`
	Items       []Item         `json:"items"`
	Unknown     []UnknownPlace `json:"unknown"`
	OKText      string         `json:"ok_text"`
	Scope       Scope          `json:"scope"`
	Machines    []MachineView  `json:"machines"`
}

// For は、見る人 1 人に見せる返事を作る。
func (r Report) For(v Viewer) View {
	now := r.in.Now
	view := View{
		GeneratedAt: stamp(now, now), ValidSec: int(ValidFor / time.Second),
		Items: []Item{}, Unknown: []UnknownPlace{}, Machines: []MachineView{},
	}
	machines, unlisted := r.visible(v)
	if v.Unlisted {
		view.Scope.Unlisted = &unlisted
	}
	view.checked(now, machines)

	// 見張り全体のようすが分からないときは、いまの代わりに、その人の台の最後の報告の時点で判定する。
	// 起動の直後だけは、前の回が止まった時点で判定する（前から黙っていた台の件を消さない）。
	at := now
	if r.stale != notStale {
		if last := newestReport(now, machines); !last.IsZero() {
			view.AsOf, at = stamp(now, last), last
			if alive := r.in.Watcher.lastAlive(); r.stale == staleStarting && alive.After(at) {
				at = alive
			}
		}
	}
	s := scene{at: at, now: now, watcher: r.in.Watcher}
	rows := r.table.judge(s, machines)

	stopped := map[string]int{} // 項目 → 止まっている台の数
	place := map[string]int{}   // 項目 → 台の行の中のマスの場所
	parts := map[string][]gatheredPart{}
	good := make([]bool, len(r.table.checks))
	bad := make([]bool, len(r.table.checks))
	for i := range machines {
		m := &machines[i]
		row := MachineView{ID: m.ID, Name: m.Name, Company: m.Company, Type: m.Kind, LastReport: stamp(now, m.Report.LastAt), Cells: []Cell{}, rank: rankOf(OK, NoUrgency)}
		hasStopped, hasUnknown := false, false
		var missing []string // 値が届いていない項目（この人に見せる物だけ）
		var disk Verdict     // ディスクの使用率の件（この人に見せる物だけ）。diskItem は、その件の場所
		diskItem := 0
		for j, c := range r.table.checks {
			if v.Hidden[c.name] {
				continue
			}
			answer := rows[i][j]
			if c.name == CheckDisk && answer.State == Act && v.Hidden[CheckDiskFull] {
				answer.Urgency = Today // 隠した見込みを、急ぎから言わない
			}
			if v.Hidden[CheckReport] && (answer.Note == noteSilent || answer.Note == noteNever) {
				answer.Note = noteOld // 値が古いことだけを言う。隠した報告の答えを、ほかのマスから言わない
			}
			row.rank = min(row.rank, rankOf(answer.State, answer.Urgency))
			key := ""
			if bad := answer.State == Act || answer.State == Stopped; bad && gathered[c.name] != nil {
				key = c.name
				parts[c.name] = append(parts[c.name], gatheredPart{m, answer})
			} else if bad && c.name == CheckDiskFull && disk.State == Act && disk.Place == answer.Place {
				item := &view.Items[diskItem]
				item.fill(now, disk, answer)
				key = item.Key
			} else if bad {
				if c.name == CheckDisk {
					disk, diskItem = answer, len(view.Items)
				}
				item := newItem(now, c.name, m, answer, v)
				key = item.Key
				view.Items = append(view.Items, item)
			}
			if answer.State == Stopped {
				stopped[c.name]++
				hasStopped = true
			}
			if answer.Missing {
				missing = append(missing, c.name)
			}
			if r.stale != notStale && answer.State != Off {
				then := answer
				answer = unknown(headlineStale)
				answer.remember(then)
			}
			cell := newCell(now, c.name, answer, key)
			place[c.name] = len(row.Cells)
			row.Cells = append(row.Cells, cell)
			switch answer.State {
			case OK:
				good[j] = true
			case Off:
			case Unknown:
				hasUnknown, bad[j] = true, true
				view.Unknown = append(view.Unknown, UnknownPlace{
					Machine: MachineRef{m.ID, m.Name}, Check: c.name, Label: cell.Label,
					Note: cell.Note, LastText: cell.LastText, LastAt: cell.LastAt,
				})
			default:
				bad[j] = true
			}
		}
		if answer, long, ok := missingItem(s, m, missing); ok {
			item := newItem(now, "missing", m, answer, v)
			item.Checks = long
			view.Items = append(view.Items, item)
			row.rank = min(row.rank, item.rank)
			for _, name := range long {
				row.Cells[place[name]].ItemKey = item.Key
			}
		}
		if hasStopped {
			view.Counts.Stopped++
		}
		if hasUnknown {
			view.Counts.Unknown++
		}
		view.Machines = append(view.Machines, row)
	}
	r.jobsOfTheMonitor(&view, s, v)
	for _, c := range r.table.checks {
		if len(parts[c.name]) > 0 {
			view.Items = append(view.Items, gatherItem(now, c.name, parts[c.name], v))
		}
	}
	added := r.add(&view, v)
	slices.SortStableFunc(view.Items, func(a, b Item) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), compareDue(a.due, b.due))
	})
	slices.SortStableFunc(view.Machines, func(a, b MachineView) int { return cmp.Compare(a.rank, b.rank) })
	for i := range view.Machines {
		view.Machines[i].Order = i + 1
	}
	view.Counts.Machines, view.Counts.Items = len(view.Machines), len(view.Items)

	var fine []string
	for j, c := range r.table.checks {
		if v.Hidden[c.name] {
			view.Scope.HiddenChecks++
		} else if good[j] && !bad[j] {
			fine = append(fine, checkLabels[c.name])
		}
	}
	if r.stale == notStale { // 見張りの状態が分からない間は、何も正常と言わない
		fine = append(fine, added...)
	}
	view.OKText = okText(fine)
	view.Watch.Receive = r.receive(v, machines)
	if v.Watcher && r.table.notify != nil {
		state := r.table.notify(scene{at: now, now: now, watcher: r.in.Watcher})
		view.Watch.Notify = &state
	}
	view.Headline = r.headline(&view, machines, stopped)
	return view
}

// jobsOfTheMonitor は、見張りの本体の台が設定に無い構成で、定時の仕事の件と分からない所を、台を付けずに足す。
// 台が無いからと省くと、仕事が止まっていても「すべて正常」と言ってしまう。
func (r Report) jobsOfTheMonitor(view *View, s scene, v Viewer) {
	i := slices.IndexFunc(r.table.checks, func(c check) bool { return c.name == CheckJobs })
	if i < 0 || !v.Watcher || v.Hidden[CheckJobs] || len(view.Machines) == 0 ||
		slices.ContainsFunc(r.in.Machines, func(m Machine) bool { return m.Primary }) {
		return
	}
	m := Machine{Name: monitorName, Primary: true}
	switch answer := r.table.checks[i].decide(s, &m); answer.State {
	case Act, Stopped:
		item := newItem(s.now, CheckJobs, &m, answer, Viewer{})
		item.Key, item.Machines, item.Companies = CheckJobs, []MachineRef{}, []Company{}
		view.Items = append(view.Items, item)
	case Unknown:
		view.Counts.Unknown++
		view.Unknown = append(view.Unknown, UnknownPlace{
			Machine: MachineRef{Name: monitorName}, Check: CheckJobs, Label: checkLabels[CheckJobs], Note: answer.Note,
		})
	}
}

// visible は、見る人の会社の台を、決まった並び（見張りの本体の台が先、あとは ID の順）で返す。
// 設定に無く、報告も来ていない台は、台に入れずに数だけ返す。
func (r Report) visible(v Viewer) (machines []Machine, unlisted int) {
	for i := range r.in.Machines {
		m := r.in.Machines[i]
		if !v.sees(&m) {
			continue
		}
		if m.Unlisted && !m.Report.Within(r.in.Now) {
			unlisted++
			continue
		}
		machines = append(machines, m)
	}
	slices.SortFunc(machines, func(a, b Machine) int {
		if a.Primary != b.Primary {
			if a.Primary {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return machines, unlisted
}

// lastAlive は、前の回が動いていたことの分かっている最後の時刻。分からなければ、この回の起動の時刻。
func (w Watcher) lastAlive() time.Time {
	if w.AliveUntil.IsZero() || w.AliveUntil.After(w.StartedAt) {
		return w.StartedAt
	}
	return w.AliveUntil
}

// checked は「最後に確かめた時刻」を決める。1 台が新しいだけで、ほかの遅れを隠さない。
func (view *View) checked(now time.Time, machines []Machine) {
	var oldest time.Time
	for i := range machines {
		r := machines[i].Report
		if r.Within(now) && r.dated(now) && (oldest.IsZero() || r.LastAt.Before(oldest)) {
			oldest = r.LastAt
		}
	}
	if oldest.IsZero() {
		view.CheckedAt, view.CheckedLate = stamp(now, newestReport(now, machines)), true
		return
	}
	view.CheckedAt = stamp(now, oldest)
}

// receive は、報告を受ける側のようす。全体のようす（stale）のほかは、見せている台だけで決める。
// 報告の項目を隠した人には、台のようすで変わらない決まった文を返す（隠した中身が、ここから分からないように）。
func (r Report) receive(v Viewer, machines []Machine) WatchState {
	now, hidden := r.in.Now, v.Hidden[CheckReport]
	if r.stale != notStale {
		text := r.stale.text()
		// 届いた報告を断っているのに「届いていません」と書くと、サーバーや回線の故障を探しに行かせてしまう。
		// 鍵が合っているとは限らないので、文だけに使う。
		if reasons, refused := refusedNow(now, machines); refused && !hidden && r.stale != staleNotSaved {
			text = receiveRefused(reasons)
		}
		return WatchState{State: Stopped, Text: text}
	}
	if hidden {
		return WatchState{Text: receiveHidden}
	}
	received := false
	for i := range machines {
		if machines[i].notSaved(now) {
			return WatchState{State: Stopped, Text: receivePartially}
		}
		received = received || (machines[i].Report.Within(now) && machines[i].Report.dated(now))
	}
	if received {
		return WatchState{State: OK, Text: receiveOK}
	}
	return WatchState{Text: receiveUnknown}
}

// headline は見出しを決める。上から見て、最初に当たった物。
func (r Report) headline(view *View, machines []Machine, stopped map[string]int) Headline {
	now := scene{at: r.in.Now, now: r.in.Now, watcher: r.in.Watcher}
	allOff := true
	for i := range machines {
		allOff = allOff && machines[i].poweredOff(now)
	}
	prefix := ""
	if view.Scope.HiddenChecks > 0 {
		prefix = hiddenPrefix
	}
	watch := view.Watch
	switch {
	case len(machines) == 0 && len(view.Items) == 0:
		return Headline{Kind: KindNoMachines, Text: headlineNoMachines}
	case allOff && len(view.Items) == 0 && (watch.Notify == nil || watch.Notify.State != Stopped):
		return Headline{Kind: KindAllOff, Text: headlineAllOff}
	case r.stale != notStale:
		return Headline{Kind: KindStale, Text: headlineStale}
	case view.Counts.Stopped > 0:
		return Headline{Kind: KindStopped, Text: headlineStopped(stopped[CheckServices], stopped[CheckReport])}
	case len(view.Items) > 0:
		return Headline{Kind: KindAct, Text: headlineAct(len(view.Items))}
	case watch.Notify != nil && watch.Notify.State == Stopped:
		return Headline{Kind: KindNotifyDown, Text: headlineNotifyDown}
	case view.Counts.Elsewhere > 0:
		return Headline{Kind: KindQuietUnknown, Text: prefix + headlineQuietElsewhere(view.Counts.Unknown+view.Counts.Elsewhere)}
	case view.Counts.Unknown > 0:
		return Headline{Kind: KindQuietUnknown, Text: prefix + headlineQuietUnknown(view.Counts.Unknown)}
	}
	return Headline{
		Kind: KindQuiet, Text: prefix + headlineQuiet,
		AllClear: view.Scope.HiddenChecks == 0 && watch.Receive.State == OK && watch.Notify.fine(),
	}
}

// listAction は、台の一覧へ移る。
var listAction = Action{Label: actionList, Href: "?view=agents_overview"}

func newItem(now time.Time, checkName string, m *Machine, answer Verdict, v Viewer) Item {
	action := listAction
	if v.CanOpen != nil && v.CanOpen(m.ID) {
		action = Action{Label: actionDetail, Href: "?view=server_detail&agent=" + url.QueryEscape(m.ID)}
	}
	return Item{
		Key: checkName + ":" + m.ID, Checks: []string{checkName},
		KindTitle: answer.KindTitle, State: answer.State, Urgency: answer.Urgency, When: whenText(answer.State, answer.Urgency),
		Due: stamp(now, answer.Due), Since: stamp(now, answer.Since), SinceAtLeast: answer.SinceAtLeast,
		Title: answer.Title, Detail: answer.Detail,
		Machines: []MachineRef{{m.ID, m.Name}}, Companies: []Company{m.Company},
		MeasuredAt: stamp(now, answer.MeasuredAt), Actions: []Action{action},
		AlertRules: append([]string{}, answer.AlertRules...),
		rank:       rankOf(answer.State, answer.Urgency), due: answer.Due,
	}
}

// fill は、ディスクの使用率の件に、同じ場所の空きの見込みを入れて 1 件にする。
func (item *Item) fill(now time.Time, disk, full Verdict) {
	item.Checks = append(item.Checks, CheckDiskFull)
	item.KindTitle, item.Title, item.Detail = full.KindTitle, full.Title, full.Detail+disk.Part
	item.Urgency = min(disk.Urgency, full.Urgency)
	item.When, item.rank = whenText(item.State, item.Urgency), rankOf(item.State, item.Urgency)
	item.Due, item.due = stamp(now, full.Due), full.Due
	item.MeasuredAt = stamp(now, oldest(disk.MeasuredAt, full.MeasuredAt))
}

func newCell(now time.Time, checkName string, answer Verdict, key string) Cell {
	return Cell{
		Check: checkName, Label: checkLabels[checkName], State: answer.State, Urgency: answer.Urgency,
		Text: answer.text(), Note: answer.Note, MeasuredAt: stamp(now, answer.MeasuredAt),
		LastText: answer.LastText, LastAt: stamp(now, answer.LastAt), ItemKey: key,
	}
}

// rankOf は並べる順番。止まっている → 今日中 → 数日のうち → それより先 → 分からない → 正常・対象外。
func rankOf(s State, u Urgency) int {
	switch s {
	case Stopped:
		return 0
	case Act:
		return int(max(u, Today))
	case Unknown:
		return int(Later) + 1
	}
	return int(Later) + 2
}

// compareDue は期限の早い順。期限の無い件は後ろ。
func compareDue(a, b time.Time) int {
	if a.IsZero() != b.IsZero() {
		if a.IsZero() {
			return 1
		}
		return -1
	}
	return a.Compare(b)
}

// stamp は時刻を、now の時差の RFC3339 で書く。ゼロ値は空。
func stamp(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(now.Location()).Format(time.RFC3339)
}
