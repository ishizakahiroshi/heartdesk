package attention

import (
	"cmp"
	"strings"
	"time"
)

// Addition は、組み込むアプリが足した項目 1 つと、その答え。
//
// アプリには、状態と文だけを言わせる。見せる会社・隠した項目・並び・見出し・「正常」の文は、台の項目と同じ所
// （Report.For）で決める。アプリが絞り忘れても、ほかの会社の件が出ないようにするため。
type Addition struct {
	ID, Label string
	ValidFor  time.Duration // 測ってからこれより長くたった答えは、いまの物として信じない
	Failed    bool          // 答えを読めなかった
	Findings  []Finding
}

// HiddenKey は、Viewer.Hidden に入れる、この項目の名前。
func (a Addition) HiddenKey() string { return "app:" + a.ID }

// Finding は、足した項目の答え 1 つ（会社ごと・場所ごと）。
type Finding struct {
	Key     string  // この項目の中での名前。同じ件なら、いつも同じ物にする
	Company Company // どの会社の物か。空なら、全部を見る人にだけ見せる
	// State は OK・Act・Unknown・Off のどれか。Stopped はサーバーが止まっていることだけに使うので、今日中の Act にする。
	State      State
	Urgency    Urgency
	KindTitle  string // 件が多い日に、同じ種類をまとめる行の題。空なら項目の名前
	Title      string // 件の題。Act では必ず書く
	Detail     string
	Note       string // 分からない理由
	Due, Since time.Time
	MeasuredAt time.Time // 答えのもとの値を測った時刻。OK と Act では必ず書く
	Actions    []Action  // 空なら、サーバーの一覧へ
	AlertRules []string  // 同じことを知らせる決まりの ID
}

const (
	noteAppFailed  = "読めませんでした"
	noteNoAnswer   = "まだ答えがありません"
	noteAppNoTitle = "何に手を打つのかが書いてありません"
)

// clockSlack は、測った時刻が少し先でも信じる幅。
const clockSlack = 5 * time.Minute

// settle は、証拠の無い答えと古い答えを「分からない」に変える。
func (f Finding) settle(now time.Time, validFor time.Duration) Finding {
	doubt := func(note string) Finding {
		f.State, f.Note = Unknown, note
		return f
	}
	switch f.State {
	case Off:
		return f
	case Unknown:
		if strings.TrimSpace(f.Note) == "" {
			f.Note = noteMissing
		}
		return f
	case Stopped:
		f.State, f.Urgency = Act, Today
	}
	switch {
	case f.MeasuredAt.IsZero():
		return doubt(noteNoEvidence)
	case f.MeasuredAt.After(now.Add(clockSlack)):
		return doubt(noteClockOff)
	case now.Sub(f.MeasuredAt) > validFor:
		return doubt(noteOld) // 時刻は書かない。場所ごとに違うと、同じ理由の行が場所の数だけ並ぶ
	case f.State == Act && strings.TrimSpace(f.Title) == "":
		return doubt(noteAppNoTitle)
	}
	if f.State == Act && (f.Urgency < Today || f.Urgency > Later) {
		f.Urgency = Today
	}
	return f
}

// SafeHref は、件の行き先に使ってよい URL か。Monitor のページからの「?…」か、同じサーバーの「/…」だけ。
func SafeHref(href string) bool {
	if strings.ContainsAny(href, "\\\t\r\n") {
		return false
	}
	return strings.HasPrefix(href, "?") || strings.HasPrefix(href, "/") && !strings.HasPrefix(href, "//")
}

// add は、足した項目を、見る人の会社の分だけ返事に入れる。返り値は、正常だった項目の名前。
func (r Report) add(view *View, v Viewer) (fine []string) {
	now := r.in.Now
	for _, a := range r.in.Additions {
		if v.Hidden[a.HiddenKey()] {
			view.Scope.HiddenChecks++
			continue
		}
		if a.Failed || len(a.Findings) == 0 { // 何も答えないのは、何も無いことの証拠にならない
			note := noteAppFailed
			if !a.Failed {
				note = noteNoAnswer
			}
			view.elsewhere(Company{}, a, note)
			continue
		}
		told := map[string]bool{} // 同じ会社・同じ理由の「分からない」は、場所がいくつあっても 1 つにする
		good, bad := false, false
		for _, f := range a.Findings {
			if !v.All && (f.Company.ID == "" || f.Company.ID != v.Company) {
				continue
			}
			switch f = f.settle(now, a.ValidFor); f.State {
			case OK:
				good = true
			case Unknown:
				bad = true
				if key := f.Company.ID + "\x00" + f.Note; !told[key] {
					told[key] = true
					view.elsewhere(f.Company, a, f.Note)
				}
			case Act:
				bad = true
				view.Items = append(view.Items, f.item(now, a))
			}
		}
		if good && !bad {
			fine = append(fine, a.Label)
		}
	}
	return fine
}

func (view *View) elsewhere(company Company, a Addition, note string) {
	view.Counts.Elsewhere++
	view.Unknown = append(view.Unknown, UnknownPlace{
		Machine: MachineRef{Name: cmp.Or(company.Name, company.ID, monitorName)}, Check: a.HiddenKey(), Label: a.Label, Note: note,
	})
}

func (f Finding) item(now time.Time, a Addition) Item {
	item := Item{
		Key: a.HiddenKey() + ":" + f.Key, Checks: []string{a.HiddenKey()}, KindTitle: cmp.Or(f.KindTitle, a.Label),
		State: f.State, Urgency: f.Urgency, When: whenText(f.State, f.Urgency),
		Due: stamp(now, f.Due), Since: stamp(now, f.Since), Title: f.Title, Detail: f.Detail,
		Machines: []MachineRef{}, Companies: []Company{}, MeasuredAt: stamp(now, f.MeasuredAt),
		Actions: []Action{}, AlertRules: append([]string{}, f.AlertRules...),
		rank: rankOf(f.State, f.Urgency), due: f.Due,
	}
	if f.Company.ID != "" {
		item.Companies = append(item.Companies, f.Company)
	}
	for _, action := range f.Actions {
		if SafeHref(action.Href) && action.Label != "" {
			item.Actions = append(item.Actions, action)
		}
	}
	if len(item.Actions) == 0 {
		item.Actions = []Action{listAction}
	}
	return item
}
