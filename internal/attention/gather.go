package attention

import (
	"slices"
	"time"
)

// 台をまたいで 1 件にまとめる項目。
//
// まとめるのは、会社と非表示で絞ったあと（Report.For の中）。先にまとめると、台の数・急ぎ・時刻・並びから、ほかの会社の
// ようすが漏れる。読めない台は、件に入れず、分からない所に出す。
var gathered = map[string]func(now time.Time, parts []gatheredPart) (title, detail string){
	CheckUpdates: gatherUpdates,
	CheckReboot:  gatherReboot,
}

// gatheredPart は、まとめる 1 台分。
type gatheredPart struct {
	machine *Machine
	answer  Verdict
}

// gatherItem は、まとめた 1 件を作る。parts は、見る人に見せる台だけを、決まった並びで渡す。1 つも無ければ呼ばない。
//
// key は項目の名前だけにする（台が増えても減っても、同じ件のまま）。急ぎと「いつから」はいちばん早い物、測った時刻はいちばん
// 古い物。1 台だけなら、文と行き先はその台の物。
func gatherItem(now time.Time, checkName string, parts []gatheredPart, v Viewer) Item {
	item := newItem(now, checkName, parts[0].machine, parts[0].answer, v)
	item.Key = checkName
	if len(parts) == 1 {
		return item
	}
	all := parts[0].answer
	for _, p := range parts[1:] {
		a := p.answer
		item.Machines = append(item.Machines, MachineRef{p.machine.ID, p.machine.Name})
		if !slices.Contains(item.Companies, p.machine.Company) {
			item.Companies = append(item.Companies, p.machine.Company)
		}
		if a.State == Stopped {
			all.State = Stopped
		}
		all.Urgency = min(all.Urgency, a.Urgency)
		if compareDue(a.Due, all.Due) < 0 {
			all.Due = a.Due
		}
		switch order := compareDue(a.Since, all.Since); {
		case order < 0:
			all.Since, all.SinceAtLeast = a.Since, a.SinceAtLeast
		case order == 0:
			all.SinceAtLeast = all.SinceAtLeast || a.SinceAtLeast
		}
		all.MeasuredAt = oldest(all.MeasuredAt, a.MeasuredAt)
		for _, id := range a.AlertRules {
			if !slices.Contains(item.AlertRules, id) {
				item.AlertRules = append(item.AlertRules, id)
			}
		}
	}
	item.State, item.Urgency, item.When = all.State, all.Urgency, whenText(all.State, all.Urgency)
	item.Due, item.due, item.rank = stamp(now, all.Due), all.Due, rankOf(all.State, all.Urgency)
	item.Since, item.SinceAtLeast, item.MeasuredAt = stamp(now, all.Since), all.SinceAtLeast, stamp(now, all.MeasuredAt)
	item.Actions = []Action{listAction}
	item.Title, item.Detail = gathered[checkName](now, parts)
	return item
}
