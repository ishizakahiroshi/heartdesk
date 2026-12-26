package attention

import (
	"slices"
	"strings"
	"time"
)

// Verdict は、1 マスの答えと、件にするときの文。何も入れなければ「分からない」。
type Verdict struct {
	State      State
	Urgency    Urgency
	Text       string    // マスの上の段。空なら State の言葉
	Note       string    // マスの下の段（値か理由）
	MeasuredAt time.Time // 答えのもとになった値を測った時刻。無い「正常」は通さない
	LastText   string    // 「分からない」に添える、最後に見た答え
	LastAt     time.Time // その答えのもとの値を測った時刻
	// Missing は、値が届いていない・読めないための「分からない」か。長く続いたら、台ごとに 1 件にする（missingItem）。
	Missing bool

	// ここから下は、手を打つ・止まっているのときだけ使う。
	KindTitle    string // 同じ種類の件をまとめて 1 行にするときの題
	Title        string
	Detail       string
	Due          time.Time // 期限の決まっている件の、その日
	Since        time.Time
	SinceAtLeast bool
	AlertRules   []string // 同じことを知らせる決まりの ID
	Part         string   // 台をまたいでまとめる件（gather.go）の説明に並べる、この台の分。ディスクの使用率では、空きの見込みとまとめるときの説明
	Place        string   // ディスクの場所（短くした名前）。使用率と空きの見込みが同じ場所なら、1 件にまとめる
}

func unknown(note string) Verdict { return Verdict{Note: note} }

func off(reason string) Verdict { return Verdict{State: Off, Note: reason} }

// scene は、判定するときに台の材料のほかに見る物。
type scene struct {
	at      time.Time // 判定する時刻（返事を作る時刻とは限らない）
	now     time.Time // 返事を作る時刻。文に書く日付は、これと比べて省く（at と比べると、3 日前の時刻が今朝に見える）
	watcher Watcher
}

// check は 1 つの項目の判定。judge は、台ごとに 1 マスと、多くて 1 件を返す。
// 黙っている台には、最後の報告の時点で呼ぶ（report と jobs は、いつでもいまの時点で呼ぶ）。
type check struct {
	name  string
	judge func(s scene, m *Machine) Verdict
}

// table は、作った項目の一覧と、知らせる側の見方。
type table struct {
	checks []check
	// notify は知らせる側の故障を見る。nil なら返事から省く。
	notify func(s scene) WatchState
}

// built は、作った項目の一覧。
// 項目を足すときは、ここに 1 行足す（並びは Checks と同じにする）。試験は、この表を回す。
var built = table{checks: []check{
	{CheckReport, judgeReport},
	{CheckServices, judgeServices},
	{CheckMemory, judgeMemory},
	{CheckDisk, judgeDisk},
	{CheckDiskFull, judgeDiskFull},
	{CheckLoad, judgeLoad},
	{CheckUpdates, judgeUpdates},
	{CheckReboot, judgeReboot},
	{CheckCert, judgeCert},
	{CheckBackup, judgeBackup},
	{CheckJobs, judgeJobs},
}, notify: judgeNotify}

// judge は、台 × 項目の表を作る。先に全部を「分からない」で作り、答えが出たマスだけを書き換える。
func (t table) judge(s scene, machines []Machine) [][]Verdict {
	cells := make([][]Verdict, len(machines))
	for i := range cells {
		cells[i] = make([]Verdict, len(t.checks))
	}
	for i := range machines {
		for j, c := range t.checks {
			cells[i][j] = c.decide(s, &machines[i])
		}
	}
	return cells
}

// decide は 1 マスを、決まった順番で決める。
func (c check) decide(s scene, m *Machine) Verdict {
	if m.Unlisted {
		return unknown(noteUnlisted)
	}
	// 1. わざと測っていない項目は対象外。報告だけは外せない（止まったことに気づけなくなる）。
	if reason, listed := m.NotMeasured[c.name]; listed && c.name != CheckReport {
		if strings.TrimSpace(reason) == "" {
			reason = noteNoReason
		}
		return off(reason)
	}
	// 2. 定時の仕事は、見張りの本体の台だけで決める。手元の記録で分かるので、4 と 5 は当てない。
	if c.name == CheckJobs {
		if !m.Primary {
			return off(noteJobsMainOnly)
		}
		s.at = s.now // 見張りが黙っていても、手元の記録はいまの物
		return c.run(s, m)
	}
	// 3. レンタルは、報告のほかは対象外。
	if m.Kind == KindRental && c.name != CheckReport {
		return off(rentalReasons[c.name])
	}
	// 4. ふだん電源を切る台が黙っていれば、全部の項目を対象外。
	if m.poweredOff(s) {
		if m.Report.Revoked {
			return off(noteRevoked) // 報告を断っているので、電源が切れているかは分からない
		}
		v := off(notePoweredOff)
		if c.name == CheckReport && m.refusedNow(s.at) {
			v.Note += "。" + strings.TrimSuffix(refusedText(m.Report.RefusedReason), "。")
		}
		return v
	}
	// 5. 台が黙っていれば、報告のほかは「分からない」にし、最後に見た答えを添える。
	if c.name != CheckReport && !m.arriving(s) {
		if m.Report.Seen == SeenNever {
			return unknown(noteNever)
		}
		v := unknown(noteSilent)
		if at := m.Report.LastAt; !at.IsZero() {
			v.remember(c.run(scene{at: at, now: s.now, watcher: s.watcher}, m))
		}
		return v
	}
	// 6. 項目の決まり。
	return c.run(s, m)
}

// remember は、前に見た答え last を、「最後に見たのは」として残す。
func (v *Verdict) remember(last Verdict) {
	if last.State == Unknown {
		v.LastText, v.LastAt = last.LastText, last.LastAt
		return
	}
	v.LastText, v.LastAt = last.text(), last.MeasuredAt
}

func (v Verdict) text() string {
	if v.Text != "" {
		return v.Text
	}
	return cellText(v.State)
}

// run は項目の決まりを呼ぶ。途中で落ちた・証拠の時刻の無い答えは、正常にしない。
func (c check) run(s scene, m *Machine) (v Verdict) {
	defer func() {
		if recover() != nil {
			v = unknown(noteJudgeFailed)
		}
	}()
	v = c.judge(s, m)
	switch v.State {
	case OK:
		if v.MeasuredAt.IsZero() || v.MeasuredAt.After(s.at.Add(futureMargin)) {
			return unknown(noteNoEvidence)
		}
		if m.TrackFailed && slices.ContainsFunc(historyChecks, func(h historyCheck) bool { return h.check == c.name }) {
			return unknown(noteJudgeFailed)
		}
	case Off:
		if v.Note == "" {
			return unknown(noteJudgeFailed) // 理由の無い対象外は、見ていないことを隠す
		}
	case Act, Stopped:
		if v.State == Stopped || v.Urgency == NoUrgency || v.Urgency > Later {
			v.Urgency = Today
		}
	default:
		v.State = Unknown
	}
	return v
}
