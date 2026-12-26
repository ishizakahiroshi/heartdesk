package alerts

import (
	"fmt"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// agent_silent のうち、ふつうのサーバーと違う 2 つの相手。
//
//   - ふだん電源を切る機械（intermittent）で、awake_with を書いた物。報告が無いだけでは、電源が切れているのか、
//     報告を送る係が止まったのかが分からない。同じ機械に載っている別の Agent の報告が続けて届いているのに、
//     この Agent の報告だけが止まっている時だけ知らせる。
//   - ファイルの新しさで見る相手（[[watch_files]]）。
//
// どちらも、止まる・戻るを繰り返しやすいので、止まった知らせは 1 日に 1 回までにする。また、もう 1 台の中央が
// 知らせている間は控える（ふつうのサーバーの agent_silent は、どちらの中央からも送る。peer.go の localRules）。
// 控えが外れた時は、まだ止まっている物を送る。もう 1 台が先に知らせた分は 2 度届くが、もう 1 台の設定に同じ
// 相手が無い時に、どちらからも届かないままになるよりよい。

const (
	// AwakePartnerFresh は、同じ機械の別の Agent の報告が「届いている」とみなす、最後の受信からの長さ。
	// 5 分おきの報告（heartpost の見本の timer。ばらつきが足される）でも、途切れたことにならない長さにする。
	AwakePartnerFresh = 10 * time.Minute
	// silentAgainAfter は、同じ相手の「止まった」を、もう一度知らせるまでにあける時間。
	silentAgainAfter = 24 * time.Hour
	// defaultAlertsInterval は、評価の間隔を設定に書いていないときの値（internal/scheduler の既定と同じ）。
	defaultAlertsInterval = 5 * time.Minute
)

// limited は、1 日に 1 回までにして、もう 1 台の中央が知らせている間は控える相手か。
func (a AgentLiveness) limited() bool { return a.AwakeWith || a.File }

// evaluationGap は、評価がこれだけ空いたら、起きている時間を数え直す長さ（評価の間隔の 3 倍。既定の間隔の
// 3 倍より短くはしない）。止まっていた間の様子は分からないので、起きていたことにしない。
//
// 設定は評価のたびに読み直すが、動いている係の間隔は起動した時のまま。短く書き替えただけで毎回「空いた」と
// みなすと、起動し直すまで知らせが出なくなる。
func evaluationGap(cfg *config.AppConfig) time.Duration {
	every := defaultAlertsInterval
	if cfg != nil && cfg.Scheduler.AlertsIntervalMinutes > 0 {
		every = max(every, time.Duration(cfg.Scheduler.AlertsIntervalMinutes)*time.Minute)
	}
	return 3 * every
}

// prepareLimited は、判定の前に、起きている時間と最後の書き出しの時刻を数え進める。
// いま判定してよければ true。false なら、知らせ済みの印を変えずに飛ばす。
func (st *AgentSilentState) prepareLimited(a *AgentLiveness, now time.Time, gap time.Duration) bool {
	if a.File {
		// 読めなくなったファイルは、最後に読めた時刻から数える。消えたことで、止まった知らせが出なくならないように。
		if a.LastSeen.IsZero() {
			a.LastSeen = st.LastSeen
		}
		st.LastSeen = a.LastSeen
		return true
	}
	if !a.AwakeWith {
		return true
	}
	if now.Sub(a.PartnerSeen) > AwakePartnerFresh {
		st.AwakeSince, st.AwakeSeenAt = time.Time{}, time.Time{}
	} else {
		if since := now.Sub(st.AwakeSeenAt); st.AwakeSince.IsZero() || since >= gap || since < 0 || st.AwakeSince.After(now) {
			st.AwakeSince = now
		}
		// 途切れたとみなさない間（AwakePartnerFresh）に起動し直していたら、その起動から数える。ログオンで動き
		// 始める係は遅れて報告するので、朝からの長さのままだと、起動した直後に知らせてしまう。
		if a.PartnerBoot.After(st.AwakeSince) && !a.PartnerBoot.After(now) {
			st.AwakeSince = a.PartnerBoot
		}
		st.AwakeSeenAt = now
	}
	// 報告が新しければ、そのまま判定する（戻った知らせは、本物の報告が届いた時だけ出る）。
	if now.Sub(a.LastSeen) <= a.Threshold {
		return true
	}
	a.Awake = st.awakeUntil(a.PartnerSeen)
	// 別の Agent の最後の報告の時に、もうしきい値を超えて黙っていたか。now とだけ比べると、眠ったあとの
	// 「届いている」とみなす間（AwakePartnerFresh）に沈黙が延びて、眠っただけの PC を知らせてしまう。
	return a.Awake > a.Threshold && a.PartnerSeen.Sub(a.LastSeen) > a.Threshold
}

// awakeUntil は、別の Agent の最後の報告までの、続けて起きていた長さ。今までではない。最後の報告のあとに
// 眠ったのかもしれないので、「届いている」とみなす間は数えない。
func (st *AgentSilentState) awakeUntil(partnerSeen time.Time) time.Duration {
	if st.AwakeSince.IsZero() {
		return 0
	}
	return max(partnerSeen.Sub(st.AwakeSince), 0)
}

// toldToday は、止まったことを 24 時間以内に知らせたか。時計が戻っていたら、待たせない。
func (st *AgentSilentState) toldToday(now time.Time) bool {
	since := now.Sub(st.DownSentAt)
	return !st.DownSentAt.IsZero() && since >= 0 && since < silentAgainAfter
}

func limitedDownMessage(a AgentLiveness, silence time.Duration) string {
	last, minutes := heartdesk.FormatDatetime(a.LastSeen.In(heartdesk.JST())), int(silence/time.Minute)
	if a.File {
		text := fmt.Sprintf("書き出しが届いていません: %s（最後の書き出しは %s・%d 分前。%d 分を超えたので知らせています）", a.Label, last, minutes, int(a.Threshold/time.Minute))
		if a.Hint != "" {
			text += "。" + a.Hint
		}
		return text
	}
	return fmt.Sprintf("PC は起きているのに、報告が止まっています: %s（最後の報告は %s・%d 分前。同じ PC の別の報告は、%d 分のあいだ続けて届いています）。報告を送る係が止まったか、まだログオンしていないかもしれません",
		agentSilentName(a), last, minutes, int(a.Awake/time.Minute))
}

// quietNote は、戻った知らせに足す文。この後しばらくは、また止まっても知らせないことを書く。
func (st *AgentSilentState) quietNote(now time.Time) string {
	if !st.toldToday(now) {
		return ""
	}
	return "。また止まっても、次の知らせは " + st.DownSentAt.Add(silentAgainAfter).In(heartdesk.JST()).Format("01/02 15:04") + " まで出ません"
}

func fileRecoveredMessage(a AgentLiveness, downSince time.Time) string {
	return fmt.Sprintf("書き出しが、また届きました: %s（止まったと判定した時刻は %s）", a.Label, heartdesk.FormatDatetime(downSince.In(heartdesk.JST())))
}
