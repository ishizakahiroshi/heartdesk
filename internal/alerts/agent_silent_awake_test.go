package alerts

// agent_silent のうち、ふだん電源を切る機械（awake_with）と、ファイルの新しさで見る相手（[[watch_files]]）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// awakeBench は、1 台の PC（alpha-vps-pc）と、それに載っている別の Agent を、1 分ずつ進める。
type awakeBench struct {
	t           *testing.T
	list        *[]AgentLiveness
	state       *AlertState
	now         time.Time
	pc, partner bool // その分に、報告が届くか
	sent        []string
}

func newAwakeBench(t *testing.T) *awakeBench {
	t.Helper()
	b := &awakeBench{t: t, state: newAlertState(), now: time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC), pc: true, partner: true}
	withStubs(t, b.now, nil)
	b.list = stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps-pc", Label: "Workstation", LastSeen: b.now, PartnerSeen: b.now, Threshold: silentTestThreshold, AwakeWith: true})
	return b
}

func (b *awakeBench) cfg() *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.Scheduler.AlertsIntervalMinutes = 1
	return cfg
}

// run は minutes 分だけ進め、その間に送られた知らせを返す。
func (b *awakeBench) run(minutes int) []string {
	b.t.Helper()
	b.sent = nil
	for range minutes {
		b.now = b.now.Add(time.Minute)
		nowFn = fixedNow(b.now)
		if b.pc {
			(*b.list)[0].LastSeen = b.now
		}
		if b.partner {
			(*b.list)[0].PartnerSeen = b.now
		}
		b.sent = append(b.sent, evaluateAgentSilent(b.cfg(), silentRules(), b.state)...)
	}
	return b.sent
}

func (b *awakeBench) want(what string, got []string, want ...string) {
	b.t.Helper()
	mustContain(b.t, what, got, want...)
}

func TestAwakeAgentIsReportedOnceWhileThePCIsOn(t *testing.T) {
	b := newAwakeBench(t)
	b.want("both report", b.run(60))
	b.pc = false
	b.want("15 minutes of silence", b.run(15))
	got := b.run(1)
	b.want("16 minutes", got, "PC は起きているのに、報告が止まっています: Workstation（alpha-vps-pc）")
	if !strings.Contains(got[0], "最後の報告は 2026-05-31(日) 22:00:00・16 分前") || !strings.Contains(got[0], "75 分のあいだ続けて届いています") {
		t.Fatalf("message = %s", got[0])
	}
	b.want("still silent", b.run(300))
	b.pc = true
	b.want("back", b.run(30), "報告が戻りました: Workstation")
}

// PC が眠ると両方が止まる。知らせず、起きた時にも知らせない。
func TestSleepingPCIsNotReported(t *testing.T) {
	b := newAwakeBench(t)
	b.run(60)
	b.pc, b.partner = false, false
	b.want("asleep", b.run(600))
	b.partner = true // 起きた直後は、別の Agent だけが先に届く
	b.want("just woke up", b.run(15))
	b.pc = true
	b.want("both are back", b.run(60))
	if len(b.state.AgentSilent) != 1 || b.state.AgentSilent["alpha-vps-pc"].Notified != "" {
		t.Fatalf("state = %+v", b.state.AgentSilent["alpha-vps-pc"])
	}

	// 起きたのに、この Agent の報告だけが戻らない。
	b.pc, b.partner = false, false
	b.run(600)
	b.partner = true
	b.want("not yet", b.run(16))
	b.want("16 minutes after waking up", b.run(1), "PC は起きているのに")
}

// 知らせたあとに PC が眠って起きても、「戻りました」も、もう一度の「止まっています」も出さない。
func TestSleepAfterTheNoticeKeepsTheState(t *testing.T) {
	b := newAwakeBench(t)
	b.pc = false
	b.want("down", b.run(30), "PC は起きているのに")
	b.partner = false
	b.want("asleep", b.run(600))
	if st := b.state.AgentSilent["alpha-vps-pc"]; st == nil || st.Notified != "down" || !st.AwakeSince.IsZero() {
		t.Fatalf("state while asleep = %+v", st)
	}
	b.partner = true
	b.want("awake again, still silent", b.run(120))
	b.pc = true
	b.want("a real report", b.run(10), "報告が戻りました")
}

// ふつうに眠った PC で、眠ったあとに知らせない。別の Agent の報告は、眠ってから 10 分のあいだ「届いている」に数える。
func TestFallingAsleepIsNotReported(t *testing.T) {
	for _, threshold := range []int{2, 3, 4, 5, 6, 10, 15} {
		for early := range threshold { // この Agent だけが、眠る何分か前に止まっていた
			b := newAwakeBench(t)
			(*b.list)[0].Threshold = time.Duration(threshold) * time.Minute
			b.run(60)
			b.pc = false
			b.run(early)
			b.partner = false
			if got := b.run(120); len(got) != 0 {
				t.Errorf("threshold %d, silent %d minutes before: %q", threshold, early, got)
			}
		}
	}
	// 眠る前にもう、しきい値を超えて黙っていれば知らせる。
	b := newAwakeBench(t)
	b.run(60)
	b.pc = false
	b.want("silent for 16 minutes before", b.run(16), "PC は起きているのに")
}

// 別の Agent の報告が途切れたら、数え直す。
func TestInterruptedPartnerStartsTheCountAgain(t *testing.T) {
	b := newAwakeBench(t)
	b.run(1)
	b.pc = false
	for range 6 {
		b.partner = true
		b.want("awake for 10 minutes", b.run(10))
		b.partner = false
		b.want("a pause of more than 10 minutes", b.run(11))
	}
	b.partner = true
	b.want("15 minutes in a row", b.run(16))
	b.want("more than 15 minutes in a row", b.run(1), "PC は起きているのに")

	// 10 分までの間は、途切れたとみなさない（5 分おきの報告は、ばらつきで 6 分近く空く）。
	short := newAwakeBench(t)
	short.run(1)
	short.pc = false
	short.run(8)
	short.partner = false
	short.want("a pause of 10 minutes", short.run(10))
	short.partner = true
	short.want("the count went on", short.run(3), "PC は起きているのに")

	// 途切れたとみなさない間に起動し直していたら、起動した時から数える（ログオンで動く係は、遅れて報告する）。
	boot := newAwakeBench(t)
	boot.run(60)
	boot.pc, boot.partner = false, false
	boot.want("restarting", boot.run(4))
	boot.partner, (*boot.list)[0].PartnerBoot = true, boot.now
	boot.want("15 minutes after the start", boot.run(15))
	boot.want("16 minutes after the start", boot.run(1), "PC は起きているのに")

	// 先の時刻（時計が進んでいた・読み違い）が入っても、そのまま鳴らなくならない。
	ahead := newAwakeBench(t)
	(*ahead.list)[0].PartnerBoot = ahead.now.Add(24 * time.Hour)
	ahead.run(1)
	ahead.state.AgentSilent["alpha-vps-pc"].AwakeSince = ahead.now.Add(24 * time.Hour)
	ahead.pc = false
	ahead.want("a start in the future", ahead.run(17), "PC は起きているのに")

	// 5 分おき（ばらつきを入れて 6 分）の報告でも、知らせが出る。
	slow := newAwakeBench(t)
	slow.run(1)
	slow.pc = false
	var got []string
	for range 5 {
		slow.partner = true
		got = append(got, slow.run(1)...)
		slow.partner = false
		got = append(got, slow.run(5)...)
	}
	slow.want("reports every 6 minutes", got, "PC は起きているのに")
}

// 評価そのものが止まっていた間は、起きていたことにしない。
func TestPausedEvaluationStartsTheCountAgain(t *testing.T) {
	for gap, silent := range map[time.Duration]bool{2 * time.Minute: false, 14 * time.Minute: false, 15 * time.Minute: true, 8 * time.Hour: true} {
		b := newAwakeBench(t)
		b.run(10)
		b.pc = false
		b.run(10)
		b.now = b.now.Add(gap - time.Minute) // この間は評価していない
		got := b.run(6)
		if silent != (len(got) == 0) {
			t.Errorf("after a pause of %v: %q", gap, got)
		}
	}
	for minutes, want := range map[int]time.Duration{0: 15 * time.Minute, 1: 15 * time.Minute, 5: 15 * time.Minute, 10: 30 * time.Minute} {
		cfg := &config.AppConfig{}
		cfg.Scheduler.AlertsIntervalMinutes = minutes
		if got := evaluationGap(cfg); got != want {
			t.Errorf("gap for %d minutes = %v, want %v", minutes, got, want)
		}
	}
	if got := evaluationGap(nil); got != 15*time.Minute {
		t.Errorf("default gap = %v", got)
	}
}

// 評価の間隔を短く書き替えても、動いている係は、起動し直すまで元の間隔で評価する。その間も知らせる。
func TestShorterIntervalInTheFileDoesNotStopTheNotice(t *testing.T) {
	b := newAwakeBench(t)
	b.run(1)
	var got []string
	for range 12 { // 設定は 1 分、評価は 5 分おき
		b.now = b.now.Add(5 * time.Minute)
		nowFn = fixedNow(b.now)
		(*b.list)[0].PartnerSeen = b.now
		got = append(got, evaluateAgentSilent(b.cfg(), silentRules(), b.state)...)
	}
	b.want("evaluated every 5 minutes", got, "PC は起きているのに")
}

// 止まる・戻るを繰り返しても、止まった知らせは 24 時間に 1 回まで。
func TestAwakeAgentIsReportedOnceADay(t *testing.T) {
	b := newAwakeBench(t)
	var got []string
	for range 20 { // 20 時間のあいだ、1 時間ごとに止まって戻る
		b.pc = false
		got = append(got, b.run(30)...)
		b.pc = true
		got = append(got, b.run(30)...)
	}
	b.want("one day", got, "PC は起きているのに", "報告が戻りました")
	// 次の知らせがいつまで出ないかを、戻った知らせに書く（止まったと知らせたのは 21:17）。
	if !strings.HasSuffix(got[1], "。また止まっても、次の知らせは 06/01 21:17 まで出ません") {
		t.Errorf("message = %s", got[1])
	}
	b.pc = false
	b.want("within 24 hours", b.run(4*60))
	b.want("after 24 hours", b.run(30), "PC は起きているのに")
}

// 再起動（alert_state.json の読み直し）をまたいで数え続ける。新しい項目の無い古いファイルも読める。
func TestAwakeStateSurvivesARestart(t *testing.T) {
	b := newAwakeBench(t)
	path := filepath.Join(t.TempDir(), "alert_state.json")
	if err := os.WriteFile(path, []byte(`{"agent_silent":{"alpha-vps-pc":{"notified":"up"},"beta-vps":{"notified":"down","down_since":"2026-05-31T03:00:00Z"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reload := func() {
		t.Helper()
		st, err := loadAlertState(path)
		if err != nil {
			t.Fatal(err)
		}
		b.state = st
	}
	reload()
	if st := b.state.AgentSilent["beta-vps"]; st == nil || st.Notified != "down" || st.DownSince.IsZero() || !st.AwakeSince.IsZero() {
		t.Fatalf("old state = %+v", st)
	}
	b.run(10)
	b.pc = false
	b.want("before the restart", b.run(10))
	if err := saveAlertState(path, b.state); err != nil {
		t.Fatal(err)
	}
	reload()
	b.want("after the restart", b.run(6), "PC は起きているのに")
	if err := saveAlertState(path, b.state); err != nil {
		t.Fatal(err)
	}
	reload()
	b.want("once", b.run(60))
}

// ふつうのサーバーの状態には、新しい項目を書かない（前の版が書いた物と同じ）。
func TestOrdinaryAgentStateIsUnchanged(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	list := stubAgentLiveness(t, AgentLiveness{AgentID: "alpha-vps", LastSeen: now.Add(-time.Hour), Threshold: silentTestThreshold})
	state := newAlertState()
	evaluateAgentSilent(nil, silentRules(), state)
	if got, want := *state.AgentSilent["alpha-vps"], (AgentSilentState{Notified: "down", DownSince: now}); got != want {
		t.Fatalf("down = %+v", got)
	}
	// 1 日に 1 回の上限も無い。
	(*list)[0].LastSeen = now
	mustContain(t, "back", evaluateAgentSilent(nil, silentRules(), state), "サーバーからの報告が戻りました: alpha-vps（止まったと判定した時刻は 2026-05-31(日) 21:00:00）")
	nowFn = fixedNow(now.Add(time.Hour))
	if got := evaluateAgentSilent(nil, silentRules(), state); len(got) != 1 {
		t.Fatalf("second outage = %v", got)
	}
}

// ---- 控える側の中央 ----

// 相手の中央が知らせている間は送らず、知らせ済みにもしない。相手が止まったら、こちらが知らせる。
// ふつうのサーバーの agent_silent は、今までどおり、どちらからも送る。
func TestStandbyHoldsOnlyTheLimitedOnes(t *testing.T) {
	e := setupPeer(t, "peer_down")
	list := stubAgentLiveness(t,
		AgentLiveness{AgentID: "alpha-vps", LastSeen: peerT0, Threshold: silentTestThreshold},
		AgentLiveness{AgentID: "alpha-vps-pc", LastSeen: peerT0, Threshold: silentTestThreshold, AwakeWith: true},
		AgentLiveness{AgentID: "file:hourly-export", Label: "hourly export", LastSeen: peerT0, Threshold: silentTestThreshold, File: true},
	)
	minute := 0
	step := func(minutes int) []string {
		t.Helper()
		for range minutes {
			minute++
			e.at(time.Duration(minute) * time.Minute)
			(*list)[1].PartnerSeen = e.now
			e.check(t)
			e.run(t)
		}
		return e.notifier.take()
	}
	mustContain(t, "the other monitor is on duty", step(40), "サーバーからの報告が止まっています: alpha-vps（")
	state, err := loadAlertState(statePath(e.cfg))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha-vps-pc", "file:hourly-export"} {
		if st := state.AgentSilent[id]; st == nil || st.Notified != "" || !st.DownSentAt.IsZero() || st.DownSince.IsZero() {
			t.Errorf("%s while held = %+v", id, st)
		}
	}
	if held := loadHeld(); len(held) != 0 {
		t.Errorf("held alerts = %+v", held) // 相手が止まった時は、控えからではなく、その時の様子で知らせる
	}
	e.down.Store(true)
	got := step(10)
	mustContain(t, "the other monitor stopped", got, "もう 1 台の中央（monitor-b）が止まりました", "PC は起きているのに", "書き出しが届いていません: hourly export")

	// 相手が戻ったあとの「戻りました」は、控える（相手が自分の分を知らせる）。あとから古い知らせとして送らない。
	e.down.Store(false)
	step(5)
	for i := range *list {
		(*list)[i].LastSeen = e.now.Add(time.Minute)
	}
	mustContain(t, "back while held", step(1), "サーバーからの報告が戻りました: alpha-vps（")
	e.down.Store(true)
	for i := range *list {
		(*list)[i].LastSeen = e.now.Add(20 * time.Minute)
	}
	mustContain(t, "the other monitor stopped again", step(10), "もう 1 台の中央（monitor-b）が止まりました")
}

// ---- ファイルの新しさ ----

func TestStaleFileIsReportedOnceAndOnceWhenItReturns(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	captured := withStubs(t, now, nil)
	list := stubAgentLiveness(t, AgentLiveness{AgentID: "file:hourly-export", Label: "hourly export", LastSeen: now, Threshold: 3 * time.Hour, File: true, Hint: "The exporter may have stopped."})
	state := newAlertState()
	at := func(d time.Duration) []string {
		nowFn = fixedNow(now.Add(d))
		return evaluateAgentSilent(nil, silentRules(), state)
	}
	mustContain(t, "exactly 3 hours", at(3*time.Hour))
	got := at(3*time.Hour + time.Minute)
	mustContain(t, "more than 3 hours", got, "書き出しが届いていません: hourly export（最後の書き出しは 2026-05-31(日) 21:00:00・181 分前。180 分を超えたので知らせています）。The exporter may have stopped.")
	if strings.Contains(got[0], "file:") || strings.Contains(got[0], "サーバー") {
		t.Errorf("message = %s", got[0])
	}
	mustContain(t, "still stale", at(9*time.Hour))
	// 中央が起動したばかりの間（判定しない）は、知らせ済みの印を変えない。
	(*list)[0].Threshold = 0
	mustContain(t, "not judged", at(9*time.Hour+time.Minute))
	(*list)[0].Threshold = 3 * time.Hour
	mustContain(t, "judged again", at(9*time.Hour+2*time.Minute))
	(*list)[0].LastSeen = now.Add(10 * time.Hour)
	mustContain(t, "written again", at(10*time.Hour), "書き出しが、また届きました: hourly export（止まったと判定した時刻は 2026-06-01(月) 00:01:00）。また止まっても、次の知らせは 06/02 00:01 まで出ません")
	mustContain(t, "stale again within a day", at(20*time.Hour))
	mustContain(t, "stale for the second day", at(27*time.Hour+time.Minute), "書き出しが届いていません")
	(*list)[0].LastSeen = now.Add(60 * time.Hour)
	got = at(60 * time.Hour) // もう 24 時間たっているので、次もすぐに知らせる
	if mustContain(t, "back after more than a day", got, "書き出しが、また届きました"); strings.Contains(got[0], "次の知らせ") {
		t.Errorf("message = %s", got[0])
	}
	if len(*captured) != 4 {
		t.Fatalf("sent %q", *captured)
	}
}

// ファイルが消えても、最後に読めた時刻から数えて知らせる。1 度も読めていないファイルは、画面だけで分かる。
func TestVanishedFileIsStillReported(t *testing.T) {
	now := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
	withStubs(t, now, nil)
	list := stubAgentLiveness(t,
		AgentLiveness{AgentID: "file:hourly-export", Label: "hourly export", LastSeen: now, Threshold: 3 * time.Hour, File: true},
		AgentLiveness{AgentID: "file:never-there", Label: "never there", Threshold: 3 * time.Hour, File: true})
	state := newAlertState()
	mustContain(t, "fresh", evaluateAgentSilent(nil, silentRules(), state))
	(*list)[0].LastSeen = time.Time{}
	nowFn = fixedNow(now.Add(time.Hour))
	mustContain(t, "just vanished", evaluateAgentSilent(nil, silentRules(), state))
	nowFn = fixedNow(now.Add(4 * time.Hour))
	mustContain(t, "vanished for hours", evaluateAgentSilent(nil, silentRules(), state), "書き出しが届いていません: hourly export")
	nowFn = fixedNow(now.Add(5 * time.Hour))
	mustContain(t, "once", evaluateAgentSilent(nil, silentRules(), state))
}
