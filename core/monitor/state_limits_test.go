package monitor

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 1 台が、中央の時間・置き場・知らせを食いつぶせないこと。

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// manyItems は n 個の項目を持つ節を sections 個作る。
func manyItems(gen string, sections, n int, value string) map[string]any {
	out := map[string]any{}
	for s := 0; s < sections; s++ {
		items := stateItems{}
		for i := 0; i < n; i++ {
			items[fmt.Sprintf("%s%d", gen, i)] = value
		}
		out[fmt.Sprintf("s%02d", s)] = okSection(items)
	}
	return out
}

func currentState(t *testing.T) *stateCurrent {
	t.Helper()
	cur, err := readStateCurrent(stateTestPaths(t), stateTestAgent)
	if err != nil || cur == nil {
		t.Fatalf("current state: %v %v", cur, err)
	}
	return cur
}

// 入室が数千件・時間の幅の違う変化が数千行・いま入っている人の控えが上限まであっても、1 回の評価は 1 秒以内。
func TestStateEvaluationIsFastOnHostileInput(t *testing.T) {
	setupAttendance(t)
	p := stateTestPaths(t)
	for r := 0; r < 5; r++ {
		var events []actEvent
		for i := 0; i < 1000; i++ {
			at := min0(-60).Add(-time.Duration(r*1000+i) * time.Second)
			events = append(events, actEvent{"ts": at.Format(time.RFC3339), "event": "ssh_login", "user": fmt.Sprintf("u%d", i%7), "ip": fmt.Sprintf("192.0.2.%d", i%250)})
		}
		if err := saveAgentEventStreams(stateRecord(min0(0), map[string]json.RawMessage{"activity": activityRaw(t, min0(0), nil, events...)})); err != nil {
			t.Fatal(err)
		}
	}
	ev := sessionEvidence{AgentID: stateTestAgent}
	for i := 0; i < sessionSnapshotKeep; i++ {
		snap := sessionSnapshot{At: formatStateTime(min0(-sessionSnapshotKeep + i))}
		for u := 0; u < sessionPerSnapshot; u++ {
			snap.Sessions = append(snap.Sessions, sessionSeen{User: fmt.Sprintf("v%d-%d", i, u), IP: "192.0.2.9", ElapsedSec: 30})
		}
		ev.Snapshots = append(ev.Snapshots, snap)
	}
	sendState(t, min0(0), min0(0), map[string]any{"s": okSection(stateItems{})})
	raw, _ := json.Marshal(ev)
	if err := os.WriteFile(p.sessions, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &stateCurrent{AgentID: stateTestAgent}
	var rows []StateChange
	for i := 0; i < 6000; i++ {
		from := min0(0).Add(time.Duration(i) * time.Millisecond)
		rows = append(rows, c.newRow(stateCollectorHost, "s", fmt.Sprintf("n%d", i), stateKindAdded, "", "", from, min0(10), min0(10), false))
	}
	if _, err := appendJSONLines(p.log, rows); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	got := alertsAt(t, min0(20))
	if took := time.Since(start); took > slowdown*5*time.Second { // 判定は 1 分に 1 回。ほかの仕事で混んだ機械でも、ここは超えない
		t.Errorf("one evaluation took %v", took)
	} else {
		t.Logf("one evaluation of 6,000 changes: %v", took)
	}
	if len(got) != 1 || !strings.Contains(got[0].Message, "6000 件") {
		t.Fatalf("alerts = %+v", got)
	}

	// 1MiB の報告そのものも、受け口を長く待たせない。
	body := stateSnap(t, min0(30), manyItems("a", 16, 4900, ""))
	if len(body) > 1<<20 {
		t.Fatalf("the report handler would refuse %d bytes", len(body))
	}
	start = time.Now()
	receiveState(t, min0(30), map[string]json.RawMessage{stateCollectorHost: body, "activity": activityRaw(t, min0(30), nil)})
	if took := time.Since(start); took > slowdown*10*time.Second {
		t.Errorf("one report took %v", took)
	} else {
		t.Logf("one report of %d bytes: %v", len(body), took)
	}
}

// 写し 1 つの変化が多すぎたら 1 行にまとめ、それ自体を知らせる。今の状態は新しい写しに進める。
func TestTooManyChangesBecomeOneRow(t *testing.T) {
	setupAttendance(t)
	p := stateTestPaths(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(0), manyItems("a", 16, 4900, "")), "activity": activityRaw(t, min0(0), nil)})
	first := len(stateRows(t))
	before, old := fileSize(t, p.log), readFile(t, p.current)
	flood := stateSnap(t, min0(10), manyItems("b", 16, 4900, ""))
	receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorHost: flood, "activity": activityRaw(t, min0(10), nil, sudo(min0(5), "ops"))})
	rows := stateRows(t)[first:]
	if len(rows) != 1 || rows[0].Kind != stateKindTooMany || rows[0].Items != 16*4900*2 || rows[0].Counts["s03"] != 9800 {
		t.Fatalf("rows = %+v", rows)
	}
	if grown := fileSize(t, p.log) - before; grown > 4096 {
		t.Fatalf("one report added %d bytes", grown)
	}
	if items := currentItems(t, "s15"); len(items) != 4900 || items["b0"] != "" {
		t.Fatalf("the current state did not move to the new snapshot: %d items", len(items))
	}
	got := alertsAt(t, min0(20))
	if len(got) != 1 || got[0].RuleID != ruleStateChangedUnattended || !strings.Contains(got[0].Message, "変化が多すぎるため、中身は記録していません") || !strings.Contains(got[0].Message, "ほか 4 個の節 39200 件") {
		t.Fatalf("a flood must be reported even while somebody is there: %+v", got)
	}
	list := stateChangesFor(map[string]string{stateTestAgent: ""}, 10).Changes[0]
	if list.KindLabel != "変化が多すぎる" || len(list.CountsText) != 16 {
		t.Fatalf("list = %+v", list)
	}

	// 送り直しても、足した直後に落ちて送り直しても、同じ行を足さない。
	receiveState(t, min0(11), map[string]json.RawMessage{stateCollectorHost: flood})
	if err := os.WriteFile(p.current, old, 0o600); err != nil {
		t.Fatal(err)
	}
	receiveState(t, min0(12), map[string]json.RawMessage{stateCollectorHost: flood})
	if n := len(stateRows(t)) - first; n != 1 {
		t.Fatalf("rows after a resend = %d", n)
	}
	if items := currentItems(t, "s15"); items["b0"] != "" || len(items) != 4900 {
		t.Fatalf("current state after the crash: %d items", len(items))
	}
	if _, stale := currentItems(t, "s15")["a0"]; stale {
		t.Fatal("the old contents are still there after the crash")
	}

	// 中身を並べなかった所より前の古い写しは、記録に並べられない。黙って捨てず、抜けとして残す。
	sendState(t, min0(5), min0(13), map[string]any{"s00": okSection(stateItems{"x": "1"})})
	if n := len(stateRows(t)) - first; n != 1 {
		t.Fatalf("a late snapshot was compared with unknown contents: %+v", stateRows(t)[first+1])
	}
	if gaps := gapTexts(t, min0(14)); !strings.Contains(gaps, "古い写しのうち 1 個") {
		t.Fatalf("gaps = %s", gaps)
	}

	// 次の小さい変化は、いつもどおり残る。
	next := manyItems("b", 16, 4900, "")
	next["s00"] = okSection(stateItems{"b0": ""})
	next["s01"].(map[string]any)["items"].(stateItems)["b1"] = "changed"
	delete(next, "s00")
	sendState(t, min0(20), min0(20), next)
	last := stateRows(t)
	if r := last[len(last)-1]; r.Kind != stateKindChanged || r.Name != "b1" || r.After != "changed" {
		t.Fatalf("next row = %+v", r)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func gapTexts(t *testing.T, now time.Time) string {
	t.Helper()
	var out []string
	for _, g := range stateGaps(currentState(t), now) {
		out = append(out, g.text)
	}
	return strings.Join(out, "\n")
}

// ちょうど 1,000 行までは中身を並べる。件数が少なくても、大きすぎれば並べない。
func TestTooManyChangesBoundary(t *testing.T) {
	rowsFor := func(n int, value string) int {
		setupState(t)
		sendState(t, min0(0), min0(0), map[string]any{"s00": okSection(stateItems{})})
		sendState(t, min0(1), min0(1), manyItems("a", 1, n, value))
		return len(stateRows(t)) - 1
	}
	if n := rowsFor(stateMaxRowsPerSnapshot, ""); n != stateMaxRowsPerSnapshot {
		t.Fatalf("at the limit: %d rows", n)
	}
	if n := rowsFor(stateMaxRowsPerSnapshot+1, ""); n != 1 {
		t.Fatalf("over the limit: %d rows", n)
	}
	if n := rowsFor(900, strings.Repeat("\x01", 300)); n != 1 {
		t.Fatalf("large values: %d rows", n)
	}
}

// 受け口をたくさん開けて鍵を足しても、多すぎてまとめた 1 行の知らせに、鍵が変わったことが必ず入る。
func TestFloodDoesNotHideAKey(t *testing.T) {
	setupAttendance(t)
	access := func(at time.Time, ports int, keys stateItems) json.RawMessage {
		items := stateItems{}
		for i := 0; i < ports; i++ {
			items[fmt.Sprintf("tcp 0.0.0.0:%d", 40000+i)] = "python3"
		}
		return stateSnap(t, at, map[string]any{"listeners": okSection(items), "ssh_keys": okSection(keys)})
	}
	for _, ports := range []int{5, 1500} {
		setupAttendance(t)
		receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorAccess: access(min0(0), 0, stateItems{}), "activity": activityRaw(t, min0(0), nil)})
		receiveState(t, min0(10), map[string]json.RawMessage{stateCollectorAccess: access(min0(10), ports, stateItems{"root:evil": "1"})})
		got := alertsAt(t, min0(20))
		if len(got) != 1 || got[0].RuleID != ruleAccessChanged || !strings.HasPrefix(got[0].Message, "鍵が変わりました") || !strings.Contains(got[0].Message, "（鍵 1 件、受け口 "+fmt.Sprint(ports)+" 件）") {
			t.Fatalf("%d ports: %+v", ports, got)
		}
		if ports == 5 && !strings.Contains(got[0].Message, "。鍵「root:evil」が増えた") {
			t.Fatalf("the key must be listed first: %s", got[0].Message)
		}
	}
}

// 1 台が 1 日に足せる量には上限がある。超えたらその日は止めて知らせ、日付が変わったら再開する。
// 鍵などの変化は、ほかの変化であふれさせても残る。
func TestDailyLogLimit(t *testing.T) {
	setupAttendance(t)
	p := stateTestPaths(t)
	value := strings.Repeat("v", 400)
	start := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC) // 日本時間の 25 日 1 時
	at := start
	send := func(collector string, sections map[string]any) {
		at = at.Add(time.Minute)
		if err := saveAgentState(stateRecord(at, map[string]json.RawMessage{collector: stateSnap(t, at, sections)})); err != nil {
			t.Fatal(err)
		}
	}
	send(stateCollectorAccess, map[string]any{"ssh_keys": okSection(stateItems{})})
	send(stateCollectorHost, map[string]any{"s00": okSection(stateItems{})})
	for i := 0; i < 40 && currentState(t).Day.StoppedAt == ""; i++ {
		if i%2 == 0 {
			send(stateCollectorHost, manyItems("a", 1, 700, value))
		} else {
			send(stateCollectorHost, map[string]any{"s00": okSection(stateItems{})})
		}
	}
	size := fileSize(t, p.log)
	if size > stateMaxLogBytesPerDay+4096 || size < stateMaxLogBytesPerDay/2 {
		t.Fatalf("log = %d bytes", size)
	}
	stopped := func() (n int) {
		for _, row := range stateRows(t) {
			if row.Kind == stateKindStopped {
				n++
			}
		}
		return n
	}
	for i := 0; i < 5; i++ {
		send(stateCollectorHost, manyItems(fmt.Sprintf("x%d-", i), 1, 700, value))
	}
	if grown := fileSize(t, p.log) - size; grown != 0 || stopped() != 1 {
		t.Fatalf("after the stop: grew %d bytes, %d stop rows", grown, stopped())
	}
	send(stateCollectorAccess, map[string]any{"ssh_keys": okSection(stateItems{"root:evil": "1"})})
	rows := stateRows(t)
	if last := rows[len(rows)-1]; last.Name != "root:evil" {
		t.Fatalf("the key was not recorded after the stop: %+v", last)
	}
	got := alertsAt(t, at.Add(5*time.Minute))
	if len(got) != 1 || !strings.HasPrefix(got[0].Message, "鍵が変わりました") || !strings.Contains(got[0].Message, "2026-12-25 の記録を止めました（1 日の上限 10 MB。残していない変化 ") {
		t.Fatalf("alerts = %+v", got)
	}
	if len(got[0].Rules) != 3 {
		t.Fatalf("rules = %v", got[0].Rules)
	}

	// 落ちて読み直しても、その日の量と「止めた」を覚えている。
	saved := readFile(t, p.current)
	cur := currentState(t)
	cur.Day, cur.LogBytes = stateDayLog{}, 0
	if err := cur.save(p); err != nil {
		t.Fatal(err)
	}
	if again, _, err := loadStateCurrent(p, stateTestAgent); err != nil || again.Day.StoppedAt == "" || again.Day.Bytes != fileSize(t, p.log) {
		t.Fatalf("after a crash: %+v (%v)", again.Day, err)
	}
	if err := os.WriteFile(p.current, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	at = start.Add(23*time.Hour + time.Minute) // 日本時間の 26 日
	send(stateCollectorHost, map[string]any{"s00": okSection(stateItems{"tomorrow": "1"})})
	rows = stateRows(t)
	if last := rows[len(rows)-1]; last.Kind != stateKindAdded && last.Kind != stateKindRemoved {
		t.Fatalf("recording did not resume: %+v", last)
	}
	if cur := currentState(t); cur.Day.StoppedAt != "" || cur.Day.Day != "2026-12-26" {
		t.Fatalf("day = %+v", cur.Day)
	}
}

// 節の数は、いまの写しに無いものも合わせて collector ごとに 64 まで。超えた節は受けず、抜けとして出す。
func TestSectionsAreCappedInTotal(t *testing.T) {
	setupState(t)
	names := func(prefix string, n int) map[string]any {
		out := map[string]any{}
		for i := 0; i < n; i++ {
			out[fmt.Sprintf("%s%02d", prefix, i)] = okSection(stateItems{"x": "1"})
		}
		return out
	}
	// 知っている節は、知らない節に追い出されない。
	flood := names("a", 80)
	flood["units"], flood["cron"] = okSection(stateItems{"a.timer": "1"}), okSection(stateItems{})
	sendState(t, min0(0), min0(0), flood)
	for r := 1; r < 5; r++ {
		sendState(t, min0(r), min0(r), names(fmt.Sprintf("r%d-", r), 64))
	}
	col := currentState(t).Collectors[stateCollectorHost]
	if len(col.Sections) != stateMaxSections || col.Sections["units"] == nil || col.Sections["cron"] == nil {
		t.Fatalf("%d sections, units = %v", len(col.Sections), col.Sections["units"])
	}
	if gaps := gapTexts(t, min0(5)); !strings.Contains(gaps, "64 個を記録していません") {
		t.Fatalf("gaps = %s", gaps)
	}
	if n := len(stateRows(t)); n != stateMaxSections {
		t.Fatalf("%d rows", n)
	}
}

// 今の状態のファイルは、合計の大きさにも上限がある。超える節は前の中身を持ち続け、抜けとして出す。
func TestCurrentStateSizeIsCapped(t *testing.T) {
	setupState(t)
	value := strings.Repeat("v", 500)
	sendState(t, min0(0), min0(0), map[string]any{"s39": okSection(stateItems{"small": "1"})})
	for r := 0; r < 20; r++ {
		secs := map[string]any{}
		for s := 0; s < 2; s++ {
			items := stateItems{}
			for i := 0; i < 900; i++ {
				items[fmt.Sprintf("i%d", i)] = value
			}
			secs[fmt.Sprintf("s%02d", r*2+s)] = okSection(items)
		}
		sendState(t, min0(r+1), min0(r+1), secs)
	}
	if size := fileSize(t, stateTestPaths(t).current); size > stateMaxCurrentBytes+1<<20 {
		t.Fatalf("current state = %d bytes", size)
	}
	sec := currentState(t).Collectors[stateCollectorHost].Sections["s39"]
	if sec.ErrorCode != "state_too_large" || sec.Items["small"] != "1" || len(sec.Items) != 1 {
		t.Fatalf("section over the limit = %s %s, %d items", sec.Status, sec.ErrorCode, len(sec.Items))
	}
	if gaps := gapTexts(t, min0(21)); !strings.Contains(gaps, "大きすぎるため") {
		t.Fatalf("gaps = %s", gaps)
	}
}

// あとから届いた古い写しに節がいくつあっても、記録を読み直すのは 1 回だけ。
func TestLateSnapshotReadsHistoryOnce(t *testing.T) {
	c := &stateCurrent{AgentID: stateTestAgent, Collectors: map[string]*stateCollectorCurrent{}}
	reads := 0
	read := func(time.Time) ([]StateChange, bool, error) { reads++; return nil, true, nil }
	apply := func(at int, gen string) {
		if _, err := c.applySnapshot(stateCollectorHost, stateSnap(t, min0(at), manyItems(gen, 60, 2, "")), min0(at), min0(20), read); err != nil {
			t.Fatal(err)
		}
	}
	apply(0, "a")
	apply(10, "a")
	if reads != 0 {
		t.Fatalf("%d reads for snapshots in order", reads)
	}
	apply(5, "b")
	if reads != 1 {
		t.Fatalf("%d reads for one late snapshot", reads)
	}
}

// 記録が多すぎて評価で読み切れないときは、黙って捨てずに抜けとして知らせる。
func TestUnreadChangesAreReported(t *testing.T) {
	setupAttendance(t)
	old := stateTailBudget
	stateTailBudget = 64 << 10
	defer func() { stateTailBudget = old }()
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	sendState(t, min0(5), min0(5), map[string]any{"units": okSection(stateItems{"a.timer": "2"}), "s00": okSection(stateItems{})})
	sendState(t, min0(10), min0(10), manyItems("a", 1, 900, "1"))
	got := alertsAt(t, min0(20))
	if len(got) != 1 || !strings.Contains(got[0].Message, "読み切れていません") {
		t.Fatalf("alerts = %+v", got)
	}
	stateTailBudget = old
	if got := alertsAt(t, min0(20)); len(got) != 1 || strings.Contains(got[0].Message, "読み切れていません") {
		t.Fatalf("alerts = %+v", got)
	}
}

// 本物の変化のあとに大量の変化を流しても、本物の変化の知らせは消えない。
func TestGenuineChangeIsNotPushedOut(t *testing.T) {
	setupAttendance(t)
	keys := func(at time.Time, items stateItems) json.RawMessage {
		return stateSnap(t, at, map[string]any{"ssh_keys": okSection(items)})
	}
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(0), manyItems("a", 16, 4900, "")),
		stateCollectorAccess: keys(min0(0), stateItems{}), "activity": activityRaw(t, min0(0), nil)})
	receiveState(t, min0(1), map[string]json.RawMessage{stateCollectorAccess: keys(min0(1), stateItems{"root:evil": "1"})})
	for i, gen := range []string{"b", "a", "b", "a"} {
		receiveState(t, min0(2+i), map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(2+i), manyItems(gen, 16, 4900, ""))})
	}
	if got := alertsAt(t, min0(10)); len(got) != 1 || !strings.Contains(got[0].Message, "鍵「root:evil」が増えた") {
		t.Fatalf("alerts = %+v", got)
	}
}

// どの順に届いても、同じ写しを送り直しても、残る行は同じで、見えた値はどれも失わない。
func TestStateLogOrderDoesNotMatter(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 3000; round++ {
		n := 3 + rng.Intn(5)
		vals := make([]stateItems, n)
		for i := range vals {
			vals[i] = stateItems{"k": "0"}
			switch v := rng.Intn(5); v {
			case 4:
				vals[i] = stateItems{}
			case 3:
			default:
				vals[i]["a"] = fmt.Sprint(v)
			}
		}
		c := &stateCurrent{AgentID: stateTestAgent, Collectors: map[string]*stateCollectorCurrent{}}
		var log []StateChange
		read := func(since time.Time) ([]StateChange, bool, error) {
			var out []StateChange
			for _, row := range log {
				if !parseStateTime(row.ReceivedAt).Before(since) {
					out = append(out, row)
				}
			}
			return out, true, nil
		}
		order := rng.Perm(n)
		received := 100
		send := func(i int) {
			received++
			rows, err := c.applySnapshot(stateCollectorHost, stateSnap(t, min0(i), map[string]any{"u": okSection(vals[i])}), min0(i), min0(received), read)
			if err != nil {
				t.Fatal(err)
			}
			log = append(log, rows...)
		}
		for _, i := range order {
			send(i)
		}
		desc := fmt.Sprintf("values %v in order %v:\n  %s", vals, order, strings.Join(brief(log), "\n  "))
		if got := c.Collectors[stateCollectorHost].Sections["u"].Items; !reflect.DeepEqual(got, vals[n-1]) {
			t.Fatalf("current = %v; %s", got, desc)
		}
		before := len(log)
		for _, i := range order {
			send(i)
		}
		if len(log) != before {
			t.Fatalf("a redelivery added %s; %s", brief(log[before:]), desc)
		}
		at := map[string]bool{}
		for _, row := range log {
			if key := row.Name + "@" + row.ObservedAt; row.Kind != stateKindFirstSeen {
				if at[key] {
					t.Fatalf("two rows for %s; %s", key, desc)
				}
				at[key] = true
			}
		}
		for i := 1; i < n; i++ {
			for _, name := range []string{"a", "k"} {
				was, wasOK := vals[i-1][name]
				is, isOK := vals[i][name]
				if was == is && wasOK == isOK {
					continue
				}
				found := false
				for _, row := range log {
					found = found || (row.Name == name && (row.Kind != stateKindRemoved) == isOK && row.After == is)
				}
				if !found {
					t.Fatalf("%s=%q (seen at %d) was never recorded; %s", name, is, i, desc)
				}
			}
		}
	}
}

// 初めて見た時刻より古い写しの変化を足した直後に落ちても、送り直しで同じ行を足さない。
func TestStateLogRecoversFromCrashAfterLateRows(t *testing.T) {
	setupState(t)
	p := stateTestPaths(t)
	sendState(t, min0(10), min0(10), map[string]any{"u": okSection(stateItems{"a": "2"})})
	saved := readFile(t, p.current)
	early := map[string]any{"u": okSection(stateItems{"a": "1"})}
	sendState(t, min0(5), min0(11), early)
	want := []string{"first_seen u/ > @10", "changed u/a 1>2 @10 late"}
	wantRows(t, want...)
	if err := os.WriteFile(p.current, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	sendState(t, min0(5), min0(12), early)
	wantRows(t, want...)
}

// 同じ observed_at で中身の違う写しが続いても、別の変化は別の ID になる（前に知らせた変化に紛れない）。
func TestChangesAtTheSameTimeHaveTheirOwnID(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{stateCollectorHost: hostState(t, min0(0), "1"), "activity": activityRaw(t, min0(0), nil)})
	send := func(received time.Time, items stateItems) {
		receiveState(t, received, map[string]json.RawMessage{stateCollectorHost: stateSnap(t, min0(10), map[string]any{"units": okSection(items)})})
	}
	send(min0(10), stateItems{"a.timer": "2"})
	done := map[string]bool{}
	if got := alertsAfter(t, min0(14), done); len(got) != 1 {
		t.Fatalf("alerts = %+v", got)
	}
	send(min0(15), stateItems{"a.timer": "1"})
	send(min0(16), stateItems{"a.timer": "2", "evil.service": "enabled"})
	send(min0(17), stateItems{"a.timer": "2", "evil.service": "enabled"})
	if got := alertsAfter(t, min0(30), done); len(got) != 1 || !strings.Contains(got[0].Message, "evil.service") {
		t.Fatalf("the later change was taken for the one already sent: %+v", got)
	}
	seen := map[string]bool{}
	for _, row := range stateRows(t) {
		if seen[row.ID] {
			t.Fatalf("ID %s is used twice", row.ID)
		}
		seen[row.ID] = true
	}
}

// 最新値のファイルは合計の大きさでも止める。大きい値を落とし、落としたことが分かるようにする。
func TestAgentLatestSizeIsCapped(t *testing.T) {
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
	big := json.RawMessage(`{"x":"` + strings.Repeat("a", 900<<10) + `"}`)
	for i := 0; i < 20; i++ {
		updateAgentLastSeen(stateRecord(min0(i), map[string]json.RawMessage{fmt.Sprintf("c%02d", i): big, "system": json.RawMessage(partialSystem)}), &config.AppConfig{})
	}
	path, err := agentLatestFilePath(stateTestAgent)
	if err != nil {
		t.Fatal(err)
	}
	if size := fileSize(t, path); size > agentLatestMaxBytes+64<<10 {
		t.Fatalf("file = %d bytes", size)
	}
	f, _ := loadAgentLatestFile(stateTestAgent)
	dropped := 0
	for name, e := range f.Collectors {
		if e.DroppedBytes > 0 {
			dropped++
			if string(e.Value) != string(agentLatestDropped) || collectorObject(e.Value) || name == "system" {
				t.Fatalf("%s = %s", name, e.Value)
			}
		}
	}
	if dropped != 20-9 {
		t.Fatalf("dropped %d of 20 large values", dropped)
	}
	memory := 0
	agentLastSeenMu.RLock()
	for _, raw := range agentLatestCollectors[stateTestAgent] {
		memory += len(raw)
	}
	agentLastSeenMu.RUnlock()
	if memory > agentLatestMaxBytes {
		t.Fatalf("%d bytes in memory", memory)
	}
	if raw := loadCollectorRaw(stateTestAgent, "system"); !strings.Contains(string(raw), "24.5") {
		t.Fatalf("a small value was lost: %s", raw)
	}
}

// やめた collector の古い値で、知らせを出し続けない。
func TestOldValuesDoNotAlertForever(t *testing.T) {
	setupAttendance(t)
	receiveState(t, min0(0), map[string]json.RawMessage{"updates": json.RawMessage(`{"update_count":0,"update_list_status":"error","update_list_error":"timeout"}`)})
	old := updatesEventsNow
	defer func() { updatesEventsNow = old }()
	days := 0
	for d := 0; d < 30; d++ {
		updatesEventsNow = func() time.Time { return min0(0).AddDate(0, 0, d) }
		events, err := UpdatesAlertEvents(stateAlertConfig(stateTestAgent))
		if err != nil {
			t.Fatal(err)
		}
		if len(events) > 0 {
			days = d + 1
		}
	}
	if days != 4 { // 0 日目から、ちょうど 3 日前まで
		t.Fatalf("one old value kept alerting for %d days", days)
	}
}
