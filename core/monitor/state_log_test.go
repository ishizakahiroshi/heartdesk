package monitor

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const stateTestAgent = "alpha-vps-host1"

// stateT0 は試験の基準の時刻（写しを最初に見た時刻）。
var stateT0 = time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

type stateItems = map[string]string

func okSection(items stateItems) map[string]any {
	return map[string]any{"status": "ok", "source": "synthetic", "items": items}
}

// stateSnap は写し 1 つの JSON を作る。digest は中身ごとに違えばよい。
func stateSnap(t *testing.T, observed time.Time, sections map[string]any) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(sections)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": 1, "observed_at": observed.Format(time.RFC3339), "digest": testDigest(string(body)), "sections": sections,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testDigest(body string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))) }

func stateRecord(received time.Time, collectors map[string]json.RawMessage) agentReportRecord {
	return agentReportRecord{AgentID: stateTestAgent, AgentType: "vps", ReceivedAt: received.Format(time.RFC3339), ReportedAt: received.Format(time.RFC3339), Collectors: collectors}
}

// sendState は host_state の写し 1 つを受けたことにする。
func sendState(t *testing.T, observed, received time.Time, sections map[string]any) {
	t.Helper()
	if err := saveAgentState(stateRecord(received, map[string]json.RawMessage{stateCollectorHost: stateSnap(t, observed, sections)})); err != nil {
		t.Fatalf("saveAgentState: %v", err)
	}
}

func stateTestPaths(t *testing.T) statePaths {
	t.Helper()
	p, err := statePathsFor(stateTestAgent)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func stateRows(t *testing.T) []StateChange {
	t.Helper()
	raw, err := os.ReadFile(stateTestPaths(t).log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return decodeJSONLines[StateChange](raw)
}

// brief は行を「種類 節/名前 前→後 @見た時刻（基準からの分）」の形にする。
func brief(rows []StateChange) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		s := fmt.Sprintf("%s %s/%s %s>%s @%d", r.Kind, r.Section, r.Name, r.Before, r.After, int(parseStateTime(r.ObservedAt).Sub(stateT0)/time.Minute))
		if r.Late {
			s += " late"
		}
		out = append(out, s)
	}
	return out
}

func wantRows(t *testing.T, want ...string) {
	t.Helper()
	if got := brief(stateRows(t)); !reflect.DeepEqual(got, want) && (len(got) != 0 || len(want) != 0) {
		t.Fatalf("log rows:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func currentItems(t *testing.T, section string) stateItems {
	t.Helper()
	cur, err := readStateCurrent(stateTestPaths(t), stateTestAgent)
	if err != nil || cur == nil {
		t.Fatalf("current state: %v %v", cur, err)
	}
	sec := cur.Collectors[stateCollectorHost].Sections[section]
	if sec == nil {
		return nil
	}
	return sec.Items
}

func min0(m int) time.Time { return stateT0.Add(time.Duration(m) * time.Minute) }

func setupState(t *testing.T) {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	isolateAgentMemory(t)
}

func TestStateLogRecordsChangesAfterFirstSight(t *testing.T) {
	setupState(t)
	sendState(t, min0(0), min0(0), map[string]any{
		"units": okSection(stateItems{"a.timer": "enabled", "b.service": "enabled"}),
		"cron":  okSection(stateItems{}),
	})
	// 初めて見た節は、節ごとに 1 行だけ。中身は変化として残さない。
	wantRows(t, "first_seen cron/ > @0", "first_seen units/ > @0")
	if rows := stateRows(t); rows[1].Items != 2 || rows[1].Attendance != "" || rows[1].WindowTo != "" {
		t.Fatalf("first_seen row = %+v", rows[1])
	}

	sendState(t, min0(10), min0(11), map[string]any{
		"units": okSection(stateItems{"a.timer": "disabled", "c.service": "enabled"}),
		"cron":  okSection(stateItems{"root:1": "sha256:00"}),
		"later": okSection(stateItems{"x": "1"}), // あとから増えた節
	})
	wantRows(t,
		"first_seen cron/ > @0", "first_seen units/ > @0",
		"added cron/root:1 >sha256:00 @10",
		"first_seen later/ > @10",
		"changed units/a.timer enabled>disabled @10", "removed units/b.service enabled> @10", "added units/c.service >enabled @10",
	)
	row := stateRows(t)[4]
	if row.WindowFrom != formatStateTime(min0(0)) || row.WindowTo != formatStateTime(min0(10)) || row.ReceivedAt != formatStateTime(min0(11)) ||
		row.AgentID != stateTestAgent || row.Collector != stateCollectorHost || row.ID == "" || row.Batch == "" {
		t.Fatalf("change row = %+v", row)
	}
	if got := currentItems(t, "units"); !reflect.DeepEqual(got, stateItems{"a.timer": "disabled", "c.service": "enabled"}) {
		t.Fatalf("current items = %v", got)
	}
}

// ok でない節・写しに入っていない節・形の合わない節は「消えた」と読まない。
// 読めるようになったら、最後に読めた中身と比べる。
func TestStateLogDoesNotReadUnseenSectionsAsRemoved(t *testing.T) {
	big := stateItems{}
	for i := 0; i <= stateMaxItems; i++ {
		big[fmt.Sprintf("u%05d", i)] = "1"
	}
	cases := map[string]any{
		"partial":           map[string]any{"status": "partial", "error_code": "permission_denied", "items": stateItems{}},
		"error":             map[string]any{"status": "error", "error_code": "too_many_items", "omitted_items": 9, "items": stateItems{}},
		"unsupported":       map[string]any{"status": "unsupported", "items": stateItems{}},
		"unknown status":    map[string]any{"status": "fine", "items": stateItems{}},
		"ok without items":  map[string]any{"status": "ok"},
		"ok with omissions": map[string]any{"status": "ok", "omitted_items": 1, "items": stateItems{}},
		"wrong shape":       []string{"a"},
		"value not string":  map[string]any{"status": "ok", "items": map[string]any{"a.timer": 1}},
		"too many items":    okSection(big),
		"value too long":    okSection(stateItems{"a.timer": strings.Repeat("x", stateMaxValueBytes+1)}),
		"name too long":     okSection(stateItems{strings.Repeat("n", stateMaxNameBytes+1): "1"}),
		"section missing":   nil,
	}
	for name, section := range cases {
		t.Run(name, func(t *testing.T) {
			setupState(t)
			sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"a.timer": "1", "b.timer": "1"})})
			next := map[string]any{"other": okSection(stateItems{})}
			if section != nil {
				next["units"] = section
			}
			sendState(t, min0(10), min0(10), next)
			wantRows(t, "first_seen units/ > @0", "first_seen other/ > @10")
			if got := currentItems(t, "units"); len(got) != 2 {
				t.Fatalf("known items were dropped: %v", got)
			}
			cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
			sec := cur.Collectors[stateCollectorHost].Sections["units"]
			if sec.Status == stateStatusOK || sec.ObservedAt != formatStateTime(min0(0)) {
				t.Fatalf("section must show that it was not read: %+v", sec)
			}
			sendState(t, min0(20), min0(20), map[string]any{"units": okSection(stateItems{"a.timer": "1"}), "other": okSection(stateItems{})})
			wantRows(t, "first_seen units/ > @0", "first_seen other/ > @10", "removed units/b.timer 1> @20")
			// 読めなかった回は「見た」に数えない。変化が起きた時間は、最後に読めた時刻から。
			if row := stateRows(t)[2]; row.WindowFrom != formatStateTime(min0(0)) {
				t.Fatalf("window starts at %s, want the last time the section was readable", row.WindowFrom)
			}
		})
	}
	t.Run("limits are inclusive", func(t *testing.T) {
		setupState(t)
		delete(big, "u00000")
		big["u00001"] = strings.Repeat("x", stateMaxValueBytes)
		sendState(t, min0(0), min0(0), map[string]any{"units": okSection(big)})
		if rows := stateRows(t); len(rows) != 1 || rows[0].Items != stateMaxItems {
			t.Fatalf("a section at the limit must be accepted: %v", brief(rows))
		}
	})
}

// 同じ報告が 2 回届いても、同じ変化を 2 回残さない。
func TestStateLogIgnoresRepeatedReports(t *testing.T) {
	setupState(t)
	first := map[string]any{"units": okSection(stateItems{"a": "1"})}
	second := map[string]any{"units": okSection(stateItems{"a": "2"})}
	third := map[string]any{"units": okSection(stateItems{"a": "3"})}
	want := []string{"first_seen units/ > @0", "changed units/a 1>2 @10", "changed units/a 2>3 @20"}
	sendState(t, min0(0), min0(0), first)
	sendState(t, min0(0), min0(1), first)
	sendState(t, min0(10), min0(10), second)
	sendState(t, min0(10), min0(11), second)
	sendState(t, min0(20), min0(20), third)
	wantRows(t, want...)
	// 新しい写しを受けたあとに、古い写しがもう 1 回ずつ届く。
	sendState(t, min0(10), min0(21), second)
	sendState(t, min0(0), min0(22), first)
	sendState(t, min0(10), min0(23), second)
	wantRows(t, want...)
	if got := currentItems(t, "units"); got["a"] != "3" {
		t.Fatalf("an old report replaced the current state: %v", got)
	}
}

// あとから届いた古い写しは、今の状態を変えない。見えていなかった変化だけを、見た時刻で記録に足す。
func TestStateLogPlacesLateSnapshots(t *testing.T) {
	setupState(t)
	units := func(items stateItems) map[string]any { return map[string]any{"units": okSection(items)} }
	sendState(t, min0(0), min0(0), units(stateItems{"same": "1", "seen": "1", "flap": "1", "mid": "1", "gone": "1"}))
	sendState(t, min0(20), min0(20), units(stateItems{"same": "1", "seen": "2", "flap": "1", "mid": "3", "gone": "1"}))
	base := []string{"first_seen units/ > @0", "changed units/mid 1>3 @20", "changed units/seen 1>2 @20"}
	wantRows(t, base...)
	before := currentItems(t, "units")

	late := units(stateItems{"same": "1", "seen": "2", "flap": "9", "mid": "2", "short": "1"})
	sendState(t, min0(10), min0(30), late)
	want := append(append([]string{}, base...),
		"changed units/flap 1>9 @10 late", // 一時の変化と、
		"changed units/flap 9>1 @20 late", // 元に戻ったこと
		"removed units/gone 1> @10 late", "added units/gone >1 @20 late",
		"changed units/mid 1>2 @10 late", // 途中の値。20 分の行（1>3）はもう残っている
		"added units/short >1 @10 late", "removed units/short 1> @20 late",
	)
	wantRows(t, want...)
	if got := currentItems(t, "units"); !reflect.DeepEqual(got, before) {
		t.Fatalf("a late snapshot changed the current state: %v", got)
	}
	rows := stateRows(t)
	if r := rows[3]; r.WindowFrom != formatStateTime(min0(0)) || r.WindowTo != formatStateTime(min0(10)) || r.ReceivedAt != formatStateTime(min0(30)) {
		t.Fatalf("late row window = %s..%s", r.WindowFrom, r.WindowTo)
	}
	if r := rows[4]; r.WindowFrom != formatStateTime(min0(10)) || r.WindowTo != formatStateTime(min0(20)) {
		t.Fatalf("return row window = %s..%s", r.WindowFrom, r.WindowTo)
	}

	// 同じ古い写しがもう 1 回届いても増えない。
	sendState(t, min0(10), min0(31), late)
	wantRows(t, want...)
	// さらに間の写し。short が消えたことは 20 分の行にもうあるので足さず、新しく分かった分だけ足す。
	sendState(t, min0(15), min0(32), units(stateItems{"same": "5", "seen": "2", "flap": "9", "mid": "2"}))
	wantRows(t, append(want, "changed units/same 1>5 @15 late", "changed units/same 5>1 @20 late")...)
	// そのあとの新しい写しは、いつもどおり今の状態と比べる。
	sendState(t, min0(40), min0(40), units(stateItems{"same": "2", "seen": "2", "flap": "1", "mid": "3", "gone": "1"}))
	rows = stateRows(t)
	if got := brief(rows[len(rows)-1:]); got[0] != "changed units/same 1>2 @40" {
		t.Fatalf("next change = %v", got)
	}
}

// あとから届いた古い写しは、いま持っている写しの見出し（digest・見た時刻）と、節の有り無しも変えない。
func TestStateLogLateSnapshotKeepsTheNewestHeader(t *testing.T) {
	setupState(t)
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"a": "1"})})
	sendState(t, min0(20), min0(20), map[string]any{"units": okSection(stateItems{"a": "1"}), "cron": okSection(stateItems{})})
	before, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
	sendState(t, min0(10), min0(30), map[string]any{"units": okSection(stateItems{"a": "2"})})
	after, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
	was, is := before.Collectors[stateCollectorHost], after.Collectors[stateCollectorHost]
	if is.Digest != was.Digest || is.ObservedAt != was.ObservedAt || is.ReceivedAt != was.ReceivedAt {
		t.Fatalf("header = %s %s %s, want %s %s %s", is.Digest, is.ObservedAt, is.ReceivedAt, was.Digest, was.ObservedAt, was.ReceivedAt)
	}
	if got := is.Sections["cron"].Status; got != stateStatusOK {
		t.Fatalf("a section that only the newer snapshot has became %q", got)
	}
}

// 中央が止まっていた間の報告が、古い順に届く場合と、新しい写しのあとに届く場合。
func TestStateLogCatchesUpAfterDowntime(t *testing.T) {
	units := func(v string) map[string]any { return map[string]any{"units": okSection(stateItems{"a": v})} }
	t.Run("oldest first", func(t *testing.T) {
		setupState(t)
		sendState(t, min0(0), min0(0), units("1"))
		sendState(t, min0(10), min0(100), units("2"))
		sendState(t, min0(20), min0(100), units("3"))
		sendState(t, min0(99), min0(100), units("3"))
		wantRows(t, "first_seen units/ > @0", "changed units/a 1>2 @10", "changed units/a 2>3 @20")
	})
	t.Run("before the first sight", func(t *testing.T) {
		setupState(t)
		sendState(t, min0(20), min0(20), units("3"))
		sendState(t, min0(10), min0(21), units("2"))
		sendState(t, min0(0), min0(22), units("1"))
		sendState(t, min0(10), min0(23), units("2"))
		wantRows(t, "first_seen units/ > @20", "changed units/a 2>3 @20 late", "changed units/a 1>2 @10 late")
	})
	t.Run("section the newer snapshot could not read", func(t *testing.T) {
		setupState(t)
		sendState(t, min0(0), min0(0), units("1"))
		sendState(t, min0(20), min0(20), map[string]any{"units": map[string]any{"status": "partial", "items": stateItems{}}})
		sendState(t, min0(10), min0(21), units("2"))
		wantRows(t, "first_seen units/ > @0", "changed units/a 1>2 @10")
		cur, _ := readStateCurrent(stateTestPaths(t), stateTestAgent)
		if sec := cur.Collectors[stateCollectorHost].Sections["units"]; sec.Status != "partial" || sec.Items["a"] != "2" {
			t.Fatalf("the newer status and the newest readable items must both be kept: %+v", sec)
		}
	})
}

// 端末の時計が先に進んでいても、そのあとの正しい時刻の報告を「古い」と扱わない。
func TestStateLogClampsFutureObservedAt(t *testing.T) {
	setupState(t)
	sendState(t, min0(60*24*30), min0(0), map[string]any{"units": okSection(stateItems{"a": "1"})})
	sendState(t, min0(10), min0(10), map[string]any{"units": okSection(stateItems{"a": "2"})})
	wantRows(t, "first_seen units/ > @0", "changed units/a 1>2 @10")
}

// 記録へ足したあと、今の状態を置き換える前に落ちた場合。次の報告で追いつき、同じ変化を 2 行にしない。
func TestStateLogRecoversFromCrashBetweenWrites(t *testing.T) {
	setupState(t)
	p := stateTestPaths(t)
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"a": "1", "b": "1"})})
	old, err := os.ReadFile(p.current)
	if err != nil {
		t.Fatal(err)
	}
	second := map[string]any{"units": okSection(stateItems{"a": "2", "c": "1"}), "cron": okSection(stateItems{"x": "1"})}
	sendState(t, min0(10), min0(10), second)
	want := []string{"first_seen units/ > @0", "first_seen cron/ > @10", "changed units/a 1>2 @10", "removed units/b 1> @10", "added units/c >1 @10"}
	wantRows(t, want...)

	crash := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(p.current, old, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("same report again", func(t *testing.T) {
		crash(t)
		sendState(t, min0(10), min0(12), second)
		wantRows(t, want...)
		if got := currentItems(t, "cron"); got["x"] != "1" {
			t.Fatalf("cron was not adopted after the crash: %v", got)
		}
	})
	t.Run("next report", func(t *testing.T) {
		crash(t)
		// 書きかけの行が末尾に残っている。
		f, err := os.OpenFile(p.log, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"id":"torn","agent_id":"alpha`); err != nil {
			t.Fatal(err)
		}
		f.Close()
		sendState(t, min0(20), min0(20), map[string]any{"units": okSection(stateItems{"a": "2", "c": "2"}), "cron": okSection(stateItems{"x": "1"})})
		wantRows(t, append(want, "changed units/c 1>2 @20")...)
	})
}

// 落ちる前に足したのが「あとから届いた古い写し」の行なら、追いつくときに今の状態へは入れない。
func TestStateLogDoesNotReplayLateRows(t *testing.T) {
	setupState(t)
	p := stateTestPaths(t)
	units := func(v string) map[string]any { return map[string]any{"units": okSection(stateItems{"a": v})} }
	sendState(t, min0(0), min0(0), units("1"))
	sendState(t, min0(20), min0(20), units("3"))
	old, err := os.ReadFile(p.current)
	if err != nil {
		t.Fatal(err)
	}
	sendState(t, min0(10), min0(30), units("2"))
	if err := os.WriteFile(p.current, old, 0o600); err != nil {
		t.Fatal(err)
	}
	sendState(t, min0(40), min0(40), units("3"))
	wantRows(t, "first_seen units/ > @0", "changed units/a 1>3 @20", "changed units/a 1>2 @10 late")
}

// 今の状態のファイルが壊れても、報告を受け続ける。壊れたファイルは消さずに別名で残す。
func TestStateLogSurvivesCorruptCurrentState(t *testing.T) {
	setupState(t)
	p := stateTestPaths(t)
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"a": "1"})})
	if err := os.WriteFile(p.current, []byte(`{"schema_version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	sendState(t, min0(10), min0(10), map[string]any{"units": okSection(stateItems{"a": "2"})})
	sendState(t, min0(20), min0(20), map[string]any{"units": okSection(stateItems{"a": "3"})})
	wantRows(t, "first_seen units/ > @0", "first_seen units/ > @10", "changed units/a 2>3 @20")
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, e := range entries {
		kept = kept || strings.Contains(e.Name(), ".corrupt-")
	}
	if !kept {
		t.Fatal("the corrupt file must be kept aside")
	}
}

// 同じ Agent の報告が同時に来ても、行が混ざらず、今の状態と記録が食い違わない。
func TestStateLogSerializesConcurrentReports(t *testing.T) {
	setupState(t)
	sendState(t, min0(0), min0(0), map[string]any{"units": okSection(stateItems{"n": "0"})})
	const reports = 30
	var wg sync.WaitGroup
	errs := make(chan error, reports*2)
	for i := 1; i <= reports; i++ {
		raw := stateSnap(t, min0(i), map[string]any{"units": okSection(stateItems{"n": fmt.Sprint(i)})})
		for range 2 { // 同じ報告が 2 通ずつ
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- saveAgentState(stateRecord(min0(reports+1), map[string]json.RawMessage{stateCollectorHost: raw}))
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := currentItems(t, "units"); got["n"] != fmt.Sprint(reports) {
		t.Fatalf("current = %v, want the newest snapshot", got)
	}
	raw, err := os.ReadFile(stateTestPaths(t).log)
	if err != nil {
		t.Fatal(err)
	}
	rows := stateRows(t)
	if lines := strings.Count(string(raw), "\n"); lines != len(rows) {
		t.Fatalf("%d lines but only %d are readable", lines, len(rows))
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.ID] {
			t.Fatalf("the same change was recorded twice: %+v", r)
		}
		seen[r.ID] = true
	}
	// 記録だけから、どの時刻の中身も組み立て直せる。
	for i := 0; i <= reports; i++ {
		if got := stateItemsAt(currentItems(t, "units"), rows[1:], min0(i)); got["n"] != fmt.Sprint(i) {
			t.Fatalf("state at %d min = %v", i, got)
		}
	}
}

// 壊れた入力で落ちない・エラーにしない・ファイルを作らない。
func TestStateLogIgnoresUnreadableInput(t *testing.T) {
	setupState(t)
	for _, raw := range []string{
		``, `null`, `[]`, `"x"`, `{}`, `{"_error":"timeout"}`, `{"schema_version":2,"observed_at":"2026-12-25T03:00:00Z","sections":{"units":{"status":"ok","items":{}}}}`,
		`{"schema_version":1,"sections":{"units":{"status":"ok","items":{}}}}`,
		`{"schema_version":1,"observed_at":"yesterday","sections":{}}`,
		`{"schema_version":1,"observed_at":"2026-12-25T03:00:00Z","sections":{"../x":{"status":"ok","items":{}},"a\nb":{"status":"ok","items":{}}}}`,
		`{"schema_version":1,"observed_at":"2026-12-25T03:00:00Z","sections":null}`,
		`{"schema_version":1,"observed_at":"2026-12-25T03:00:00Z","sections":[1]}`,
	} {
		for _, name := range []string{stateCollectorHost, stateCollectorAccess, stateCollectorSignal} {
			if err := saveAgentState(stateRecord(min0(0), map[string]json.RawMessage{name: json.RawMessage(raw)})); err != nil {
				t.Errorf("%s %s: %v", name, raw, err)
			}
		}
	}
	wantRows(t)

	many := map[string]any{}
	for i := 0; i < stateMaxSections*2; i++ {
		many[fmt.Sprintf("s%03d", i)] = okSection(stateItems{})
	}
	sendState(t, min0(1), min0(1), many)
	if n := len(stateRows(t)); n != stateMaxSections {
		t.Fatalf("%d sections accepted, want the cap %d", n, stateMaxSections)
	}
}

func TestStateLogRejectsUnsafeAgentID(t *testing.T) {
	setupState(t)
	raw := stateSnap(t, min0(0), map[string]any{"units": okSection(stateItems{})})
	for _, id := range []string{"", "../alpha-x", "alpha-vps/../../x", " alpha-vps", "alpha-" + strings.Repeat("a", agentIDMaxLen)} {
		rec := stateRecord(min0(0), map[string]json.RawMessage{stateCollectorHost: raw})
		rec.AgentID = id
		if err := saveAgentState(rec); err == nil {
			t.Errorf("agent_id %q was accepted", id)
		}
	}
}

// 節の名前は固定しない。あとから足される節（user_units・user_crontabs・sshd など）も同じに扱う。
func TestStateLogAcceptsAnySectionName(t *testing.T) {
	setupState(t)
	names := []string{"sshd", "user_crontabs", "user_units", "windows.tasks"}
	first, second := map[string]any{}, map[string]any{}
	for _, n := range names {
		first[n], second[n] = okSection(stateItems{"x": "1"}), okSection(stateItems{"x": "2"})
	}
	for i, sections := range []map[string]any{first, second} {
		if err := saveAgentState(stateRecord(min0(i*10), map[string]json.RawMessage{stateCollectorAccess: stateSnap(t, min0(i*10), sections)})); err != nil {
			t.Fatal(err)
		}
	}
	rows := stateRows(t)
	if len(rows) != len(names)*2 {
		t.Fatalf("rows = %v", brief(rows))
	}
	for i, n := range names {
		if r := rows[len(names)+i]; r.Section != n || r.Kind != stateKindChanged || r.Collector != stateCollectorAccess || stateSectionLabel(r.Collector, r.Section) == "" {
			t.Errorf("row for %s = %+v", n, r)
		}
	}
}

// 写しを送っていない Agent の報告では、記録のファイルを作らない（いまある報告の動きを変えない）。
func TestStateLogLeavesOtherAgentsAlone(t *testing.T) {
	setupState(t)
	if err := saveAgentState(stateRecord(min0(0), map[string]json.RawMessage{
		"system": json.RawMessage(partialSystem), "activity": json.RawMessage(partialActivity(min0(0))), "updates": json.RawMessage(partialUpdates),
	})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stateTestPaths(t).dir); !os.IsNotExist(err) {
		t.Fatalf("state_log was created for an agent that sends no snapshot: %v", err)
	}
}

func signal(t *testing.T, digest string, checked time.Time, pending, dropped int64) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"states":         map[string]any{stateCollectorHost: map[string]any{"digest": digest, "checked_at": checked.Format(time.RFC3339)}, "inventory": map[string]any{"digest": "sha256:other", "checked_at": checked.Format(time.RFC3339)}},
		"backlog":        map[string]any{"pending": pending, "dropped": dropped},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sendSignal(t *testing.T, reported, received time.Time, raw json.RawMessage) *stateCurrent {
	t.Helper()
	rec := stateRecord(received, map[string]json.RawMessage{stateCollectorSignal: raw})
	rec.ReportedAt = reported.Format(time.RFC3339)
	if err := saveAgentState(rec); err != nil {
		t.Fatal(err)
	}
	cur, err := readStateCurrent(stateTestPaths(t), stateTestAgent)
	if err != nil || cur == nil {
		t.Fatalf("current: %v %v", cur, err)
	}
	return cur
}

// 合図の digest が合っていれば「その時刻にも同じ状態だった」と分かり、次の変化の時間が狭まる。
// 違っていれば抜けとして時刻を残し、写しが届いたら消す。
func TestStateSignalConfirmsOrMarksMismatch(t *testing.T) {
	setupState(t)
	first := map[string]any{"units": okSection(stateItems{"a": "1"}), "cron": map[string]any{"status": "partial", "items": stateItems{}}}
	second := map[string]any{"units": okSection(stateItems{"a": "2"})}
	digestOf := func(sections map[string]any) string {
		body, _ := json.Marshal(sections)
		return testDigest(string(body))
	}
	sendState(t, min0(0), min0(0), first)

	cur := sendSignal(t, min0(10), min0(10), signal(t, digestOf(first), min0(10), 0, 0))
	if st := cur.Signal.States[stateCollectorHost]; st.MismatchSince != "" || cur.Signal.States["inventory"] != nil {
		t.Fatalf("signal = %+v", cur.Signal.States)
	}
	// 違う digest。最初に違うと分かった時刻を持ち続ける。
	sendSignal(t, min0(20), min0(20), signal(t, digestOf(second), min0(20), 1, 0))
	cur = sendSignal(t, min0(30), min0(30), signal(t, digestOf(second), min0(30), 1, 0))
	if st := cur.Signal.States[stateCollectorHost]; st.MismatchSince != formatStateTime(min0(20)) {
		t.Fatalf("mismatch since %q", st.MismatchSince)
	}
	// 遅れて届いた古い合図は、新しい合図を上書きしない。
	cur = sendSignal(t, min0(5), min0(31), signal(t, digestOf(first), min0(5), 0, 0))
	if st := cur.Signal.States[stateCollectorHost]; st.MismatchSince != formatStateTime(min0(20)) || st.CheckedAt != formatStateTime(min0(30)) || cur.Signal.Pending != 1 {
		t.Fatalf("an old signal replaced the newer one: %+v pending=%d", st, cur.Signal.Pending)
	}
	// 写しが（あとから）届くと、抜けは消える。変化の時間は、合図で確かめた 10 分から。
	sendState(t, min0(15), min0(32), second)
	cur, _ = readStateCurrent(stateTestPaths(t), stateTestAgent)
	if st := cur.Signal.States[stateCollectorHost]; st.MismatchSince != "" {
		t.Fatalf("mismatch not cleared: %+v", st)
	}
	rows := stateRows(t)
	if r := rows[len(rows)-1]; r.Name != "a" || r.WindowFrom != formatStateTime(min0(10)) {
		t.Fatalf("window must start at the confirmed time: %+v", r)
	}
	if n := len(cur.Collectors[stateCollectorHost].Sections["cron"].Seen); n != 0 {
		t.Fatalf("a section that was not readable must not be confirmed by the digest: %d", n)
	}
}

func TestStateSignalCountsDroppedReports(t *testing.T) {
	setupState(t)
	cur := sendSignal(t, min0(0), min0(0), signal(t, "sha256:x", min0(0), 0, 7))
	if cur.Signal.DroppedAt != "" || cur.Signal.Dropped != 7 {
		t.Fatalf("the first count is only a baseline: %+v", cur.Signal)
	}
	cur = sendSignal(t, min0(10), min0(10), signal(t, "sha256:x", min0(10), 0, 9))
	if cur.Signal.DroppedAt != formatStateTime(min0(10)) || cur.Signal.DroppedBy != 2 {
		t.Fatalf("increase not recorded: %+v", cur.Signal)
	}
	cur = sendSignal(t, min0(20), min0(20), signal(t, "sha256:x", min0(20), 0, 1)) // 数え直し
	if cur.Signal.DroppedAt != formatStateTime(min0(10)) || cur.Signal.Dropped != 1 {
		t.Fatalf("a restarted counter is not an increase: %+v", cur.Signal)
	}
}
