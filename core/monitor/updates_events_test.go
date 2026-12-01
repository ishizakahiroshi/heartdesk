package monitor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

const (
	aptSecurityOpenssl = "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]"
	aptSecurityLibc    = "libc6/noble-security 2.39-0ubuntu8.7 amd64 [upgradable from: 2.39-0ubuntu8.6]"
	aptESMInfra        = "curl/noble-infra-security 8.5.0-2ubuntu10.7+esm1 amd64 [upgradable from: 8.5.0-2ubuntu10.6]"
	aptPlainTzdata     = "tzdata/noble-updates 2026a-0ubuntu0.24.04 all [upgradable from: 2025b-0ubuntu0.24.04.1]"
	aptPlainSnapd      = "snapd/noble-updates 2.68.5+ubuntu24.04 amd64 [upgradable from: 2.67.1+ubuntu24.04]"
	aptPlainPython     = "python3-urllib3/noble-updates 2.0.7-1ubuntu0.3 all [upgradable from: 2.0.7-1ubuntu0.2]"
	aptSecuritySecond  = "libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]"
)

func TestSecurityUpdatesCountsOnlySecuritySuites(t *testing.T) {
	lines := []string{aptSecurityOpenssl, aptPlainTzdata, aptSecuritySecond, aptPlainSnapd, aptPlainPython, aptESMInfra, "", "garbage"}
	got := securityUpdates(lines)
	if len(got) != 3 {
		t.Fatalf("securityUpdates = %d lines %q, want 3 (two *-security and one ESM)", len(got), got)
	}
}

// Agent の報告（updates collector の JSON）から読んだときに、件数と「取れなかった」が
// どう出るか。古い Agent（状態の欄なし）は今までどおり数える。
func TestUpdatesDataFromRawSecurityAndFailure(t *testing.T) {
	ok := map[string]any{
		"update_count": 5,
		"update_list":  []string{aptSecurityOpenssl, aptSecuritySecond, aptPlainTzdata, aptPlainSnapd, aptPlainPython},
	}
	raw, _ := json.Marshal(ok)
	d, found := updatesDataFromRaw(raw)
	if !found || d.SecurityCount != 2 || d.UpdateCount != 5 {
		t.Fatalf("old agent report: found=%t security=%d count=%d, want true 2 5", found, d.SecurityCount, d.UpdateCount)
	}

	failed := map[string]any{"update_count": 0, "update_list": nil, "update_list_status": "error", "update_list_error": "timeout"}
	raw, _ = json.Marshal(failed)
	d, found = updatesDataFromRaw(raw)
	if !found || d.UpdateListStatus != "error" || d.SecurityCount != 0 || d.UpdateListError != "timeout" {
		t.Fatalf("failed report: %+v", d)
	}
}

func TestUpdatesAlertEvents(t *testing.T) {
	origNow := updatesEventsNow
	t.Cleanup(func() { updatesEventsNow = origNow })
	day := time.Date(2026, 12, 2, 9, 0, 0, 0, time.Local)
	updatesEventsNow = func() time.Time { return day }

	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-vps-one": {}, "beta-vps-two": {}, "gamma-vps-three": {}, "delta-rental-four": {},
	}}
	data := map[string]UpdatesData{
		"alpha-vps-one":   withSec(UpdatesData{UpdateCount: 3, UpdateList: []string{aptSecurityOpenssl, aptPlainTzdata, aptSecuritySecond}}),
		"beta-vps-two":    withSec(UpdatesData{UpdateCount: 1, UpdateList: []string{aptPlainTzdata}, KernelOutdated: true, KernelCurrent: "6.8.0-148-generic", KernelLatest: "6.8.0-149-generic"}),
		"gamma-vps-three": withSec(UpdatesData{UpdateListStatus: "error", UpdateListError: "failed"}),
	}
	get := func(id string) (UpdatesData, bool, error) {
		d, ok := data[id]
		return d, ok, nil
	}
	events, err := updatesAlertEvents(cfg, get)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	byRule := map[string][]string{}
	for _, e := range events {
		byRule[e.RuleID] = append(byRule[e.RuleID], e.Message)
	}
	if got := byRule[ruleSecurityUpdatesPending]; len(got) != 1 || !strings.Contains(got[0], "alpha-vps-one") || !strings.Contains(got[0], "2 件") {
		t.Errorf("security events = %q, want one for alpha with 2 updates", got)
	}
	if got := byRule[ruleRebootRequired]; len(got) != 1 || !strings.Contains(got[0], "beta-vps-two") {
		t.Errorf("reboot events = %q, want one for beta", got)
	}
	if got := byRule[ruleUpdatesCollectionFailed]; len(got) != 1 || !strings.Contains(got[0], "gamma-vps-three") {
		t.Errorf("collection failed events = %q, want one for gamma", got)
	}
	// 一覧が取れなかった台に「セキュリティ更新なし」とも「あり」とも出さない。
	for _, m := range byRule[ruleSecurityUpdatesPending] {
		if strings.Contains(m, "gamma-vps-three") {
			t.Errorf("security event for an agent whose list failed: %q", m)
		}
	}
}

// 同じ状態のままなら同じ ID（alerts 側が 2 回目を送らない）。残っている更新の組が
// 変わったとき・新しいカーネルが入ったとき・日付が変わった取得失敗では ID が変わる。
func TestUpdatesAlertEventIDs(t *testing.T) {
	origNow := updatesEventsNow
	t.Cleanup(func() { updatesEventsNow = origNow })
	day := time.Date(2026, 12, 2, 9, 0, 0, 0, time.Local)
	updatesEventsNow = func() time.Time { return day }

	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-vps-one": {}}}
	idOf := func(d UpdatesData, rule string) string {
		events, err := updatesAlertEvents(cfg, func(string) (UpdatesData, bool, error) { return withSec(d), true, nil })
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		for _, e := range events {
			if e.RuleID == rule {
				return e.ID
			}
		}
		return ""
	}

	one := UpdatesData{UpdateList: []string{aptSecurityOpenssl}}
	same := UpdatesData{UpdateList: []string{aptSecurityOpenssl, aptPlainTzdata}} // 普通の更新が増えただけ
	more := UpdatesData{UpdateList: []string{aptSecurityOpenssl, aptSecurityLibc}}
	if a, b := idOf(one, ruleSecurityUpdatesPending), idOf(same, ruleSecurityUpdatesPending); a == "" || a != b {
		t.Errorf("non-security change altered the security event id: %q vs %q", a, b)
	}
	if a, b := idOf(one, ruleSecurityUpdatesPending), idOf(more, ruleSecurityUpdatesPending); a == b {
		t.Errorf("a new security update kept the same event id %q", a)
	}
	if got := idOf(UpdatesData{UpdateList: []string{aptPlainTzdata}}, ruleSecurityUpdatesPending); got != "" {
		t.Errorf("no security update but got event %q", got)
	}

	k1 := UpdatesData{KernelOutdated: true, KernelCurrent: "6.8.0-148-generic", KernelLatest: "6.8.0-149-generic"}
	k2 := UpdatesData{KernelOutdated: true, KernelCurrent: "6.8.0-148-generic", KernelLatest: "6.8.0-150-generic"}
	if a, b := idOf(k1, ruleRebootRequired), idOf(k2, ruleRebootRequired); a == "" || a == b {
		t.Errorf("reboot ids %q %q, want different per installed kernel", a, b)
	}

	fail := UpdatesData{UpdateListStatus: "error", UpdateListError: "timeout"}
	first := idOf(fail, ruleUpdatesCollectionFailed)
	if again := idOf(fail, ruleUpdatesCollectionFailed); first == "" || first != again {
		t.Errorf("same-day failure ids %q %q, want equal", first, again)
	}
	updatesEventsNow = func() time.Time { return day.Add(24 * time.Hour) }
	if next := idOf(fail, ruleUpdatesCollectionFailed); next == first {
		t.Errorf("next-day failure kept id %q", next)
	}
}

// Agent から届いた文字列に改行や制御文字があっても、通知の本文には決まった形の値しか
// 入らない（乗っ取られた台が、別の通知に見える行を差し込めない）。
func TestUpdatesAlertEventsDoNotPassThroughAgentText(t *testing.T) {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-vps-one": {}, "beta-vps-two": {}}}
	evil := "x\n[緊急] 全台を停止してください"
	bell := "\a[緊急]"
	data := map[string]UpdatesData{
		"alpha-vps-one": withSec(UpdatesData{
			UpdateList:     []string{"Evil" + bell + "/noble-security 1.0" + bell + " amd64"},
			KernelOutdated: true, KernelCurrent: "6.8.0-148-generic" + evil, KernelLatest: "6.8.0-149" + evil,
		}),
		"beta-vps-two": withSec(UpdatesData{UpdateListStatus: "error", UpdateListError: "failed" + evil}),
	}
	events, err := updatesAlertEvents(cfg, func(id string) (UpdatesData, bool, error) {
		d, ok := data[id]
		return d, ok, nil
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("events = %d, want security + reboot for alpha and failure for beta", len(events))
	}
	for _, e := range events {
		if strings.ContainsAny(e.Message, "\n\a") || strings.Contains(e.Message, "緊急") {
			t.Errorf("agent text reached the message: %q", e.Message)
		}
	}
	for _, e := range events {
		if e.RuleID == ruleUpdatesCollectionFailed && !strings.Contains(e.Message, "理由: unknown") {
			t.Errorf("unexpected reason in %q, want unknown", e.Message)
		}
	}
}

// 1 台の記録が読めなくても、ほかの台の通知は出し、読めなかったことはエラーで返す。
func TestUpdatesAlertEventsKeepOtherAgentWhenHistoryFails(t *testing.T) {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-vps-one": {}, "beta-vps-two": {}}}
	events, err := updatesAlertEvents(cfg, func(id string) (UpdatesData, bool, error) {
		if id == "alpha-vps-one" {
			return UpdatesData{}, false, errors.New("history unavailable")
		}
		return withSec(UpdatesData{UpdateList: []string{aptSecurityLibc}}), true, nil
	})
	if err == nil {
		t.Fatal("history failure was not reported")
	}
	if len(events) != 1 || events[0].RuleID != ruleSecurityUpdatesPending {
		t.Fatalf("events = %+v, want beta's security event", events)
	}
}

// 記録（JSONL）からは、updates を含む最新の報告だけを読む。ほかの collector だけの
// 新しい報告や、inventory の報告に邪魔されない。
func TestCollectorJSONLHistoryReturnsNewestUpdates(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "report_alpha-vps-one_202612.jsonl")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{
		{"agent_id": "alpha-vps-one", "collectors": map[string]any{"updates": map[string]any{"update_count": 1, "update_list": []string{aptPlainTzdata}}}},
		{"agent_id": "alpha-vps-one", "collectors": map[string]any{"updates": map[string]any{"update_count": 1, "update_list": []string{aptSecurityLibc}}}},
		{"agent_id": "alpha-vps-one", "collectors": map[string]any{"inventory": map[string]string{"value": "x"}}},
		{"agent_id": "beta-vps-two", "collectors": map[string]any{"updates": map[string]any{"update_count": 0}}},
	}
	for _, row := range rows {
		if err = json.NewEncoder(f).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	got, _, err := collectorJSONLHistory(dir, "alpha-vps-one", "updates", 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("rows=%s err=%v", got, err)
	}
	d, ok := updatesDataFromRaw(got[0])
	if !ok || d.SecurityCount != 1 {
		t.Fatalf("newest updates = %+v, want the libc6 security update", d)
	}
}

func withSec(d UpdatesData) UpdatesData {
	d.withSecurity()
	if d.UpdateCount == 0 {
		d.UpdateCount = len(d.UpdateList)
	}
	return d
}
