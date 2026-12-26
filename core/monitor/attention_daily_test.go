package monitor

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// fineDaily は、守りの更新・再起動待ち・証明書・控えの、at に測った正常な値。
func fineDaily(at time.Time) map[string]string {
	at = at.In(heartdesk.JST())
	local := func(ago time.Duration) string { return at.Add(-ago).Format(time.DateTime) }
	return map[string]string{
		"updates": `{"update_count":1,"update_list":["` + aptPlainTzdata + `"],"update_list_status":"ok","update_list_last":"` + local(9*time.Hour) + `","kernel_current":"6.8.0-101-generic","kernel_latest":"6.8.0-101-generic"}`,
		"ssl":     `{"ssl_expiry":"` + heartdesk.FormatDatetime(at.AddDate(0, 0, 60)) + `","ssl_days":60,"le_status":"タイマー稼働中","le_status_class":"ok"}`,
		"backup":  `{"backup_files":null,"nc_backup_files":[{"name":"a.sql.gz","size":"1000","date":"` + local(10*time.Hour) + `"}]}`,
	}
}

// updatesReport は、更新の値。kernel は「動いている版>入っている最新」。
func updatesReport(auto bool, listAt time.Time, kernel string, lines ...string) string {
	current, latest, _ := strings.Cut(kernel, ">")
	raw, err := json.Marshal(map[string]any{
		"auto_enabled": auto, "update_count": len(lines), "update_list": lines, "update_list_status": "ok",
		"update_list_last": listAt.In(heartdesk.JST()).Format(time.DateTime),
		"kernel_current":   current, "kernel_latest": latest, "kernel_outdated": current != "" && latest != "" && current != latest,
	})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func setUpdatesNow(t *testing.T) func(time.Time) {
	previous := updatesEventsNow
	t.Cleanup(func() { updatesEventsNow = previous })
	return func(now time.Time) { updatesEventsNow = func() time.Time { return now } }
}

// 更新の知らせの ID と文。変えると、もう知らせた物が、もう 1 度知らされる。security_packages を書いても、知らせは変わらない。
func TestUpdatesAlertsKeepTheirIDsAndTexts(t *testing.T) {
	want := []alerts.Event{
		{ID: "4b5a9e6acc9c7c47ed6263b2dbeb1d894734c7e236e7c5059ab2ea19e0b6e2c2", RuleID: "security_updates_pending", Message: "セキュリティ更新が入っていません: alpha-vps-1（2 件: libc6, openssl）"},
		{ID: "d49ac38377032a8a13f2b0a7adc37dbcdd379f0b8f14739a8ed6a2c58a53e755", RuleID: "reboot_required", Message: "再起動待ち: alpha-vps-1（動いているカーネル 6.8.0-148-generic、入っている最新 6.8.0-149-generic）"},
		{ID: "050bf69463e32329b42bb1b477bd831f681bb14e182318c6fae7775252c5ad32", RuleID: "updates_collection_failed", Message: "更新の一覧が取れません: beta-vps-1（理由: timeout）。セキュリティ更新が残っているかは分かりません"},
	}
	setUpdatesNow(t)(time.Date(2026, 12, 26, 9, 0, 0, 0, time.Local))
	data := map[string]string{
		"alpha-vps-1": updatesReport(true, time.Now(), "6.8.0-148-generic>6.8.0-149-generic", aptSecurityOpenssl, aptPlainTzdata, aptSecurityLibc),
		"beta-vps-1":  `{"update_count":0,"update_list":null,"update_list_status":"error","update_list_error":"timeout"}`,
	}
	for _, patterns := range [][]string{nil, {"tzdata"}} {
		agent := config.AgentConfig{SecurityPackages: patterns}
		got, err := updatesAlertEvents(&config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-vps-1": agent, "beta-vps-1": agent}}, func(id string) (UpdatesData, bool, error) {
			d, ok := updatesDataFromRaw(json.RawMessage(data[id]))
			return d, ok, nil
		})
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("patterns %v: %v\n got %+v\nwant %+v", patterns, err, got, want)
		}
	}
}

// 更新・再起動待ち・一覧の取得失敗の知らせが鳴る値なら、いつも件がある。ほかの項目はどれも正常な値にして、「すべて正常」が
// 出うる形で回す。違ってよいのは、自動で更新が入る台の守りの更新が、残り始めて 48 時間まで件にならないことだけ。
func TestAttentionHasEveryUpdatesAlert(t *testing.T) {
	const id = "default-vps-1"
	at := setUpdatesNow(t)
	told, waited, clear, late, restarts := map[string]int{}, 0, 0, 0, 0
	for seed := range uint64(5) {
		random := rand.New(rand.NewPCG(20261228, seed))
		pick := func(odds int) bool { return random.IntN(odds) == 0 }
		settings := func() map[string]string {
			return map[string]string{"config.toml": "[agent_health]\nvps_alert_min = 120\n[agent." + fmt.Sprintf("%q", id) + "]\nagent_type = \"vps\"\n" + []string{"", "security_packages = [\"tz*\"]\n"}[random.IntN(2)]}
		}
		cfg := attentionSite(t, "", settings())
		StartAttentionTrack(cfg)
		now := time.Date(2026, 12, 26, 0, 0, 0, 0, heartdesk.JST())
		auto, pending, reboot := pick(2), false, false
		var since, newest, seen time.Time // 残り始めた時刻（黙っていた間だけ後ろへずらす）・いちばん新しい値を測った時刻・残りを最後に見た時刻
		heard := now
		var last string
		for event := range 110 {
			now = now.Add([]time.Duration{5 * time.Minute, time.Hour, time.Hour, time.Hour, 6 * time.Hour, 30 * time.Hour}[random.IntN(6)])
			if gap := now.Sub(heard); gap > 2*time.Hour && !since.IsZero() && seen.Sub(since) < 48*time.Hour {
				since = since.Add(gap)
			}
			heard = now
			if pick(9) {
				pending = !pending
			}
			if pick(12) {
				reboot = !reboot
			}
			if pick(30) {
				auto = !auto
			}
			lines, kernel, listAt := []string{}, "6.8.0-1>6.8.0-1", now.Add(-time.Duration(random.IntN(20))*time.Hour)
			if pick(10) {
				listAt = now.Add(-70 * time.Hour)
			}
			if pick(4) {
				lines = append(lines, aptPlainSnapd)
			}
			if pick(8) {
				lines = append(lines, aptPlainTzdata)
			}
			if pending {
				lines = append(lines, []string{aptSecurityLibc, aptSecurityOpenssl, aptESMInfra}[random.IntN(3)])
			}
			if reboot {
				kernel = []string{"6.8.0-1>6.8.0-2", "6.8.0-1>6.8.0-3"}[random.IntN(2)]
			}
			raw, reported := updatesReport(auto, listAt, kernel, lines...), now
			switch {
			case pick(8):
				raw = []string{`{"_error":"timeout"}`, "null", "{}", `{"update_count":0}`, `{"update_count":-1,"kernel_latest":"x","kernel_outdated":true}`, `{"update_count":3,"update_list":null}`}[random.IntN(6)]
			case pick(8):
				raw = strings.NewReplacer(`"ok"`, `"error"`, `"update_list":[`, `"update_list":null,"x":[`).Replace(raw)
			case pick(10):
				raw = `{"update_count":0,"update_list":[],"kernel_latest":"6.8.0-2","kernel_outdated":true}` // 動いている版の欄が無い
			case pick(8):
				raw = "" // 更新の入っていない報告
			case pick(8):
				reported = now.Add(-time.Duration(1+random.IntN(30)) * time.Hour) // 遅れて届いた
				late++
			case pick(10) && last != "":
				raw, reported = last, newest // 送り直し
			}
			values := map[string]string{"system": partialSystem, "services": nginxUp}
			for name, value := range fineDaily(now) {
				values[name] = value
			}
			if values["updates"] = raw; raw == "" {
				delete(values, "updates")
			}
			acceptOnlyForTest(t, cfg, id, reported, now, values)
			if raw != "" && !reported.Before(newest) {
				last, newest = raw, reported
				if d, ok := updatesDataFromRaw(json.RawMessage(raw)); ok && collectorObject(json.RawMessage(raw), "update_count") && d.UpdateListStatus != "error" && (d.UpdateCount == 0 || len(d.UpdateList) > 0) {
					if d.SecurityCount == 0 {
						since = time.Time{}
					} else {
						if seen = reported; since.IsZero() {
							since = now
						}
					}
				}
			}
			if pick(12) {
				writeAttentionConfig(t, settings()) // 読み直し
			}
			if pick(12) {
				restartForTest(cfg)
				restarts++
			}
			if reported.Before(now) { // 遅れた報告のほかの項目が古いままにならないよう、いまの値も届ける
				delete(values, "updates")
				acceptOnlyForTest(t, cfg, id, now, now, values)
			}

			now = now.Add(time.Duration(random.IntN(14)) * time.Minute)
			at(now)
			current, err := config.LoadAppConfigForTenant("") // 知らせは、評価のたびに設定を読む
			if err != nil {
				t.Fatal(err)
			}
			events, err := UpdatesAlertEvents(current)
			if err != nil {
				t.Fatal(err)
			}
			view := attentionFor(cfg, attentionStaff, true, now)
			_, updates := itemOf(view, attention.CheckUpdates)
			_, rebooting := itemOf(view, attention.CheckReboot)
			missing, _ := itemOf(view, "missing:"+id)
			for _, e := range events {
				here := map[string]bool{
					ruleSecurityUpdatesPending: updates, ruleRebootRequired: rebooting,
					ruleUpdatesCollectionFailed: updates || slices.Contains(missing.Checks, attention.CheckUpdates),
				}[e.RuleID]
				if e.RuleID == ruleSecurityUpdatesPending && !here && strings.Contains(last, `"auto_enabled":true`) && seen.Sub(since) < 48*time.Hour {
					waited++
					continue
				}
				told[e.RuleID]++
				if !here || view.Headline.AllClear {
					history, _ := json.Marshal(attentionTracks.agents[id])
					t.Fatalf("seed %d, event %d, %s: %s, but %+v\n%s\n%s", seed, event, now.Format("01-02 15:04"), e.Message, view, history, last)
				}
			}
			if view.Headline.AllClear {
				clear++
			}
		}
	}
	for _, rule := range UpdatesAlertRuleIDs {
		if told[rule] < 40 {
			t.Errorf("%s was active %d times; the test proves too little", rule, told[rule])
		}
	}
	if waited < 15 || clear < 50 || late < 15 || restarts < 20 {
		t.Errorf("waited %d, all clear %d, late %d, restarts %d; the test proves too little", waited, clear, late, restarts)
	}
	t.Logf("told %v, waited %d, all clear %d, late %d, restarts %d", told, waited, clear, late, restarts)
}

// 項目の決まりが使う知らせの ID は、知らせの一覧と同じ。
func TestAttentionNamesTheUpdatesAlerts(t *testing.T) {
	const id = "default-vps-1"
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"" + id + "\"]\n"})
	now := time.Now().Truncate(time.Second)
	var got []string
	for i, raw := range []string{
		updatesReport(false, now, "6.8.0-1>6.8.0-2", aptSecurityLibc), updatesReport(false, now, "6.8.0-2>6.8.0-2"), `{"update_count":0,"update_list_status":"error"}`,
	} {
		at := now.Add(time.Duration(i) * time.Second)
		acceptForTest(t, cfg, id, at, at, map[string]string{"system": partialSystem, "services": nginxUp, "updates": raw})
		for _, item := range attentionFor(cfg, attentionStaff, true, at).Items {
			got = append(got, item.AlertRules...)
		}
	}
	if !slices.Equal(got, UpdatesAlertRuleIDs) {
		t.Errorf("alert rules = %v, want %v", got, UpdatesAlertRuleIDs)
	}
}

// 守りの更新に数える部品（security_packages）は、その台の会社の設定と、見張り自身の設定の、どちらに書いても、返事と「いつから」の
// 記録の両方に効く。片方にしか効かないと、自動で更新が入る台の 48 時間が始まらない。
func TestAttentionSecurityPackages(t *testing.T) {
	const id = "beta-vps-1"
	const line = "\nsecurity_packages = [\"tz*\"]\n"
	for name, change := range map[string]map[string]string{
		"only this monitor": {"tenants/own/config.toml": "[agent.\"" + id + "\"]" + line},
		"the shared file":   {"config.toml": strings.Replace(twoCompanies["config.toml"], "short_name = \"beta one\"\n", "short_name = \"beta one\""+line, 1)},
		"the tenant":        {"tenants/beta/config.toml": "[agent.\"" + id + "\"]" + line, "tenants/beta/vps/one.agent.toml": "[agent]\nid = \"" + id + "\"" + line},
		"nobody":            {},
	} {
		change = maps.Clone(change)
		common, written := change["config.toml"]
		if !written {
			common = twoCompanies["config.toml"]
		}
		// 1 時間ごとの報告を、黙っていたと数えない。
		change["config.toml"] = strings.Replace(common, "[agent_health]\n", "[agent_health]\nvps_alert_min = 120\n", 1)
		cfg := ownSite(t, change)
		receiver, err := agentReportConfigForTenant("beta")
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now().Truncate(time.Second).Add(-60 * time.Hour)
		for hours := range 50 {
			at = at.Add(time.Hour)
			acceptForTest(t, receiver, id, at, at, map[string]string{"system": partialSystem, "services": nginxUp, "updates": updatesReport(true, at, "a>a", aptPlainTzdata)})
			if hours%7 == 0 {
				restartForTest(cfg)
			}
			if _, here := itemOf(attentionFor(cfg, attentionStaff, false, at), "updates"); here != (hours >= 48 && name != "nobody") {
				t.Errorf("%s, %d hours: item = %v", name, hours, here)
			}
		}
	}
}

// 記録のファイルが無くなったあとと、数える部品の名前を足して読み直したあとに、更新の収集が失敗しても、出ていた件は残る。
func TestAttentionKeepsPendingUpdatesWithoutARecord(t *testing.T) {
	const id = "default-vps-1"
	settings := func(packages string) map[string]string {
		return map[string]string{"config.toml": "[agent.\"" + id + "\"]\n" + packages}
	}
	for name, change := range map[string]struct {
		line string
		make func(cfg *config.AppConfig)
	}{
		"the record was lost": {aptSecurityLibc, func(cfg *config.AppConfig) {
			if err := os.Remove(attentionTrackPath()); err != nil {
				t.Fatal(err)
			}
			StartAttentionTrack(cfg)
		}},
		"another package counts": {aptPlainTzdata, func(*config.AppConfig) { writeAttentionConfig(t, settings("security_packages = [\"tz*\"]\n")) }},
	} {
		cfg := attentionSite(t, "", settings(""))
		StartAttentionTrack(cfg)
		now := time.Now().Truncate(time.Second).Add(-3 * time.Hour)
		send := func(raw string) (here bool) {
			now = now.Add(5 * time.Minute)
			values := fineDaily(now)
			values["system"], values["services"], values["updates"] = partialSystem, nginxUp, raw
			acceptForTest(t, cfg, id, now, now, values)
			_, here = itemOf(attentionFor(cfg, attentionStaff, true, now), "updates")
			return here
		}
		send(updatesReport(false, now, "a>a", change.line))
		change.make(cfg)
		if _, here := itemOf(attentionFor(cfg, attentionStaff, true, now), "updates"); !here {
			t.Fatalf("%s: no item before the failure", name)
		}
		if !send(`{"_error":"timeout"}`) {
			t.Errorf("%s: the item is gone after a failure", name)
		}
		if send(updatesReport(false, now, "a>a")) {
			t.Errorf("%s: the item stays after the updates were installed", name)
		}
	}
}

// まとめた 1 件は、会社ごとに別の中身になり、ほかの会社の台・数・時刻は出ない。
func TestAttentionGatheredItemsOfTwoCompanies(t *testing.T) {
	cfg := attentionSite(t, "own", map[string]string{
		"config.toml":                    "[agent.\"own-vps-main\"]\nis_primary = true\n",
		"tenants/own/secrets.toml":       "[aggregator_agent_keys]\n\"alpha-vps-1\" = \"k1\"\n\"alpha-vps-2\" = \"k2\"\n\"beta-vps-1\" = \"k3\"\n\"beta-vps-2\" = \"k4\"\n",
		"tenants/alpha/vps/a.agent.toml": "[agent]\nid = \"alpha-vps-1\"\n", "tenants/alpha/vps/b.agent.toml": "[agent]\nid = \"alpha-vps-2\"\n",
		"tenants/beta/vps/a.agent.toml": "[agent]\nid = \"beta-vps-1\"\n", "tenants/beta/vps/b.agent.toml": "[agent]\nid = \"beta-vps-2\"\n",
	})
	now := time.Now().Truncate(time.Second)
	lines := []string{aptSecurityLibc, aptSecurityOpenssl, aptESMInfra}
	send := func(id string, count int, ago time.Duration) {
		company := agentCompany(id)
		receiver, err := agentReportConfigForTenant(company)
		if err != nil {
			t.Fatal(err)
		}
		at := now.Add(-ago)
		acceptForTest(t, receiver, id, at, at, map[string]string{"system": partialSystem, "services": nginxUp, "updates": updatesReport(false, at, "6.8.0-1>6.8.0-2", lines[:count]...)})
	}
	lastSeenAt("own-vps-main", now)
	send("alpha-vps-1", 1, 3*time.Minute)
	send("alpha-vps-2", 2, 2*time.Minute)
	answer := func(sess auth.Session) (attention.View, string) {
		view := attentionFor(cfg, sess, false, now)
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		return view, string(raw)
	}
	view, want := answer(attentionAlpha)
	if item, ok := itemOf(view, "updates"); !ok || len(view.Items) != 2 || len(item.Machines) != 2 || len(item.Companies) != 1 || !strings.HasPrefix(item.Title, "2 台に") {
		t.Fatalf("alpha = %s", want)
	}
	for i := range 3 {
		send("beta-vps-1", i+1, time.Duration(12-3*i)*time.Minute)
		send("beta-vps-2", 3-i, time.Duration(11-3*i)*time.Minute)
		if _, got := answer(attentionAlpha); got != want || strings.Contains(got, "beta") {
			t.Errorf("round %d: the answer changed\n got %s\nwant %s", i, got, want)
		}
	}
	view, _ = answer(attentionStaff)
	if item, _ := itemOf(view, "updates"); len(view.Items) != 2 || len(item.Machines) != 4 || len(item.Companies) != 2 || !strings.HasPrefix(item.Title, "4 台に") {
		t.Errorf("staff = %+v", view.Items)
	}
	if view, _ = answer(attentionBeta); len(view.Items) != 2 || len(view.Items[0].Machines) != 2 || view.Items[0].Companies[0].ID != "beta" {
		t.Errorf("beta = %+v", view.Items)
	}
}
