package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
)

var (
	attentionStaff = auth.Session{Role: "vendor_staff"}
	attentionAlpha = auth.Session{Role: "tenant_admin", TenantID: "alpha"}
	attentionBeta  = auth.Session{Role: "tenant_admin", TenantID: "beta"}
)

// attentionSite は、見張り 1 台分の設定・データのフォルダと、空のメモリを用意する。files は設定のフォルダからの場所 → 中身。
func attentionSite(t *testing.T, own string, files map[string]string) *config.AppConfig {
	t.Helper()
	configDir, baseDir := t.TempDir(), t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", configDir)
	t.Setenv("HEARTDESK_BASE_DIR", baseDir)
	config.ReloadConfigCache()
	t.Cleanup(config.ReloadConfigCache)
	isolateAgentMemory(t)
	clearIntake := func() {
		agentIntakeMu.Lock()
		agentIntakes = map[string]agentIntake{}
		agentIntakeMu.Unlock()
		setMonitorWatch(time.Time{}, time.Time{})
	}
	clearIntake()
	t.Cleanup(clearIntake)
	schedule := attentionSchedule
	t.Cleanup(func() { attentionSchedule = schedule })
	attentionSchedule = func(_ *config.AppConfig, now time.Time) (attention.Jobs, attention.Notify) {
		job := attention.Job{ID: attention.JobAlerts, Label: "alerts", Every: 5 * time.Minute, PlannedAt: now, DueAt: now, StartedAt: now, FinishedAt: now, SucceededAt: now}
		return attention.Jobs{State: attention.JobsRead, Jobs: []attention.Job{job}}, attention.Notify{Read: true, EvaluatedAt: now}
	}
	writeAttentionConfig(t, files)
	cfg, err := config.LoadAppConfigForTenant(own)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func setMonitorWatch(started, alive time.Time) {
	monitorWatch.Lock()
	defer monitorWatch.Unlock()
	monitorWatch.startedAt, monitorWatch.aliveUntil = started, alive
}

func writeAttentionConfig(t *testing.T, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(os.Getenv("HEARTDESK_CONFIG_DIR"), filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config.ReloadConfigCache()
}

func machineByID(machines []attention.Machine) map[string]attention.Machine {
	out := map[string]attention.Machine{}
	for _, m := range machines {
		out[m.ID] = m
	}
	return out
}

// fineValues は、何も起きていない台の、at に測った値。
func fineValues(at time.Time) map[string]json.RawMessage {
	values := map[string]json.RawMessage{
		"system":   json.RawMessage(partialSystem),
		"services": json.RawMessage(`{"services":{"nginx":{"status":"active"}},"order":["nginx"]}`),
	}
	for name, raw := range fineDaily(at) {
		values[name] = json.RawMessage(raw)
	}
	return values
}

// lastSeenAt は、id の最後の報告が at に届いていたことにする（記録は書かない）。値はどれも正常。
func lastSeenAt(id string, at time.Time) {
	defer knowDiskUse(id, at) // 鍵を放してから
	agentLastSeenMu.Lock()
	defer agentLastSeenMu.Unlock()
	agentLastSeen[id] = &AgentLastSeen{AgentID: id, AgentType: "vps", AgentLabel: "label of " + id, ReceivedAt: at.Format(time.RFC3339)}
	delete(agentLatestCollectors, id)
	delete(agentLatestStamps, id)
	mergeLatestCollectorsLocked(id, fineValues(at), newCollectorStamp(at.Format(time.RFC3339), at.Format(time.RFC3339)))
}

// knowDiskUse は、id のディスクの量を、at までの 7 日、増えていないと記録しておく。
func knowDiskUse(id string, at time.Time) {
	past := &attention.History{}
	for i := range 8 {
		past.AddUses([]byte(partialSystem), at.AddDate(0, 0, i-7), at)
	}
	t := &attentionTracks
	t.mu.Lock()
	defer t.mu.Unlock()
	t.load()
	if t.agents[id] == nil {
		t.agents[id] = &attention.History{}
	}
	t.agents[id].MergePast(past, true, at)
	t.unsaved = true
}

func reportCell(t *testing.T, view attention.View, id string) attention.Cell {
	t.Helper()
	for _, row := range view.Machines {
		if row.ID == id {
			for _, cell := range row.Cells {
				if cell.Check == attention.CheckReport {
					return cell
				}
			}
		}
	}
	t.Fatalf("%s is not in the answer: %+v", id, view.Machines)
	return attention.Cell{}
}

// 自分の会社（own）と、集約している会社の設定。beta の設定には、使わない集約の鍵の写しが残っている。
var twoCompanies = map[string]string{
	"config.toml": `
[agent_report]
strict_license = false
[agent_health]
rental_alert_min = 60
[agent."own-vps-main"]
agent_type = "vps"
is_primary = true
[agent."beta-vps-1"]
agent_type = "vps"
short_name = "beta one"
is_primary = true
not_measured = { backup = "made elsewhere" }
[agent."gamma-vps-unused"]
agent_type = "vps"
[agent_allowed_ips]
"own-vps-main" = ["192.0.2.10"]
"beta-vps-1" = ["192.0.2.10"]
"beta-vps-gone" = ["192.0.2.10"]
`,
	"tenants/own/secrets.toml": `
[agent_keys]
"own-vps-main" = "test-own"
[aggregator_agent_keys]
"beta-vps-1" = "test-agg-1"
"beta-vps-gone" = "test-agg-gone"
"beta-vps-disabled" = ""
`,
	"tenants/beta/vps/one.agent.toml": "[agent]\nid = \"beta-vps-1\"\nlabel = \"beta-vps-1 long label\"\ntype = \"vps\"\n",
	"tenants/beta/secrets.toml":       "[agent_keys]\n\"beta-vps-1\" = \"test-beta-1\"\n[aggregator_agent_keys]\n\"own-vps-main\" = \"copied\"\n\"gamma-vps-9\" = \"copied\"\n",
}

func ownSite(t *testing.T, change map[string]string) *config.AppConfig {
	t.Helper()
	previous := config.DefaultTenantID
	config.DefaultTenantID = "own"
	t.Cleanup(func() { config.DefaultTenantID = previous })
	files := map[string]string{}
	for name, body := range twoCompanies {
		files[name] = body
	}
	for name, body := range change {
		files[name] = body
	}
	return attentionSite(t, "own", files)
}

func TestAttentionMachines(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	machines := machineByID(attentionMachines(cfg, false, now))

	main := machines["own-vps-main"]
	if !main.Primary || main.Unlisted || main.Company.ID != "own" || main.Report.Seen != attention.SeenNever || main.Report.Line != 15*time.Minute {
		t.Errorf("own server = %+v", main)
	}
	// 集約の台は、その台の会社の設定から名前と測らない項目を取る。is_primary は、自分の台でなければ見ない。
	one := machines["beta-vps-1"]
	if one.Primary || one.Unlisted || one.Company.ID != "beta" || one.Name != "beta one" || one.NotMeasured["backup"] != "made elsewhere" {
		t.Errorf("collected server = %+v", one)
	}
	// 鍵だけが残っている台・ほかの会社の設定の写しにだけある台は、設定に無い台。
	for _, id := range []string{"beta-vps-gone", "gamma-vps-unused"} {
		if m, ok := machines[id]; !ok || !m.Unlisted {
			t.Errorf("%s = %+v, want unlisted", id, m)
		}
	}
	// 空の鍵と、ほかの会社の設定にある鍵は見ない。
	if len(machines) != 4 {
		t.Errorf("machines = %v", machines)
	}

	// 黙っている間は、設定に無い台は数だけ。1 度も届いていない台や、赤にしない。
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", now)
	view := attentionFor(cfg, attentionStaff, false, now)
	if !view.Headline.AllClear || len(view.Machines) != 2 || *view.Scope.Unlisted != 2 {
		t.Errorf("silent unlisted servers: %+v", view)
	}
	lastSeenAt("beta-vps-gone", now.Add(-3*time.Hour))
	if view = attentionFor(cfg, attentionStaff, false, now); !view.Headline.AllClear || *view.Scope.Unlisted != 2 {
		t.Errorf("an unlisted server that stopped: %+v", view)
	}
	// 報告を送ってきているなら、分からない。
	lastSeenAt("beta-vps-gone", now)
	if view = attentionFor(cfg, attentionStaff, false, now); view.Headline.Kind != attention.KindQuietUnknown || reportCell(t, view, "beta-vps-gone").State != attention.Unknown {
		t.Errorf("an unlisted server that reports: %+v", view)
	}

	// 設定にも鍵にも無いのに、この回に報告を受け付けている台も同じ。起動の前の報告と、黙っている台は数えない。
	lastSeenAt("beta-vps-ghost", now)
	if view = attentionFor(cfg, attentionStaff, false, now); reportCell(t, view, "beta-vps-ghost").State != attention.Unknown {
		t.Errorf("an unknown server that reports: %+v", view.Machines)
	}
	setMonitorWatch(now.Add(time.Second), now)
	if _, shown := machineByID(attentionMachines(cfg, false, now))["beta-vps-ghost"]; shown {
		t.Error("a server removed before the restart is still shown")
	}
	setMonitorWatch(time.Time{}, time.Time{})
	// 黙ったら、消さずに数だけにする。
	lastSeenAt("beta-vps-ghost", now.Add(-3*time.Hour))
	if m := machineByID(attentionMachines(cfg, false, now))["beta-vps-ghost"]; !m.Unlisted {
		t.Errorf("a silent server without a setting and a key = %+v", m)
	}
}

// 起動したあとの読み直しで足した台は、報告が届いている間も、黙ったあとも、ふつうの台として出る。
func TestAttentionServerAddedByAReload(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	setMonitorWatch(now.Add(-24*time.Hour), now.Add(-24*time.Hour))
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", now)
	writeAttentionConfig(t, map[string]string{
		"config.toml":              twoCompanies["config.toml"] + "\"own-vps-new\" = [\"192.0.2.10\"]\n[agent.\"own-vps-new\"]\nagent_type = \"vps\"\nshort_name = \"new one\"\n",
		"tenants/own/secrets.toml": strings.Replace(twoCompanies["tenants/own/secrets.toml"], "[agent_keys]\n", "[agent_keys]\n\"own-vps-new\" = \"test-new\"\n", 1),
	})
	if code := sendReport(t, "own-vps-new", "test-new", now, now); code != 200 {
		t.Fatalf("status = %d", code)
	}
	knowDiskUse("own-vps-new", now)
	ownAdmin := auth.Session{Role: "tenant_admin", TenantID: "own"}
	for _, sess := range []auth.Session{attentionStaff, ownAdmin} {
		if view := attentionFor(cfg, sess, false, time.Now()); reportCell(t, view, "own-vps-new").State != attention.OK || !view.Headline.AllClear {
			t.Errorf("%s, it reports: %+v", sess.Role, view)
		}
	}
	lastSeenAt("own-vps-new", now.Add(-3*time.Hour))
	for _, sess := range []auth.Session{attentionStaff, ownAdmin} {
		view := attentionFor(cfg, sess, false, now)
		if reportCell(t, view, "own-vps-new").State != attention.Stopped || view.Headline.Kind != attention.KindStopped || view.Items[0].Machines[0].Name != "new one" {
			t.Errorf("%s, it is silent: %+v", sess.Role, view)
		}
	}
}

// 集約の鍵は、いまの設定で決める。空の鍵（集約をやめる印）を本物の鍵に替えて読み直せば、その台を見始める。
func TestAttentionAggregatorKeyAfterAReload(t *testing.T) {
	secrets := func(key string) string {
		return "[agent_keys]\n\"own-vps-main\" = \"test-own\"\n[aggregator_agent_keys]\n" + key
	}
	cfg := ownSite(t, map[string]string{"tenants/own/secrets.toml": secrets("\"beta-vps-1\" = \"\"\n")})
	delete(cfg.Agents, "beta-vps-1") // 自分の設定には無く、beta の設定にだけある
	now := time.Now()
	setMonitorWatch(now.Add(-24*time.Hour), now.Add(-24*time.Hour))
	lastSeenAt("own-vps-main", now)
	config.SetRuntimeLoader(func(tenant string) (*config.AppConfig, error) {
		loaded, err := config.LoadAppConfigForTenantAt(os.Getenv("HEARTDESK_CONFIG_DIR"), tenant)
		if err == nil && tenant == "own" {
			delete(loaded.Agents, "beta-vps-1")
		}
		return loaded, err
	})
	t.Cleanup(func() { config.SetRuntimeLoader(nil) })
	lastSeenAt("beta-vps-1", now.Add(-3*time.Hour))
	kind := func(sess auth.Session) string { return attentionFor(cfg, sess, false, now).Headline.Kind }
	if got := kind(attentionStaff); got != attention.KindQuiet {
		t.Errorf("disabled = %s", got)
	}
	for _, step := range []struct{ name, key, want string }{
		{"a real key", "\"beta-vps-1\" = \"test-agg-1\"\n", attention.KindStopped},
		{"disabled again", "\"beta-vps-1\" = \"\"\n", attention.KindQuiet},
		{"the empty key is removed", "", attention.KindStopped}, // beta の設定の鍵で受け付ける
	} {
		writeAttentionConfig(t, map[string]string{"tenants/own/secrets.toml": secrets(step.key)})
		if got := kind(attentionStaff); got != step.want {
			t.Errorf("%s = %s, want %s", step.name, got, step.want)
		}
	}
	cfg.AggregatorAgentKeys["beta-vps-1"] = "test-agg-1" // ここからは、本物の鍵で起動した見張り
	writeAttentionConfig(t, map[string]string{"tenants/own/secrets.toml": secrets("\"beta-vps-1\" = \"\"\n")})
	if got := kind(attentionStaff); got != attention.KindQuiet {
		t.Errorf("disabled after a start with a real key = %s", got)
	}
	// 鍵を消しただけの台は、設定から外した台と同じく、起動し直すまで残す。
	writeAttentionConfig(t, map[string]string{"tenants/own/secrets.toml": secrets("")})
	writeAttentionConfig(t, map[string]string{"tenants/beta/secrets.toml": ""})
	if got := kind(attentionStaff); got != attention.KindStopped {
		t.Errorf("the key is removed = %s", got)
	}
}

// 設定を書き換えて読み直したあとの、決まった場面。
func TestAttentionAfterAReload(t *testing.T) {
	now := time.Now()
	const own = "[agent.\"own-vps-1\"]\nis_primary = true\n"
	beta := func(entry string) map[string]string {
		return map[string]string{
			"config.toml":               "[agent_health]\nrental_alert_min = 600\n" + own,
			"tenants/beta/config.toml":  entry,
			"tenants/beta/secrets.toml": "[agent_keys]\n\"beta-vps-1\" = \"k\"\n",
		}
	}
	rentalThere := beta("[agent.\"beta-vps-1\"]\nagent_type = \"rental\"\n")
	rentalThere["config.toml"] += "[agent.\"beta-vps-1\"]\nagent_type = \"vps\"\n"
	rentalThere["tenants/own/secrets.toml"] = "[aggregator_agent_keys]\n\"beta-vps-1\" = \"k\"\n"
	for _, tt := range []struct {
		name          string
		before, after map[string]string
		silent        string
		want          attention.State
	}{
		{"a wrong mark is removed", map[string]string{"config.toml": own + "[agent.\"own-vps-2\"]\nintermittent = true\n"},
			map[string]string{"config.toml": own + "[agent.\"own-vps-2\"]\n"}, "own-vps-2", attention.Stopped},
		{"a shorter line", map[string]string{"config.toml": "[agent_health]\nvps_alert_min = 600\n" + own + "[agent.\"own-vps-2\"]\n"},
			map[string]string{"config.toml": own + "[agent.\"own-vps-2\"]\n"}, "own-vps-2", attention.Stopped},
		{"moved to the settings of its tenant, no PC any more", map[string]string{"config.toml": own + "[agent.\"beta-vps-1\"]\nintermittent = true\n"},
			beta("[agent.\"beta-vps-1\"]\n"), "beta-vps-1", attention.Stopped},
		{"moved to the settings of its tenant, no rental any more", map[string]string{"config.toml": "[agent_health]\nrental_alert_min = 600\n" + own + "[agent.\"beta-vps-1\"]\nagent_type = \"rental\"\n"},
			beta("[agent.\"beta-vps-1\"]\nagent_type = \"vps\"\n"), "beta-vps-1", attention.Stopped},
		// 読み直していない。画面の赤い表示と知らせは、この見張りの設定の種類で線を決める。
		{"its tenant calls it a rental", rentalThere, rentalThere, "beta-vps-1", attention.Act},
		// 逆向き。PC は、設定から外しても、起動し直すまで赤くしない。
		{"a PC is removed", map[string]string{"config.toml": own + "[agent.\"own-pc\"]\nintermittent = true\n"},
			map[string]string{"config.toml": own}, "own-pc", attention.Off},
	} {
		t.Run(tt.name, func(t *testing.T) {
			started := attentionSite(t, "own", tt.before)
			writeAttentionConfig(t, tt.after)
			setMonitorWatch(now.Add(-24*time.Hour), now.Add(-24*time.Hour))
			lastSeenAt("own-vps-1", now)
			lastSeenAt(tt.silent, now.Add(-3*time.Hour))
			view := attentionFor(started, attentionStaff, false, now)
			if got := reportCell(t, view, tt.silent); got.State != tt.want || view.Headline.AllClear != (tt.want == attention.Off) {
				t.Errorf("%+v, %+v", got, view.Headline)
			}
		})
	}
}

// 読み直したあとの答えは、起動し直したときの答えより甘くならない。起動し直せば件が出る台は、読み直しただけでも件が
// 出て、「すべて正常」と言わない。画面の赤い表示と agent_silent が止まったと言う台も同じ。
// 設定の組み合わせを乱数で作る（種は固定）。会社で分ける構成と、分けない構成を回す。
func TestAttentionAfterAReloadIsNotMilderThanAfterARestart(t *testing.T) {
	previous := config.DefaultTenantID
	config.DefaultTenantID = "own"
	t.Cleanup(func() { config.DefaultTenantID = previous })
	random := rand.New(rand.NewPCG(7, 11))
	pick := func(values ...string) string { return values[random.IntN(len(values))] }
	ids := []string{"own-vps-1", "own-vps-2", "beta-vps-1", "beta-vps-2", "web"}
	agents := func(out *strings.Builder, often int, ids ...string) {
		for _, id := range ids {
			if random.IntN(4) < often {
				fmt.Fprintf(out, "[agent.%q]\n%s%s", id, pick("", "", "intermittent = true\n"), pick("", "agent_type = \"vps\"\n", "agent_type = \"rental\"\n"))
			}
		}
	}
	site := func() map[string]string {
		var common, own, beta, betaKeys strings.Builder
		if random.IntN(8) > 0 {
			fmt.Fprintf(&common, "[agent_health]\n%s%s", pick("", "vps_alert_min = 600\n", "vps_alert_min = 60\n"), pick("", "rental_alert_min = 600\n"))
			agents(&common, 2, ids...)
		}
		agents(&beta, 2, "beta-vps-1", "beta-vps-2")
		own.WriteString("[aggregator_agent_keys]\n")
		betaKeys.WriteString("[agent_keys]\n")
		for _, id := range []string{"beta-vps-1", "beta-vps-2"} {
			own.WriteString(pick("", "", fmt.Sprintf("%q = \"\"\n", id), fmt.Sprintf("%q = \"k\"\n", id)))
			betaKeys.WriteString(pick("", fmt.Sprintf("%q = \"k\"\n", id)))
		}
		return map[string]string{
			"config.toml": common.String(), "tenants/own/secrets.toml": own.String(),
			"tenants/beta/config.toml": pick(beta.String(), beta.String(), beta.String(), "[broken"), "tenants/beta/secrets.toml": betaKeys.String(),
			"tenants/own/vps/one.agent.toml":  pick("", "", "[agent]\nid = \"own-vps-1\"\n"),
			"tenants/beta/vps/one.agent.toml": pick("", "", "[agent]\nid = \"beta-vps-1\"\n", "[agent]\nid = \"beta-vps-2\"\n"),
		}
	}
	compared, changed, updates := 0, 0, 0
	round := func(t *testing.T, everyone bool) {
		before, after := site(), site()
		started := attentionSite(t, "own", before)
		now := time.Now()
		setMonitorWatch(now.Add(-24*time.Hour), now.Add(-24*time.Hour))
		for _, id := range ids {
			if since := random.IntN(4); since > 0 {
				at := now.Add(-[]time.Duration{0, time.Minute, 3 * time.Hour, 11 * time.Hour}[since])
				values := map[string]string{"system": partialSystem}
				if random.IntN(2) == 0 {
					values["updates"] = updatesReport(false, at.Add(-time.Hour), "6.8.0-1>6.8.0-2", aptSecurityLibc)
				}
				receiveForTest(t, id, at, at, values)
			}
		}
		old := attentionFor(started, attentionStaff, everyone, now)
		writeAttentionConfig(t, after)
		restarted, err := config.LoadAppConfigForTenant("own")
		if err != nil {
			t.Fatal(err)
		}
		reloaded := attentionFor(started, attentionStaff, everyone, now)
		has := map[string]bool{}
		for _, item := range reloaded.Items {
			for _, m := range item.Machines {
				has[item.Checks[0]+m.ID], has[m.ID] = true, true
			}
		}
		must := func(who, check, id string) {
			t.Helper()
			compared++
			if !has[check+id] && !has[attention.CheckReport+id] && reloaded.Headline.Kind != attention.KindStale || reloaded.Headline.AllClear {
				t.Errorf("%s: %s %s needs attention, but after the reload: %+v\nbefore %v\nafter %v", who, id, check, reloaded, before, after)
			}
		}
		for _, item := range attentionFor(restarted, attentionStaff, everyone, now).Items {
			for _, m := range item.Machines {
				check := "" // 更新のほかは、どの項目の件でもよい。更新は、短い線で黙ったとみなした台では、報告の件で言う
				if gathered := item.Checks[0] == attention.CheckUpdates || item.Checks[0] == attention.CheckReboot; gathered {
					check = item.Checks[0]
					updates++
				}
				must("after a restart", check, m.ID)
			}
		}
		if len(old.Items) != len(reloaded.Items) {
			changed++
		}
		// 自分の台を 1 台も書いていない見張りのカードは、昔の報告だけの台も赤く出す。それは見ている台にしない
		// （TestAttentionCollectorWithoutOwnServers）。
		for _, row := range GetAgentStatusForConfig(started) {
			if len(started.Agents) > 0 && row.IsAlert && row.ReceivedAt != "" && !started.IsIntermittentAgent(row.AgentID) {
				must("the card", "", row.AgentID)
			}
		}
		rows, err := AgentLivenessForAlerts(restarted) // 知らせは、評価のたびに設定を読み直す
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Threshold > 0 && !row.LastSeen.IsZero() && now.Sub(row.LastSeen) > row.Threshold {
				must("agent_silent", "", row.AgentID)
			}
		}
	}
	const rounds = 100
	for _, everyone := range []bool{false, true} {
		for i := range rounds {
			if !t.Run(fmt.Sprintf("everyone=%v/%d", everyone, i), func(t *testing.T) { round(t, everyone) }) {
				break
			}
		}
	}
	if compared < 3*rounds || changed < rounds/2 || updates < rounds/2 {
		t.Fatalf("%d servers compared, %d answers changed, %d updates; the test proves too little", compared, changed, updates)
	}
}

// その会社の設定だけで受け付けている台（自分の設定にも集約の鍵にも無い）。
func TestAttentionServerOfAnotherTenantOnly(t *testing.T) {
	cfg := ownSite(t, map[string]string{
		"tenants/gamma/vps/nine.agent.toml": "[agent]\nid = \"gamma-vps-9\"\nlabel = \"nine\"\n",
		"tenants/gamma/config.toml":         "[agent_allowed_ips]\n\"gamma-vps-9\" = [\"192.0.2.10\"]\n",
		"tenants/gamma/secrets.toml":        "[agent_keys]\n\"gamma-vps-9\" = \"test-gamma\"\n",
	})
	now := time.Now()
	gamma := auth.Session{Role: "tenant_admin", TenantID: "gamma"}
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", now)
	const day = 24 * time.Hour
	check := func(name string, sess auth.Session, kind string, machines int) {
		t.Helper()
		if view := attentionFor(cfg, sess, false, now); view.Headline.Kind != kind || len(view.Machines) != machines {
			t.Errorf("%s, %s %s: %+v", name, sess.Role, sess.TenantID, view)
		}
	}
	unlisted := func(name string, want int) {
		t.Helper()
		if got := *attentionFor(cfg, attentionStaff, false, now).Scope.Unlisted; got != want {
			t.Errorf("%s: unlisted = %d, want %d", name, got, want)
		}
	}
	// 1 度も届いていなければ、見ない。設定の写しがあるだけの台まで「1 度も届いていない」と出さないため。
	check("never reported", gamma, attention.KindNoMachines, 0)
	if code := sendReport(t, "gamma-vps-9", "test-gamma", now, now); code != 200 {
		t.Fatalf("status = %d", code)
	}
	now = time.Now()
	knowDiskUse("gamma-vps-9", now)
	check("it reports", gamma, attention.KindQuiet, 1)
	check("it reports", attentionStaff, attention.KindQuiet, 3)
	lastSeenAt("gamma-vps-9", now.Add(-3*time.Hour))
	for name, started := range map[string]time.Time{"silent": {}, "silent, monitor replaced": now.Add(-time.Minute)} {
		setMonitorWatch(started, started)
		check(name, gamma, attention.KindStopped, 1)
		check(name, attentionStaff, attention.KindStopped, 3)
		check(name, attentionBeta, attention.KindQuiet, 1)
		unlisted(name, 2)
	}
	// その会社の設定が壊れても、消えない。
	writeAttentionConfig(t, map[string]string{"tenants/gamma/config.toml": "[broken"})
	check("its settings are broken", gamma, attention.KindAct, 1)
	writeAttentionConfig(t, map[string]string{"tenants/gamma/config.toml": ""})
	// 最後の報告の時刻が読めなくても、昔の台とはみなさない。
	path, err := agentLatestFilePath("gamma-vps-9")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	agentLastSeen["gamma-vps-9"].ReceivedAt = "broken"
	check("unreadable time", gamma, attention.KindStopped, 1)
	// 昔の報告と設定の写しだけが残っている台は、数だけ。
	lastSeenAt("gamma-vps-9", now.Add(-31*day))
	check("silent for a month", attentionStaff, attention.KindQuiet, 2)
	unlisted("silent for a month", 3)
	// 空の集約の鍵は、集約をやめた印。読み直せば、起動し直さなくても効く。まだ届いていれば「分からない」。
	lastSeenAt("gamma-vps-9", now.Add(-3*time.Hour))
	check("before it is disabled", attentionStaff, attention.KindStopped, 3)
	ownSecrets := twoCompanies["tenants/own/secrets.toml"]
	writeAttentionConfig(t, map[string]string{"tenants/own/secrets.toml": ownSecrets + "\"gamma-vps-9\" = \"\"\n"})
	check("disabled", attentionStaff, attention.KindQuiet, 2)
	unlisted("disabled", 3)
	lastSeenAt("gamma-vps-9", now)
	check("disabled, still reports", attentionStaff, attention.KindQuietUnknown, 3)
	writeAttentionConfig(t, map[string]string{"tenants/own/secrets.toml": ownSecrets})
	// 鍵を消した台は、いま届いても受け付けない。起動し直したあとは、数にも入れない。
	lastSeenAt("gamma-vps-9", now.Add(-3*time.Hour))
	writeAttentionConfig(t, map[string]string{"tenants/gamma/secrets.toml": ""})
	setMonitorWatch(now.Add(-4*time.Hour), now.Add(-4*time.Hour))
	check("no key any more", attentionStaff, attention.KindQuiet, 2)
	unlisted("no key any more", 3)
	setMonitorWatch(now.Add(-time.Minute), now.Add(-time.Minute))
	unlisted("no key any more, monitor replaced", 2)

	// 見張りが知らない会社の報告は、設定が読めても受け口が断る。組み込む側の読み込みは、どの会社でも成功することがある。
	config.SetRuntimeLoader(func(tenant string) (*config.AppConfig, error) {
		return &config.AppConfig{TenantID: tenant, Agents: map[string]config.AgentConfig{tenant + "-vps-x": {}}, AgentKeys: map[string]string{tenant + "-vps-x": "k"}}, nil
	})
	t.Cleanup(func() { config.SetRuntimeLoader(nil) })
	lastSeenAt("delta-vps-x", now.Add(-3*time.Hour))
	if _, shown := machineByID(attentionMachines(cfg, false, now))["delta-vps-x"]; shown {
		t.Error("a server of an unknown tenant is shown")
	}
}

// 自分の台を持たず、集約だけをする見張り。昔の報告が残っているだけの台は、見ている台にしない。
func TestAttentionCollectorWithoutOwnServers(t *testing.T) {
	cfg := attentionSite(t, "own", map[string]string{
		"config.toml":                     "",
		"tenants/own/secrets.toml":        "[aggregator_agent_keys]\n\"beta-vps-1\" = \"k\"\n",
		"tenants/beta/vps/one.agent.toml": "[agent]\nid = \"beta-vps-1\"\n",
	})
	now := time.Now()
	lastSeenAt("beta-vps-1", now)
	lastSeenAt("beta-vps-old", now.Add(-3*time.Hour))
	if view := attentionFor(cfg, attentionStaff, false, now); len(view.Machines) != 1 || !view.Headline.AllClear || *view.Scope.Unlisted != 1 {
		t.Errorf("view = %+v", view)
	}
}

// 死活のカードか agent_silent が「止まった」と言う台は、必ずここにもある（設定・鍵・その会社の設定の組み合わせの全部）。
func TestAttentionHasEveryServerTheCardAndTheAlertCallSilent(t *testing.T) {
	now := time.Now()
	silentAt := now.Add(-3 * time.Hour)
	silent := 0
	for _, ownFile := range []bool{false, true} {
		for _, key := range []string{"none", "empty", "set"} {
			for _, tenant := range []string{"none", "lists it", "lists another"} {
				for _, replaced := range []bool{false, true} {
					name := fmt.Sprintf("own agent.toml=%v key=%s tenant=%s replaced=%v", ownFile, key, tenant, replaced)
					files := map[string]string{"config.toml": "[agent.\"own-vps-1\"]\nis_primary = true\n[agent.\"beta-vps-1\"]\n[agent.\"beta-vps-2\"]\n"}
					if ownFile {
						files["tenants/own/vps/one.agent.toml"] = "[agent]\nid = \"own-vps-1\"\n"
					}
					switch key {
					case "empty":
						files["tenants/own/secrets.toml"] = "[aggregator_agent_keys]\n\"beta-vps-2\" = \"\"\n"
					case "set":
						files["tenants/own/secrets.toml"] = "[aggregator_agent_keys]\n\"beta-vps-2\" = \"k\"\n"
					}
					switch tenant {
					case "lists it":
						files["tenants/beta/vps/two.agent.toml"] = "[agent]\nid = \"beta-vps-2\"\n"
					case "lists another":
						files["tenants/beta/vps/one.agent.toml"] = "[agent]\nid = \"beta-vps-1\"\n"
					}
					t.Run(name, func(t *testing.T) {
						cfg := attentionSite(t, "own", files)
						if replaced {
							setMonitorWatch(now.Add(-time.Minute), now.Add(-time.Minute))
						}
						receiveForTest(t, "beta-vps-2", silentAt, silentAt, map[string]string{"system": partialSystem})
						lastSeenAt("own-vps-1", now)
						view := attentionFor(cfg, attentionStaff, false, now)
						has := map[string]bool{}
						for _, item := range view.Items {
							has[item.Machines[0].ID] = true
						}
						for _, row := range GetAgentStatusForConfig(cfg) {
							if row.IsAlert && row.ReceivedAt != "" {
								silent++
								if !has[row.AgentID] || view.Headline.AllClear {
									t.Errorf("the card says %s is silent: %+v", row.AgentID, view)
								}
							}
						}
						rows, err := AgentLivenessForAlerts(cfg)
						if err != nil {
							t.Fatal(err)
						}
						for _, row := range rows {
							if !row.LastSeen.IsZero() && now.Sub(row.LastSeen) > row.Threshold {
								silent++
								if !has[row.AgentID] {
									t.Errorf("agent_silent says %s is silent: %+v", row.AgentID, view)
								}
							}
						}
					})
				}
			}
		}
	}
	if silent < 20 {
		t.Fatalf("only %d silent servers; the test proves nothing", silent)
	}
}

// 前から止まっているほかの会社の台があっても、窓口の人の 1 台だけのサーバーが止まったら、赤を出す。
func TestAttentionStoppedServerIsNotHiddenByAnOldOne(t *testing.T) {
	cfg := attentionSite(t, "own", map[string]string{
		"config.toml":              "[agent.\"own-vps-1\"]\n[agent.\"beta-vps-1\"]\n[agent.\"own-pc\"]\nintermittent = true\n",
		"tenants/own/secrets.toml": "[aggregator_agent_keys]\n\"beta-vps-1\" = \"\"\n",
	})
	now := time.Now()
	lastSeenAt("beta-vps-1", now.Add(-60*24*time.Hour))
	lastSeenAt("own-vps-1", now.Add(-20*time.Minute))
	ownAdmin := auth.Session{Role: "tenant_admin", TenantID: "own"}
	for name, pc := range map[string]time.Duration{"the PC is off": time.Hour, "the PC is on": time.Minute} {
		lastSeenAt("own-pc", now.Add(-pc))
		if view := attentionFor(cfg, ownAdmin, false, now); view.Headline.Text != "いま 1 台から、報告が止まっています" || len(view.Items) != 1 {
			t.Errorf("%s: %+v", name, view)
		}
		if view := attentionFor(cfg, attentionStaff, false, now); view.Headline.Text != "いま 2 台から、報告が止まっています" {
			t.Errorf("%s, staff: %+v", name, view.Headline)
		}
	}
}

// 会社ごとの agent.toml が無いと、ほかの会社の台も自分の設定に残る。この見張りに報告が来たことのある台だけを見る。
func TestAttentionOwnServersOnly(t *testing.T) {
	cfg := attentionSite(t, "own", map[string]string{"config.toml": `
[agent."own-vps-1"]
agent_type = "vps"
[agent."beta-vps-1"]
agent_type = "vps"
is_primary = true
[agent."beta-vps-2"]
agent_type = "vps"
[agent."web"]
agent_type = "vps"
`})
	now := time.Now()
	lastSeenAt("own-vps-1", now)
	lastSeenAt("beta-vps-1", now.Add(-3*time.Hour))
	machines := machineByID(attentionMachines(cfg, false, now))
	if m := machines["beta-vps-1"]; m.Unlisted || m.Primary {
		t.Errorf("a server that reported here = %+v", m)
	}
	if !machines["beta-vps-2"].Unlisted {
		t.Errorf("a server that never reported here = %+v", machines["beta-vps-2"])
	}
	// ID に会社が無い台は、vendor_staff だけに見せる。
	view := attentionFor(cfg, attentionStaff, false, now)
	if got := reportCell(t, view, "web"); got.State != attention.Act {
		t.Errorf("staff: %+v", got)
	}
	if reportCell(t, view, "beta-vps-1").State != attention.Stopped {
		t.Errorf("a silent server of another company: %+v", view.Items)
	}
	for _, sess := range []auth.Session{{Role: "tenant_admin", TenantID: "own"}, {Role: "tenant_admin"}, {Role: "tenant_user", TenantID: "web"}} {
		raw, _ := json.Marshal(attentionFor(cfg, sess, false, now))
		if strings.Contains(string(raw), `"web"`) || strings.Contains(string(raw), "beta") {
			t.Errorf("%+v sees %s", sess, raw)
		}
	}
}

// 会社の設定が壊れても、その会社の台は消えず、赤にもならない。
func TestAttentionKeepsServersOfABrokenTenantConfig(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", now.Add(-3*time.Hour))
	if got := reportCell(t, attentionFor(cfg, attentionStaff, false, now), "beta-vps-1"); got.State != attention.Stopped {
		t.Fatalf("before: %+v", got)
	}
	writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": "[broken"})
	if code := sendReport(t, "beta-vps-1", "test-agg-1", now, now); code != http.StatusInternalServerError {
		t.Fatalf("the receiver answered %d, want 500", code)
	}
	for _, sess := range []auth.Session{attentionStaff, attentionBeta} {
		view := attentionFor(cfg, sess, false, now)
		cell := reportCell(t, view, "beta-vps-1")
		if cell.State != attention.Act || cell.Note != "見張り側の設定を読めません" || view.Headline.Kind != attention.KindAct || view.Counts.Stopped != 0 {
			t.Errorf("%s: %+v %+v", sess.Role, view.Headline, cell)
		}
	}
	// 届いたばかりでも、次からは断るので出す。
	lastSeenAt("beta-vps-1", now)
	if got := reportCell(t, attentionFor(cfg, attentionStaff, false, now), "beta-vps-1"); got.State != attention.Act {
		t.Errorf("just reported: %+v", got)
	}
	// 自分の会社（集約する側）の設定が読めないと、どの会社の報告も断る。
	writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": "", "tenants/own/config.toml": "[broken"})
	view := attentionFor(cfg, attentionStaff, false, now)
	for _, id := range []string{"own-vps-main", "beta-vps-1"} {
		if reportCell(t, view, id).State != attention.Act {
			t.Errorf("%s: %+v", id, view.Items)
		}
	}
}

// tenants.toml の無い構成では、死活のカードと同じ台が出る。
func TestAttentionWithoutTenantsShowsTheSameServersAsTheCard(t *testing.T) {
	now := time.Now()
	for name, files := range map[string]map[string]string{
		"listed servers": {"config.toml": "[agent.\"default-vps-1\"]\nagent_type = \"vps\"\n[agent.\"other-vps-2\"]\n[agent.\"web\"]\n"},
		"nothing listed": {"config.toml": ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := attentionSite(t, "", files)
			lastSeenAt("default-vps-1", now)
			lastSeenAt("other-vps-old", now.Add(-3*time.Hour))
			var card, got []string
			for _, row := range GetAgentStatusForConfig(cfg) {
				card = append(card, row.AgentID)
			}
			for _, sess := range []auth.Session{attentionStaff, {Role: "tenant_user"}, attentionAlpha} {
				got = nil
				view := attentionFor(cfg, sess, true, now)
				for _, row := range view.Machines {
					got = append(got, row.ID)
				}
				slices.Sort(card)
				slices.Sort(got)
				if !slices.Equal(got, card) || len(card) == 0 {
					t.Errorf("%s: %v, the card shows %v", sess.Role, got, card)
				}
				if (view.Scope.Unlisted != nil) != (sess.Role == "vendor_staff") {
					t.Errorf("%s: unlisted = %v", sess.Role, view.Scope.Unlisted)
				}
			}
		})
	}
}

// tenants.toml の無い構成に集約の鍵があるとき、死活のカードに出ない台は vendor_staff にだけ出す。
func TestAttentionWithoutTenantsKeepsCollectedServersForStaff(t *testing.T) {
	cfg := attentionSite(t, "", map[string]string{
		"config.toml":                     "[agent.\"default-vps-1\"]\nis_primary = true\n",
		"secrets.toml":                    "[aggregator_agent_keys]\n\"beta-vps-1\" = \"k\"\n",
		"tenants/beta/vps/one.agent.toml": "[agent]\nid = \"beta-vps-1\"\n",
	})
	now := time.Now()
	lastSeenAt("default-vps-1", now)
	lastSeenAt("beta-vps-1", now.Add(-3*time.Hour))
	for role, want := range map[string][]string{"vendor_staff": {"beta-vps-1", "default-vps-1"}, "tenant_admin": {"default-vps-1"}, "tenant_user": {"default-vps-1"}} {
		view := attentionFor(cfg, auth.Session{Role: role, TenantID: "beta"}, true, now)
		var got []string
		for _, row := range view.Machines {
			got = append(got, row.ID)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || view.Headline.AllClear != (role != "vendor_staff") {
			t.Errorf("%s: %v %+v", role, got, view.Headline)
		}
	}
	// 読み直しで足した自分の台は、全員に出す。
	writeAttentionConfig(t, map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n[agent.\"default-vps-2\"]\n"})
	lastSeenAt("default-vps-2", now.Add(-3*time.Hour))
	if view := attentionFor(cfg, auth.Session{Role: "tenant_user"}, true, now); view.Headline.Kind != attention.KindStopped || len(view.Machines) != 2 {
		t.Errorf("a server added by a reload: %+v", view)
	}
	// 台を 1 つも書いていなければ、カードは届いた台を全部出す。
	cfg.Agents = nil
	var card []string
	for _, row := range GetAgentStatusForConfig(cfg) {
		card = append(card, row.AgentID)
	}
	if view := attentionFor(cfg, auth.Session{Role: "tenant_user"}, true, now); len(view.Machines) != len(card) || len(card) != 3 {
		t.Errorf("nothing listed: %+v, the card shows %v", view.Machines, card)
	}
}

// 材料を、どの設定から取るか。
func TestAttentionFacts(t *testing.T) {
	cfg := ownSite(t, map[string]string{
		"config.toml":                     twoCompanies["config.toml"] + "[agent.\"beta-rental-1\"]\nagent_type = \"rental\"\nsecurity_packages = [\"php8.*\"]\n",
		"tenants/own/secrets.toml":        twoCompanies["tenants/own/secrets.toml"] + "\"beta-rental-1\" = \"test-rental\"\n",
		"tenants/beta/vps/two.agent.toml": "[agent]\nid = \"beta-rental-1\"\n",
		"tenants/beta/config.toml":        "[agent_health]\nvps_alert_min = 600\nrental_alert_min = 700\n",
	})
	now := time.Now()
	lastSeenAt("beta-rental-1", now) // 報告は「vps」と名乗る
	lastSeenAt("beta-vps-1", now)
	machines := machineByID(attentionMachines(cfg, false, now))
	rental := machines["beta-rental-1"]
	if rental.Kind != attention.KindRental || !slices.Equal(rental.SecurityPackages, []string{"php8.*"}) {
		t.Errorf("the settings win over the report: %+v", rental)
	}
	// 線は、画面の赤い表示・知らせと同じ、この見張りの設定。
	if one := machines["beta-vps-1"].Report.Line; one != 15*time.Minute || rental.Report.Line != time.Hour {
		t.Errorf("lines = %v %v", one, rental.Report.Line)
	}
	// 会社で分けない構成では、is_primary の台はどれも見張りの本体。
	if m := machineByID(attentionMachines(cfg, true, now))["beta-vps-1"]; !m.Primary {
		t.Errorf("without tenants: %+v", m)
	}
}

// 見る人ごとに、何を見せるか。
func TestAttentionViewer(t *testing.T) {
	attentionSite(t, "own", map[string]string{"config.toml": ""})
	lastSeenAt("alpha-vps-1", time.Now())
	lastSeenAt("beta-vps-1", time.Now())
	for _, tt := range []struct {
		name                          string
		sess                          auth.Session
		everyone                      bool
		all, extra, watcher, unlisted bool
		open                          []string
	}{
		{"staff", attentionStaff, false, true, true, true, true, []string{"alpha-vps-1", "beta-vps-1"}},
		{"staff, no tenants", attentionStaff, true, true, true, true, true, []string{"alpha-vps-1", "beta-vps-1"}},
		{"admin", attentionAlpha, false, false, false, false, false, []string{"alpha-vps-1"}},
		{"user", auth.Session{Role: "tenant_user", TenantID: "alpha"}, false, false, false, false, false, []string{"alpha-vps-1"}},
		{"user, no tenants", auth.Session{Role: "tenant_user"}, true, true, false, true, false, nil},
		{"unknown role", auth.Session{Role: "root", TenantID: "alpha"}, false, false, false, false, false, []string{"alpha-vps-1"}},
	} {
		v := attentionViewer(tt.sess, tt.everyone)
		if v.All != tt.all || v.Extra != tt.extra || v.Watcher != tt.watcher || v.Unlisted != tt.unlisted || v.Company != tt.sess.TenantID {
			t.Errorf("%s: %+v", tt.name, v)
		}
		var open []string
		for _, id := range []string{"alpha-vps-1", "beta-vps-1", "alpha-vps-never"} {
			if v.CanOpen(id) {
				open = append(open, id)
			}
		}
		if !slices.Equal(open, tt.open) {
			t.Errorf("%s can open %v, want %v", tt.name, open, tt.open)
		}
	}
}

// 会社の設定が壊れている間も、その会社の台の数だけ読み直さない（失敗は覚えられず、毎回ファイルを読むため）。
func TestAttentionReadsABrokenTenantConfigOnce(t *testing.T) {
	cfg := ownSite(t, map[string]string{"tenants/own/secrets.toml": "[aggregator_agent_keys]\n\"beta-vps-1\" = \"a\"\n\"beta-vps-2\" = \"b\"\n\"beta-vps-3\" = \"c\"\n"})
	reads := 0
	config.SetRuntimeLoader(func(tenant string) (*config.AppConfig, error) {
		if tenant == "beta" {
			reads++
			return nil, fmt.Errorf("synthetic")
		}
		return cfg, nil
	})
	t.Cleanup(func() { config.SetRuntimeLoader(nil) })
	now := time.Now()
	lastSeenAt("beta-vps-9", now)
	unreadable := 0
	for _, m := range attentionMachines(cfg, false, now) {
		if m.Report.ConfigUnreadable {
			unreadable++
		}
	}
	if unreadable < 4 || reads != 1 {
		t.Errorf("%d servers of a tenant without readable settings, %d reads", unreadable, reads)
	}
}

// 窓口の人の返事は、ほかの会社の値を変えても 1 バイトも変わらない。
func TestAttentionAnswerDoesNotDependOnOtherCompanies(t *testing.T) {
	now := time.Now()
	files := map[string]string{
		"config.toml":                        "[agent.\"own-vps-main\"]\nis_primary = true\n[agent.\"alpha-vps-1\"]\nshort_name = \"alpha one\"\n[agent.\"beta-vps-secret\"]\nshort_name = \"beta name\"\n",
		"tenants/own/secrets.toml":           "[aggregator_agent_keys]\n\"alpha-vps-1\" = \"k1\"\n\"alpha-vps-2\" = \"k2\"\n\"beta-vps-secret\" = \"k3\"\n\"beta-vps-gone\" = \"k4\"\n",
		"tenants/own/vps/main.agent.toml":    "[agent]\nid = \"own-vps-main\"\n",
		"tenants/alpha/vps/a.agent.toml":     "[agent]\nid = \"alpha-vps-1\"\n",
		"tenants/alpha/vps/b.agent.toml":     "[agent]\nid = \"alpha-vps-2\"\n",
		"tenants/beta/vps/secret.agent.toml": "[agent]\nid = \"beta-vps-secret\"\n",
	}
	cfg := attentionSite(t, "own", files)
	answer := func(sess auth.Session) string {
		raw, err := json.Marshal(attentionFor(cfg, sess, false, now))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	lastSeenAt("alpha-vps-1", now.Add(-time.Minute))
	lastSeenAt("alpha-vps-2", now.Add(-3*time.Hour))
	want := answer(attentionAlpha)
	// 自分の設定に [agent] の無い集約の台も、その台の会社の設定から名前を取る。
	if !strings.Contains(want, "alpha-vps-2") || !strings.Contains(want, `"name":"alpha one"`) {
		t.Fatalf("answer = %s", want)
	}
	steps := map[string]func(){
		"others report":          func() { lastSeenAt("beta-vps-secret", now); lastSeenAt("own-vps-main", now) },
		"another server stopped": func() { lastSeenAt("beta-vps-secret", now.Add(-77*time.Minute)) },
		"another server is full": func() {
			acceptForTest(t, cfg, "beta-vps-secret", now, now, map[string]string{
				"system":   `{"cpu":{"usage_percent":99},"memory":{"usage_percent":99},"disk":[{"mount_point":"/beta","usage_percent":99,"total_kb":1000}]}`,
				"services": `{"services":{"beta-app":{"status":"failed"}},"order":["beta-app"]}`,
				"updates":  updatesReport(false, now.Add(-time.Hour), "6.8.0-1>6.8.0-9-beta", aptSecurityLibc),
				"ssl":      `{"ssl_expiry":"2026-01-01","ssl_days":0}`, "backup": `{"backup_files":[],"nc_backup_files":[]}`,
			})
		},
		"another server sends no values": func() {
			acceptForTest(t, cfg, "beta-vps-secret", now, now, map[string]string{"system": "null", "services": "null", "updates": "null", "ssl": "null", "backup": "null"})
		},
		"an unlisted one reports": func() { lastSeenAt("beta-vps-gone", now) },
		"another one is refused":  func() { noteAgentRefused(cfg, "beta-vps-secret", attention.RefusedKey) },
		"another tenant's settings are broken": func() {
			writeAttentionConfig(t, map[string]string{"tenants/beta/config.toml": "[broken"})
		},
	}
	for name, step := range steps {
		step()
		got := answer(attentionAlpha)
		if got != want {
			t.Errorf("%s: the answer changed\n got %s\nwant %s", name, got, want)
		}
		if strings.Contains(got, "beta") || strings.Contains(got, "own-") || strings.Contains(got, "unlisted") {
			t.Errorf("%s: another company is shown: %s", name, got)
		}
	}
	if staff := answer(attentionStaff); !strings.Contains(staff, "beta-vps-secret") || !strings.Contains(staff, "own-vps-main") || !strings.Contains(staff, `"unlisted"`) {
		t.Errorf("staff = %s", staff)
	}
	// 会社の形が違う・空の利用者には、1 台も見せない。
	for _, tenant := range []string{"", "ALPHA", "alpha-vps", "alpha/..", " alpha", "*"} {
		if view := attentionFor(cfg, auth.Session{Role: "tenant_admin", TenantID: tenant}, false, now); len(view.Machines) != 0 || view.Headline.Kind != attention.KindNoMachines {
			t.Errorf("tenant %q sees %+v", tenant, view.Machines)
		}
	}
}

func sendReport(t *testing.T, agentID, key string, signedAt, reportedAt time.Time) int {
	t.Helper()
	body, err := json.Marshal(AgentReport{AgentID: agentID, AgentType: "vps", ReportedAt: reportedAt.Format(time.RFC3339), Collectors: fineValues(reportedAt)})
	if err != nil {
		t.Fatal(err)
	}
	return postReport(agentID, body, signedAgentHeaders(agentID, key, body, signedAt.Unix()), "192.0.2.10")
}

func postReport(agentID string, body []byte, header http.Header, remote string) int {
	r := httptest.NewRequest(http.MethodPost, "/api/agent/report", bytes.NewReader(body))
	r.Header = header
	r.Header.Set("X-Agent-Id", agentID)
	r.RemoteAddr = remote + ":12345"
	w := httptest.NewRecorder()
	AgentReportHandler(w, r)
	return w.Code
}

// 断った報告は、鍵が合って時計がずれている物だけが、赤を「手を打つ」に下げる。
func TestRefusedReportsAndTheRedMark(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	last := now.Add(-3 * time.Hour)
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", last)
	cell := func() attention.Cell {
		return reportCell(t, attentionFor(cfg, attentionStaff, false, time.Now()), "beta-vps-1")
	}
	detail := func() string {
		for _, item := range attentionFor(cfg, attentionStaff, false, time.Now()).Items {
			if item.Machines[0].ID == "beta-vps-1" {
				return item.Detail
			}
		}
		return ""
	}
	refuse := func(name string, want int, got int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: status = %d, want %d", name, got, want)
		}
	}
	if cell().State != attention.Stopped {
		t.Fatalf("before: %+v", cell())
	}

	// 鍵を持たない人。時計をどうずらしても、赤のまま。
	refuse("wrong key", 401, sendReport(t, "beta-vps-1", "wrong", now, now))
	refuse("wrong key, clock behind", 401, sendReport(t, "beta-vps-1", "wrong", now.Add(-10*time.Minute), now))
	refuse("wrong key, clock ahead", 401, sendReport(t, "beta-vps-1", "wrong", now.Add(10*time.Minute), now))
	refuse("no signature", 401, postReport("beta-vps-1", []byte("{}"), http.Header{}, "192.0.2.10"))
	if got := cell(); got.State != attention.Stopped || !strings.Contains(detail(), "鍵が合わない") {
		t.Errorf("after forged reports: %+v %q", got, detail())
	}
	refuse("wrong address", 403, postReport("beta-vps-1", []byte("{}"), http.Header{}, "192.0.2.99"))
	if got := cell(); got.State != attention.Stopped || !strings.Contains(detail(), "許可していない接続元") {
		t.Errorf("after a wrong address: %+v %q", got, detail())
	}
	// 前に受け付けた報告の写しを送り直しても、赤のまま。
	for _, signedAt := range []time.Time{last, last.Add(2 * time.Minute), last.Add(-24 * time.Hour)} {
		refuse("replayed report", 401, sendReport(t, "beta-vps-1", "test-agg-1", signedAt, signedAt))
		if got := cell(); got.State != attention.Stopped {
			t.Fatalf("after a replayed report: %+v", got)
		}
	}
	if !strings.Contains(detail(), "時刻が古い") {
		t.Errorf("detail = %q", detail())
	}

	// 鍵の合った、時計のずれた報告。
	signedAt := now.Add(-10 * time.Minute)
	refuse("clock behind", 401, sendReport(t, "beta-vps-1", "test-agg-1", signedAt, now))
	if got := cell(); got.State != attention.Act || got.Note != "時計がずれています" {
		t.Errorf("after a report with a wrong clock: %+v", got)
	}
	// そのあとに鍵の合わない報告が来ても、答えは変わらない。
	refuse("wrong key again", 401, sendReport(t, "beta-vps-1", "wrong", now, now))
	if got := cell(); got.State != attention.Act {
		t.Errorf("a forged report changed the answer: %+v", got)
	}
	// 同じ報告を送り直しても、証拠は新しくならない。
	old := now.Add(-14 * time.Minute)
	noteAgentIntake(cfg, "beta-vps-1", func(note *agentIntake) { note.clockOffAt = old })
	refuse("the same report again", 401, sendReport(t, "beta-vps-1", "test-agg-1", signedAt, now))
	if got := agentIntakeOf("beta-vps-1").clockOffAt; !got.Equal(old) {
		t.Errorf("the same report counted twice: %v", got)
	}

	// 受け付けたら、証拠に数えた報告の時刻のほかは忘れる。
	refuse("good report", 200, sendReport(t, "beta-vps-1", "test-agg-1", now, now))
	if got := cell(); got.State != attention.OK || agentIntakeOf("beta-vps-1") != (agentIntake{signedTS: signedAt.Unix()}) {
		t.Errorf("after a good report: %+v %+v", got, agentIntakeOf("beta-vps-1"))
	}
	refuse("good report of another server", 200, sendReport(t, "own-vps-main", "test-own", now, now))
	if _, kept := agentIntakes["own-vps-main"]; kept {
		t.Error("a server without a clock problem is still remembered")
	}

	// 時計が進んでいたころに断られた報告の写しを、時計を直した台が止まったあとに送っても、赤のまま。
	lastSeenAt("beta-vps-1", now.Add(-5*time.Hour))
	ahead := []time.Time{now.Add(-50 * time.Minute), now.Add(-40 * time.Minute), now.Add(-30 * time.Minute)}
	agentIntakes = map[string]agentIntake{}
	for _, at := range ahead {
		refuse("clock ahead", 401, sendReport(t, "beta-vps-1", "test-agg-1", at, at))
	}
	refuse("clock repaired", 200, sendReport(t, "beta-vps-1", "test-agg-1", now, now))
	lastSeenAt("beta-vps-1", now.Add(-time.Hour))
	for _, at := range ahead {
		refuse("copy of a refused report", 401, sendReport(t, "beta-vps-1", "test-agg-1", at, at))
		if got := cell(); got.State != attention.Stopped {
			t.Errorf("a copy of a refused report weakened the red mark: %+v", got)
		}
	}
	// そのあとに時計が本当にずれたら、数える。
	refuse("clock behind again", 401, sendReport(t, "beta-vps-1", "test-agg-1", now.Add(-10*time.Minute), now))
	if got := cell(); got.State != attention.Act || got.Note != "時計がずれています" {
		t.Errorf("a new clock problem: %+v", got)
	}

	// 設定にも鍵にも無い ID は、覚えない。
	before := len(agentIntakes)
	for i := range 20 {
		refuse("unknown ID", 403, postReport(fmt.Sprintf("beta-vps-x%d", i), []byte("{}"), http.Header{}, "192.0.2.10"))
	}
	if len(agentIntakes) != before {
		t.Errorf("unknown IDs are remembered: %v", agentIntakes)
	}
}

// 断る理由ごとに、状態コードは今までどおりで、理由の名前だけを覚える。
func TestRefusalReasons(t *testing.T) {
	cfg := ownSite(t, map[string]string{"tenants/beta/config.toml": "[agent_report]\nstrict_license = true\n"})
	now := time.Now()
	signed := func(id string, body string) http.Header {
		return signedAgentHeaders(id, "test-own", []byte(body), now.Unix())
	}
	wrongLicence := signedAgentHeaders("beta-vps-1", "test-agg-1", []byte("{}"), now.Unix())
	wrongLicence.Set("Authorization", "Bearer synthetic")
	for _, tt := range []struct {
		name, id, body string
		header         http.Header
		want           int
		reason         attention.Refusal
	}{
		{"not JSON", "own-vps-main", "{", signed("own-vps-main", "{"), 400, attention.RefusedBody},
		{"another ID in the body", "own-vps-main", `{"agent_id":"own-vps-x"}`, signed("own-vps-main", `{"agent_id":"own-vps-x"}`), 400, attention.RefusedBody},
		{"too large", "own-vps-main", strings.Repeat("x", 1<<20+1), http.Header{}, 400, attention.RefusedBody},
		{"wrong licence", "beta-vps-1", "{}", wrongLicence, 401, attention.RefusedLicense},
		{"no licence", "beta-vps-1", "{}", signedAgentHeaders("beta-vps-1", "test-agg-1", []byte("{}"), now.Unix()), 401, attention.RefusedLicense},
	} {
		if code := postReport(tt.id, []byte(tt.body), tt.header, "192.0.2.10"); code != tt.want {
			t.Errorf("%s: status = %d, want %d", tt.name, code, tt.want)
		}
		note := agentIntakeOf(tt.id)
		agentIntakes = map[string]agentIntake{}
		if note.refusedReason != tt.reason || note.refusedAt.IsZero() || !note.clockOffAt.IsZero() {
			t.Errorf("%s: %+v", tt.name, note)
		}
	}
	if cfg.AgentReport.StrictLicense == nil || *cfg.AgentReport.StrictLicense {
		t.Fatal("fixture: own reports need no licence")
	}
}

// 報告を保存できないとき（ディスクがいっぱいなど）、全部の台が止まったように見せない。
func TestAttentionWhenReportsCannotBeSaved(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	if code := sendReport(t, "own-vps-main", "test-own", now, now); code != 200 {
		t.Fatalf("status = %d", code)
	}
	lastSeenAt("own-vps-main", now.Add(-20*time.Minute))
	lastSeenAt("beta-vps-1", now.Add(-21*time.Minute))
	// フォルダの場所にファイルを置き、書けなくする。
	dir := agentReportDirPath()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := sendReport(t, "own-vps-main", "test-own", now, now); code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", code)
	}
	view := attentionFor(cfg, attentionStaff, false, time.Now())
	if view.Headline.Kind != attention.KindStale || view.Watch.Receive.Text != "届いた報告を保存できていません" || view.Watch.Receive.State != attention.Stopped {
		t.Errorf("view = %+v %+v", view.Headline, view.Watch)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if code := sendReport(t, "own-vps-main", "test-own", now, now); code != 200 {
		t.Fatalf("status = %d", code)
	}
	if view = attentionFor(cfg, attentionStaff, false, time.Now()); view.Headline.Kind != attention.KindStopped || view.Watch.Receive.State != attention.OK {
		t.Errorf("after the repair = %+v %+v", view.Headline, view.Watch)
	}
}

// 見張りを入れ替えても、前から黙っていた台は赤のまま。止まっていた間に届かなかっただけの台は、赤にしない。
func TestAttentionAfterARestart(t *testing.T) {
	cfg := ownSite(t, nil)
	now := time.Now()
	if err := saveMonitorAlive(now.Add(-2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	receive := func(id string, at time.Time) {
		receiveForTest(t, id, at, at, map[string]string{"system": partialSystem})
	}
	receive("own-vps-main", now.Add(-2*time.Hour))
	receive("beta-vps-1", now.Add(-5*time.Hour))
	clearAgentMemory()
	RestoreAgentLastSeen()
	StartMonitorWatch()
	view := attentionFor(cfg, attentionStaff, false, time.Now())
	if view.Headline.Kind != attention.KindStale || len(view.Items) != 1 || view.Items[0].State != attention.Stopped || view.Items[0].Machines[0].ID != "beta-vps-1" {
		t.Errorf("just started: %+v %+v", view.Headline, view.Items)
	}
	// 1 台届いたら、前から黙っていた台は赤。もう 1 台は、まだ分からない。
	cfg.Agents["own-vps-2"] = config.AgentConfig{AgentType: "vps"}
	lastSeenAt("own-vps-2", time.Now().Add(time.Second))
	view = attentionFor(cfg, attentionStaff, false, time.Now())
	if view.Headline.Text != "いま 1 台から、報告が止まっています" || reportCell(t, view, "beta-vps-1").State != attention.Stopped || reportCell(t, view, "own-vps-main").State != attention.Unknown {
		t.Errorf("after the first report: %+v %+v", view.Headline, view.Machines)
	}

	// 印が壊れていても・無くても、前から黙っていた台は赤。
	for name, body := range map[string]string{"broken": "{", "empty": "", "another shape": `{"alive_at":3}`} {
		if err := os.WriteFile(monitorAlivePath(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		StartMonitorWatch()
		if w := attentionWatcher(); w.StartedAt.IsZero() || !w.AliveUntil.IsZero() {
			t.Errorf("%s: %+v", name, w)
		}
		if got := reportCell(t, attentionFor(cfg, attentionStaff, false, time.Now()), "beta-vps-1"); got.State != attention.Stopped {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// 動いている間は、印を書き続ける。書かないと、長く止めたあとに、止まる直前まで届いていた台が赤になる。
func TestMonitorWatchKeepsWritingTheMark(t *testing.T) {
	attentionSite(t, "", map[string]string{"config.toml": ""})
	every := monitorAliveEvery
	monitorAliveEvery = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	keepAlive := StartMonitorWatch()
	go func() { keepAlive(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; monitorAliveEvery = every })
	written := func() bool {
		var mark monitorAliveFile
		raw, err := os.ReadFile(monitorAlivePath())
		return err == nil && json.Unmarshal(raw, &mark) == nil && time.Since(mark.AliveAt) < time.Minute
	}
	// 1 回だけでなく、消してもまた書く。
	for round := range 2 {
		for deadline := time.Now().Add(20 * time.Second); !written(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("round %d: the mark is not written", round)
			}
		}
		_ = os.Remove(monitorAlivePath())
	}
}

func TestMonitorWatchStopsWithItsContext(t *testing.T) {
	attentionSite(t, "", map[string]string{"config.toml": ""})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	keepAlive := StartMonitorWatch()
	go func() { keepAlive(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
	if _, err := os.Stat(monitorAlivePath()); !os.IsNotExist(err) {
		t.Errorf("the mark was written at the start: %v", err) // 起動の直後にまた落ちても、前の回の印を消さない
	}
}

// 材料は、メモリと台ごとのファイルだけ。報告の記録にしか無い台は、さかのぼって読まない。
func TestAttentionDoesNotReadTheReportLog(t *testing.T) {
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n[agent.\"default-vps-2\"]\n"})
	now := time.Now()
	receiveForTest(t, "default-vps-1", now, now, map[string]string{"system": partialSystem})
	receiveForTest(t, "default-vps-2", now.Add(-time.Hour), now.Add(-time.Hour), map[string]string{"system": partialSystem})
	clearAgentMemory() // 報告を受けないプロセスと同じ
	path, err := agentLatestFilePath("default-vps-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	machines := machineByID(attentionMachines(cfg, true, now))
	if m := machines["default-vps-1"]; m.Report.Seen != attention.SeenNever || len(m.Latest) != 0 {
		t.Errorf("only in the report log: %+v", m)
	}
	m := machines["default-vps-2"]
	if m.Report.Seen != attention.SeenYes || now.Sub(m.Report.LastAt).Round(time.Minute) != time.Hour || m.Name != "Host Alpha" {
		t.Errorf("from the file: %+v", m)
	}
	if s := m.Latest["system"]; string(s.Raw) != partialSystem || s.MeasuredAt.IsZero() || s.ReportedAt.IsZero() {
		t.Errorf("collector = %+v", s)
	}
}

// 項目ごとに、隠すカードが決まっている。隠すと、件もマスも出ない。
func TestAttentionCardsCoverEveryCheck(t *testing.T) {
	known := map[string]bool{}
	for _, card := range navmeta.MonitorCardIDs() {
		known[card] = true
	}
	for _, check := range attention.Checks() {
		if card := attentionCards[check]; !known[card] {
			t.Errorf("%s: card %q does not exist", check, card)
		}
	}
	if len(attentionCards) != len(attention.Checks()) {
		t.Errorf("cards = %v", attentionCards)
	}
	cfg := attentionSite(t, "", map[string]string{"config.toml": "[agent.\"default-vps-1\"]\n"})
	now := time.Now()
	lastSeenAt("default-vps-1", now.Add(-3*time.Hour))
	sess := attentionStaff
	sess.CardModes = map[string]string{navmeta.CardSecAgentStatus: "Hidden "}
	view := attentionFor(cfg, sess, true, now)
	if view.Headline.Text != "見えている範囲では、手を打つことはありません。分からない所が 1 台あります" || view.Headline.AllClear || view.Scope.HiddenChecks != 1 || len(view.Items) != 0 {
		t.Errorf("view = %+v", view)
	}
	// どの項目も、そのカードを隠すと、マスごと無くなる。
	all := attentionFor(cfg, attentionStaff, true, now).Machines[0].Cells
	hidden := 0
	for _, card := range navmeta.MonitorCardIDs() {
		sess.CardModes = map[string]string{card: "hidden"}
		view = attentionFor(cfg, sess, true, now)
		left := map[string]bool{}
		for _, cell := range view.Machines[0].Cells {
			left[cell.Check] = true
		}
		for _, cell := range all {
			if (attentionCards[cell.Check] == card) == left[cell.Check] {
				t.Errorf("%s with the card %s hidden: shown=%v", cell.Check, card, left[cell.Check])
			}
		}
		hidden += len(all) - len(left)
	}
	if hidden != len(all) || len(all) < 5 {
		t.Errorf("%d of %d checks can be hidden", hidden, len(all))
	}
	view = attentionFor(cfg, attentionStaff, true, now)
	if len(view.Items) != 1 || !slices.Equal(view.Items[0].AlertRules, []string{alerts.RuleAgentSilent}) {
		t.Errorf("items = %+v", view.Items)
	}
	// 詳細を開けない台は、一覧へ送る。
	if got := view.Items[0].Actions[0].Href; got != "?view=server_detail&agent=default-vps-1" {
		t.Errorf("href = %s", got)
	}
	clearAgentMemory()
	if got := attentionFor(cfg, attentionStaff, true, now).Items[0].Actions[0].Href; got != "?view=agents_overview" {
		t.Errorf("never reported: href = %s", got)
	}
}

// 失効した台は、集約の鍵で届く報告も断り、「止まっている」のまま、名前と説明で失効中と分かる。時計のずれた報告を
// 送ってきても、赤は弱まらない。発行し直すと戻る。
func TestAttentionRevokedServer(t *testing.T) {
	cfg := ownSite(t, nil)
	t.Cleanup(func() {
		revokedAgentsMu.Lock()
		revokedAgents = map[string]revokedAgent{}
		revokedAgentsMu.Unlock()
	})
	now := time.Now()
	lastSeenAt("own-vps-main", now)
	lastSeenAt("beta-vps-1", now.Add(-3*time.Hour))
	if err := setAgentRevoked("beta-vps-1", &revokedAgent{RevokedAt: now.Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for who, sess := range map[string]auth.Session{"staff": attentionStaff, "beta": attentionBeta} {
			view := attentionFor(cfg, sess, false, time.Now())
			if got := reportCell(t, view, "beta-vps-1"); got.State != attention.Stopped {
				t.Errorf("%s, %s: %+v", when, who, got)
			}
			if len(view.Items) != 1 || view.Items[0].Machines[0].Name != "beta one（失効中）" || !strings.HasPrefix(view.Items[0].Title, "beta one（失効中）") || !strings.Contains(view.Items[0].Detail, "失効しているため") {
				t.Errorf("%s, %s: items = %+v", when, who, view.Items)
			}
		}
	}
	check("silent")
	for _, key := range []string{"test-agg-1", "test-beta-1"} {
		if code := sendReport(t, "beta-vps-1", key, now, now); code != http.StatusForbidden {
			t.Errorf("report signed with %s = %d, want 403", key, code)
		}
	}
	check("a good report was refused")
	if code := sendReport(t, "beta-vps-1", "test-agg-1", now.Add(-10*time.Minute), now); code != http.StatusUnauthorized {
		t.Errorf("report with a wrong clock = %d, want 401", code)
	}
	check("a report with a wrong clock was refused")

	if err := setAgentRevoked("beta-vps-1", nil); err != nil {
		t.Fatal(err)
	}
	if code := sendReport(t, "beta-vps-1", "test-agg-1", now, now); code != http.StatusOK {
		t.Errorf("report after issuing again = %d", code)
	}
	view := attentionFor(cfg, attentionStaff, false, time.Now())
	if raw, _ := json.Marshal(view); reportCell(t, view, "beta-vps-1").State != attention.OK || strings.Contains(string(raw), "失効") {
		t.Errorf("after issuing again: %s", raw)
	}
}
