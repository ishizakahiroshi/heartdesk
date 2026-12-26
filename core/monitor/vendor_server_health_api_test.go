package monitor

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// vshCollectors は buildVendorServerHealthRow に渡す collector の読み出しを、名前 → JSON の表で作る。
func vshCollectors(m map[string]string) func(string) (json.RawMessage, bool) {
	return func(name string) (json.RawMessage, bool) {
		v, ok := m[name]
		if !ok {
			return nil, false
		}
		return json.RawMessage(v), true
	}
}

// vshInventory は構成収集の報告を組み立てる（runtimes・packages・containers の value をそのまま入れる）。
func vshInventory(t *testing.T, observedAt time.Time, runtimes, packages string, containersStatus, containersError string) string {
	t.Helper()
	snap := map[string]any{
		"schema_version": 1,
		"observed_at":    observedAt.UTC().Format(time.RFC3339Nano),
		"os":             map[string]any{"status": "ok", "value": map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}},
		"kernel":         map[string]any{"status": "ok", "value": "6.8.0-100-generic"},
		"packages":       map[string]any{"status": "ok", "value": json.RawMessage(packages)},
		"runtimes":       map[string]any{"status": "partial", "error_code": "process_visibility_limited", "value": json.RawMessage(runtimes)},
		"containers":     map[string]any{"status": containersStatus, "error_code": containersError},
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const vshPackages = `[
 {"name":"php8.3-fpm","version":"8.3.38-1+debsuryorg24.04.1+1","architecture":"amd64","source_package":"php8.3"},
 {"name":"php8.5-fpm","version":"8.5.14-1+debsuryorg24.04.1+1","architecture":"amd64","source_package":"php8.5"},
 {"name":"nginx","version":"1.24.0-2ubuntu7.23","architecture":"amd64","source_package":"nginx"},
 {"name":"mariadb-server","version":"1:10.11.14-0ubuntu0.24.04.1","architecture":"amd64","source_package":"mariadb"}
]`

func TestBuildVendorServerHealthRowFresh(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	seen := &AgentLastSeen{AgentID: "t1-vps-alpha", ReceivedAt: now.Add(-5 * time.Minute).Format(time.RFC3339)}
	runtimes := `[
	 {"kind":"php-fpm","binary":"php-fpm8.3","evidence":"path_probe","version":"8.3.38","status":"ok"},
	 {"kind":"php-cli","binary":"php8.3","evidence":"path_probe","version":"8.3.38","status":"ok"},
	 {"kind":"php-fpm","binary":"php-fpm","evidence":"path_probe","status":"unavailable"},
	 {"kind":"nginx","binary":"nginx","evidence":"path_probe","version":"1.24.0","status":"ok"},
	 {"kind":"mariadb","binary":"mariadbd","evidence":"path_probe","version":"10.11.14-MariaDB-0ubuntu0.24.04.1","status":"ok"},
	 {"kind":"mysql","binary":"mysqld","evidence":"path_probe","version":"10.11.14-MariaDB-0ubuntu0.24.04.1","status":"ok"}
	]`
	cols := vshCollectors(map[string]string{
		"ssl":       `{"ssl_expiry":"2027-02-17","ssl_days":61}`,
		"updates":   `{"update_count":1,"update_list":["libfoo/noble-updates 1.1 amd64 [upgradable from: 1.0]"],"update_list_last":"` + now.Add(-6*time.Hour).Format(vendorAgentLocalLayout) + `","update_list_status":"ok"}`,
		"inventory": vshInventory(t, now.Add(-30*time.Minute), runtimes, vshPackages, "error", "command_failed"),
		"fail2ban":  `{"active":3,"new_events":0}`,
		"backup":    `{"backup_files":[{"name":"a.sql.zst","size":"1","date":"` + now.Add(-7*time.Hour).In(time.FixedZone("JST", 9*3600)).Format(vendorAgentLocalLayout) + `"}],"nc_backup_files":[]}`,
	})

	row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-alpha", label: "host-1"}, seen, cols, now)

	if !row.HasData || row.ReportStale || row.LastSeenMinutes != 5 {
		t.Fatalf("last seen: has=%v stale=%v minutes=%d", row.HasData, row.ReportStale, row.LastSeenMinutes)
	}
	if row.SSLUnavailable || row.SSLDays != 61 {
		t.Fatalf("ssl: unavailable=%v days=%d", row.SSLUnavailable, row.SSLDays)
	}
	if !row.HasUpdatesData || row.UpdateListStale || row.SecurityCount != 0 || row.UpdateCount != 1 {
		t.Fatalf("updates: has=%v stale=%v security=%d count=%d", row.HasUpdatesData, row.UpdateListStale, row.SecurityCount, row.UpdateCount)
	}
	if row.InventoryState != "ok" || !row.ContainersUnavailable {
		t.Fatalf("inventory: state=%q containersUnavailable=%v", row.InventoryState, row.ContainersUnavailable)
	}
	want := []vendorRuntimeSummary{
		{Name: "PHP", Versions: []string{"8.3.38"}, Origin: "sury"},
		{Name: "nginx", Versions: []string{"1.24.0"}, Origin: "ubuntu"},
		{Name: "MariaDB", Versions: []string{"10.11.14-MariaDB-0ubuntu0.24.04.1"}, Origin: "ubuntu"},
	}
	if len(row.Runtimes) != len(want) {
		t.Fatalf("runtimes = %+v, want %+v", row.Runtimes, want)
	}
	for i := range want {
		got := row.Runtimes[i]
		if got.Name != want[i].Name || got.Origin != want[i].Origin || !slices.Equal(got.Versions, want[i].Versions) {
			t.Fatalf("runtimes[%d] = %+v, want %+v", i, got, want[i])
		}
	}
	if !row.HasFail2ban || row.BanActive != 3 {
		t.Fatalf("fail2ban: has=%v active=%d", row.HasFail2ban, row.BanActive)
	}
	if row.BackupState != "ok" || row.BackupLatest == "" {
		t.Fatalf("backup: state=%q latest=%q", row.BackupState, row.BackupLatest)
	}
}

// 古い報告・古い一覧・古いバックアップを「大丈夫」に見せない。
func TestBuildVendorServerHealthRowStale(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	old := now.Add(-40 * time.Hour)
	seen := &AgentLastSeen{AgentID: "t1-vps-beta", ReceivedAt: old.Format(time.RFC3339)}
	cols := vshCollectors(map[string]string{
		"updates":   `{"update_count":0,"update_list":[],"update_list_last":"` + old.Format(vendorAgentLocalLayout) + `","update_list_status":"ok"}`,
		"inventory": vshInventory(t, now.Add(-3*time.Hour), `[]`, `[]`, "ok", ""),
		"backup":    `{"backup_files":[{"name":"a.sql.zst","size":"1","date":"` + old.In(time.FixedZone("JST", 9*3600)).Format(vendorAgentLocalLayout) + `"}]}`,
	})

	row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-beta", label: "host-2"}, seen, cols, now)

	if !row.ReportStale {
		t.Fatal("a report older than 36 hours must be stale")
	}
	if !row.UpdateListStale {
		t.Fatal("an update list older than 36 hours must be stale (0 updates is not 'no updates')")
	}
	if row.InventoryState != "stale" {
		t.Fatalf("inventory state = %q, want stale", row.InventoryState)
	}
	if row.BackupState != "stale" {
		t.Fatalf("backup state = %q, want stale", row.BackupState)
	}
}

// 一覧を一度も取り直していない（時刻が無い）サーバーも古い扱いにする。
func TestBuildVendorServerHealthRowUpdateListNeverFetched(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	seen := &AgentLastSeen{AgentID: "t1-vps-gamma", ReceivedAt: now.Add(-time.Minute).Format(time.RFC3339)}
	cols := vshCollectors(map[string]string{
		"updates": `{"update_count":0,"update_list":[],"update_list_last":"","update_list_status":"ok"}`,
		"backup":  `{"backup_files":[],"nc_backup_files":[]}`,
	})

	row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-gamma", label: "host-3"}, seen, cols, now)

	if !row.UpdateListStale {
		t.Fatal("an update list without a fetch time must be stale")
	}
	if row.BackupState != "empty" {
		t.Fatalf("backup state = %q, want empty", row.BackupState)
	}
}

// 届いていない項目は absent・Unavailable にし、0 件や「なし」に見せない。
func TestBuildVendorServerHealthRowAbsent(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)

	row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-delta", label: "host-4"}, nil, vshCollectors(nil), now)

	if row.HasData || row.HasUpdatesData || row.HasFail2ban {
		t.Fatalf("nothing was received: has=%v updates=%v fail2ban=%v", row.HasData, row.HasUpdatesData, row.HasFail2ban)
	}
	if !row.SSLUnavailable || row.InventoryState != "absent" || row.BackupState != "absent" {
		t.Fatalf("ssl=%v inventory=%q backup=%q", row.SSLUnavailable, row.InventoryState, row.BackupState)
	}
}

// 収集に失敗した項目を「あと 0 日」「遮断中 0」「ファイルが無い」に見せない。
func TestBuildVendorServerHealthRowFailedCollectors(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	seen := &AgentLastSeen{AgentID: "t1-vps-zeta", ReceivedAt: now.Add(-time.Minute).Format(time.RFC3339)}
	for name, ssl := range map[string]string{
		"certificate not read": `{"ssl_expiry":"","ssl_days":0,"le_status":"不明"}`,
		"days missing":         `{"ssl_expiry":"2027-01-29(金) 10:00:00"}`,
		"collector failed":     `{"_error":"synthetic failure"}`,
	} {
		row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-zeta", label: "host-6"}, seen, vshCollectors(map[string]string{
			"ssl":      ssl,
			"fail2ban": `{"_error":"synthetic failure"}`,
			"backup":   `{"_error":"synthetic failure"}`,
		}), now)
		if !row.SSLFailed || row.SSLUnavailable {
			t.Errorf("%s: ssl failed=%v unavailable=%v days=%d", name, row.SSLFailed, row.SSLUnavailable, row.SSLDays)
		}
		if !row.Fail2banFailed || row.HasFail2ban {
			t.Errorf("%s: fail2ban failed=%v has=%v", name, row.Fail2banFailed, row.HasFail2ban)
		}
		if row.BackupState != "failed" {
			t.Errorf("%s: backup state = %q, want failed", name, row.BackupState)
		}
	}
}

// 受け取り時刻が読めない報告は新しいとみなさない。
func TestBuildVendorServerHealthRowUnreadableReceivedAt(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	seen := &AgentLastSeen{AgentID: "t1-vps-eps", ReceivedAt: "not-a-time", MinutesAgo: 1}

	row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-eps", label: "host-5"}, seen, vshCollectors(nil), now)

	if !row.ReportStale {
		t.Fatal("a report with an unreadable time must be stale")
	}
}

// 2 つの版の PHP を並べて入れたサーバーは、両方の版を出す。
func TestVendorRuntimesFromInventorySideBySidePHP(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	runtimes := `[
	 {"kind":"php-fpm","binary":"php-fpm8.3","evidence":"path_probe","version":"8.3.38","status":"ok"},
	 {"kind":"php-fpm","binary":"php-fpm8.5","evidence":"path_probe","version":"8.5.14","status":"ok"}
	]`
	state, got, _ := vendorRuntimesFromInventory(json.RawMessage(vshInventory(t, now, runtimes, vshPackages, "unavailable", "source_not_found")), now)

	if state != "ok" || len(got) != 1 || got[0].Name != "PHP" || got[0].Origin != "sury" ||
		!slices.Equal(got[0].Versions, []string{"8.3.38", "8.5.14"}) {
		t.Fatalf("state=%q runtimes=%+v", state, got)
	}
}

// Docker が入っていないサーバーは「コンテナを読めなかった」にしない。
func TestVendorRuntimesFromInventoryNoDocker(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	_, _, unavailable := vendorRuntimesFromInventory(json.RawMessage(vshInventory(t, now, `[]`, `[]`, "unavailable", "source_not_found")), now)
	if unavailable {
		t.Fatal("a server without Docker must not be reported as 'containers unreadable'")
	}
}

func TestVendorPackageOrigin(t *testing.T) {
	var pkgs []vendorInventoryPackage
	if err := json.Unmarshal([]byte(`[
	 {"name":"redis-server","version":"5:7.0.15-1ubuntu0.24.04.6","source_package":"redis"},
	 {"name":"php8.3-fpm","version":"8.3.38-1+deb.sury.org+1"},
	 {"name":"nginx","version":"1.27.0-1~noble"}
	]`), &pkgs); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		group, name, version, want string
	}{
		{"redis", "Redis", "7.0.15", "ubuntu"},
		{"php", "PHP", "8.3.38", "sury"}, // 元のパッケージ名が無い報告は、パッケージの名前で見る
		{"nginx", "nginx", "1.27.0", "other"},
		{"php", "PHP", "8.5.14", ""}, // 8.5 の部品は無い
	} {
		source := map[string]string{"redis": `^redis$`, "php": `^php[0-9]`, "nginx": `^nginx$`}[c.group]
		got := vendorPackageOrigin(pkgs, regexp.MustCompile(source), c.name, c.version)
		if got != c.want {
			t.Fatalf("%s %s: origin = %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

// vshAgentIDs は vendorVPSAgentsFrom の結果を「agent ID=名前」の並びにする。
func vshAgentIDs(refs []vendorAgentRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.agentID+"="+r.label)
	}
	return out
}

// テナントを使う構成では config の台が自分のテナントに絞られる。集約の Monitor に報告が届いたほかのテナントの VPS も並べる。
func TestVendorVPSAgentsFromAddsReportedAgents(t *testing.T) {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-vps-one":    {AgentType: "vps", AgentLabel: "alpha one"},
		"alpha-rental-two": {AgentType: "rental"},
	}}
	seen := []*AgentLastSeen{
		{AgentID: "alpha-vps-one", AgentLabel: "reported label", AgentType: "vps"},
		{AgentID: "beta-vps-three", AgentLabel: "beta three", AgentType: "vps"},
		{AgentID: "beta-rental-four", AgentLabel: "beta four", AgentType: "rental"},
		{AgentID: "gamma-vps-five", AgentType: "VPS"},
		{AgentID: "gamma-unknown-six", AgentType: ""},
		nil,
		{AgentID: " "},
	}
	got := vshAgentIDs(vendorVPSAgentsFrom(cfg, seen))
	want := []string{"alpha-vps-one=alpha one", "beta-vps-three=beta three", "gamma-vps-five=gamma-vps-five"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// config に書いた種類は報告に勝つ。config で種類が空のときだけ報告の種類を使い、名前も報告から補う。
func TestVendorVPSAgentsFromConfigTypeWins(t *testing.T) {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-x": {AgentType: "rental"},
		"alpha-y": {},
	}}
	seen := []*AgentLastSeen{
		{AgentID: "alpha-x", AgentType: "vps"},
		{AgentID: "alpha-y", AgentLabel: "reported y", AgentType: "vps"},
	}
	got := vshAgentIDs(vendorVPSAgentsFrom(cfg, seen))
	want := []string{"alpha-y=reported y"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// 報告がまだ 1 つも届いていなくても、config の VPS は並ぶ（これまでどおり）。config が無くても報告の VPS は並ぶ。
func TestVendorVPSAgentsFromEitherSideAlone(t *testing.T) {
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-vps-one": {AgentType: "vps"}}}
	if got := vshAgentIDs(vendorVPSAgentsFrom(cfg, nil)); !slices.Equal(got, []string{"alpha-vps-one=alpha-vps-one"}) {
		t.Fatalf("config only: got %v", got)
	}
	seen := []*AgentLastSeen{{AgentID: "beta-vps-two", AgentType: "vps"}}
	if got := vshAgentIDs(vendorVPSAgentsFrom(nil, seen)); !slices.Equal(got, []string{"beta-vps-two=beta-vps-two"}) {
		t.Fatalf("reports only: got %v", got)
	}
}

// 遮断が 0 件の報告は active を省いて届く。jail の一覧があれば「いま遮断中 0」、無ければ「分からない」。
func TestBuildVendorServerHealthRowNoBans(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	for raw, read := range map[string]bool{
		`{"new_events":0,"jails":[{"name":"sshd","ban_count":0}]}`: true,
		`{"new_events":0,"jsonl_path":"x"}`:                        false,
	} {
		row := buildVendorServerHealthRow(vendorAgentRef{agentID: "t1-vps-eta", label: "host-7"}, nil, vshCollectors(map[string]string{"fail2ban": raw}), now)
		if row.HasFail2ban != read || row.Fail2banFailed == read || row.BanActive != 0 {
			t.Errorf("%s: has=%v failed=%v active=%d", raw, row.HasFail2ban, row.Fail2banFailed, row.BanActive)
		}
	}
}
