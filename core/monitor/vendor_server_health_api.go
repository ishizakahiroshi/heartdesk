package monitor

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// vendorServerHealthRow は Vendor Console 「サーバー健全性」カードの 1 行。
type vendorServerHealthRow struct {
	AgentID        string   `json:"agent_id"`
	TenantID       string   `json:"tenant_id"`
	Label          string   `json:"label"`
	SSLDays        int      `json:"ssl_days"`
	SSLExpiry      string   `json:"ssl_expiry"`
	SSLUnavailable bool     `json:"ssl_unavailable"`
	SSLFailed      bool     `json:"ssl_failed,omitempty"` // 届いたが、証明書を読めていない
	KernelOutdated bool     `json:"kernel_outdated"`
	KernelCurrent  string   `json:"kernel_current"`
	KernelLatest   string   `json:"kernel_latest"`
	HeldCount      int      `json:"held_count"`
	HeldPackages   []string `json:"held_packages,omitempty"`
	UpdateCount    int      `json:"update_count"`
	HasData        bool     `json:"has_data"`
	HasUpdatesData bool     `json:"has_updates_data"`
	// SecurityCount は更新のうち Ubuntu のセキュリティの修正（*-security）の件数。
	SecurityCount int `json:"security_count"`
	// UpdateListError は Agent が更新の一覧を読めなかったときの理由（読めたときは空）。
	UpdateListError string `json:"update_list_error,omitempty"`
	// UpdateListFailed は一覧を読めなかった（件数の 0 は「更新なし」ではない）。
	UpdateListFailed bool `json:"update_list_failed,omitempty"`
	// SecurityList はセキュリティの修正の更新の行（詳しい表示で使う）。
	SecurityList []string `json:"security_list,omitempty"`
	// UpdateListLast は更新の一覧を最後に取り直した時刻（Agent の時計の現地時刻）。
	// UpdateListStale は、その時刻が無い・読めない・vendorFreshnessLimit より前。
	// 古い一覧の「更新 0 件」を「更新なし」と見せないために使う。
	UpdateListLast  string `json:"update_list_last,omitempty"`
	UpdateListStale bool   `json:"update_list_stale"`

	// LastSeenAt / LastSeenMinutes は最後に報告が届いた時刻と経過分。
	// ReportStale は vendorFreshnessLimit より前で、ほかの列の値も古い。
	LastSeenAt      string `json:"last_seen_at,omitempty"`
	LastSeenMinutes int    `json:"last_seen_minutes"`
	ReportStale     bool   `json:"report_stale"`

	// InventoryState は構成収集の状態（ok / stale / invalid / absent）。absent は届いていない。
	// Runtimes は構成収集から読んだ主な部品（PHP・Web サーバー・DB・Redis）の版。
	InventoryState string                 `json:"inventory_state"`
	Runtimes       []vendorRuntimeSummary `json:"runtimes,omitempty"`
	// ContainersUnavailable は、Docker はあるがコンテナを読めなかった（中の部品は見ていない）。
	ContainersUnavailable bool `json:"containers_unavailable,omitempty"`

	// HasFail2ban は攻撃の記録（fail2ban）が届いているか。BanActive はいま遮断中の数。
	// Fail2banFailed は、届いたが fail2ban を読めていない（遮断中 0 ではない）。
	HasFail2ban    bool `json:"has_fail2ban"`
	Fail2banFailed bool `json:"fail2ban_failed,omitempty"`
	BanActive      int  `json:"ban_active"`

	// BackupState はバックアップの状態（ok / stale / empty / failed / absent）。
	// failed は、届いたが一覧を読めていない（ファイルが無いのではない）。
	// BackupLatest は最新のバックアップのファイルの時刻（Agent が JST で書いた値）。
	BackupState  string `json:"backup_state"`
	BackupLatest string `json:"backup_latest,omitempty"`
}

// vendorRuntimeSummary は構成収集の実行環境を、種類ごとにまとめた 1 件。
type vendorRuntimeSummary struct {
	Name     string   `json:"name"`             // 表示名（PHP・nginx・MariaDB など）
	Versions []string `json:"versions"`         // 動いている・入っている版（並べて入っていれば複数）
	Origin   string   `json:"origin,omitempty"` // 入手先の見立て（sury / ubuntu / other。部品の版の文字から）
}

// vendorFreshnessLimit は、報告・更新の一覧・バックアップを「古い（分からない）」とみなす時間。
// 更新の一覧の自動取得は 1 日 2 回で、時刻が最大 12 時間ずれるため、36 時間なら
// ふだんの揺れでは誤報を出さず、止まったことに 1 日半で気づける。
const vendorFreshnessLimit = 36 * time.Hour

// vendorAgentLocalLayout は Agent が更新の一覧・バックアップの時刻を書く形（タイムゾーンなし）。
const vendorAgentLocalLayout = "2006-01-02 15:04:05"

type vendorServerHealthResp struct {
	Rows []vendorServerHealthRow `json:"rows"`
}

// vendorVPSAgents は Vendor Console が対象にする台を、テナント・agent ID の順に返す。
// 「サーバー健全性」と「CVE で当たる台を調べる」が使う。
func vendorVPSAgents(appCfg *config.AppConfig) []vendorAgentRef {
	return vendorVPSAgentsFrom(appCfg, agentLastSeenSnapshot())
}

// vendorVPSAgentsFrom は、config に登録済みの VPS に、この Monitor へ報告が届いた VPS を足して返す。
// テナントを使う構成では config の台が自分のテナントに絞られるため、集約の Monitor に届くほかのテナントの台は
// 報告の側から拾う（「テナント × Agent ビュー」と同じ集め方）。種類と名前は、config に書いた値を報告より優先する。
func vendorVPSAgentsFrom(appCfg *config.AppConfig, seen []*AgentLastSeen) []vendorAgentRef {
	seenByID := make(map[string]*AgentLastSeen, len(seen))
	for _, s := range seen {
		if s != nil && strings.TrimSpace(s.AgentID) != "" {
			seenByID[s.AgentID] = s
		}
	}
	var entries []vendorAgentRef
	added := map[string]struct{}{}
	if appCfg != nil {
		for agentID, cfg := range appCfg.Agents {
			reportedType := ""
			if s := seenByID[agentID]; s != nil {
				reportedType = s.AgentType
			}
			added[agentID] = struct{}{}
			if appCfg.EffectiveAgentType(agentID, reportedType) != "vps" {
				continue
			}
			label := cfg.AgentLabel
			if label == "" {
				if s := seenByID[agentID]; s != nil {
					label = strings.TrimSpace(s.AgentLabel)
				}
			}
			if label == "" {
				label = agentID
			}
			entries = append(entries, vendorAgentRef{agentID: agentID, label: markRevoked(agentID, label)})
		}
	}
	for agentID, s := range seenByID {
		if _, ok := added[agentID]; ok {
			continue
		}
		if config.NormalizeAgentType(s.AgentType) != "vps" {
			continue
		}
		label := strings.TrimSpace(s.AgentLabel)
		if label == "" {
			label = agentID
		}
		entries = append(entries, vendorAgentRef{agentID: agentID, label: markRevoked(agentID, label)})
	}
	sort.Slice(entries, func(i, j int) bool {
		ti := tenantIDFromAgentIDVendor(entries[i].agentID)
		tj := tenantIDFromAgentIDVendor(entries[j].agentID)
		if ti != tj {
			return ti < tj
		}
		return entries[i].agentID < entries[j].agentID
	})
	return entries
}

// GetVendorCVECheck は Vendor Console 向けに、?cve= の CVE 番号について各台の判定を返す。
func GetVendorCVECheck(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}
	return checkCVEForAgents(r.Context(), r.URL.Query().Get("cve"), vendorVPSAgents(appCfg))
}

// GetVendorServerHealth は Vendor Console 向けに、全 VPS エージェントの守りの状態
// （最後の報告・更新の残り・主な部品の版・SSL・攻撃の記録・バックアップ）を 1 行ずつ返す。
func GetVendorServerHealth(r *http.Request, appCfg *config.AppConfig) interface{} {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		return map[string]interface{}{"error": "forbidden"}
	}

	now := time.Now()
	entries := vendorVPSAgents(appCfg)
	rows := make([]vendorServerHealthRow, 0, len(entries))
	for _, e := range entries {
		agentID := e.agentID
		collector := func(name string) (json.RawMessage, bool) {
			return GetAgentLatestCollector(agentID, name)
		}
		rows = append(rows, buildVendorServerHealthRow(e, GetAgentLastSeenByID(agentID), collector, now))
	}

	return vendorServerHealthResp{Rows: rows}
}

// buildVendorServerHealthRow は 1 台分の行を組み立てる。
// 届いていない項目は「無い」ではなく absent・Unavailable として返し、0 件に見せない。
func buildVendorServerHealthRow(e vendorAgentRef, seen *AgentLastSeen, collector func(string) (json.RawMessage, bool), now time.Time) vendorServerHealthRow {
	row := vendorServerHealthRow{
		AgentID:        e.agentID,
		TenantID:       tenantIDFromAgentIDVendor(e.agentID),
		Label:          e.label,
		InventoryState: "absent",
		BackupState:    "absent",
	}
	get := func(name string) (json.RawMessage, bool) {
		raw, ok := collector(name)
		if !ok || len(raw) == 0 || string(raw) == "null" {
			return nil, false
		}
		return raw, true
	}

	if seen != nil {
		row.HasData = true
		row.LastSeenAt = seen.ReceivedAt
		if at, err := time.Parse(time.RFC3339, seen.ReceivedAt); err == nil {
			row.LastSeenMinutes = int(now.Sub(at) / time.Minute)
			row.ReportStale = now.Sub(at) > vendorFreshnessLimit
		} else {
			// 時刻が読めない報告は、新しいとみなさない
			row.LastSeenMinutes = seen.MinutesAgo
			row.ReportStale = true
		}
	}

	// 収集に失敗した報告（_error）を成功の形へ読むと 0 になり、「あと 0 日」「遮断中 0」に見える。
	if raw, ok := get("ssl"); ok {
		var ssl struct {
			SSLExpiry string `json:"ssl_expiry"`
			SSLDays   int    `json:"ssl_days"`
		}
		if collectorObject(raw, "ssl_days") && json.Unmarshal(raw, &ssl) == nil && ssl.SSLExpiry != "" {
			row.SSLDays = ssl.SSLDays
			row.SSLExpiry = ssl.SSLExpiry
		} else {
			row.SSLFailed = true
		}
	} else {
		row.SSLUnavailable = true
	}

	if raw, ok := get("updates"); ok {
		if u, ok := updatesDataFromRaw(raw); ok {
			row.HasUpdatesData = true
			row.KernelOutdated = u.KernelOutdated
			row.KernelCurrent = u.KernelCurrent
			row.KernelLatest = u.KernelLatest
			row.HeldCount = u.HeldCount
			row.HeldPackages = u.HeldPackages
			row.UpdateCount = u.UpdateCount
			row.SecurityCount = u.SecurityCount
			row.SecurityList = u.SecurityList
			row.UpdateListLast = u.UpdateListLast
			row.UpdateListStale = vendorLocalTimeStale(u.UpdateListLast, now)
			if u.UpdateListStatus == "error" {
				row.UpdateListFailed = true
				row.UpdateListError = knownUpdateListError(u.UpdateListError)
			}
		}
	}

	if raw, ok := get("inventory"); ok {
		row.InventoryState, row.Runtimes, row.ContainersUnavailable = vendorRuntimesFromInventory(raw, now)
	}

	if raw, ok := get("fail2ban"); ok {
		if fail2banWasRead(raw) {
			row.HasFail2ban = true
			row.BanActive = extractBanActive(raw)
		} else {
			row.Fail2banFailed = true
		}
	}

	if raw, ok := get("backup"); ok {
		row.BackupState, row.BackupLatest = vendorBackupState(raw, now)
	}

	return row
}

// vendorLocalTimeStale は Agent が現地時刻で書いた時刻が、無い・読めない・古いかを返す。
// Agent と Monitor の現地時刻が違うと数時間ずれるが、36 時間の線では判定は変わらない。
func vendorLocalTimeStale(value string, now time.Time) bool {
	if value == "" {
		return true
	}
	at, err := time.ParseInLocation(vendorAgentLocalLayout, value, time.Local)
	if err != nil {
		return true
	}
	return now.Sub(at) > vendorFreshnessLimit
}

// vendorBackupFile は backup の報告のファイル 1 件（時刻だけを使う）。
type vendorBackupFile struct {
	Date string `json:"date"`
}

// vendorBackupState は backup の報告から、最新のバックアップのファイルの時刻と状態を返す。
func vendorBackupState(raw json.RawMessage, now time.Time) (string, string) {
	var data struct {
		BackupFiles   []vendorBackupFile `json:"backup_files"`
		NCBackupFiles []vendorBackupFile `json:"nc_backup_files"`
	}
	if !collectorObject(raw) || json.Unmarshal(raw, &data) != nil {
		return "failed", ""
	}
	latest := ""
	for _, f := range append(data.BackupFiles, data.NCBackupFiles...) {
		if f.Date > latest { // "2006-01-02 15:04:05" は文字の並びで新旧を比べられる
			latest = f.Date
		}
	}
	if latest == "" {
		return "empty", ""
	}
	at, err := time.ParseInLocation(vendorAgentLocalLayout, latest, heartdesk.JST())
	if err != nil || now.Sub(at) > vendorFreshnessLimit {
		return "stale", latest
	}
	return "ok", latest
}

// vendorRuntimeGroups は一覧に出す実行環境の種類と、元のパッケージ名の見分け方。
var vendorRuntimeGroups = []struct {
	kind   string
	name   string
	source *regexp.Regexp
}{
	{"php-fpm", "PHP", regexp.MustCompile(`^php[0-9]`)},
	{"php-cli", "PHP", regexp.MustCompile(`^php[0-9]`)},
	{"nginx", "nginx", regexp.MustCompile(`^nginx$`)},
	{"apache", "Apache", regexp.MustCompile(`^apache2$`)},
	{"mariadb", "MariaDB", regexp.MustCompile(`^mariadb`)},
	{"mysql", "MySQL", regexp.MustCompile(`^mysql`)},
	{"redis", "Redis", regexp.MustCompile(`^redis$`)},
}

// vendorRuntimesFromInventory は構成収集から、状態・主な部品の版・コンテナを読めたかを返す。
func vendorRuntimesFromInventory(raw json.RawMessage, now time.Time) (string, []vendorRuntimeSummary, bool) {
	var snap inventorySnapshot
	if json.Unmarshal(raw, &snap) != nil || snap.SchemaVersion != 1 {
		return "invalid", nil, false
	}
	at, err := time.Parse(time.RFC3339Nano, snap.ObservedAt)
	if err != nil || at.After(now.Add(5*time.Minute)) {
		return "invalid", nil, false
	}
	state := "ok"
	if now.Sub(at) > inventoryStaleAfter {
		state = "stale"
	}
	containersUnavailable := snap.Containers.Status == "error" || snap.Containers.ErrorCode == "docker_daemon_unavailable"

	var runtimes []struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
		Status  string `json:"status"`
	}
	if snap.Runtimes.Status != "ok" && snap.Runtimes.Status != "partial" {
		return state, nil, containersUnavailable
	}
	if json.Unmarshal(snap.Runtimes.Value, &runtimes) != nil {
		return "invalid", nil, containersUnavailable
	}
	var packages []vendorInventoryPackage
	_ = json.Unmarshal(snap.Packages.Value, &packages) // 読めなければ入手先は空のまま

	// MariaDB は mysqld の名前でも見えるので、MariaDB があれば MySQL は出さない
	hasMariaDB := false
	for _, rt := range runtimes {
		if rt.Kind == "mariadb" && rt.Status == "ok" && rt.Version != "" {
			hasMariaDB = true
		}
	}

	byName := map[string]*vendorRuntimeSummary{}
	var order []string
	for _, g := range vendorRuntimeGroups {
		if g.kind == "mysql" && hasMariaDB {
			continue
		}
		for _, rt := range runtimes {
			if rt.Kind != g.kind || rt.Status != "ok" || rt.Version == "" {
				continue
			}
			sum, ok := byName[g.name]
			if !ok {
				sum = &vendorRuntimeSummary{Name: g.name}
				byName[g.name] = sum
				order = append(order, g.name)
			}
			if !slices.Contains(sum.Versions, rt.Version) {
				sum.Versions = append(sum.Versions, rt.Version)
			}
			if sum.Origin == "" {
				sum.Origin = vendorPackageOrigin(packages, g.source, g.name, rt.Version)
			}
		}
	}
	out := make([]vendorRuntimeSummary, 0, len(order))
	for _, name := range order {
		sum := byName[name]
		sort.Strings(sum.Versions)
		out = append(out, *sum)
	}
	return state, out, containersUnavailable
}

// vendorInventoryPackage は構成収集の部品 1 件（入手先の見立てに使う所だけ）。
type vendorInventoryPackage struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	SourcePackage string `json:"source_package"`
}

// vendorPackageOrigin は、実行環境の元のパッケージの版の文字から入手先を見立てる。
// sury は版に "debsuryorg"（または "deb.sury.org"）を、Ubuntu は "ubuntu" を付ける。
// 配布元（apt の Origin）そのものではないので、見立てとして扱う。
func vendorPackageOrigin(packages []vendorInventoryPackage, source *regexp.Regexp, name, runtimeVersion string) string {
	for _, p := range packages {
		key := p.SourcePackage
		if key == "" {
			key = p.Name
		}
		if !source.MatchString(key) {
			continue
		}
		// PHP は版ごとに元のパッケージが分かれる（php8.3・php8.5）。動いている版の組に合わせる
		if name == "PHP" && !strings.HasPrefix(key, "php"+vendorMajorMinor(runtimeVersion)) {
			continue
		}
		v := strings.ToLower(p.Version)
		switch {
		case strings.Contains(v, "debsuryorg") || strings.Contains(v, "deb.sury.org"):
			return "sury"
		case strings.Contains(v, "ubuntu"):
			return "ubuntu"
		default:
			return "other"
		}
	}
	return ""
}

// vendorMajorMinor は "8.3.38" を "8.3" にする。
func vendorMajorMinor(version string) string {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return version
	}
	return parts[0] + "." + parts[1]
}
