package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	debversion "github.com/knqyf263/go-deb-version"
)

// CVE 番号から、各台がその脆弱性に当たるかを判定する（Vendor Console の「CVE で当たる台を調べる」）。
//
// 判定は Ubuntu 公式のデータ（Canonical が公開している OSV 形式の CVE 情報）と、各台の Agent が
// 送るパッケージの一覧（heartpost inventory の元のパッケージ名と版）を突き合わせて行う。
// 版の比べ方は Debian / Ubuntu の規則（エポック・チルダ・バックポートの版）を扱える既製の部品に任せる。
// 外へ出すのは CVE 番号だけで、台の名前やパッケージの一覧は送らない。
//
// 取れなかった・古い・データ元に届かないものは、「当たらない」「直っている」にせず unknown にする。

// 判定の言葉（画面の言葉は JS 側で付ける）。
const (
	cveVulnerableNoFix = "vulnerable_no_fix"    // 当たる・修正版なし
	cveFixAvailable    = "fix_available"        // 当たる・修正版あり（未導入）
	cveNeedsReboot     = "installed_not_active" // 修正版は入ったが再起動待ち
	cveFixed           = "fixed"                // 直っている
	cveNotAffected     = "not_affected"         // 当たらない
	cveUnknown         = "unknown"              // 分からない
)

// cveStatusRank は 1 台に複数のパッケージがあるとき、悪いほうを台の判定にするための順位。
var cveStatusRank = map[string]int{
	cveVulnerableNoFix: 5, cveFixAvailable: 4, cveNeedsReboot: 3, cveFixed: 2, cveNotAffected: 1,
}

var cveIDPattern = regexp.MustCompile(`^CVE-([0-9]{4})-[0-9]{4,7}$`)

// cveFeedBaseURL は Canonical が公開している Ubuntu の OSV データ（CVE ごとの JSON）。
// https://documentation.ubuntu.com/security/security-updates/osv/
var cveFeedBaseURL = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/cve"

const (
	cveFeedTimeout    = 15 * time.Second
	cveFeedMaxBytes   = 32 << 20 // カーネルの CVE は 1 件で数 MB になることがある
	cveCacheTTL       = 30 * time.Minute
	cveFailureTTL     = time.Minute
	cveCacheMaxRecord = 64
)

var cveHTTPClient = &http.Client{Timeout: cveFeedTimeout}

// cveNow は判定の時刻（鮮度の判定とキャッシュ。テストで差し替える）。
var cveNow = time.Now

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string     `json:"type"`
		Events []osvEvent `json:"events"`
	} `json:"ranges"`
}

type osvRecord struct {
	ID       string        `json:"id"`
	Modified string        `json:"modified"`
	Affected []osvAffected `json:"affected"`
}

// cveFeedResult は 1 件の CVE の取得結果。
type cveFeedResult struct {
	Record    *osvRecord
	NotFound  bool   // Ubuntu のデータにこの CVE が無い
	Err       string // 届かない・読めない（unreachable / invalid）
	FetchedAt time.Time
}

var cveCache = struct {
	sync.Mutex
	m map[string]cveFeedResult
}{m: map[string]cveFeedResult{}}

// normalizeCVEID は入力を CVE-YYYY-NNNN の形にそろえ、形が合わなければ false を返す。
// 外への問い合わせの URL はこの形の値だけから作る。
func normalizeCVEID(raw string) (string, string, bool) {
	id := strings.ToUpper(strings.TrimSpace(raw))
	m := cveIDPattern.FindStringSubmatch(id)
	if m == nil {
		return "", "", false
	}
	return id, m[1], true
}

func cveFeedURL(id, year string) string {
	return cveFeedBaseURL + "/" + year + "/UBUNTU-" + id + ".json"
}

// fetchUbuntuCVE は CVE の OSV データを取る。成功は 30 分、失敗は 1 分だけ覚える。
func fetchUbuntuCVE(ctx context.Context, id, year string) cveFeedResult {
	now := cveNow()
	cveCache.Lock()
	if cached, ok := cveCache.m[id]; ok {
		ttl := cveCacheTTL
		if cached.Err != "" {
			ttl = cveFailureTTL
		}
		if now.Sub(cached.FetchedAt) < ttl {
			cveCache.Unlock()
			return cached
		}
	}
	cveCache.Unlock()

	result := cveFeedResult{FetchedAt: now}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cveFeedURL(id, year), nil)
	if err != nil {
		result.Err = "invalid"
		return result
	}
	resp, err := cveHTTPClient.Do(req)
	if err != nil {
		result.Err = "unreachable"
	} else {
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			result.NotFound = true
		case resp.StatusCode != http.StatusOK:
			result.Err = "unreachable"
		default:
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, cveFeedMaxBytes+1))
			var rec osvRecord
			switch {
			case readErr != nil:
				result.Err = "unreachable"
			case len(body) > cveFeedMaxBytes:
				result.Err = "invalid"
			case json.Unmarshal(body, &rec) != nil || rec.ID != "UBUNTU-"+id:
				result.Err = "invalid"
			default:
				result.Record = &rec
			}
		}
	}
	cveCache.Lock()
	if len(cveCache.m) >= cveCacheMaxRecord {
		cveCache.m = map[string]cveFeedResult{}
	}
	cveCache.m[id] = result
	cveCache.Unlock()
	return result
}

// cveHostInventory は判定に使う 1 台の構成（パッケージの一覧の最新）。
type cveHostInventory struct {
	ObservedAt time.Time
	OSID       string
	OSVersion  string
	Kernel     string // uname -r
	Packages   []cvePackage
	Problem    string // 空でなければ判定できない理由（unknown にする）
}

type cvePackage struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	SourcePackage string `json:"source_package"`
	SourceVersion string `json:"source_version"`
}

// cveInventoryFromRaw は Agent の inventory の JSON（最新 1 件）から判定用の構成を作る。
func cveInventoryFromRaw(raw json.RawMessage, now time.Time) cveHostInventory {
	inv := cveHostInventory{}
	var snap inventorySnapshot
	if json.Unmarshal(raw, &snap) != nil || snap.SchemaVersion != 1 {
		inv.Problem = "inventory_invalid"
		return inv
	}
	at, err := time.Parse(time.RFC3339Nano, snap.ObservedAt)
	if err != nil || at.After(now.Add(5*time.Minute)) {
		inv.Problem = "inventory_invalid"
		return inv
	}
	inv.ObservedAt = at
	if now.Sub(at) > inventoryStaleAfter {
		inv.Problem = "inventory_stale"
		return inv
	}
	var osValue map[string]string
	if snap.OS.Status != "ok" || json.Unmarshal(snap.OS.Value, &osValue) != nil {
		inv.Problem = "os_unknown"
		return inv
	}
	inv.OSID, inv.OSVersion = osValue["ID"], osValue["VERSION_ID"]
	if inv.OSID != "ubuntu" || inv.OSVersion == "" {
		inv.Problem = "not_ubuntu"
		return inv
	}
	if snap.Kernel.Status != "ok" || json.Unmarshal(snap.Kernel.Value, &inv.Kernel) != nil || inv.Kernel == "" {
		inv.Problem = "kernel_unknown"
		return inv
	}
	var omitted struct {
		OmittedItems int `json:"omitted_items"`
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	_ = json.Unmarshal(fields["packages"], &omitted)
	if snap.Packages.Status != "ok" || omitted.OmittedItems > 0 {
		inv.Problem = "packages_incomplete"
		if snap.Packages.ErrorCode == "package_source_unavailable" {
			inv.Problem = "package_source_missing"
		}
		return inv
	}
	if json.Unmarshal(snap.Packages.Value, &inv.Packages) != nil || len(inv.Packages) == 0 {
		inv.Problem = "packages_incomplete"
		return inv
	}
	for _, p := range inv.Packages {
		if p.SourcePackage == "" || p.SourceVersion == "" {
			// 元のパッケージ名を送る設定（[vps] inventory_package_sources）が無い Agent。
			inv.Problem = "package_source_missing"
			return inv
		}
	}
	return inv
}

// ubuntuEcosystems は OS の版から、OSV の ecosystem 名（無料の配布と Ubuntu Pro）を返す。
func ubuntuEcosystems(version string) (string, string) {
	name := "Ubuntu:" + version
	if parts := strings.Split(version, "."); len(parts) == 2 && parts[1] == "04" {
		var year int
		if _, err := fmt.Sscanf(parts[0], "%d", &year); err == nil && year%2 == 0 {
			return name + ":LTS", "Ubuntu:Pro:" + version + ":LTS"
		}
	}
	return name, "Ubuntu:Pro:" + version
}

// cveRange は 1 つの元のパッケージについて、当たる版の範囲。
type cveRange struct {
	Introduced string
	Fixed      string // 空なら修正版なし
	ProOnly    bool   // 無料の配布には載らず、Ubuntu Pro にだけある
}

// cvePackageFinding は 1 つの元のパッケージの判定。
type cvePackageFinding struct {
	Source    string `json:"source"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Status    string `json:"status"`
	ProOnly   bool   `json:"pro_only,omitempty"`
	Kernel    bool   `json:"kernel,omitempty"`
}

var kernelABIPattern = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+-[0-9]+`)

// judgeCVE は 1 台の構成について、CVE の判定（台の判定・理由・パッケージごとの判定）を返す。
func judgeCVE(rec *osvRecord, inv cveHostInventory) (string, string, []cvePackageFinding) {
	if inv.Problem != "" {
		return cveUnknown, inv.Problem, nil
	}
	mainEco, proEco := ubuntuEcosystems(inv.OSVersion)
	ranges := map[string]cveRange{}
	for _, a := range rec.Affected {
		eco := a.Package.Ecosystem
		if eco != mainEco && eco != proEco {
			continue
		}
		if existing, ok := ranges[a.Package.Name]; ok && !existing.ProOnly {
			continue // 無料の配布の行を優先する
		}
		r := cveRange{Introduced: "0", ProOnly: eco == proEco}
		for _, rg := range a.Ranges {
			if rg.Type != "ECOSYSTEM" {
				continue
			}
			for _, ev := range rg.Events {
				if ev.Introduced != "" {
					r.Introduced = ev.Introduced
				}
				if ev.Fixed != "" {
					r.Fixed = ev.Fixed
				}
			}
		}
		ranges[a.Package.Name] = r
	}
	if len(ranges) == 0 {
		return cveNotAffected, "no_entry_for_release", nil
	}

	runningABI := kernelABIPattern.FindString(inv.Kernel)
	type group struct{ running, other, plain []cvePackage }
	bySource := map[string]*group{}
	for _, p := range inv.Packages {
		if _, ok := ranges[p.SourcePackage]; !ok {
			continue
		}
		g := bySource[p.SourcePackage]
		if g == nil {
			g = &group{}
			bySource[p.SourcePackage] = g
		}
		switch abi := kernelABIPattern.FindString(p.Name); {
		case abi == "":
			g.plain = append(g.plain, p)
		case abi == runningABI:
			g.running = append(g.running, p)
		default:
			g.other = append(g.other, p)
		}
	}
	if len(bySource) == 0 {
		return cveNotAffected, "package_not_installed", nil
	}

	sources := make([]string, 0, len(bySource))
	for s := range bySource {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	var findings []cvePackageFinding
	worst := ""
	for _, source := range sources {
		g, r := bySource[source], ranges[source]
		var judged []cvePackage
		kernel := false
		switch {
		case len(g.running) > 0:
			// カーネルは動いているものだけで判定する。入っているだけの古い・新しいカーネルは数えない。
			judged, kernel = g.running, true
		case len(g.plain) > 0:
			judged = g.plain
		default:
			continue // 動いていないカーネルだけが入っている
		}
		installed, ok := lowestSourceVersion(judged)
		if !ok {
			return cveUnknown, "version_unreadable", nil
		}
		status, ok := judgeVersion(installed, r)
		if !ok {
			return cveUnknown, "version_unreadable", nil
		}
		if kernel && (status == cveFixAvailable) {
			// 新しいカーネルは入っているが、まだ動いていない（再起動待ち）。
			if newest, ok := highestSourceVersion(g.other); ok {
				if s, ok := judgeVersion(newest, r); ok && s == cveFixed {
					status = cveNeedsReboot
				}
			}
		}
		findings = append(findings, cvePackageFinding{Source: source, Installed: installed, Fixed: r.Fixed, Status: status, ProOnly: r.ProOnly, Kernel: kernel})
		if cveStatusRank[status] > cveStatusRank[worst] {
			worst = status
		}
	}
	if len(findings) == 0 {
		return cveNotAffected, "package_not_installed", nil
	}
	return worst, "", findings
}

// judgeVersion は入っている版が範囲に入るかを判定する。読めない版は false。
func judgeVersion(installed string, r cveRange) (string, bool) {
	iv, err := debversion.NewVersion(installed)
	if err != nil {
		return "", false
	}
	if r.Introduced != "" && r.Introduced != "0" {
		intro, err := debversion.NewVersion(r.Introduced)
		if err != nil {
			return "", false
		}
		if iv.LessThan(intro) {
			return cveNotAffected, true
		}
	}
	if r.Fixed == "" {
		return cveVulnerableNoFix, true
	}
	fixed, err := debversion.NewVersion(r.Fixed)
	if err != nil {
		return "", false
	}
	if iv.LessThan(fixed) {
		if r.ProOnly {
			return cveVulnerableNoFix, true // 無料の配布には修正版が無い
		}
		return cveFixAvailable, true
	}
	return cveFixed, true
}

func lowestSourceVersion(pkgs []cvePackage) (string, bool) {
	return pickSourceVersion(pkgs, func(a, b debversion.Version) bool { return a.LessThan(b) })
}

func highestSourceVersion(pkgs []cvePackage) (string, bool) {
	return pickSourceVersion(pkgs, func(a, b debversion.Version) bool { return a.GreaterThan(b) })
}

func pickSourceVersion(pkgs []cvePackage, better func(a, b debversion.Version) bool) (string, bool) {
	var best *debversion.Version
	out := ""
	for _, p := range pkgs {
		v, err := debversion.NewVersion(p.SourceVersion)
		if err != nil {
			return "", false
		}
		if best == nil || better(v, *best) {
			vv := v
			best, out = &vv, p.SourceVersion
		}
	}
	return out, best != nil
}

// cveCheckRow は Vendor Console の 1 台分の行。
type cveCheckRow struct {
	AgentID     string              `json:"agent_id"`
	TenantID    string              `json:"tenant_id"`
	Label       string              `json:"label"`
	Status      string              `json:"status"`
	Reason      string              `json:"reason,omitempty"`
	InventoryAt string              `json:"inventory_at,omitempty"`
	Packages    []cvePackageFinding `json:"packages,omitempty"`
}

type cveCheckResp struct {
	CVE            string        `json:"cve,omitempty"`
	Error          string        `json:"error,omitempty"`
	SourceURL      string        `json:"source_url,omitempty"`
	SourceModified string        `json:"source_modified,omitempty"`
	SourceError    string        `json:"source_error,omitempty"`
	FetchedAt      string        `json:"fetched_at,omitempty"`
	Rows           []cveCheckRow `json:"rows"`
}

// cveInventoryLoader は 1 台の最新の inventory を返す（テストで差し替える）。
var cveInventoryLoader = func(agentID string) (json.RawMessage, error) {
	rows, _, err := collectorHistory(agentID, "inventory", 1)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errNoInventory
	}
	return rows[0], nil
}

var errNoInventory = errors.New("no inventory")

// checkCVEForAgents は判定の本体（権限の確認と HTTP の外側を除いた部分）。
func checkCVEForAgents(ctx context.Context, rawID string, agents []vendorAgentRef) cveCheckResp {
	resp := cveCheckResp{Rows: []cveCheckRow{}}
	id, year, ok := normalizeCVEID(rawID)
	if !ok {
		resp.Error = "invalid_cve"
		return resp
	}
	resp.CVE = id
	resp.SourceURL = cveFeedURL(id, year)
	feed := fetchUbuntuCVE(ctx, id, year)
	resp.FetchedAt = feed.FetchedAt.Format(time.RFC3339)
	switch {
	case feed.Err != "":
		resp.SourceError = feed.Err
	case feed.NotFound:
		resp.SourceError = "not_found"
	default:
		resp.SourceModified = feed.Record.Modified
	}
	now := cveNow()
	for _, a := range agents {
		row := cveCheckRow{AgentID: a.agentID, TenantID: tenantIDFromAgentIDVendor(a.agentID), Label: a.label}
		raw, err := cveInventoryLoader(a.agentID)
		var inv cveHostInventory
		switch {
		case errors.Is(err, errNoInventory):
			inv.Problem = "no_inventory"
		case err != nil:
			inv.Problem = "inventory_unreadable"
		default:
			inv = cveInventoryFromRaw(raw, now)
		}
		if !inv.ObservedAt.IsZero() {
			row.InventoryAt = inv.ObservedAt.Format(time.RFC3339)
		}
		if resp.SourceError != "" {
			// データ元に届かない・載っていないときは、どの台も「分からない」。
			row.Status, row.Reason = cveUnknown, "source_"+resp.SourceError
		} else {
			row.Status, row.Reason, row.Packages = judgeCVE(feed.Record, inv)
		}
		resp.Rows = append(resp.Rows, row)
	}
	return resp
}

// vendorAgentRef は Vendor Console が対象にする 1 台。
type vendorAgentRef struct {
	agentID string
	label   string
}
