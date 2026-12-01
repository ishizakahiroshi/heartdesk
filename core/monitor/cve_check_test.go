package monitor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeCVEID(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2024-6387":    "CVE-2024-6387",
		" cve-2026-98432 ": "CVE-2026-98432",
	} {
		if got, _, ok := normalizeCVEID(in); !ok || got != want {
			t.Errorf("normalizeCVEID(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "CVE-24-1", "CVE-2024-6387/../x", "CVE-2024-6387?a=b", "GHSA-xxxx", "CVE-2024-12345678"} {
		if _, _, ok := normalizeCVEID(in); ok {
			t.Errorf("normalizeCVEID(%q) accepted", in)
		}
	}
}

func TestUbuntuEcosystems(t *testing.T) {
	for ver, want := range map[string][2]string{
		"24.04": {"Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS"},
		"26.04": {"Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS"},
		"25.10": {"Ubuntu:25.10", "Ubuntu:Pro:25.10"},
		"23.04": {"Ubuntu:23.04", "Ubuntu:Pro:23.04"},
	} {
		if a, b := ubuntuEcosystems(ver); a != want[0] || b != want[1] {
			t.Errorf("ubuntuEcosystems(%q) = %q %q, want %v", ver, a, b, want)
		}
	}
}

// testRecord は合成の OSV データ。openssh は直った版あり、curl は修正版なし、
// linux はカーネル、libxml2 は Ubuntu Pro にだけ直った版がある。
func testRecord() *osvRecord {
	raw := `{"id":"UBUNTU-CVE-2099-0001","modified":"2099-01-01T00:00:00Z","affected":[
	 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]},
	 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}]},
	 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"curl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
	 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-149.149"}]}]},
	 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux-firmware"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"20240318.git3b128b60-0ubuntu2.9"}]}]},
	 {"package":{"ecosystem":"Ubuntu:Pro:24.04:LTS","name":"libxml2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.9.14+dfsg-1.3ubuntu3.1+esm1"}]}]}
	]}`
	var rec osvRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		panic(err)
	}
	return &rec
}

func host(kernel string, pkgs ...cvePackage) cveHostInventory {
	return cveHostInventory{ObservedAt: time.Now(), OSID: "ubuntu", OSVersion: "24.04", Kernel: kernel, Packages: pkgs}
}

func pkg(name, source, version string) cvePackage {
	return cvePackage{Name: name, Version: version, SourcePackage: source, SourceVersion: version}
}

func TestJudgeCVE(t *testing.T) {
	const running148 = "6.8.0-148-generic"
	cases := []struct {
		name       string
		inv        cveHostInventory
		wantStatus string
		wantReason string
	}{
		{"fixed exactly", host(running148, pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.3")), cveFixed, ""},
		{"newer backport is fixed", host(running148, pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.14")), cveFixed, ""},
		{"older is vulnerable", host(running148, pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.2")), cveFixAvailable, ""},
		{"epoch matters", host(running148, pkg("openssh-server", "openssh", "9.6p1-3ubuntu13.14")), cveFixAvailable, ""},
		{"tilde sorts before", host(running148, pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.3~rc1")), cveFixAvailable, ""},
		{"lowest binary of a source decides", host(running148,
			pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.3"),
			pkg("openssh-client", "openssh", "1:9.6p1-3ubuntu13.2")), cveFixAvailable, ""},
		{"no fix published", host(running148, pkg("curl", "curl", "8.5.0-2ubuntu10.6")), cveVulnerableNoFix, ""},
		{"worst package decides", host(running148,
			pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.3"),
			pkg("libcurl4t64", "curl", "8.5.0-2ubuntu10.6")), cveVulnerableNoFix, ""},
		{"running kernel fixed", host("6.8.0-149-generic",
			pkg("linux-modules-6.8.0-149-generic", "linux", "6.8.0-149.149"),
			pkg("linux-modules-6.8.0-148-generic", "linux", "6.8.0-148.148"),
			pkg("linux-libc-dev", "linux", "6.8.0-148.148")), cveFixed, ""},
		{"new kernel installed but not running", host(running148,
			pkg("linux-modules-6.8.0-148-generic", "linux", "6.8.0-148.148"),
			pkg("linux-modules-6.8.0-149-generic", "linux", "6.8.0-149.149")), cveNeedsReboot, ""},
		{"running kernel old, no new kernel", host(running148,
			pkg("linux-modules-6.8.0-148-generic", "linux", "6.8.0-148.148")), cveFixAvailable, ""},
		{"only a kernel that is not running", host("6.8.0-150-generic",
			pkg("linux-modules-6.8.0-148-generic", "linux", "6.8.0-148.148")), cveNotAffected, "package_not_installed"},
		{"firmware is judged like any package", host(running148,
			pkg("linux-firmware", "linux-firmware", "20240318.git3b128b60-0ubuntu2.8")), cveFixAvailable, ""},
		{"fix only in Ubuntu Pro", host(running148, pkg("libxml2", "libxml2", "2.9.14+dfsg-1.3ubuntu3")), cveVulnerableNoFix, ""},
		{"nothing installed", host(running148, pkg("bash", "bash", "5.2.21-2ubuntu4")), cveNotAffected, "package_not_installed"},
		{"other release", cveHostInventory{ObservedAt: time.Now(), OSID: "ubuntu", OSVersion: "26.04", Kernel: running148,
			Packages: []cvePackage{pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.2")}}, cveNotAffected, "no_entry_for_release"},
		{"inventory problem", cveHostInventory{Problem: "inventory_stale"}, cveUnknown, "inventory_stale"},
		{"unreadable version", host(running148, pkg("openssh-server", "openssh", "not a version!")), cveUnknown, "version_unreadable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, reason, _ := judgeCVE(testRecord(), tc.inv)
			if status != tc.wantStatus || reason != tc.wantReason {
				t.Errorf("judgeCVE = %q %q, want %q %q", status, reason, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

func inventoryJSON(t *testing.T, observed time.Time, pkgs []map[string]string, packagesStatus string) json.RawMessage {
	t.Helper()
	snap := map[string]any{
		"schema_version": 1,
		"observed_at":    observed.UTC().Format(time.RFC3339Nano),
		"os":             map[string]any{"status": "ok", "value": map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}},
		"kernel":         map[string]any{"status": "ok", "value": "6.8.0-149-generic"},
		"packages":       map[string]any{"status": packagesStatus, "value": pkgs},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCVEInventoryFromRaw(t *testing.T) {
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	withSource := []map[string]string{{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.3", "source_package": "openssh", "source_version": "1:9.6p1-3ubuntu13.3"}}
	withoutSource := []map[string]string{{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.3"}}

	if inv := cveInventoryFromRaw(inventoryJSON(t, now.Add(-30*time.Minute), withSource, "ok"), now); inv.Problem != "" || len(inv.Packages) != 1 || inv.Kernel != "6.8.0-149-generic" {
		t.Errorf("fresh inventory: %+v", inv)
	}
	if inv := cveInventoryFromRaw(inventoryJSON(t, now.Add(-3*time.Hour), withSource, "ok"), now); inv.Problem != "inventory_stale" {
		t.Errorf("stale inventory problem = %q", inv.Problem)
	}
	if inv := cveInventoryFromRaw(inventoryJSON(t, now.Add(-time.Minute), withoutSource, "ok"), now); inv.Problem != "package_source_missing" {
		t.Errorf("inventory without source fields problem = %q", inv.Problem)
	}
	if inv := cveInventoryFromRaw(inventoryJSON(t, now.Add(-time.Minute), withSource, "error"), now); inv.Problem != "packages_incomplete" {
		t.Errorf("failed package list problem = %q", inv.Problem)
	}
	if inv := cveInventoryFromRaw(json.RawMessage(`{"_error":"x"}`), now); inv.Problem != "inventory_invalid" {
		t.Errorf("invalid inventory problem = %q", inv.Problem)
	}
}

// データ元に届かない・載っていないときは、どの台も「分からない」にする。
// 番号の形が違うときは、外へ問い合わせない。
func TestCheckCVEForAgentsSourceHandling(t *testing.T) {
	var requests int32
	status := http.StatusOK
	body := `{"id":"UBUNTU-CVE-2099-0001","modified":"2099-01-01T00:00:00Z","affected":[
	 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		if !strings.HasSuffix(r.URL.Path, "/2099/UBUNTU-CVE-2099-0001.json") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(body))
		}
	}))
	defer srv.Close()

	origBase, origLoader, origNow := cveFeedBaseURL, cveInventoryLoader, cveNow
	t.Cleanup(func() {
		cveFeedBaseURL, cveInventoryLoader, cveNow = origBase, origLoader, origNow
		cveCache.Lock()
		cveCache.m = map[string]cveFeedResult{}
		cveCache.Unlock()
	})
	cveFeedBaseURL = srv.URL
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	cveNow = func() time.Time { return now }
	agents := []vendorAgentRef{{agentID: "t001-vps-a", label: "A"}, {agentID: "t002-vps-b", label: "B"}}
	cveInventoryLoader = func(id string) (json.RawMessage, error) {
		if id == "t002-vps-b" {
			return nil, errNoInventory
		}
		return inventoryJSON(t, now.Add(-time.Minute), []map[string]string{
			{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.2", "source_package": "openssh", "source_version": "1:9.6p1-3ubuntu13.2"},
		}, "ok"), nil
	}
	reset := func() {
		cveCache.Lock()
		cveCache.m = map[string]cveFeedResult{}
		cveCache.Unlock()
	}

	resp := checkCVEForAgents(context.Background(), "../../etc/passwd", agents)
	if resp.Error != "invalid_cve" || atomic.LoadInt32(&requests) != 0 {
		t.Fatalf("invalid id: error=%q requests=%d", resp.Error, requests)
	}

	resp = checkCVEForAgents(context.Background(), "cve-2099-0001", agents)
	if resp.SourceError != "" || len(resp.Rows) != 2 || resp.Rows[0].Status != cveFixAvailable || resp.Rows[1].Status != cveUnknown || resp.Rows[1].Reason != "no_inventory" {
		t.Fatalf("ok source: %+v", resp)
	}
	// 2 回目は覚えている結果を使い、外へ問い合わせない。
	before := atomic.LoadInt32(&requests)
	_ = checkCVEForAgents(context.Background(), "CVE-2099-0001", agents)
	if atomic.LoadInt32(&requests) != before {
		t.Errorf("cached record was fetched again")
	}

	for _, tc := range []struct {
		status int
		reason string
	}{{http.StatusNotFound, "source_not_found"}, {http.StatusServiceUnavailable, "source_unreachable"}} {
		reset()
		status = tc.status
		resp = checkCVEForAgents(context.Background(), "CVE-2099-0001", agents)
		for _, row := range resp.Rows {
			if row.Status != cveUnknown || row.Reason != tc.reason {
				t.Errorf("HTTP %d: row %s = %q %q, want unknown %q", tc.status, row.AgentID, row.Status, row.Reason, tc.reason)
			}
		}
	}

	// 届かない（接続できない）ときも同じ。
	reset()
	cveFeedBaseURL = "http://127.0.0.1:1"
	resp = checkCVEForAgents(context.Background(), "CVE-2099-0001", agents)
	if resp.SourceError != "unreachable" || resp.Rows[0].Status != cveUnknown {
		t.Errorf("unreachable: %+v", resp)
	}
}
