package monitor

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

const wlmPinTestLedger = `[[ips]]
ip = "203.0.113.1"
name = "host-1 admin"
type = "wlm"

[[ips]]
ip = "203.0.113.2"
name = "host-2"
type = "wla"

[[ips]]
ip = "203.0.113.3"
name = "host-3"
type = "wl"

[[ips]]
ip = "203.0.113.4"
name = "host-4 legacy"
type = ""
`

// setupWLMPinEnv は WLM / WLA / WL / 種別が空の行を持つ台帳を作り、PIN を設定したハンドラを返す。
func setupWLMPinEnv(t *testing.T) (h *Handler, ledgerPath string) {
	t.Helper()
	base := setupIPMgmtEnv(t, nil)
	ledgerPath = filepath.Join(base, managedIPsTOMLPath)
	if err := os.WriteFile(ledgerPath, []byte(wlmPinTestLedger), 0o644); err != nil {
		t.Fatal(err)
	}
	orig := syncFail2banIgnoreIPFn
	syncFail2banIgnoreIPFn = func([]SSHAllowedIP) {}
	origNC := syncNCBruteforceWhitelistFn
	syncNCBruteforceWhitelistFn = func([]SSHAllowedIP) {}
	t.Cleanup(func() {
		syncFail2banIgnoreIPFn = orig
		syncNCBruteforceWhitelistFn = origNC
	})

	cfg := &config.AppConfig{}
	cfg.Security.IPMgmtPin = "482913"
	return &Handler{appCfg: cfg}, ledgerPath
}

func postIPAction(t *testing.T, fn func(http.ResponseWriter, *http.Request), remote string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/monitor/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

func readLedger(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// wl_remove は WL の行だけを消す。WLM・WLA・種別が空（WLM 扱い）の行は消さない。
func TestWLRemoveOnlyRemovesWLRows(t *testing.T) {
	h, ledger := setupWLMPinEnv(t)
	before := readLedger(t, ledger)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.4"} {
		rec := postIPAction(t, h.actionWLRemove, "192.0.2.11:4000", url.Values{"ip": {ip}})
		if rec.Code == http.StatusOK {
			t.Errorf("wl_remove ip=%s: status 200, want rejection (body %s)", ip, rec.Body.String())
		}
	}
	if after := readLedger(t, ledger); after != before {
		t.Errorf("wl_remove changed the ledger for non-WL rows:\n%s", after)
	}
}

// WLM から別の種別へ変えるときも PIN が要る。正しい PIN なら変えられる。
func TestIPChangeTypeFromWLMRequiresPIN(t *testing.T) {
	h, ledger := setupWLMPinEnv(t)
	before := readLedger(t, ledger)
	for _, tc := range []struct{ ip, typ string }{
		{"203.0.113.1", "wl"},
		{"203.0.113.1", "known"},
		{"203.0.113.4", "wla"}, // 種別が空の行は WLM として扱う
	} {
		rec := postIPAction(t, h.actionIPChangeType, "192.0.2.12:4000", url.Values{"ip": {tc.ip}, "type": {tc.typ}, "pin": {""}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("ip_changetype ip=%s type=%s without PIN: status %d, want 403 (body %s)", tc.ip, tc.typ, rec.Code, rec.Body.String())
		}
	}
	if after := readLedger(t, ledger); after != before {
		t.Fatalf("ip_changetype without PIN changed the ledger:\n%s", after)
	}

	rec := postIPAction(t, h.actionIPChangeType, "192.0.2.12:4000", url.Values{"ip": {"203.0.113.1"}, "type": {"wl"}, "pin": {"482913"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("ip_changetype with the right PIN: status %d (body %s)", rec.Code, rec.Body.String())
	}
	if got := GetIPType("203.0.113.1"); got != "wl" {
		t.Errorf("type after change = %q, want wl", got)
	}

	// WLM 以外どうしの変更には PIN は要らない。
	rec = postIPAction(t, h.actionIPChangeType, "192.0.2.12:4000", url.Values{"ip": {"203.0.113.2"}, "type": {"known"}, "pin": {""}})
	if rec.Code != http.StatusOK {
		t.Errorf("ip_changetype wla->known without PIN: status %d (body %s)", rec.Code, rec.Body.String())
	}
}

// 種別が空の古い行は WLM として扱い、削除に PIN を求める。
func TestIPRemoveLegacyEmptyTypeRequiresPIN(t *testing.T) {
	h, ledger := setupWLMPinEnv(t)
	before := readLedger(t, ledger)
	rec := postIPAction(t, h.actionIPRemove, "192.0.2.13:4000", url.Values{"ip": {"203.0.113.4"}, "pin": {""}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("ip_remove of an empty-type row without PIN: status %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if after := readLedger(t, ledger); after != before {
		t.Errorf("ip_remove without PIN changed the ledger:\n%s", after)
	}
}

// GetIPType と画面向けの一覧は、種別が空の行を WLM と答える（fail2ban の同期と同じ扱い）。
func TestEmptyIPTypeIsReportedAsWLM(t *testing.T) {
	setupWLMPinEnv(t)
	if got := GetIPType("203.0.113.4"); got != "wlm" {
		t.Errorf("GetIPType(empty-type row) = %q, want wlm", got)
	}
	if got := GetIPType("198.51.100.9"); got != "" {
		t.Errorf("GetIPType(unknown ip) = %q, want empty", got)
	}
	for _, e := range GetIPMgmt().IPs {
		if e.IP == "203.0.113.4" && e.Type != "wlm" {
			t.Errorf("GetIPMgmt type for the empty-type row = %q, want wlm", e.Type)
		}
	}
}
