package monitor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	vendorconsole "github.com/ishizakahiroshi/heartdesk/core/vendor_console"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
)

// fakeLedgerStore は台帳の書き込みを記録するだけの合成の LedgerStore。
type fakeLedgerStore struct {
	mu        sync.Mutex
	entries   []store.LedgerEntry
	appendErr error
}

func (f *fakeLedgerStore) AppendLedger(_ context.Context, tenantID string, e store.LedgerEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.appendErr != nil {
		return f.appendErr
	}
	e.ID = int64(len(f.entries) + 1)
	e.TenantID = tenantID
	f.entries = append(f.entries, e)
	return nil
}

func (f *fakeLedgerStore) ListLedger(context.Context, string) ([]store.LedgerEntry, error) {
	return nil, nil
}

func (f *fakeLedgerStore) GetByJTI(context.Context, string, string) (*store.LedgerEntry, error) {
	return nil, nil
}

// ListLedgerAcrossTenants は SQLite 版と同じく新しい順（ここでは ID の降順）で返す。
func (f *fakeLedgerStore) ListLedgerAcrossTenants(context.Context) ([]store.LedgerEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.LedgerEntry, 0, len(f.entries))
	for i := len(f.entries) - 1; i >= 0; i-- {
		out = append(out, f.entries[i])
	}
	return out, nil
}

func (f *fakeLedgerStore) RevokedJTIs(context.Context) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func (f *fakeLedgerStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.entries)
}

func installFakeLedger(t *testing.T, f *fakeLedgerStore) {
	t.Helper()
	SetAgentReportStores(&store.Stores{Ledger: f})
	t.Cleanup(func() { SetAgentReportStores(nil) })
}

func vendorStaffForm(t *testing.T, form url.Values) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/monitor/action", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff))
	return req.WithContext(ctx)
}

// 1 本発行して失効させたら、有効ライセンスは 0 と出る。
func TestVendorDashboardActiveCountNotLeftAtIssuedWhenAllRevoked(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	ctx := context.Background()
	_ = f.AppendLedger(ctx, "alpha", store.LedgerEntry{Action: "issue", AgentID: "alpha-host-1", IssuedAt: time.Now()})
	_ = f.AppendLedger(ctx, "alpha", store.LedgerEntry{Action: "revoke", AgentID: "alpha-host-1", IssuedAt: time.Now()})

	req := httptest.NewRequest(http.MethodGet, "/monitor/api/vendor_dashboard", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	resp, ok := GetVendorDashboard(req, &config.AppConfig{}).(vendorDashboardResp)
	if !ok {
		t.Fatalf("unexpected response type")
	}
	if resp.ActiveLicenseCount != 0 {
		t.Fatalf("active_license_count = %d, want 0", resp.ActiveLicenseCount)
	}
	if resp.RevokedCount != 1 {
		t.Fatalf("revoked_count = %d, want 1", resp.RevokedCount)
	}
}

// 同じ agent への再発行・二重の失効があっても、agent ごとの最後の操作で数える。
func TestVendorDashboardActiveCountPerAgentLastAction(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	ctx := context.Background()
	for _, e := range []store.LedgerEntry{
		{Action: "issue", AgentID: "alpha-host-1"},
		{Action: "revoke", AgentID: "alpha-host-1"},
		{Action: "revoke", AgentID: "alpha-host-1"},
		{Action: "revoke", AgentID: "alpha-host-1"},
		{Action: "issue", AgentID: "alpha-host-2"},
		{Action: "issue", AgentID: "alpha-host-2"},
		{Action: "issue", AgentID: "beta-host-1"},
		{Action: "revoke", AgentID: "beta-host-1"},
		{Action: "issue", AgentID: "beta-host-1"},
	} {
		tenant := e.AgentID[:strings.Index(e.AgentID, "-")]
		_ = f.AppendLedger(ctx, tenant, e)
	}
	req := httptest.NewRequest(http.MethodGet, "/monitor/api/vendor_dashboard", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	resp := GetVendorDashboard(req, &config.AppConfig{}).(vendorDashboardResp)
	if resp.ActiveLicenseCount != 2 {
		t.Fatalf("active_license_count = %d, want 2 (alpha-host-2 and beta-host-1)", resp.ActiveLicenseCount)
	}
}

// Q31: オフライン発行（offline_issue）も、その agent の有効なライセンスとして数え、失効で外れる。
func TestVendorDashboardActiveCountIncludesOfflineIssue(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	ctx := context.Background()
	for _, e := range []store.LedgerEntry{
		{Action: "offline_issue", AgentID: "alpha-host-1"},
		{Action: "offline_issue", AgentID: "alpha-host-2"},
		{Action: "revoke", AgentID: "alpha-host-2"},
		{Action: "issue", AgentID: "beta-host-1"},
		{Action: "offline_issue", AgentID: "beta-host-1"},
	} {
		tenant := e.AgentID[:strings.Index(e.AgentID, "-")]
		_ = f.AppendLedger(ctx, tenant, e)
	}
	req := httptest.NewRequest(http.MethodGet, "/monitor/api/vendor_dashboard", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	resp := GetVendorDashboard(req, &config.AppConfig{}).(vendorDashboardResp)
	if resp.ActiveLicenseCount != 2 {
		t.Fatalf("active_license_count = %d, want 2 (alpha-host-1 and beta-host-1)", resp.ActiveLicenseCount)
	}
}

// 鍵の元になる秘密が無く鍵が空のときは、台帳に書かず成功も返さない。
func TestVendorLicenseIssueRejectsEmptyKeyWithoutLedgerWrite(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	h := &Handler{appCfg: &config.AppConfig{}}
	rec := httptest.NewRecorder()
	h.actionVendorLicenseIssue(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	if n := f.count(); n != 0 {
		t.Fatalf("ledger entries = %d, want 0", n)
	}
}

// agent_id は報告の受信と同じ厳格な形で確かめる。
func TestVendorLicenseIssueRejectsMalformedAgentID(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	cfg := &config.AppConfig{}
	cfg.VendorLicense.LicenseKey = "synthetic-vendor-secret"
	h := &Handler{appCfg: cfg}
	for _, id := range []string{"alpha-host 1", "Alpha-host-1", "alpha-../x", "alpha-host/1"} {
		rec := httptest.NewRecorder()
		h.actionVendorLicenseIssue(rec, vendorStaffForm(t, url.Values{"agent_id": {id}}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("agent_id %q: status = %d, want 400", id, rec.Code)
		}
	}
	if n := f.count(); n != 0 {
		t.Fatalf("ledger entries = %d, want 0", n)
	}

	rec := httptest.NewRecorder()
	h.actionVendorLicenseIssue(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid agent_id: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if n := f.count(); n != 1 {
		t.Fatalf("ledger entries = %d, want 1", n)
	}
}

func offlineSigningConfig(t *testing.T) *config.AppConfig {
	t.Helper()
	kid, pubB64, privB64, err := vendorconsole.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	cfg := &config.AppConfig{}
	cfg.VendorLicense.ActiveKID = kid
	cfg.VendorLicense.SigningKeys = map[string]config.SigningKeyEntry{
		kid: {State: "active", PublicKeyB64: pubB64, PrivateKeyB64: privB64},
	}
	return cfg
}

// オフライン発行で台帳に書けなかったら、ファイルを返さない。
func TestVendorLicenseOfflineGenerateFailsWhenLedgerAppendFails(t *testing.T) {
	f := &fakeLedgerStore{appendErr: errors.New("synthetic ledger failure")}
	installFakeLedger(t, f)
	h := &Handler{appCfg: offlineSigningConfig(t)}
	rec := httptest.NewRecorder()
	h.actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"data"`) {
		t.Fatalf("license file returned despite ledger failure: %q", rec.Body.String())
	}
}

// 台帳が無い（DB 未初期化）ときも、記録の無いオフラインライセンスを出さない。
func TestVendorLicenseOfflineGenerateFailsWithoutLedger(t *testing.T) {
	SetAgentReportStores(nil)
	h := &Handler{appCfg: offlineSigningConfig(t)}
	rec := httptest.NewRecorder()
	h.actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"data"`) {
		t.Fatalf("license file returned without a ledger: %q", rec.Body.String())
	}
}

// 台帳に書けたときはファイルを返し、発行したファイルの jti と kid を持つ行が 1 行残る。
func TestVendorLicenseOfflineGenerateRecordsLedger(t *testing.T) {
	f := &fakeLedgerStore{}
	installFakeLedger(t, f)
	cfg := offlineSigningConfig(t)
	h := &Handler{appCfg: cfg}
	rec := httptest.NewRecorder()
	h.actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"data"`) {
		t.Fatalf("license file missing: %q", rec.Body.String())
	}
	if n := f.count(); n != 1 || f.entries[0].Action != "offline_issue" {
		t.Fatalf("ledger = %+v, want one offline_issue row", f.entries)
	}
	e := f.entries[0]
	if e.TenantID != "alpha" || e.AgentID != "alpha-host-1" {
		t.Fatalf("ledger row tenant/agent = %q/%q, want alpha/alpha-host-1", e.TenantID, e.AgentID)
	}
	if e.JTI == nil || *e.JTI == "" {
		t.Fatalf("offline ledger row has no jti")
	}
	if e.KID == nil || *e.KID != cfg.VendorLicense.ActiveKID {
		t.Fatalf("offline ledger row kid = %v, want %q", e.KID, cfg.VendorLicense.ActiveKID)
	}
	if e.KeyPrefix != nil {
		t.Fatalf("offline ledger row has key_prefix %q, want none", *e.KeyPrefix)
	}
}

// 合成の台帳ではなく本物の SQLite 台帳（CHECK 制約つき）でも、オフライン発行が通って記録が残る。
func TestVendorLicenseOfflineGenerateRecordsOnSQLiteLedger(t *testing.T) {
	db, err := vendorsvc.OpenDB(filepath.Join(t.TempDir(), "vendor.db"))
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	lst := store.NewLedgerStore(db)
	SetAgentReportStores(&store.Stores{Ledger: lst})
	t.Cleanup(func() { SetAgentReportStores(nil) })

	h := &Handler{appCfg: offlineSigningConfig(t)}
	rec := httptest.NewRecorder()
	h.actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	entries, err := lst.ListLedger(context.Background(), "alpha")
	if err != nil {
		t.Fatalf("ListLedger: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != "offline_issue" || entries[0].JTI == nil || *entries[0].JTI == "" || entries[0].KID == nil {
		t.Fatalf("ledger = %+v, want one offline_issue row with jti and kid", entries)
	}
	got, err := lst.GetByJTI(context.Background(), "alpha", *entries[0].JTI)
	if err != nil || got == nil {
		t.Fatalf("GetByJTI: %v, %v", got, err)
	}
}

// オフライン発行も agent_id をオンライン発行と同じ厳格な形で確かめ、
// 形の悪い agent_id では台帳の行も tenants の行も作らず、ファイルも返さない。
func TestVendorLicenseOfflineGenerateRejectsMalformedAgentID(t *testing.T) {
	db, err := vendorsvc.OpenDB(filepath.Join(t.TempDir(), "vendor.db"))
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	lst := store.NewLedgerStore(db)
	SetAgentReportStores(&store.Stores{Ledger: lst})
	t.Cleanup(func() { SetAgentReportStores(nil) })

	h := &Handler{appCfg: offlineSigningConfig(t)}
	for _, id := range []string{"solo", "Bad Agent/../x", "-lead", "Alpha-host-1", "alpha-host/1", "alpha-../x"} {
		rec := httptest.NewRecorder()
		h.actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {id}}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("agent_id %q: status = %d, want 400 (body %q)", id, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"data"`) {
			t.Fatalf("agent_id %q: license file returned for a malformed agent_id", id)
		}
	}
	var ledgerRows, tenantRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM license_ledger`).Scan(&ledgerRows); err != nil {
		t.Fatalf("count license_ledger: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM tenants`).Scan(&tenantRows); err != nil {
		t.Fatalf("count tenants: %v", err)
	}
	if ledgerRows != 0 || tenantRows != 0 {
		t.Fatalf("ledger rows = %d, tenant rows = %d, want 0 and 0", ledgerRows, tenantRows)
	}
}
