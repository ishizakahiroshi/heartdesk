package monitor

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/audit"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// 監査ログの CSV も、他の export と同じく先頭に BOM を付ける（Excel で日本語が化けない）。
func TestWriteAuditCSVStartsWithBOM(t *testing.T) {
	rec := httptest.NewRecorder()
	writeAuditCSV(rec, []audit.Event{{Time: "2026-01-02T03:04:05+09:00", Event: "SETTINGS_CHANGE", User: "synthetic-user", Result: "success", Message: "合成のメッセージ"}})
	if !bytes.HasPrefix(rec.Body.Bytes(), []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("audit CSV does not start with a UTF-8 BOM: %q", rec.Body.Bytes()[:min(8, rec.Body.Len())])
	}
}

// 監査ログを読めなかったときに、空の CSV を 200 で返さない。
func TestRenderAuditLogCSVReturns500WhenLogUnreadable(t *testing.T) {
	root := t.TempDir()
	// ディレクトリをログファイルとして指すと、読み込みが失敗する。
	unreadable := filepath.Join(root, "audit-as-dir")
	if err := os.MkdirAll(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	if heartdesk.EnvironmentConfigured() {
		t.Skip("process environment snapshot already installed; t.Setenv would not apply")
	}
	t.Setenv("HEARTDESK_BASE_DIR", root)
	t.Setenv("HEARTDESK_AUDIT_LOG_PATH", unreadable)
	if _, err := audit.List(audit.Filter{}); err == nil {
		t.Skip("fixture did not make the audit log unreadable on this platform")
	}

	req := httptest.NewRequest(http.MethodGet, "/monitor/?view=audit_log&audit_export=csv", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.RoleKey, string(auth.RoleVendorStaff)))
	rec := httptest.NewRecorder()
	(&Handler{}).renderAuditLog(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
}
