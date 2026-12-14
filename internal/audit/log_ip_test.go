package audit

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/clientip"
)

// LogRequest は、直接つないだ相手が付けた X-Real-IP を送り元として記録しない。
// 信頼するプロキシ（既定は loopback）から来たときだけヘッダーを採る。
func TestLogRequestIgnoresForwardedHeadersFromUntrustedPeer(t *testing.T) {
	clientip.SetTrustedProxies(nil)
	t.Cleanup(func() { clientip.SetTrustedProxies(nil) })

	cases := []struct {
		name       string
		remoteAddr string
		xRealIP    string
		xff        string
		want       string
	}{
		{name: "direct peer header ignored", remoteAddr: "198.51.100.7:5555", xRealIP: "203.0.113.9", want: "198.51.100.7"},
		{name: "direct peer xff ignored", remoteAddr: "198.51.100.7:5555", xff: "203.0.113.9", want: "198.51.100.7"},
		{name: "loopback proxy header used", remoteAddr: "127.0.0.1:5555", xRealIP: "203.0.113.9", want: "203.0.113.9"},
		{name: "loopback proxy without header", remoteAddr: "127.0.0.1:5555", want: "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			t.Setenv("HEARTDESK_BASE_DIR", base)
			t.Setenv("HEARTDESK_AUDIT_LOG_PATH", filepath.Join(base, "audit.jsonl"))
			r := httptest.NewRequest("POST", "/login", nil)
			r.RemoteAddr = tc.remoteAddr
			if tc.xRealIP != "" {
				r.Header.Set("X-Real-IP", tc.xRealIP)
			}
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			LogRequest(r, "LOGIN_FAILED", "synthetic-user", "", "fail", "", nil)
			rows, err := List(Filter{})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 {
				t.Fatalf("rows = %d, want 1", len(rows))
			}
			if rows[0].IP != tc.want {
				t.Fatalf("recorded IP = %q, want %q", rows[0].IP, tc.want)
			}
		})
	}
}
