package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedProxySession(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "proxy.key")
	secret := "synthetic-proxy-key-0123456789abcdef"
	if err := os.WriteFile(keyPath, []byte(secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envTrustedProxyKeyFile, keyPath)

	mgr := DefaultSessionManager()

	// Valid loopback request with matching key succeeds.
	req := httptest.NewRequest(http.MethodGet, "/monitor/?view=wall", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set(HeaderProxyKey, secret)
	req.Header.Set(HeaderProxyUser, "admin")
	req.Header.Set(HeaderProxyRole, "vendor_staff")
	req.Header.Set(HeaderProxyPathPrefix, "/watch")

	sess, ok := mgr.SessionFromRequest(req)
	if !ok || sess.Username != "admin" || sess.Role != "vendor_staff" || sess.CSRFToken == "" {
		t.Fatalf("expected valid proxy session, got (%+v, %v)", sess, ok)
	}
	if got := TrustedProxyPrefix(req); got != "/watch" {
		t.Errorf("expected prefix /watch, got %q", got)
	}

	// Non-loopback remote addr must be rejected even with valid key.
	remoteReq := req.Clone(req.Context())
	remoteReq.RemoteAddr = "203.0.113.10:54321"
	if _, ok := mgr.SessionFromRequest(remoteReq); ok {
		t.Error("non-loopback request must not authenticate via proxy header")
	}

	// Wrong key must be rejected.
	badKeyReq := req.Clone(req.Context())
	badKeyReq.Header.Set(HeaderProxyKey, "wrong-key-value-0123456789")
	if _, ok := mgr.SessionFromRequest(badKeyReq); ok {
		t.Error("wrong proxy key must be rejected")
	}

	// Path traversal in prefix must be ignored.
	badPrefReq := req.Clone(req.Context())
	badPrefReq.Header.Set(HeaderProxyPathPrefix, "/../evil")
	if got := TrustedProxyPrefix(badPrefReq); got != "" {
		t.Errorf("expected empty prefix for invalid value, got %q", got)
	}
}
