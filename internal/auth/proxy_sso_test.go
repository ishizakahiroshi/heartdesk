package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrustedProxySession(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "proxy.key")
	secret := "synthetic-proxy-key-0123456789abcdef"
	if err := os.WriteFile(keyPath, []byte(secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envTrustedProxyKeyFile, keyPath)
	stubSessionUserLookup(t, nil) // nobody is listed in users.toml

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

	// The prefix belongs to the proxy, not to the user it names: somebody who is refused by name
	// but has a normal login still gets a page whose links go through the proxy.
	stubSessionUserLookup(t, map[string]userStub{"admin": {Exists: true, Disabled: true}})
	if _, ok := mgr.SessionFromRequest(req); ok {
		t.Error("a user disabled in users.toml must be refused")
	}
	if got := TrustedProxyPrefix(req); got != "/watch" {
		t.Errorf("expected prefix /watch for a refused user, got %q", got)
	}
	if got := TrustedProxyPrefix(badKeyReq); got != "" {
		t.Errorf("expected empty prefix with a wrong key, got %q", got)
	}
}

// "disabled = true" holds although another value of the same entry is wrong: the entry that somebody
// adds or edits by hand to stop a user must not be skipped as a whole, or the proxy lets the user in.
func TestDisabledUserStaysDisabledWhenTheEntryIsInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.toml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("[[users]]\nusername = \"alice\"\nrole = \"tenant_user\"\n[[users]]\nusername = \"bob\"\nrole = \"tenant_user\"\n")
	s := &UserStore{path: path, users: map[string]User{}}
	if u, ok := s.GetUser("alice"); !ok || u.Disabled {
		t.Fatalf("alice = %+v, %v", u, ok)
	}
	write("[[users]]\nusername = \"alice\"\nrole = \"tenant-user\"\ndisabled = true\n" + // a role that does not exist
		"[[users]]\nusername = \"Mallory\"\ndisabled = true\n" + // not listed before, no role
		"[[users]]\nusername = \"bob\"\nrole = \"tenant-user\"\n" + // not stopped: the last valid entry stays
		"[[users]]\nusername = \"carol\"\n")
	s.loadedAt = time.Time{}
	for _, name := range []string{"alice", "mallory"} {
		if u, ok := s.GetUser(name); !ok || !u.Disabled {
			t.Errorf("%s = %+v, %v, want a disabled user", name, u, ok)
		}
	}
	if u, ok := s.GetUser("bob"); !ok || u.Disabled || u.Role != "tenant_user" {
		t.Errorf("bob = %+v, %v, want the last valid entry", u, ok)
	}
	if u, ok := s.GetUser("carol"); ok {
		t.Errorf("carol = %+v, want no user", u)
	}
}
