package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Headers injected by a trusted loopback reverse proxy (e.g. an upstream portal
// that already authenticated the user via passkey/session).
const (
	HeaderProxyKey        = "X-Heartdesk-Proxy-Key"
	HeaderProxyUser       = "X-Heartdesk-Proxy-User"
	HeaderProxyRole       = "X-Heartdesk-Proxy-Role"
	HeaderProxyPathPrefix = "X-Heartdesk-Path-Prefix"
)

const envTrustedProxyKeyFile = "HEARTDESK_TRUSTED_PROXY_KEY_FILE"

var proxyPathPrefixRe = regexp.MustCompile(`^/[a-zA-Z0-9_-]{1,32}$`)

func loadTrustedProxyKey() ([]byte, bool) {
	path := strings.TrimSpace(os.Getenv(envTrustedProxyKeyFile))
	if path == "" {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	key := strings.TrimSpace(string(raw))
	if len(key) < 16 {
		return nil, false
	}
	return []byte(key), true
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// TrustedProxyPrefix returns the validated path prefix (e.g. "/watch") when
// the request comes from a verified loopback trusted proxy, or "" otherwise.
func TrustedProxyPrefix(r *http.Request) string {
	if _, ok := verifiedProxyKey(r); !ok {
		return ""
	}
	prefix := strings.TrimSpace(r.Header.Get(HeaderProxyPathPrefix))
	if !proxyPathPrefixRe.MatchString(prefix) {
		return ""
	}
	return prefix
}

// verifiedProxyKey returns the shared secret in HEARTDESK_TRUSTED_PROXY_KEY_FILE when the
// request comes from a loopback reverse proxy that proves possession of it.
// Disabled completely unless HEARTDESK_TRUSTED_PROXY_KEY_FILE is configured.
func verifiedProxyKey(r *http.Request) ([]byte, bool) {
	key, ok := loadTrustedProxyKey()
	if !ok || !isLoopbackRemoteAddr(r.RemoteAddr) {
		return nil, false
	}
	presented := strings.TrimSpace(r.Header.Get(HeaderProxyKey))
	if len(presented) == 0 || subtle.ConstantTimeCompare([]byte(presented), key) != 1 {
		return nil, false
	}
	return key, true
}

// trustedProxySession authenticates the user named by a verified loopback trusted proxy.
func trustedProxySession(r *http.Request) (Session, bool) {
	key, ok := verifiedProxyKey(r)
	if !ok {
		return Session{}, false
	}
	user := strings.TrimSpace(r.Header.Get(HeaderProxyUser))
	if user == "" || len(user) > 64 {
		return Session{}, false
	}
	role := NormalizeRole(strings.TrimSpace(r.Header.Get(HeaderProxyRole)))
	if role == "" {
		role = string(RoleTenantUser)
	}
	tenantID, err := proxyUserTenant(user, role)
	if err != nil {
		logProxyRefusal(user, err)
		return Session{}, false
	}
	// Deterministic CSRF token bound to proxy key + user so double-submit CSRF
	// works across proxied requests without needing server-side session storage.
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("csrf:" + user + ":" + role))
	csrf := hex.EncodeToString(mac.Sum(nil))

	now := time.Now()
	return Session{
		ID:            "proxy:" + user,
		UserID:        user,
		Username:      user,
		Role:          role,
		AccessScreens: []string{string(ScreenMonitor)},
		CSRFToken:     csrf,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
		TenantID:      tenantID,
	}, true
}

// proxyUserTenant checks the user named by the proxy against users.toml and
// returns the tenant of the session, or an error when the user is refused:
//
//   - A listed user who is disabled is refused.
//   - With tenants.toml, the tenant of a tenant user is the tenant_id in users.toml,
//     as in a normal login. A tenant user who is not listed is refused, because nothing
//     says whose servers may be shown.
//   - Everybody else who is not listed is accepted, as the users may be managed in the
//     proxy alone.
//
// The role and the screen are still decided by the proxy.
func proxyUserTenant(user, role string) (string, error) {
	listed, ok := sessionUserLookup(user)
	if ok && listed.Disabled {
		return "", errors.New("the user is disabled in users.toml")
	}
	if len(loginTenants()) == 0 || !isTenantRole(role) {
		return "", nil
	}
	if !ok {
		return "", errors.New("tenants.toml is in use and the user is not in users.toml")
	}
	return strings.TrimSpace(listed.TenantID), nil
}

var (
	proxyRefusalMu   sync.Mutex
	proxyRefusalLast = map[string]time.Time{}
)

// logProxyRefusal logs why a user was refused, once a minute per user: every request
// of an open screen is refused again.
func logProxyRefusal(user string, reason error) {
	proxyRefusalMu.Lock()
	defer proxyRefusalMu.Unlock()
	now := time.Now()
	if now.Sub(proxyRefusalLast[user]) < time.Minute {
		return
	}
	if len(proxyRefusalLast) >= 1000 {
		clear(proxyRefusalLast)
	}
	proxyRefusalLast[user] = now
	log.Printf("auth: refused the trusted proxy's user %q: %v", user, reason)
}
