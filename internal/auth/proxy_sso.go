package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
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
	if _, ok := trustedProxySession(r); !ok {
		return ""
	}
	prefix := strings.TrimSpace(r.Header.Get(HeaderProxyPathPrefix))
	if !proxyPathPrefixRe.MatchString(prefix) {
		return ""
	}
	return prefix
}

// trustedProxySession authenticates a request coming from a loopback reverse
// proxy that proves possession of the shared secret in HEARTDESK_TRUSTED_PROXY_KEY_FILE.
// Disabled completely unless HEARTDESK_TRUSTED_PROXY_KEY_FILE is configured.
func trustedProxySession(r *http.Request) (Session, bool) {
	key, ok := loadTrustedProxyKey()
	if !ok {
		return Session{}, false
	}
	if !isLoopbackRemoteAddr(r.RemoteAddr) {
		return Session{}, false
	}
	presented := strings.TrimSpace(r.Header.Get(HeaderProxyKey))
	if len(presented) == 0 || subtle.ConstantTimeCompare([]byte(presented), key) != 1 {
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
	}, true
}
