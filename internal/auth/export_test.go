package auth

import (
	"testing"
	"time"
)

// StubSessionUserLookupForTest は、username だけが有効な利用者として見つかる状態にする。
func StubSessionUserLookupForTest(t *testing.T, username string) {
	stubSessionUserLookup(t, map[string]userStub{username: {Exists: true}})
}

// AgeSessionCookieForTest は、ブラウザに渡した Cookie を d だけ古くする。
func AgeSessionCookieForTest(m *SessionManager, id string, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	s.cookieExpiresAt = s.cookieExpiresAt.Add(-d)
	m.sessions[id] = s
}
