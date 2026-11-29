package auth

import (
	"fmt"
	"testing"
	"time"
)

// 件数の上限を超えたら古い未ロックの行から追い出し、ロック中の行は残す。
func TestLockoutCapsEntriesKeepingLocked(t *testing.T) {
	m := newTestLockoutManager()
	now := time.Now()
	for i := 0; i < defaultLockoutThreshold; i++ {
		m.RegisterFailure("victim", "203.0.113.20", now)
	}
	for i := 0; i < lockoutMaxEntries; i++ {
		m.RegisterFailure(fmt.Sprintf("u%d", i), "203.0.113.21", now.Add(time.Duration(i)*time.Millisecond))
	}
	m.mu.RLock()
	n := len(m.users)
	m.mu.RUnlock()
	if n > lockoutMaxEntries {
		t.Fatalf("lockout entries exceed the cap: %d > %d", n, lockoutMaxEntries)
	}
	if !m.IsLocked("victim", "198.51.100.1", now.Add(time.Second)) {
		t.Fatal("a locked entry was evicted by the cap")
	}
}

// 長い User・UA はログイン履歴に書く前に切り詰める。
func TestTruncateRunes(t *testing.T) {
	if got := truncateRunes("あいうえお", 3); got != "あいう" {
		t.Fatalf("truncateRunes = %q", got)
	}
	if got := truncateRunes("abc", 5); got != "abc" {
		t.Fatalf("truncateRunes = %q", got)
	}
}
