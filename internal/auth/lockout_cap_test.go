package auth

import (
	"fmt"
	"testing"
	"time"
)

// newKnownUsersLockoutManager は、利用者の一覧に known の名前だけがある lockout を作る。
func newKnownUsersLockoutManager(maxEntries int, known ...string) *LockoutManager {
	set := map[string]bool{}
	for _, u := range known {
		set[u] = true
	}
	m := newTestLockoutManager()
	m.maxEntries = maxEntries
	m.userExists = func(u string) bool { return set[u] }
	return m
}

// loginAttemptFails は、ログイン処理（loginPostCredential）と同じ順序で 1 回の失敗を再現する。
// 先に IsLocked で確かめ、ロック中ならそこで断る（失敗は記録しない）。
// ロックしていなければ、パスワードの照合に失敗したものとして RegisterFailure を呼ぶ。
func loginAttemptFails(m *LockoutManager, user, ip string, now time.Time) (blocked, locked bool) {
	if m.IsLocked(user, ip, now) {
		return true, false
	}
	locked, _ = m.RegisterFailure(user, ip, now)
	return false, locked
}

// 存在しない名前で表を埋めても、本物のアカウントの失敗の回数は消えず、閾値でロックされる。
func TestLockoutUnknownNamesDoNotEraseKnownFailures(t *testing.T) {
	const capacity = 50
	m := newKnownUsersLockoutManager(capacity, "victim")
	now := time.Now()
	const ip = "203.0.113.20"

	for i := 1; i < defaultLockoutThreshold; i++ {
		if blocked, locked := loginAttemptFails(m, "victim", ip, now); blocked || locked {
			t.Fatalf("attempt %d: blocked=%v locked=%v before the threshold", i, blocked, locked)
		}
	}
	// 知らない名前を表の上限の何倍も送る（ログイン処理と同じ順序）。
	for i := 0; i < capacity*4; i++ {
		loginAttemptFails(m, fmt.Sprintf("ghost%d", i), "198.51.100.9", now.Add(time.Duration(i)*time.Millisecond))
	}
	users, unknown := m.entryCount()
	if unknown > capacity {
		t.Fatalf("unknown-name rows exceed the cap: %d > %d", unknown, capacity)
	}
	if users != 2 { // victim の複合キーとユーザー単独キー
		t.Fatalf("unknown names changed the known-account table: %d rows", users)
	}
	// 閾値の回数目でロックが掛かり、次の試行は別の IP からでも断られる。
	later := now.Add(time.Second)
	if blocked, locked := loginAttemptFails(m, "victim", "198.51.100.30", later); blocked || !locked {
		t.Fatalf("threshold attempt: blocked=%v locked=%v, want the account to lock", blocked, locked)
	}
	if blocked, _ := loginAttemptFails(m, "victim", "198.51.100.31", later); !blocked {
		t.Fatal("the account was not locked after the threshold")
	}
}

// 表が満杯のとき、新しい行は作らず、既にある行（ロックしていない行も）は追い出さない。
func TestLockoutFullTableRefusesNewRowsWithoutEvicting(t *testing.T) {
	const capacity = 10
	m := newTestLockoutManager() // userExists が nil: 全ての名前を一覧にあるものとして扱う
	m.maxEntries = capacity
	now := time.Now()

	m.RegisterFailure("alice", "203.0.113.1", now) // 2 行（複合キー・ユーザー単独キー）
	for i := 0; i < capacity; i++ {
		m.RegisterFailure(fmt.Sprintf("filler%d", i), "203.0.113.2", now.Add(time.Duration(i+1)*time.Millisecond))
	}
	users, _ := m.entryCount()
	if users > capacity {
		t.Fatalf("rows exceed the cap: %d > %d", users, capacity)
	}
	// alice の失敗の回数は残っていて、続きから数える。
	for i := 2; i <= defaultLockoutThreshold; i++ {
		locked, remaining := m.RegisterFailure("alice", "203.0.113.1", now.Add(time.Second))
		if i < defaultLockoutThreshold && (locked || remaining != defaultLockoutThreshold-i) {
			t.Fatalf("failure %d: locked=%v remaining=%d, the earlier failures were evicted", i, locked, remaining)
		}
		if i == defaultLockoutThreshold && !locked {
			t.Fatal("alice did not lock at the threshold")
		}
	}
}

// ロック中の行も上限に数え、ロックした名前を大量に作っても表は上限を超えない。
func TestLockoutLockedRowsAreCapped(t *testing.T) {
	const capacity = 20
	m := newKnownUsersLockoutManager(capacity)
	now := time.Now()
	for i := 0; i < capacity*3; i++ {
		user := fmt.Sprintf("ghost%d", i)
		for j := 0; j < defaultLockoutThreshold; j++ {
			loginAttemptFails(m, user, "198.51.100.40", now)
		}
	}
	users, unknown := m.entryCount()
	if users != 0 || unknown > capacity {
		t.Fatalf("rows exceed the cap with locked rows: users=%d unknown=%d cap=%d", users, unknown, capacity)
	}
}

// 表が満杯でも、期限切れの掃除は lockoutPruneInterval に 1 回までしか走らない。
func TestLockoutPruneKeepsIntervalWhenFull(t *testing.T) {
	const capacity = 5
	m := newKnownUsersLockoutManager(capacity)
	now := time.Now()
	for i := 0; i < capacity*2; i++ {
		m.RegisterFailure(fmt.Sprintf("ghost%d", i), "198.51.100.50", now)
	}
	m.mu.RLock()
	first := m.lastPrune
	m.mu.RUnlock()
	m.RegisterFailure("ghost-next", "198.51.100.50", now.Add(time.Second))
	m.mu.RLock()
	second := m.lastPrune
	m.mu.RUnlock()
	if !first.Equal(second) {
		t.Fatal("a full table was pruned again before the interval")
	}
	m.RegisterFailure("ghost-late", "198.51.100.50", now.Add(defaultLockoutDuration+lockoutPruneInterval+time.Second))
	_, unknown := m.entryCount()
	if unknown != 2 { // 期限切れが消え、ghost-late の 2 行だけが残る
		t.Fatalf("expired rows were not pruned after the interval: %d rows", unknown)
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
