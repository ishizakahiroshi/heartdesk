package auth

import (
	"fmt"
	"testing"
	"time"
)

// syntheticIP は合成の IPv6 アドレス（文書用の 2001:db8::/32）を返す。
func syntheticIP(i int) string {
	return fmt.Sprintf("2001:db8::%x", i+1)
}

// ほかの本物のアカウントの複合キーで users の表が満杯になっても、
// 本物のアカウントのユーザー単独キーは作られ、閾値でロックが掛かる（開く側に倒れない）。
func TestLockoutKnownUserLocksWhenUsersTableIsFull(t *testing.T) {
	const capacity = 12
	known := []string{"admin"}
	for i := 0; i < 10; i++ {
		known = append(known, fmt.Sprintf("member%d", i))
	}
	m := newKnownUsersLockoutManager(capacity, known...)
	now := time.Now()

	// 本物のアカウントが、IP を替えながら閾値の手前まで失敗して users の表を埋める。
	ipSeq := 0
	for i := 0; i < 10; i++ {
		user := fmt.Sprintf("member%d", i)
		for j := 0; j < defaultLockoutThreshold-1; j++ {
			loginAttemptFails(m, user, syntheticIP(ipSeq), now)
			ipSeq++
		}
	}
	if users, _ := m.entryCount(); users < capacity {
		t.Fatalf("setup: users table is not full: %d < %d", users, capacity)
	}

	// admin への総当たり。閾値の回数でロックが掛かり、その後は断られる。
	const ip = "2001:db8:ffff::1"
	blockedAt := -1
	for i := 1; i <= defaultLockoutThreshold*4; i++ {
		if blocked, _ := loginAttemptFails(m, "admin", ip, now.Add(time.Second)); blocked {
			blockedAt = i
			break
		}
	}
	if blockedAt != defaultLockoutThreshold+1 {
		t.Fatalf("admin was blocked at attempt %d, want %d (the full table must not disable the lockout)", blockedAt, defaultLockoutThreshold+1)
	}
	if !m.IsLocked("admin", "2001:db8:ffff::2", now.Add(2*time.Second)) {
		t.Fatal("admin is not locked from another IP after the threshold")
	}
}

// 成功したログインは、その利用者のほかの IP の行も消す。
// 「IP を替えて失敗 → 別の IP で成功」を繰り返しても、自分の行が表に溜まらない。
func TestLockoutSuccessClearsRowsFromOtherIPs(t *testing.T) {
	const capacity = 40
	m := newKnownUsersLockoutManager(capacity, "insider", "admin")
	now := time.Now()

	ipSeq := 0
	for cycle := 0; cycle < 20; cycle++ {
		for j := 0; j < defaultLockoutThreshold-1; j++ {
			if blocked, locked := loginAttemptFails(m, "insider", syntheticIP(ipSeq), now); blocked || locked {
				t.Fatalf("cycle %d: insider blocked=%v locked=%v before the threshold", cycle, blocked, locked)
			}
			ipSeq++
		}
		m.RegisterSuccess("insider", syntheticIP(ipSeq))
		ipSeq++
		if users, _ := m.entryCount(); users != 0 {
			t.Fatalf("cycle %d: %d rows of insider remain after a successful login", cycle, users)
		}
	}
}

// RegisterFailure は、表の空きが 1 行だけのとき、ユーザー単独キーに空きを使う。
// IP を替えて失敗を続けても、ユーザー単独キーで閾値に届いてロックが掛かる。
func TestLockoutFailureRecordsUserKeyFirstWhenOneSlotLeft(t *testing.T) {
	const capacity = 3
	m := newKnownUsersLockoutManager(capacity) // 知らない名前は unknown の表へ入る
	now := time.Now()

	m.RegisterFailure("ghost-a", "198.51.100.1", now) // 2 行（複合キー・ユーザー単独キー）
	if _, unknown := m.entryCount(); unknown != capacity-1 {
		t.Fatalf("setup: unknown rows = %d, want %d", unknown, capacity-1)
	}

	for i := 0; i < defaultLockoutThreshold; i++ {
		loginAttemptFails(m, "ghost-b", fmt.Sprintf("198.51.100.%d", 10+i), now)
	}
	if !m.IsLocked("ghost-b", "198.51.100.99", now) {
		t.Fatal("the last free row was not used for the user-only key; failures from changing IPs did not lock")
	}
}
