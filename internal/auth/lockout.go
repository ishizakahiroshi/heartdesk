package auth

import (
	"strings"
	"sync"
	"time"
)

const (
	defaultLockoutThreshold = 5
	defaultLockoutDuration  = 15 * time.Minute
	// lockoutMaxEntries は lockout の表 1 つあたりの行数の上限（ロック中の行も数える）。
	// 満杯のときは新しい行を作らない。既にある行（ロックしていない本物のアカウントの行も）は
	// 追い出さない。追い出すと、知らない名前で表を埋めて失敗の回数を消し、総当たりを続けられるため。
	lockoutMaxEntries = 10000
	// lockoutPruneInterval は期限切れの行を掃除する間隔。表が満杯でもこの間隔より短くは掃除しない
	// （満杯の状態で 1 回の要求ごとに表の全件を走査させない）。
	lockoutPruneInterval = time.Minute
)

type lockoutState struct {
	Failures  int
	LockedAt  time.Time
	LockedTo  time.Time
	LastIP    string
	LastError time.Time
}

// LockoutManager はユーザー単位の失敗回数とロック状態を保持する。
//
// 行は 2 つの表に分けて持つ。
//   - users: 利用者の一覧にある名前（本物のアカウント）の行
//   - unknown: 利用者の一覧に無い名前の行
//
// 知らない名前をいくら送られても users の行は増えも減りもしないので、本物のアカウントの
// 失敗の回数が消されることはない。どちらの表も、満杯のときは新しい行を作らない（追い出さない）。
// 例外は、利用者の一覧で実在を確かめた名前のユーザー単独キーで、これは満杯でも作る
// （行の数は利用者の一覧の件数までなので、上限を掛けなくても増え続けない）。
// 知らない名前も同じ形のキーで数える（知っている名前とロックの掛かり方を変えない）。
type LockoutManager struct {
	mu        sync.RWMutex
	threshold int
	duration  time.Duration
	users     map[string]lockoutState
	unknown   map[string]lockoutState
	lastPrune time.Time
	// maxEntries は表 1 つあたりの行数の上限。0 なら lockoutMaxEntries。
	maxEntries int
	// userExists は名前が利用者の一覧にあるかを返す。nil なら全ての名前を一覧にあるものとして扱う。
	// m.mu を持たずに呼ぶ（利用者の一覧の側のロックと順序が絡まないように）。
	userExists func(username string) bool
}

var (
	lockoutOnce sync.Once
	lockoutMgr  *LockoutManager
)

// DefaultLockoutManager は共有マネージャを返す。
func DefaultLockoutManager() *LockoutManager {
	lockoutOnce.Do(func() {
		lockoutMgr = &LockoutManager{
			threshold: defaultLockoutThreshold,
			duration:  defaultLockoutDuration,
			users:     map[string]lockoutState{},
			unknown:   map[string]lockoutState{},
			userExists: func(username string) bool {
				_, ok := DefaultStore().GetUser(username)
				return ok
			},
		}
	})
	return lockoutMgr
}

// tableFor は username の行を置く表を返す（m.mu 保持下で呼ぶこと。known は m.mu の外で求めた値）。
func (m *LockoutManager) tableFor(known bool) map[string]lockoutState {
	if m.users == nil {
		m.users = map[string]lockoutState{}
	}
	if m.unknown == nil {
		m.unknown = map[string]lockoutState{}
	}
	if known {
		return m.users
	}
	return m.unknown
}

// isKnownUser は username が利用者の一覧にあるかを返す（m.mu を持たずに呼ぶこと）。
func (m *LockoutManager) isKnownUser(username string) bool {
	known, _ := m.lookupUser(username)
	return known
}

// lookupUser は username を置く表（known）と、利用者の一覧で実在を確かめたか（listed）を返す
// （m.mu を持たずに呼ぶこと）。userExists が nil のときは known=true・listed=false。
func (m *LockoutManager) lookupUser(username string) (known, listed bool) {
	if m.userExists == nil {
		return true, false
	}
	u := strings.TrimSpace(strings.ToLower(username))
	if u == "" {
		return false, false
	}
	if m.userExists(u) {
		return true, true
	}
	return false, false
}

func (m *LockoutManager) capacity() int {
	if m.maxEntries > 0 {
		return m.maxEntries
	}
	return lockoutMaxEntries
}

// IsLocked は現在ロック中かを返す。
//
// 複合キー（username+ip）に加えてユーザー単独キーの
// フォールバックも判定する。IP が trustedProxy 経由で偽装されても（あるいは
// 取得できなくても）ユーザー単独キーでロックが成立するため、IP 単独依存をやめる。
func (m *LockoutManager) IsLocked(username, ip string, now time.Time) bool {
	keys := lockoutKeys(username, ip)
	if len(keys) == 0 {
		return false
	}
	known := m.isKnownUser(username)
	m.mu.Lock()
	defer m.mu.Unlock()
	table := m.tableFor(known)
	for _, key := range keys {
		if lockedLocked(table, key, now) {
			return true
		}
	}
	return false
}

// IsUserLocked は、どの IP から来てもログインできない状態（利用者の名前だけで数えたロック）かを返す。
// 利用者管理の画面のように、相手の IP が無い所で使う。
func (m *LockoutManager) IsUserLocked(username string, now time.Time) bool {
	key := userLockoutKey(username)
	if key == "" {
		return false
	}
	known := m.isKnownUser(username)
	m.mu.Lock()
	defer m.mu.Unlock()
	table := m.tableFor(known)
	// IP を取れなかった失敗は、IP が空の複合キーで数えられている。
	return lockedLocked(table, key, now) || lockedLocked(table, lockoutKey(username, ""), now)
}

// lockedLocked は単一キーのロック状態を判定する（m.mu 保持下で呼ぶこと）。
func lockedLocked(table map[string]lockoutState, key string, now time.Time) bool {
	if key == "" {
		return false
	}
	state, ok := table[key]
	if !ok {
		return false
	}
	// まだロックされていない（失敗が閾値に達する前）の状態では、失敗回数をここで消さない。
	// LockedTo がゼロ値のまま now.After を比べると常に真になり、ログインのたびに失敗回数が 0 に
	// 戻って閾値に届かず、ロックが一度も発動しなかった。
	if state.LockedTo.IsZero() {
		return false
	}
	if now.After(state.LockedTo) {
		state.Failures = 0
		state.LockedAt = time.Time{}
		state.LockedTo = time.Time{}
		table[key] = state
		return false
	}
	return !state.LockedTo.IsZero()
}

// RegisterFailure は失敗を記録し、ロック状態を返す。
//
// 複合キー（username+ip）とユーザー単独キーの両方に
// 失敗を記録する。返り値はいずれかがロック済みなら locked=true、remaining は
// 全キー中で最小の残回数とする。
func (m *LockoutManager) RegisterFailure(username, ip string, now time.Time) (locked bool, remaining int) {
	keys := lockoutKeys(username, ip)
	if len(keys) == 0 {
		return false, m.threshold
	}
	known, listed := m.lookupUser(username)
	hasUser := strings.TrimSpace(username) != ""
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	table := m.tableFor(known)
	locked = false
	remaining = m.threshold
	// ユーザー単独キーを先に記録する（表の空きが 1 行だけのとき、IP を変えても効く方を優先する）。
	for i := len(keys) - 1; i >= 0; i-- {
		// 利用者の一覧で実在を確かめた名前の、IP によらないキー（keys の最後）は上限を掛けずに作る。
		// この行の数は利用者の一覧の件数で決まり、外から増やせない。上限は IP ごとの複合キーにだけ掛かるので、
		// ほかの本物のアカウントの複合キーで表が満杯でも、ロックが効かなくなることはない。
		bounded := !(listed && hasUser && i == len(keys)-1)
		l, rem := m.registerFailureLocked(table, keys[i], ip, now, bounded)
		if l {
			locked = true
		}
		if rem < remaining {
			remaining = rem
		}
	}
	return locked, remaining
}

// pruneLocked は期限を過ぎた行を消す（m.mu 保持下で呼ぶこと）。
// 消すのは、ロックの時間を過ぎた行と、未ロックで最後の失敗から duration を過ぎた行だけ。
// 期限内の行は、表が満杯でも消さない。掃除は lockoutPruneInterval に 1 回まで。
func (m *LockoutManager) pruneLocked(now time.Time) {
	if !m.lastPrune.IsZero() && now.Sub(m.lastPrune) < lockoutPruneInterval {
		return
	}
	m.lastPrune = now
	for _, table := range []map[string]lockoutState{m.users, m.unknown} {
		for k, s := range table {
			if !s.LockedTo.IsZero() {
				if now.After(s.LockedTo) {
					delete(table, k)
				}
				continue
			}
			if now.Sub(s.LastError) > m.duration {
				delete(table, k)
			}
		}
	}
}

// registerFailureLocked は単一キーへ失敗を記録する（m.mu 保持下で呼ぶこと）。
// bounded が真で、行がまだ無く表が満杯のときは、行を作らない（既にある行は追い出さない）。
func (m *LockoutManager) registerFailureLocked(table map[string]lockoutState, key, ip string, now time.Time, bounded bool) (locked bool, remaining int) {
	state, exists := table[key]
	if bounded && !exists && len(table) >= m.capacity() {
		return false, m.threshold
	}
	if !state.LockedTo.IsZero() && now.Before(state.LockedTo) {
		return true, 0
	}
	if !state.LockedTo.IsZero() && now.After(state.LockedTo) {
		state = lockoutState{}
	}
	state.Failures++
	state.LastIP = strings.TrimSpace(ip)
	state.LastError = now
	if state.Failures >= m.threshold {
		state.LockedAt = now
		state.LockedTo = now.Add(m.duration)
		table[key] = state
		return true, 0
	}
	table[key] = state
	return false, m.threshold - state.Failures
}

// entryCount は 2 つの表の行数の合計を返す（テストと監視用）。
func (m *LockoutManager) entryCount() (users, unknown int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users), len(m.unknown)
}

// RegisterSuccess は成功時に失敗回数をリセットする。
//
// 成功した IP の行だけでなく、その利用者のほかの IP の複合キーも消す（Unlock と同じ消し方）。
// 成功した IP の行だけを消すと、「IP を替えて失敗 → 別の IP で成功」を繰り返して自分の行を
// 表に溜め、ほかの本物のアカウントの行を作れなくできた。ユーザー単独キーは従来どおり消すので、
// ほかの IP の行を消しても総当たりに使える回数は増えない。
func (m *LockoutManager) RegisterSuccess(username, ip string) {
	keys := lockoutKeys(username, ip)
	if len(keys) == 0 {
		return
	}
	m.mu.Lock()
	for _, key := range keys {
		delete(m.users, key)
		delete(m.unknown, key)
	}
	m.deleteUserRowsLocked(username)
	m.mu.Unlock()
}

// deleteUserRowsLocked は username に紐づく全 IP の行（複合キー・ユーザー単独キー）を消す
// （m.mu 保持下で呼ぶこと）。username が空なら何もしない。
func (m *LockoutManager) deleteUserRowsLocked(username string) {
	u := strings.TrimSpace(strings.ToLower(username))
	if u == "" {
		return
	}
	prefix := u + "\x00"
	for _, table := range []map[string]lockoutState{m.users, m.unknown} {
		for k := range table {
			if strings.HasPrefix(k, prefix) {
				delete(table, k)
			}
		}
	}
}

// Unlock は管理者手動解除。指定ユーザーに紐づく全 IP のロックエントリのみを削除する。
// （従来は全ユーザーのエントリを削除していたバグを修正）
func (m *LockoutManager) Unlock(username string) {
	if strings.TrimSpace(username) == "" {
		return
	}
	m.mu.Lock()
	m.deleteUserRowsLocked(username)
	m.mu.Unlock()
}

// lockoutKey はユーザー単位 + IP 単位の複合キーを返す。
// 旧実装は IP 単独キーだったため、同一 IP からの別ユーザーへの試行でカウンタが
// 共有され、無関係なユーザーが巻き添えロックされる問題があった。複合キー化で解消する。
// なお、多数の IP を使った単一ユーザーへの分散攻撃は per-IP 方式の本質的限界であり、
// 上位レイヤのレート制限 / CAPTCHA で対処する（本関数の責務外）。
func lockoutKey(username, ip string) string {
	u := strings.TrimSpace(strings.ToLower(username))
	ipv := strings.TrimSpace(ip)
	if u == "" && ipv == "" {
		return ""
	}
	return u + "\x00" + ipv
}

// lockoutKeys は失敗カウントに使うキー一覧を返す。
//
// 複合キー（username+ip）に加え、username が判明している
// 場合はユーザー単独キーも返す。IP が偽装/欠落しても username 単独でロックが成立し、
// IP 単独依存をやめる。ユーザー単独キーは複合キー（ip 空時の "u\x00"）と衝突しないよう
// 別サフィックスを付ける。
//
// Unlock は接頭辞 "u\x00" で削除するため、両キーともこの接頭辞で始まる必要がある。
func lockoutKeys(username, ip string) []string {
	u := strings.TrimSpace(strings.ToLower(username))
	ipv := strings.TrimSpace(ip)
	keys := make([]string, 0, 2)
	if k := lockoutKey(username, ip); k != "" {
		keys = append(keys, k)
	}
	if u != "" && ipv != "" {
		// ユーザー単独フォールバック（IP がある場合のみ複合キーと別に追加）。
		keys = append(keys, userLockoutKey(username))
	}
	return keys
}

// userLockoutKey は IP によらないユーザー単独キーを返す。username が空なら空文字。
func userLockoutKey(username string) string {
	u := strings.TrimSpace(strings.ToLower(username))
	if u == "" {
		return ""
	}
	return u + "\x00\x00user"
}
