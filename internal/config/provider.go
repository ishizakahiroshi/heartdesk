package config

import (
	"errors"
	"sync"
)

// AppConfig のプロセス内キャッシュ Provider。
//
// 従来 AgentReportHandler 等の高頻度経路が毎リクエストで LoadAppConfigForTenant を呼び、
// config.toml / secrets.toml / tenant config / tenant secrets を最大 4 回 DecodeFile し、
// vps/rental の *.agent.toml を filepath.Glob していた。これを tenantID→*AppConfig の
// プロセス内キャッシュに置き換え、ディスク I/O と secrets.toml の毎リクエスト読込露出を解消する。
//
// 設定変更時は ReloadConfigCache() で明示的にキャッシュを破棄する（SIGHUP ハンドラ等から呼ぶ）。

// appConfigCacheMax はキャッシュに持つテナント数の上限。満杯のときは読んだ設定を返すだけで
// キャッシュには足さない（既にあるテナントは追い出さない）。テナントの実在は別に確かめるが、
// 確かめ方が緩い構成でも、要求の数でメモリが増え続けないようにする。
const appConfigCacheMax = 1024

// appConfigCall は 1 つのテナントの読み込み中の呼び出し。同じテナントを同時に求めた
// 呼び出しは、これの終わりを待って同じ結果を使う（読み込みは 1 回だけ）。
type appConfigCall struct {
	done chan struct{}
	cfg  *AppConfig
	err  error
}

var errAppConfigLoadIncomplete = errors.New("config load did not complete")

var (
	appConfigCacheMu    sync.RWMutex
	appConfigCache      = map[string]*AppConfig{}
	appConfigInflight   = map[string]*appConfigCall{}
	appConfigGen        uint64
	runtimeLoader       func(string) (*AppConfig, error)
	runtimeTenantExists func(string) bool
	runtimeLoaderMu     sync.RWMutex
)

// resetAppConfigCacheLocked はキャッシュと読み込み中の記録を捨てる。appConfigCacheMu を持って呼ぶ。
// 世代を進めるので、捨てる前に始まった読み込みの結果は新しいキャッシュへ入らない。
func resetAppConfigCacheLocked() {
	appConfigCache = map[string]*AppConfig{}
	appConfigInflight = map[string]*appConfigCall{}
	appConfigGen++
}

// SetRuntimeLoader installs the embedding application's tenant loader at startup.
// It clears the hook set by SetRuntimeTenantExists.
func SetRuntimeLoader(loader func(string) (*AppConfig, error)) {
	runtimeLoaderMu.Lock()
	runtimeLoader = loader
	runtimeTenantExists = nil
	runtimeLoaderMu.Unlock()
	appConfigCacheMu.Lock()
	defer appConfigCacheMu.Unlock()
	resetAppConfigCacheLocked()
}

// SetRuntimeTenantExists installs the embedding application's tenant existence check
// (Options.TenantExists). A successful configuration load is not evidence that a
// tenant exists (a loader that wraps LoadConfig succeeds for any tenant ID), so the
// unauthenticated agent endpoints ask this hook instead. nil removes the hook.
func SetRuntimeTenantExists(exists func(string) bool) {
	runtimeLoaderMu.Lock()
	runtimeTenantExists = exists
	runtimeLoaderMu.Unlock()
}

// RuntimeTenantExists reports whether the hook set by SetRuntimeTenantExists accepts
// tenantID. It returns false when no hook is installed.
func RuntimeTenantExists(tenantID string) bool {
	runtimeLoaderMu.RLock()
	exists := runtimeTenantExists
	runtimeLoaderMu.RUnlock()
	if exists == nil || tenantID == "" {
		return false
	}
	return exists(tenantID)
}

// IsAppConfigCached reports whether tenantID is already in the cache. It never loads.
func IsAppConfigCached(tenantID string) bool {
	key := tenantID
	if key == "" {
		key = DefaultTenantID
	}
	appConfigCacheMu.RLock()
	defer appConfigCacheMu.RUnlock()
	_, ok := appConfigCache[key]
	return ok
}

// CachedAppConfigForTenant は tenantID 向け AppConfig をキャッシュ経由で返す。
// 未キャッシュの場合のみ LoadAppConfigForTenant でロードして保持する。
// 返した *AppConfig は共有されるため呼び出し側は変更してはならない（読み取り専用）。
func CachedAppConfigForTenant(tenantID string) (*AppConfig, error) {
	key := tenantID
	if key == "" {
		key = DefaultTenantID
	}

	appConfigCacheMu.RLock()
	cfg, ok := appConfigCache[key]
	appConfigCacheMu.RUnlock()
	if ok {
		return cfg, nil
	}

	appConfigCacheMu.Lock()
	// ロック取得中に他 goroutine が埋めた可能性を再確認（double-checked locking）。
	if cfg, ok := appConfigCache[key]; ok {
		appConfigCacheMu.Unlock()
		return cfg, nil
	}
	// 同じテナントを読み込み中なら、その結果を待つ（読み込みは 1 回だけ）。
	if c, ok := appConfigInflight[key]; ok {
		appConfigCacheMu.Unlock()
		<-c.done
		return c.cfg, c.err
	}
	if len(appConfigCache) >= appConfigCacheMax && key != DefaultTenantID {
		// 満杯のときは読んだ設定を返すだけで保持しない。
		appConfigCacheMu.Unlock()
		return LoadAppConfigForTenant(key)
	}
	c := &appConfigCall{done: make(chan struct{}), err: errAppConfigLoadIncomplete}
	appConfigInflight[key] = c
	gen := appConfigGen
	appConfigCacheMu.Unlock()

	// 読み込み（ディスク I/O・埋め込み側の loader）はキャッシュのロックの外で行う。
	// 読み込みが遅くても、キャッシュ済みの他テナントの要求と ReloadConfigCache を待たせない。
	defer func() {
		appConfigCacheMu.Lock()
		if appConfigInflight[key] == c {
			delete(appConfigInflight, key)
		}
		// 読み込み中に ReloadConfigCache / SetRuntimeLoader が走っていたら、古い結果は保持しない。
		if c.err == nil && gen == appConfigGen && (len(appConfigCache) < appConfigCacheMax || key == DefaultTenantID) {
			appConfigCache[key] = c.cfg
		}
		appConfigCacheMu.Unlock()
		close(c.done)
	}()
	loaded, err := LoadAppConfigForTenant(key)
	if err != nil {
		c.cfg, c.err = nil, err
		return nil, err
	}
	c.cfg, c.err = loaded, nil
	return loaded, nil
}

// appConfigCacheLen はキャッシュ中のテナント数を返す（テスト用）。
func appConfigCacheLen() int {
	appConfigCacheMu.RLock()
	defer appConfigCacheMu.RUnlock()
	return len(appConfigCache)
}

// ReloadConfigCache はキャッシュ済み AppConfig を全て破棄する。
// 次回 CachedAppConfigForTenant 呼び出し時に再ロードされる。
// 設定ファイル変更を反映したい場合（SIGHUP 等）に呼ぶ。
func ReloadConfigCache() {
	appConfigCacheMu.Lock()
	resetAppConfigCacheLocked()
	appConfigCacheMu.Unlock()
}
