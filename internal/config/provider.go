package config

import (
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

var (
	appConfigCacheMu    sync.RWMutex
	appConfigCache      = map[string]*AppConfig{}
	runtimeLoader       func(string) (*AppConfig, error)
	runtimeTenantExists func(string) bool
	runtimeLoaderMu     sync.RWMutex
)

// SetRuntimeLoader installs the embedding application's tenant loader at startup.
// It clears the hook set by SetRuntimeTenantExists.
func SetRuntimeLoader(loader func(string) (*AppConfig, error)) {
	runtimeLoaderMu.Lock()
	runtimeLoader = loader
	runtimeTenantExists = nil
	runtimeLoaderMu.Unlock()
	appConfigCacheMu.Lock()
	defer appConfigCacheMu.Unlock()
	appConfigCache = map[string]*AppConfig{}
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
	full := len(appConfigCache) >= appConfigCacheMax && key != DefaultTenantID
	appConfigCacheMu.RUnlock()
	if ok {
		return cfg, nil
	}
	if full {
		// 満杯のときはキャッシュのロックを持たずに読み、保持しない（他のテナントの要求を待たせない）。
		return LoadAppConfigForTenant(key)
	}

	appConfigCacheMu.Lock()
	defer appConfigCacheMu.Unlock()
	// ロック取得中に他 goroutine が埋めた可能性を再確認（double-checked locking）。
	if cfg, ok := appConfigCache[key]; ok {
		return cfg, nil
	}
	loaded, err := LoadAppConfigForTenant(key)
	if err != nil {
		return nil, err
	}
	if len(appConfigCache) < appConfigCacheMax || key == DefaultTenantID {
		appConfigCache[key] = loaded
	}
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
	appConfigCache = map[string]*AppConfig{}
	appConfigCacheMu.Unlock()
}
