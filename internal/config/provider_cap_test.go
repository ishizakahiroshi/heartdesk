package config

import (
	"fmt"
	"testing"
)

// テナント設定のキャッシュは appConfigCacheMax を超えて増えない。満杯でも設定は返し、
// 既にキャッシュにあるテナントは追い出さない。
func TestAppConfigCacheIsCapped(t *testing.T) {
	SetRuntimeLoader(func(tenant string) (*AppConfig, error) {
		return &AppConfig{TenantID: tenant}, nil
	})
	t.Cleanup(func() {
		SetRuntimeLoader(nil)
		ReloadConfigCache()
	})
	if _, err := CachedAppConfigForTenant("first"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < appConfigCacheMax+50; i++ {
		cfg, err := CachedAppConfigForTenant(fmt.Sprintf("t%d", i))
		if err != nil || cfg == nil {
			t.Fatalf("tenant %d: cfg=%v err=%v", i, cfg, err)
		}
	}
	if n := appConfigCacheLen(); n > appConfigCacheMax {
		t.Fatalf("config cache exceeds the cap: %d > %d", n, appConfigCacheMax)
	}
	if !IsAppConfigCached("first") {
		t.Fatal("a cached tenant was evicted when the cache filled up")
	}
}

// SetRuntimeLoader は TenantExists の確認を外し、確認が無いときはどのテナントも真にしない。
func TestRuntimeTenantExistsIsClearedByLoader(t *testing.T) {
	SetRuntimeLoader(func(string) (*AppConfig, error) { return &AppConfig{}, nil })
	SetRuntimeTenantExists(func(tenant string) bool { return tenant == "alpha" })
	t.Cleanup(func() {
		SetRuntimeLoader(nil)
		ReloadConfigCache()
	})
	if !RuntimeTenantExists("alpha") || RuntimeTenantExists("beta") || RuntimeTenantExists("") {
		t.Fatal("RuntimeTenantExists does not follow the installed hook")
	}
	SetRuntimeLoader(func(string) (*AppConfig, error) { return &AppConfig{}, nil })
	if RuntimeTenantExists("alpha") {
		t.Fatal("SetRuntimeLoader kept the previous TenantExists hook")
	}
}
