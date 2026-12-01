package config

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// blockingLoader は tenant "slow" の読み込みを release が閉じるまで止める。
// 読み込みに入ったら entered へ 1 回知らせる。
func blockingLoader(t *testing.T, calls *int32) (entered chan struct{}, release func()) {
	t.Helper()
	entered = make(chan struct{}, 16)
	gate := make(chan struct{})
	SetRuntimeLoader(func(tenant string) (*AppConfig, error) {
		if tenant == "slow" {
			atomic.AddInt32(calls, 1)
			entered <- struct{}{}
			<-gate
		}
		return &AppConfig{TenantID: tenant}, nil
	})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() {
		release()
		SetRuntimeLoader(nil)
		ReloadConfigCache()
	})
	return entered, release
}

// あるテナントの読み込みが遅くても、キャッシュ済みの別テナントの要求は待たされない。
func TestSlowTenantLoadDoesNotBlockCachedTenants(t *testing.T) {
	var calls int32
	entered, release := blockingLoader(t, &calls)
	if _, err := CachedAppConfigForTenant("fast"); err != nil {
		t.Fatal(err)
	}

	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		_, _ = CachedAppConfigForTenant("slow")
	}()
	<-entered

	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		_, _ = CachedAppConfigForTenant("fast")
	}()
	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		release()
		<-slowDone
		t.Fatal("a cached tenant waited for another tenant's config load")
	}
	release()
	<-slowDone
}

// 同じテナントを同時に求めても、読み込みは 1 回だけで、全員が同じ結果を受け取る。
func TestConcurrentLoadsOfOneTenantShareOneCall(t *testing.T) {
	var calls int32
	entered, release := blockingLoader(t, &calls)

	const n = 8
	results := make([]*AppConfig, n)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0], _ = CachedAppConfigForTenant("slow")
	}()
	<-entered
	for i := 1; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = CachedAppConfigForTenant("slow")
		}(i)
	}
	time.Sleep(50 * time.Millisecond)
	release()
	wg.Wait()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("loader called %d times, want 1", got)
	}
	for i, r := range results {
		if r == nil || r != results[0] {
			t.Fatalf("result %d differs from the shared load", i)
		}
	}
}

// 読み込み中に ReloadConfigCache が走ったら、その読み込みの結果は新しいキャッシュへ入れない。
func TestReloadDuringLoadDoesNotStoreStaleConfig(t *testing.T) {
	var calls int32
	entered, release := blockingLoader(t, &calls)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = CachedAppConfigForTenant("slow")
	}()
	<-entered
	reloaded := make(chan struct{})
	go func() {
		ReloadConfigCache()
		close(reloaded)
	}()
	select {
	case <-reloaded:
	case <-time.After(2 * time.Second):
		release()
		<-done
		t.Fatal("ReloadConfigCache waited for a config load")
	}
	release()
	<-done
	if IsAppConfigCached("slow") {
		t.Fatal("a load that started before ReloadConfigCache was stored after it")
	}
}
