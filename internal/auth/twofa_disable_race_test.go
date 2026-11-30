package auth

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// 2FA を切るときのコードを同時にたくさん送っても、照合できる回数は lockout の上限までに限られる。
// 「ロック中か」「照合」「失敗を数える」の間に別の要求が割り込むと、全員がロック前の判定を
// 通り抜けて、上限を超える回数のコードを試せてしまう。
func TestDisableTOTPWithCodeConcurrentAttemptsStayWithinLimit(t *testing.T) {
	m := useTOTPTestManager(t)
	useLockoutTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	good := codeFor(t, secret, time.Now())
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}

	// 照合の直前で少し待たせ、要求どうしが重なる時間を作る。
	old := totpDisableBeforeVerifyHook
	totpDisableBeforeVerifyHook = func() { time.Sleep(20 * time.Millisecond) }
	t.Cleanup(func() { totpDisableBeforeVerifyHook = old })

	const attempts = 4 * defaultLockoutThreshold
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		checked int
	)
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			err := DisableTOTPWithCode("alice", wrong, "192.0.2.1")
			if errors.Is(err, ErrTOTPCodeInvalid) {
				mu.Lock()
				checked++
				mu.Unlock()
			} else if !errors.Is(err, ErrTOTPDisableLocked) {
				t.Errorf("attempt %d: err = %v, want ErrTOTPCodeInvalid or ErrTOTPDisableLocked", i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if checked > defaultLockoutThreshold {
		t.Fatalf("codes checked = %d, want at most %d (the lockout limit)", checked, defaultLockoutThreshold)
	}
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled with wrong codes")
	}
	if err := DisableTOTPWithCode("alice", good, "192.0.2.1"); !errors.Is(err, ErrTOTPDisableLocked) {
		t.Fatalf("after the limit: err = %v, want ErrTOTPDisableLocked", err)
	}
}
