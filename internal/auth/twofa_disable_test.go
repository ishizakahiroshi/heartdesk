package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// Q14 / U2-S5: 2FA を切るときは、認証アプリの 6 桁のコードが要る。
func TestSettings2FADisableRequiresCode(t *testing.T) {
	h := settingsTestHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	useLockoutTestManager(t)
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	alice := syntheticMonitorUser("alice")

	post := func(form url.Values) {
		w := httptest.NewRecorder()
		form.Set("action", "disable")
		h.Settings2FA(w, sessionRequest(t, sessionMgr, alice, http.MethodPost, "/settings/2fa", form))
	}

	post(url.Values{})
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled without a code")
	}
	good := codeFor(t, secret, time.Now())
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}
	post(url.Values{"totp_code": {wrong}})
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled with a wrong code")
	}
	post(url.Values{"totp_code": {good}})
	if m.IsEnabled("alice") {
		t.Fatal("2FA should be disabled with the correct code")
	}
}

// Q14 / U2-S5: 2FA を切るときのコードの照合にも、ログインと同じ回数制限が掛かる。
func TestSettings2FADisableCodeIsRateLimited(t *testing.T) {
	h := settingsTestHandler(t)
	_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": syntheticMonitorUser("alice")})
	useLockoutTestManager(t)
	m := useTOTPTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	alice := syntheticMonitorUser("alice")
	good := codeFor(t, secret, time.Now())
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}

	for i := 0; i < defaultLockoutThreshold; i++ {
		w := httptest.NewRecorder()
		h.Settings2FA(w, sessionRequest(t, sessionMgr, alice, http.MethodPost, "/settings/2fa", url.Values{"action": {"disable"}, "totp_code": {wrong}}))
	}
	w := httptest.NewRecorder()
	h.Settings2FA(w, sessionRequest(t, sessionMgr, alice, http.MethodPost, "/settings/2fa", url.Values{"action": {"disable"}, "totp_code": {good}}))
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled after the failure limit was reached")
	}
}

// Q14 / U2-S5: DisableTOTPWithCode はコードの使い回しを断り、ロック中は照合しない。
func TestDisableTOTPWithCode(t *testing.T) {
	m := useTOTPTestManager(t)
	lm := useLockoutTestManager(t)
	secret, _ := GenerateTOTPSecret()
	m.SetSecret("alice", secret, true)
	now := time.Now()
	code := codeFor(t, secret, now)

	// ログインで使ったコードは、2FA を切るのに使い回せない。
	if !m.Verify("alice", code, now) {
		t.Fatal("login verify failed")
	}
	if err := DisableTOTPWithCode("alice", code, "192.0.2.1"); !errors.Is(err, ErrTOTPCodeInvalid) {
		t.Fatalf("replayed code: err = %v, want ErrTOTPCodeInvalid", err)
	}
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled with a replayed code")
	}
	if err := DisableTOTPWithCode("alice", "", "192.0.2.1"); !errors.Is(err, ErrTOTPCodeInvalid) {
		t.Fatalf("empty code: err = %v, want ErrTOTPCodeInvalid", err)
	}

	for i := 0; i < defaultLockoutThreshold; i++ {
		lm.RegisterFailure("alice", "192.0.2.1", time.Now())
	}
	next := codeFor(t, secret, now.Add(totpPeriod*time.Second))
	if err := DisableTOTPWithCode("alice", next, "192.0.2.1"); !errors.Is(err, ErrTOTPDisableLocked) {
		t.Fatalf("locked: err = %v, want ErrTOTPDisableLocked", err)
	}
	if !m.IsEnabled("alice") {
		t.Fatal("2FA was disabled while locked")
	}
}

// Q14: 2FA が有効でない利用者には、切る操作は何もせず ErrTOTPNotEnabled を返す。
func TestDisableTOTPWithCodeNotEnabled(t *testing.T) {
	useTOTPTestManager(t)
	useLockoutTestManager(t)
	if err := DisableTOTPWithCode("alice", "123456", "192.0.2.1"); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Fatalf("err = %v, want ErrTOTPNotEnabled", err)
	}
}
