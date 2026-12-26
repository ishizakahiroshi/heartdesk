package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// 同じ利用者へのログインを同時にたくさん送っても、照合できる回数は lockout の上限までに限られる。
// 上限の後に届いた要求は、正しいパスワードでも入れない。利用者の一覧に無い名前でも同じように断る。
func TestConcurrentLoginsStayWithinLockoutLimit(t *testing.T) {
	const password = "synthetic-password"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "nobody"} {
		t.Run(username, func(t *testing.T) {
			h := testHTTPHandler(t)
			user := syntheticMonitorUser("alice")
			user.PasswordHash = hash
			_, sessionMgr := useNCSessionTestDefaults(t, map[string]User{"alice": user})
			useTOTPTestManager(t)
			useLockoutTestManager(t)
			if err := os.MkdirAll(filepath.Dir(LoginLogResolvedPath()), 0o750); err != nil {
				t.Fatal(err)
			}

			login := func(pw string) {
				form := url.Values{"username": {username}, "password": {pw}, "csrf_token": {"synthetic"}}
				r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.AddCookie(&http.Cookie{Name: configuredCSRFCookieName(), Value: "synthetic"})
				h.Login(httptest.NewRecorder(), r)
			}
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < 4*defaultLockoutThreshold; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					login("wrong")
				}()
			}
			close(start)
			wg.Wait()
			login(password)

			logged, err := os.ReadFile(LoginLogResolvedPath())
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(string(logged), `"bad_credential"`); got != defaultLockoutThreshold {
				t.Errorf("passwords checked = %d, want %d (the lockout limit)", got, defaultLockoutThreshold)
			}
			if got := len(sessionMgr.sessions); got != 0 {
				t.Errorf("sessions = %d, want 0 after the lockout", got)
			}
		})
	}
}
