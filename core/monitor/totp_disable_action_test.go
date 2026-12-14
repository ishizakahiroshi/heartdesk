package monitor

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// syntheticTOTPCode は RFC 6238（SHA-1・6 桁・30 秒）で、テスト用の秘密鍵からコードを作る。
func syntheticTOTPCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := int(sum[len(sum)-1] & 0x0f)
	v := (int(sum[off])&0x7f)<<24 | int(sum[off+1])<<16 | int(sum[off+2])<<8 | int(sum[off+3])
	return fmt.Sprintf("%06d", v%1000000)
}

// Q14: プロフィールの 2FA タブ（?api=totp_disable）でも、2FA を切るには認証アプリのコードが要る。
func TestMonitorTOTPDisableRequiresCode(t *testing.T) {
	if os.Getenv("HEARTDESK_TEST_MONITOR_TOTP_DISABLE") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMonitorTOTPDisableRequiresCode$")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_MONITOR_TOTP_DISABLE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	root := t.TempDir()
	heartdesk.ConfigureEnvironment(map[string]string{"HEARTDESK_BASE_DIR": root, "HEARTDESK_CONFIG_DIR": filepath.Join(root, "config"), "HEARTDESK_USERS_TOML": filepath.Join(root, "config", "users.toml")})
	if err := os.MkdirAll(filepath.Join(root, "config"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.AppConfig{}
	cfg.Cards.DefaultMode = "full"
	h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)

	const username = "vendor_staff"
	if err := auth.DefaultStore().AddUser(username, username, username, "synthetic-password"); err != nil {
		t.Fatal(err)
	}
	u, _ := auth.DefaultStore().GetUser(username)
	u.AccessScreens = []string{"monitor"}
	s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", cfg.Cards, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	mgr := auth.DefaultTOTPManager()
	mgr.SetSecret(username, secret, true)

	post := func(code string, send bool) int {
		form := url.Values{}
		if send {
			form.Set("totp_code", code)
		}
		req := httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=totp_disable", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "192.0.2.1:1"
		req.Header.Set("User-Agent", "synthetic-client")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("X-CSRF-Token", s.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: s.ID})
		req.AddCookie(&http.Cookie{Name: "heartdesk_csrf", Value: s.CSRFToken})
		w := httptest.NewRecorder()
		middleware.RequireScreen(auth.ScreenMonitor)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.dispatchAction(w, r, "totp_disable") })).ServeHTTP(w, req)
		return w.Code
	}

	now := time.Now()
	good := syntheticTOTPCode(t, secret, now)
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}

	if code := post("", false); code == http.StatusOK || !mgr.IsEnabled(username) {
		t.Fatalf("2FA was disabled without a code (status %d)", code)
	}
	if code := post(wrong, true); code == http.StatusOK || !mgr.IsEnabled(username) {
		t.Fatalf("2FA was disabled with a wrong code (status %d)", code)
	}
	if code := post(good, true); code != http.StatusOK || mgr.IsEnabled(username) {
		t.Fatalf("2FA should be disabled with the correct code (status %d, enabled %v)", code, mgr.IsEnabled(username))
	}
}
