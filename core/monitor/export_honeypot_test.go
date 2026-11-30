package monitor

import (
	"html/template"
	"net/http"
	"net/http/httptest"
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
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// TestHoneypotExportHTTP は ?export=honeypot を Monitor の入口から通して確かめる。
//   - ?agent= の agent の記録を返し、テナント境界を通す
//   - 1 行の解析失敗でそのファイルの残りを捨てない
//   - 判定するカードは DL ボタンを置くカード（sec-honeypot-summary）
func TestHoneypotExportHTTP(t *testing.T) {
	// セッション・環境・カード登録はプロセス単位なので、既存の認可テストと同じく子プロセスで隔離する。
	if os.Getenv("HEARTDESK_TEST_HONEYPOT_EXPORT") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHoneypotExportHTTP$", "-test.timeout=90s")
		cmd.Env = append(os.Environ(), "HEARTDESK_TEST_HONEYPOT_EXPORT=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	root := t.TempDir()
	heartdesk.ConfigureEnvironment(map[string]string{
		"HEARTDESK_BASE_DIR":            root,
		"HEARTDESK_DATA_DIR":            filepath.Join(root, "data"),
		"HEARTDESK_CONFIG_DIR":          root,
		"HEARTDESK_USERS_TOML":          filepath.Join(root, "users.toml"),
		"HEARTDESK_SESSION_COOKIE_NAME": "heartdesk_session_v2",
	})
	ts := time.Now().Add(-time.Hour).Format(time.RFC3339)
	writeFile := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	month := time.Now().In(heartdesk.JST()).Format("200601")
	writeFile(filepath.Join(root, "data", "json", "honeypot", "honeypot_"+month+".jsonl"),
		`{"ts":"`+ts+`","ip":"203.0.113.21","method":"GET","path":"/.env","trigger":"dotfile"}`+"\n"+
			`{"ts":"`+ts+`","ip":`+"\n"+
			`{"ts":"`+ts+`","ip":"203.0.113.23","method":"GET","path":"/wp-login.php","trigger":"wordpress"}`+"\n")
	writeFile(filepath.Join(root, "data", "logs", "agents", "alpha-vps-host1", "honeypot.jsonl"),
		`{"ts":"`+ts+`","ip":"203.0.113.31","method":"GET","path":"/.git/config","trigger":"dotfile"}`+"\n")

	if err := auth.DefaultStore().AddUser("hp-reader", "Synthetic reader", "tenant_user", "synthetic-password"); err != nil {
		t.Fatal(err)
	}
	cfg := &config.AppConfig{}
	h := NewHandler(template.New(""), routing.Current(), config.SystemInfoData{}, cfg)
	protected := middleware.RequireScreen(auth.ScreenMonitor)(h)
	request := func(query string, modes map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?"+query, nil)
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("User-Agent", "synthetic-client")
		u, ok := auth.DefaultStore().GetUser("hp-reader")
		if !ok {
			t.Fatal("synthetic user missing")
		}
		u.AccessScreens = []string{"monitor"}
		s, err := auth.DefaultSessionManager().Create(u, "192.0.2.1", "synthetic-client", config.CardsConfig{DefaultMode: "full", Defaults: modes}, "alpha")
		if err != nil {
			t.Fatal(err)
		}
		defer auth.DefaultSessionManager().Delete(s.ID)
		r.AddCookie(&http.Cookie{Name: "heartdesk_session_v2", Value: s.ID})
		w := httptest.NewRecorder()
		protected.ServeHTTP(w, r)
		return w
	}

	t.Run("local keeps rows after a broken line", func(t *testing.T) {
		w := request("export=honeypot", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, "203.0.113.21") || !strings.Contains(body, "203.0.113.23") {
			t.Fatalf("rows after the broken line were dropped:\n%s", body)
		}
		if strings.Contains(body, "203.0.113.31") {
			t.Fatalf("local export contains the agent record:\n%s", body)
		}
	})
	t.Run("agent export returns the agent records", func(t *testing.T) {
		w := request("export=honeypot&agent=alpha-vps-host1", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, "203.0.113.31") {
			t.Fatalf("agent record missing:\n%s", body)
		}
		if strings.Contains(body, "203.0.113.21") || strings.Contains(body, "203.0.113.23") {
			t.Fatalf("agent export returned the local server records:\n%s", body)
		}
	})
	t.Run("agent of another tenant is refused", func(t *testing.T) {
		if w := request("export=honeypot&agent=beta-vps-host1", nil); w.Code != http.StatusForbidden {
			t.Fatalf("status=%d want 403", w.Code)
		}
	})
	t.Run("malformed agent is refused", func(t *testing.T) {
		if w := request("export=honeypot&agent=..%2Fhost", nil); w.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want 400", w.Code)
		}
	})
	t.Run("permission follows the card that has the button", func(t *testing.T) {
		if w := request("export=honeypot", map[string]string{navmeta.CardSecHoneypotAccess: "hidden"}); w.Code != http.StatusOK {
			t.Fatalf("summary visible, access hidden: status=%d want 200", w.Code)
		}
		if w := request("export=honeypot", map[string]string{navmeta.CardSecHoneypotSummary: "hidden"}); w.Code != http.StatusForbidden {
			t.Fatalf("summary hidden: status=%d want 403", w.Code)
		}
	})
}
