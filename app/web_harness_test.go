package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
)

// inChildProcess は、同じテストを子プロセスで実行する（runtime は 1 プロセスに 1 つだけのため）。
// 親では子の結果を見て false を返し、子では true を返す。
func inChildProcess(t *testing.T) bool {
	t.Helper()
	const env = "HEARTDESK_TEST_CHILD"
	if os.Getenv(env) == t.Name() {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), env+"="+t.Name())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

// webHarness は、標準の組み立て（app.New）の Handler へ、ブラウザと同じ形の要求を送る。
type webHarness struct {
	t       *testing.T
	rt      *app.Runtime
	baseDir string
}

func newWebHarness(t *testing.T, opts app.Options) *webHarness {
	t.Helper()
	for _, dir := range []string{"config", "log"} {
		if err := os.MkdirAll(filepath.Join(opts.BaseDir, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := app.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	if err := rt.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &webHarness{t: t, rt: rt, baseDir: opts.BaseDir}
}

func (h *webHarness) do(r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("User-Agent", "synthetic")
	w := httptest.NewRecorder()
	h.rt.Handler().ServeHTTP(w, r)
	return w
}

func (h *webHarness) addUser(name, role, tenant, password string, screens ...string) {
	h.t.Helper()
	if err := auth.DefaultStore().AddUserWithTenant(name, name, role, password, tenant); err != nil {
		h.t.Fatal(err)
	}
	if err := auth.DefaultStore().UpdateAccessScreens(name, screens); err != nil {
		h.t.Fatal(err)
	}
}

// login はログインし、入れたらセッション ID を、入れなければ空文字を返す。
func (h *webHarness) login(user, password string) (string, *httptest.ResponseRecorder) {
	form := url.Values{"username": {user}, "password": {password}, "csrf_token": {"synthetic"}}
	r := httptest.NewRequest(http.MethodPost, "http://example.com/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "example_csrf", Value: "synthetic"})
	w := h.do(r)
	for _, c := range w.Result().Cookies() {
		if c.Name == "example_session" {
			return c.Value, w
		}
	}
	return "", w
}

func (h *webHarness) get(session, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
	r.AddCookie(&http.Cookie{Name: "example_session", Value: session})
	return h.do(r)
}

func (h *webHarness) post(session, path, contentType, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	s, ok := auth.DefaultSessionManager().Get(session)
	if !ok {
		h.t.Fatal("no session")
	}
	r := httptest.NewRequest(http.MethodPost, "http://example.com"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	r.Header.Set("X-CSRF-Token", s.CSRFToken)
	r.AddCookie(&http.Cookie{Name: "example_session", Value: session})
	r.AddCookie(&http.Cookie{Name: "example_csrf", Value: s.CSRFToken})
	return h.do(r)
}

func (h *webHarness) postForm(session, path string, form url.Values) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.post(session, path, "application/x-www-form-urlencoded", form.Encode())
}

func (h *webHarness) postJSON(session, path string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.post(session, path, "application/json", string(raw))
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, want int, what string) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("%s: status = %d, want %d: %.300s", what, w.Code, want, w.Body.String())
	}
}
