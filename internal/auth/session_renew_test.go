package auth_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// 画面を使い続けている間は、残りが半分を切ったら Cookie を出し直す。サーバー側だけが延びて、
// ブラウザの Cookie が先に切れると、更新し続けている監視画面が途中でログアウトになる。
func TestSessionCookiesAreRenewedWhileInUse(t *testing.T) {
	auth.StubSessionUserLookupForTest(t, "alice")
	m := auth.DefaultSessionManager()
	s, err := m.Create(auth.User{Username: "alice", Role: "tenant_user", AccessScreens: []string{"monitor"}}, "192.0.2.1", "synthetic", config.CardsConfig{}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Delete(s.ID) })
	login := httptest.NewRecorder()
	m.SetCookie(login, httptest.NewRequest(http.MethodGet, "http://example.com/login", nil), s.ID)
	sessionCookie := login.Result().Cookies()[0]

	h := middleware.RequireScreen(auth.ScreenMonitor)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	poll := func() map[string]*http.Cookie {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/?api=wall_summary", nil)
		r.AddCookie(sessionCookie)
		r.AddCookie(&http.Cookie{Name: "heartdesk_csrf", Value: s.CSRFToken})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		out := map[string]*http.Cookie{}
		for _, c := range w.Result().Cookies() {
			out[c.Name] = c
		}
		return out
	}

	auth.AgeSessionCookieForTest(m, s.ID, m.TTL()/2-time.Minute)
	if got := poll(); len(got) != 0 {
		t.Fatalf("cookies were sent again before half of the lifetime: %v", got)
	}
	auth.AgeSessionCookieForTest(m, s.ID, 2*time.Minute)
	got := poll()
	for name, value := range map[string]string{sessionCookie.Name: s.ID, "heartdesk_csrf": s.CSRFToken} {
		c := got[name]
		if c == nil || c.Value != value || c.MaxAge != int(m.TTL().Seconds()) {
			t.Errorf("%s was not renewed with the same value and the full lifetime: %+v", name, c)
		}
	}
	if got := poll(); len(got) != 0 {
		t.Errorf("cookies were sent again right after the renewal: %v", got)
	}
	m.Delete(s.ID)
	r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/", nil)
	r.AddCookie(sessionCookie)
	w := httptest.NewRecorder()
	auth.RenewSessionCookies(w, r)
	if c := w.Result().Cookies(); len(c) != 0 {
		t.Errorf("a cookie was sent for a deleted session: %v", c)
	}
}

// 入口を通った要求の途中でセッションが切れても（設定の変更・ログアウト）、その要求の中の判定は
// 入口で確かめたセッションで最後まで行う。次の要求は入口で断る。
func TestSessionStaysTheSameWithinOneRequest(t *testing.T) {
	auth.StubSessionUserLookupForTest(t, "alice")
	m := auth.DefaultSessionManager()
	s, err := m.Create(auth.User{Username: "alice", Role: "tenant_user", AccessScreens: []string{"monitor"}}, "192.0.2.1", "synthetic", config.CardsConfig{}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Delete(s.ID) })
	login := httptest.NewRecorder()
	m.SetCookie(login, httptest.NewRequest(http.MethodGet, "http://example.com/login", nil), s.ID)
	served := 0
	h := middleware.RequireScreen(auth.ScreenMonitor)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		served++
		m.Delete(s.ID)
		if got, ok := m.SessionFromRequest(r); !ok || got.ID != s.ID || got.TenantID != "alpha" {
			t.Errorf("the request lost its session halfway (ok = %v)", ok)
		}
	}))
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "http://example.com/monitor/", nil)
		r.AddCookie(login.Result().Cookies()[0])
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if served != 1 {
		t.Errorf("%d requests were served, want only the one that was let in before the session ended", served)
	}
}

// 本文が届くのを待つ間に利用者が消された（セッションが切れた）ら、その本文で操作をさせない。
// CSRF のトークンを見出しで送る形（画面のふだんの形）でも、本文で送る形でも同じ。
func TestSlowBodyIsRefusedWhenTheSessionEndedMeanwhile(t *testing.T) {
	for _, tokenInHeader := range []bool{false, true} {
		for _, ends := range []bool{false, true} {
			auth.StubSessionUserLookupForTest(t, "alice")
			m := auth.DefaultSessionManager()
			s, err := m.Create(auth.User{Username: "alice", Role: "vendor_staff", AccessScreens: []string{"monitor"}}, "192.0.2.1", "synthetic", config.CardsConfig{}, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Delete(s.ID) })
			login := httptest.NewRecorder()
			m.SetCookie(login, httptest.NewRequest(http.MethodGet, "http://example.com/login", nil), s.ID)
			body := &slowBody{Reader: strings.NewReader("name=synthetic&csrf_token=" + s.CSRFToken), onRead: func() {
				if ends {
					m.Delete(s.ID)
				}
			}}
			r := httptest.NewRequest(http.MethodPost, "http://example.com/monitor/?api=synthetic", body)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tokenInHeader {
				r.Header.Set("X-CSRF-Token", s.CSRFToken)
			}
			r.AddCookie(login.Result().Cookies()[0])
			r.AddCookie(&http.Cookie{Name: "heartdesk_csrf", Value: s.CSRFToken})
			got := ""
			middleware.RequireScreen(auth.ScreenMonitor)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.FormValue("name")
			})).ServeHTTP(httptest.NewRecorder(), r)
			if want := map[bool]string{false: "synthetic", true: ""}[ends]; got != want {
				t.Errorf("token in header = %v, session ended = %v: the handler read %q, want %q", tokenInHeader, ends, got, want)
			}
		}
	}
}

type slowBody struct {
	io.Reader
	onRead func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	b.onRead()
	return b.Reader.Read(p)
}
