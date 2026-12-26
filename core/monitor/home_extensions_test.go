package monitor

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
	"github.com/ishizakahiroshi/heartdesk/web"
)

func withExtensions(t *testing.T, ext Extensions) {
	t.Helper()
	if err := ValidateExtensions(ext); err != nil {
		t.Fatal(err)
	}
	before := extensionRegistry
	t.Cleanup(func() { extensionRegistry = before })
	extensionRegistry = ext
}

func folderSource(collect func(*config.AppConfig, time.Time) ([]attention.Finding, error)) AttentionSource {
	return AttentionSource{ID: "folder_limit", Label: "フォルダの上限", CardID: navmeta.CardSecDatabase, ValidFor: 36 * time.Hour, Collect: collect}
}

func appItems(view attention.View) (keys []string) {
	for _, item := range view.Items {
		if strings.HasPrefix(item.Key, "app:") {
			keys = append(keys, item.Key)
		}
	}
	return keys
}

// アプリが全部の会社の答えを返しても、見る人の会社の分だけを見せる。カードを隠した人には見せない。
func TestAdditionsAreCutToTheViewer(t *testing.T) {
	cfg := attentionSite(t, "alpha", map[string]string{"config.toml": ""})
	now := time.Now()
	withExtensions(t, Extensions{Attention: []AttentionSource{folderSource(func(*config.AppConfig, time.Time) ([]attention.Finding, error) {
		find := func(company string) attention.Finding {
			return attention.Finding{Key: company, Company: attention.Company{ID: company}, State: attention.Act, Urgency: attention.Soon, Title: company + " folder", MeasuredAt: now}
		}
		return []attention.Finding{find("alpha"), find("beta"), find("")}, nil
	})}})
	hidden := attentionAlpha
	hidden.CardModes = map[string]string{navmeta.CardSecDatabase: "hidden"}
	for _, c := range []struct {
		name string
		sess auth.Session
		want []string
	}{
		{"staff", attentionStaff, []string{"app:folder_limit:alpha", "app:folder_limit:beta", "app:folder_limit:"}},
		{"alpha", attentionAlpha, []string{"app:folder_limit:alpha"}},
		{"beta", attentionBeta, []string{"app:folder_limit:beta"}},
		{"nobody", auth.Session{Role: "tenant_admin"}, nil},
		{"hidden", hidden, nil},
	} {
		if got := appItems(attentionFor(cfg, c.sess, false, now)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// 失敗・panic・遅すぎる答えは「分からない」。ほかの項目の答えは、そのまま返す。
func TestFailingAdditionsAreUnknown(t *testing.T) {
	cfg := attentionSite(t, "alpha", map[string]string{"config.toml": ""})
	wait := additionWait
	additionWait = 50 * time.Millisecond
	t.Cleanup(func() { additionWait = wait })
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	for name, collect := range map[string]func(*config.AppConfig, time.Time) ([]attention.Finding, error){
		"error": func(*config.AppConfig, time.Time) ([]attention.Finding, error) { return nil, errors.New("no file") },
		"panic": func(*config.AppConfig, time.Time) ([]attention.Finding, error) { panic("oops") },
		"slow":  func(*config.AppConfig, time.Time) ([]attention.Finding, error) { <-block; return nil, nil },
	} {
		bad := folderSource(collect)
		bad.ID = "bad_" + name
		good := folderSource(func(_ *config.AppConfig, now time.Time) ([]attention.Finding, error) {
			return []attention.Finding{{Key: "a", State: attention.Act, Title: "x", MeasuredAt: now}}, nil
		})
		withExtensions(t, Extensions{Attention: []AttentionSource{bad, good}})
		view := attentionFor(cfg, attentionStaff, true, time.Now())
		if view.Counts.Elsewhere != 1 || !slices.ContainsFunc(view.Unknown, func(p attention.UnknownPlace) bool { return p.Check == "app:bad_"+name }) {
			t.Errorf("%s: unknown = %+v", name, view.Unknown)
		}
		if !slices.Equal(appItems(view), []string{"app:folder_limit:a"}) {
			t.Errorf("%s: items = %q", name, appItems(view))
		}
	}
}

// カードの側に決まり（Authorize）があれば、そのカードに結び付けた項目とページにも効く。
func TestCardRulesAlsoCloseSourcesAndPages(t *testing.T) {
	cfg := attentionSite(t, "alpha", map[string]string{"config.toml": ""})
	source := folderSource(func(_ *config.AppConfig, now time.Time) ([]attention.Finding, error) {
		return []attention.Finding{{Key: "a", Company: attention.Company{ID: "alpha"}, State: attention.Act, Title: "secret", MeasuredAt: now}}, nil
	})
	page := HomePage{ID: "people", Label: "利用者", Icon: "people", CardID: source.CardID, Render: func(*RequestContext) (template.HTML, error) { return "x", nil }}
	for _, allowed := range []bool{true, false} {
		withExtensions(t, Extensions{Attention: []AttentionSource{source}, Pages: []HomePage{page}})
		extensionRegistry.Cards = []CardExtension{{Meta: navmeta.MonitorCardMeta{ID: source.CardID}, Authorize: func(*http.Request, *RequestContext) bool { return allowed }}}
		h := NewHandler(nil, routing.Current(), config.SystemInfoData{}, cfg)
		sess := attentionStaff
		sess.AccessScreens = []string{"monitor"}
		r := httptest.NewRequest(http.MethodGet, "/monitor/?api=attention&agent=x", nil)
		r = r.WithContext(auth.WithSession(r.Context(), sess))
		w := httptest.NewRecorder()
		h.serveAttentionAPI(w, r)
		if got := strings.Contains(w.Body.String(), "secret"); got != allowed {
			t.Errorf("allowed=%v: the item shows: %v", allowed, got)
		}
		r.URL.RawQuery = "view=home"
		if nav, _ := h.homeNavigation(r, ""); (len(nav) == 3) != allowed {
			t.Errorf("allowed=%v: %d entries", allowed, len(nav))
		}
	}
}

func TestHomeExtensionsAreValidated(t *testing.T) {
	source := folderSource(func(*config.AppConfig, time.Time) ([]attention.Finding, error) { return nil, nil })
	page := HomePage{ID: "people", Label: "利用者", Icon: "people", CardID: navmeta.CardSecDatabase, Render: func(*RequestContext) (template.HTML, error) { return "x", nil }}
	if err := ValidateExtensions(Extensions{Attention: []AttentionSource{source}, Pages: []HomePage{page}}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*AttentionSource, *HomePage){
		"source id":   func(s *AttentionSource, _ *HomePage) { s.ID = "Folder:x" },
		"source card": func(s *AttentionSource, _ *HomePage) { s.CardID = "sec-nothing" },
		"no limit":    func(s *AttentionSource, _ *HomePage) { s.ValidFor = 0 },
		"no collect":  func(s *AttentionSource, _ *HomePage) { s.Collect = nil },
		"page id":     func(_ *AttentionSource, p *HomePage) { p.ID = "a&b" },
		"page icon":   func(_ *AttentionSource, p *HomePage) { p.Icon = "x" },
		"page card":   func(_ *AttentionSource, p *HomePage) { p.CardID = "" },
	} {
		s, p := source, page
		change(&s, &p)
		if ValidateExtensions(Extensions{Attention: []AttentionSource{s}, Pages: []HomePage{p}}) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ValidateExtensions(Extensions{Pages: []HomePage{page, page}}) == nil {
		t.Error("the same page twice was accepted")
	}
}

// 足したページは、ホームを開けて、そのカードが見える人にだけ出す。作れなければ、そう書く。
func TestHomePagesPassTheSameGates(t *testing.T) {
	render := func(*RequestContext) (template.HTML, error) { return "<h1>PEOPLE</h1>", nil }
	pages := []HomePage{{ID: "people", Label: "利用者", Icon: "people", CardID: navmeta.CardSecDatabase, Render: render}}
	for _, id := range []string{"broken", "p3", "p4", "p5"} {
		pages = append(pages, HomePage{ID: id, Label: "page " + id, Icon: "log", CardID: navmeta.CardSecServices, Render: func(*RequestContext) (template.HTML, error) { panic("oops") }})
	}
	withExtensions(t, Extensions{Pages: pages})
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	tmpl, err := template.ParseFS(web.Templates(), "home.html")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(tmpl, routing.Current(), config.SystemInfoData{}, &config.AppConfig{})
	open := func(role string, modes map[string]string, target string) *httptest.ResponseRecorder {
		sess := auth.Session{Username: "alice", Role: role, TenantID: "alpha", AccessScreens: []string{"monitor"}, CardModes: modes}
		ctx := auth.WithSession(context.WithValue(context.Background(), middleware.RoleKey, role), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
		return w
	}
	hidden := map[string]string{navmeta.CardSecDatabase: "hidden"}
	if w := open("vendor_staff", nil, "/monitor/?view=home&page=people"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<h1>PEOPLE</h1>") || strings.Contains(w.Body.String(), `id="headline"`) {
		t.Errorf("page: %d %s", w.Code, w.Body.String())
	}
	if w := open("vendor_staff", hidden, "/monitor/?view=home&page=people"); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "PEOPLE") {
		t.Errorf("hidden card: %d", w.Code)
	}
	if w := open("vendor_staff", hidden, "/monitor/?view=home"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "page=people") || !strings.Contains(w.Body.String(), "page=p5") {
		t.Errorf("navigation of a user with a hidden card: %d", w.Code)
	}
	if w := open("tenant_admin", nil, "/monitor/?view=home&page=people"); w.Code != http.StatusFound {
		t.Errorf("tenant_admin: %d", w.Code)
	}
	if w := open("vendor_staff", nil, "/monitor/?view=home&page=nothing"); w.Code != http.StatusNotFound {
		t.Errorf("unknown page: %d", w.Code)
	}
	if w := open("vendor_staff", nil, "/monitor/?view=home&page=broken"); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "作れませんでした") {
		t.Errorf("broken page: %d", w.Code)
	}
	if body := open("vendor_staff", nil, "/monitor/?view=home").Body.String(); strings.Count(body, "nav__wide") != 3 || !strings.Contains(body, "その他") {
		t.Errorf("seven pages: %d are behind その他", strings.Count(body, "nav__wide"))
	}
}
