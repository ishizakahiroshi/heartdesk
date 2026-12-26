package monitor

import (
	"context"
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
	"github.com/ishizakahiroshi/heartdesk/web"
)

func openAs(t *testing.T, cfg *config.AppConfig, role, target string) *httptest.ResponseRecorder {
	t.Helper()
	tmpl, err := template.ParseFS(web.Templates(), "home.html")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(tmpl, routing.Current(), config.SystemInfoData{AssetVersion: "test"}, cfg)
	ctx := context.WithValue(context.Background(), middleware.RoleKey, role)
	ctx = context.WithValue(ctx, middleware.UserKey, "alice")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
	return w
}

func TestHomeIsOnlyForVendorStaff(t *testing.T) {
	cfg := &config.AppConfig{}
	w := openAs(t, cfg, "vendor_staff", "/monitor/?view=home")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/js/home.js?v=test") {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `data-old-screen="/monitor/?view=agents_overview"`) {
		t.Error("the page does not know the old screen")
	}
	for _, role := range []string{"tenant_admin", "tenant_user", ""} {
		w := openAs(t, cfg, role, "/monitor/?view=home")
		if w.Code != http.StatusFound || w.Header().Get("Location") != "/monitor/?view=agents_overview" {
			t.Errorf("role %q: status=%d location=%q", role, w.Code, w.Header().Get("Location"))
		}
	}
}

// 入口は、設定に書いたときだけホームを開く。ホームを開けない人は、今までの入口のまま。
func TestDefaultViewChoosesTheEntrance(t *testing.T) {
	const old, home = "/monitor/?view=server_detail&agent=alpha-vps-host1", "/monitor/?view=home"
	for _, c := range []struct{ view, role, want string }{
		{"", "vendor_staff", old}, {"home", "vendor_staff", home}, {"home", "tenant_admin", old}, {"other", "vendor_staff", old},
	} {
		cfg := &config.AppConfig{}
		cfg.UI.DefaultAgent, cfg.UI.DefaultView = "alpha-vps-host1", c.view
		if got := openAs(t, cfg, c.role, "/monitor/").Header().Get("Location"); got != c.want {
			t.Errorf("default_view=%q role=%s: %q, want %q", c.view, c.role, got, c.want)
		}
		if problems := cfg.AgentSettingProblems(); (len(problems) > 0) != (c.view == "other") {
			t.Errorf("default_view=%q: problems %q", c.view, problems)
		}
	}
}

// 知らせの URL の ?rule= は、決まりの ID の形の物だけを画面へ渡す。
func TestHomeTakesTheAlertRuleFromTheURL(t *testing.T) {
	for rule, want := range map[string]string{
		"disk_high":             `data-rules="disk_high" data-rule-label="` + AlertRuleDefs["disk_high"].Label + `"`,
		"app_rule":              `data-rules="app_rule" data-rule-label="app_rule"`,
		"%22%3E%3Cscript%3E":    `data-rules="" data-rule-label=""`,
		strings.Repeat("a", 65): `data-rules="" data-rule-label=""`,
	} {
		if body := openAs(t, &config.AppConfig{}, "vendor_staff", "/monitor/?view=home&rule="+rule).Body.String(); !strings.Contains(body, want) {
			t.Errorf("rule=%s: %s is missing", rule, want)
		}
	}
}

// 資源の知らせは、まとめて 1 つの決まりで送ることがある。件の側は指標ごとの決まりを持つので、どれにも当てる。
func TestTheGroupedResourceAlertFindsItsItems(t *testing.T) {
	body := openAs(t, &config.AppConfig{}, "vendor_staff", "/monitor/?view=home&rule=agent_resource_high").Body.String()
	_, rest, _ := strings.Cut(body, `data-rules="`)
	rules, _, _ := strings.Cut(rest, `"`)
	for _, id := range []string{"agent_resource_high", "memory_high", "disk_high", "cpu_high"} {
		if !slices.Contains(strings.Fields(rules), id) {
			t.Errorf("%s is not in %q", id, rules)
		}
	}
}

// 今までの画面の「新しい画面を試す」は、ホームを開ける人にだけ出す。
func TestOldScreensLinkToHomeOnlyForThoseWhoMayOpenIt(t *testing.T) {
	raw, err := fs.ReadFile(web.Templates(), "layout.html")
	if err != nil {
		t.Fatal(err)
	}
	gate := `{{if eq .CurrentRole "vendor_staff"}}`
	parts := strings.Split(string(raw), "?view=home")
	if len(parts) != 3 {
		t.Fatalf("%d links to the home screen, want 2", len(parts)-1)
	}
	for _, before := range parts[:2] {
		i := strings.LastIndex(before, gate)
		if i < 0 || strings.Contains(before[i+len(gate):], "{{end}}") {
			t.Error("a link to the home screen is not behind the role")
		}
	}
}

// 転送の行き先に入れる設定の文字は、URL の部品として逃がす。
func TestHomeEscapesTheDefaultAgent(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.UI.DefaultAgent = `a&view=x"`
	if got := openAs(t, cfg, "tenant_user", "/monitor/?view=home").Header().Get("Location"); got != "/monitor/?view=server_detail&agent=a%26view%3Dx%22" {
		t.Errorf("Location = %q", got)
	}
}
