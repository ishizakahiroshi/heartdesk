package monitor

import (
	"bytes"
	"html/template"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/web"
)

// サーバー詳細画面の DL ボタンは表示中の agent を ?agent= で渡す。
func TestCardExportButtonCarriesAgent(t *testing.T) {
	funcs := template.FuncMap{}
	for _, name := range []string{"fval", "fpct", "barClass", "pctClass", "pctBarClass", "pctClassStr", "pctWidth", "pctWidthStr", "pctBarClassStr", "cardLabel"} {
		funcs[name] = func(...interface{}) string { return "" }
	}
	tmpl, err := template.New("").Funcs(funcs).ParseFS(web.Templates(), "*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(item NavItem) string {
		t.Helper()
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "card-item", item); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	withAgent := render(NavItem{ID: navmeta.CardSecSSHLoginHistory, Exports: []string{exportKeySSHLogin}, ExportAgentID: "alpha-vps-host1"})
	if !strings.Contains(withAgent, `href="?export=ssh_login&amp;agent=alpha-vps-host1"`) {
		t.Fatalf("export link drops the agent:\n%s", withAgent)
	}
	local := render(NavItem{ID: navmeta.CardSecSSHLoginHistory, Exports: []string{exportKeySSHLogin}})
	if !strings.Contains(local, `href="?export=ssh_login"`) {
		t.Fatalf("local export link changed:\n%s", local)
	}

	visible := []navmeta.MonitorCardMeta{{ID: navmeta.CardSecSSHLoginHistory}, {ID: navmeta.CardSecCPUTop}}
	nav := buildServerDetailNav(visible, map[string]string{}, &config.AppConfig{}, "alpha-vps-host1")
	seen := false
	for _, sec := range nav {
		switch sec.ID {
		case navmeta.CardSecSSHLoginHistory:
			seen = true
			if sec.ExportAgentID != "alpha-vps-host1" {
				t.Fatalf("server detail nav does not pass the agent to the export button: %+v", sec.NavItem)
			}
		case navmeta.CardSecCPUTop:
			if sec.ExportAgentID != "" {
				t.Fatalf("card without export got an export agent: %+v", sec.NavItem)
			}
		}
	}
	if !seen {
		t.Fatalf("ssh login card missing from nav: %+v", nav)
	}
}
