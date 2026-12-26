package monitor

import (
	"cmp"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// GET /monitor/?view=home — いま手を打つことだけを出すホーム。
//
// 中身は、画面が ?api=attention を読んで描く。ここでは枠だけを返す。何を「手を打つ」と言うかは決めない。
// 今までの画面と並べて試している間は、vendor_staff だけが開ける。ほかの人は、今までの入口へ送る。

// viewHome は、[ui] default_view に書くホームの名前。?view= の値でもある。
const viewHome = "home"

// HomePageData は home.html に渡す値。
type HomePageData struct {
	AppName      string
	MonitorBase  string
	StaticBase   string
	AssetVersion string
	FaviconPath  string
	CSRFToken    string
	LogoutPath   string
	CurrentUser  string
	OldScreen    string // 今までの画面の入口
	// Rules は、知らせの URL から開いたときの、当たる決まりの ID（空白で区切る）。RuleLabel は、その知らせの名前。
	Rules, RuleLabel string
	Nav              []homeNav
	More             bool          // スマホの下の帯に「その他」を出すか
	PageTitle        string        // 足したページの名前。空ならホーム
	Page             template.HTML // 足したページの中身
}

func mayOpenHome(r *http.Request) bool {
	return auth.Role(auth.NormalizeRole(middleware.GetRole(r.Context()))) == auth.RoleVendorStaff
}

// oldEntrance は、今までの画面の入口（[ui] default_agent の詳細か、一覧）。
func (h *Handler) oldEntrance() string {
	if h.appCfg != nil && h.appCfg.UI.DefaultAgent != "" {
		return h.routes.MonitorBase + "/?view=server_detail&agent=" + url.QueryEscape(h.appCfg.UI.DefaultAgent)
	}
	return h.routes.MonitorBase + "/?view=agents_overview"
}

// ruleIDPattern は、知らせの決まりの ID の形。URL から来た文字を、知らない形のまま画面へ渡さない。
var ruleIDPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// itemRules は、知らせ rule に当たる件が持つ決まりの ID。資源の知らせをまとめて送る決まりでは、件の側は指標ごとの ID を持つ。
func itemRules(rule string) []string {
	if rule != alerts.RuleAgentResourceHigh {
		return []string{rule}
	}
	ids := []string{rule}
	for _, def := range alerts.ResourceMetricDefs {
		ids = append(ids, def.ID)
	}
	return ids
}

func (h *Handler) renderHome(w http.ResponseWriter, r *http.Request) {
	if !mayOpenHome(r) {
		http.Redirect(w, r, h.oldEntrance(), http.StatusFound)
		return
	}
	csrfToken := auth.EnsureCSRFCookie(w, r)
	prefix := auth.TrustedProxyPrefix(r)
	data := HomePageData{
		AppName:      CurrentMonitorIdentity().AppName,
		MonitorBase:  prefix + h.routes.MonitorBase,
		StaticBase:   prefix + h.routes.StaticBase,
		AssetVersion: h.systemInfo.AssetVersion,
		FaviconPath:  prefix + h.routes.MonitorFaviconPath(),
		CSRFToken:    csrfToken,
		LogoutPath:   prefix + h.routes.LogoutPath,
		CurrentUser:  middleware.GetUser(r.Context()),
		OldScreen:    prefix + h.oldEntrance(),
	}
	status := http.StatusOK
	if id := r.URL.Query().Get("page"); id != "" {
		page, ctx, ok := h.openHomePage(w, r, id)
		if !ok {
			return
		}
		data.PageTitle = page.Label
		if data.Page, ok = renderHomePage(page, ctx); !ok {
			status = http.StatusInternalServerError
		}
	}
	data.Nav, data.More = h.homeNavigation(r, data.MonitorBase)
	if rule := r.URL.Query().Get("rule"); ruleIDPattern.MatchString(rule) {
		data.Rules, data.RuleLabel = strings.Join(itemRules(rule), " "), cmp.Or(AlertRuleDefs[rule].Label, rule)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	middleware.SetHTMLSecurityHeaders(w)
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	if err := h.tmpl.ExecuteTemplate(w, "home", data); err != nil {
		log.Printf("ERROR: monitor: home template error: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}
