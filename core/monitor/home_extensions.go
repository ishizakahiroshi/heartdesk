package monitor

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
)

// ホームに、組み込むアプリが足す物は 2 つ。「いま手を打つこと」の項目（AttentionSource）と、ページ（HomePage）。

// AttentionSource adds one check to GET /monitor/?api=attention.
//
// Collect returns the findings of every tenant, each with its Company; heartdesk drops those of other tenants, and
// the whole check when the user may not see the card CardID (hidden, or refused by the rules of an application's card).
// Return a finding with state OK or Off when there is nothing to do: an empty list means "no answer" and is "unknown".
// A tenant that gets no finding is told nothing about the check. Collect runs for every answer, so it must only read what a
// scheduled job has saved. If it fails, panics or takes longer than 3 seconds, the check is "unknown". A finding
// without MeasuredAt, or measured longer than ValidFor ago, is "unknown" too.
type AttentionSource struct {
	ID, Label         string // ID: a-z, 0-9 and _
	CardID, Component string
	ValidFor          time.Duration
	Collect           func(*config.AppConfig, time.Time) ([]attention.Finding, error)
}

// HomePage adds a page to the navigation of the home screen (?view=home&page=<ID>). It is shown only to those who may
// open the home screen and see the card CardID. Render returns the contents of <main>; use the classes of css/home.css.
type HomePage struct {
	ID, Label, Icon   string // Icon: people, space, guard, log or set
	CardID, Component string
	Authorize         func(*http.Request, *RequestContext) bool
	Render            func(*RequestContext) (template.HTML, error)
}

var (
	homeIDPattern = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	homeIcons     = []string{"people", "space", "guard", "log", "set"}
)

func validateHomeExtensions(ext Extensions, cards map[string]bool) error {
	seen := map[string]bool{}
	for _, s := range ext.Attention {
		if !homeIDPattern.MatchString(s.ID) || seen[s.ID] || strings.TrimSpace(s.Label) == "" || !cards[s.CardID] || s.ValidFor <= 0 || s.Collect == nil {
			return fmt.Errorf("invalid or duplicate attention source %q", s.ID)
		}
		seen[s.ID] = true
	}
	seen = map[string]bool{}
	for _, p := range ext.Pages {
		if !homeIDPattern.MatchString(p.ID) || seen[p.ID] || strings.TrimSpace(p.Label) == "" || !cards[p.CardID] || !slices.Contains(homeIcons, p.Icon) || p.Render == nil {
			return fmt.Errorf("invalid or duplicate home page %q", p.ID)
		}
		seen[p.ID] = true
	}
	return nil
}

// ---- 項目 ----

// additionWait は、足した項目 1 つの答えを待つ長さ。1 つが遅いだけで、ホーム全体を止めない。
var additionWait = 3 * time.Second

// additionCall は、走っている 1 回。同じ項目を同時に 2 つは走らせず、後から来た人は同じ答えを待つ。
type additionCall struct {
	started  time.Time
	done     chan struct{}
	findings []attention.Finding
	err      error
}

var additionCalls = struct {
	sync.Mutex
	running map[string]*additionCall
}{running: map[string]*additionCall{}}

// attentionAdditions は、足した項目の答えを集める。使っていない構成（component が切）の項目は、入れない。
func attentionAdditions(cfg *config.AppConfig, now time.Time) []attention.Addition {
	var sources []AttentionSource
	for _, s := range extensionRegistry.Attention {
		if navmeta.CardComponentEnabled(s.CardID, cfg) && (s.Component == "" || cfg.ComponentEnabled(s.Component)) {
			sources = append(sources, s)
		}
	}
	if len(sources) == 0 {
		return nil
	}
	calls := make([]*additionCall, len(sources))
	for i, s := range sources {
		calls[i] = startAddition(s, cfg, now)
	}
	timer := time.NewTimer(additionWait)
	defer timer.Stop()
	late := false
	out := make([]attention.Addition, len(sources))
	for i, s := range sources {
		out[i] = attention.Addition{ID: s.ID, Label: s.Label, ValidFor: s.ValidFor}
		if !late && time.Since(calls[i].started) < additionWait { // 前から終わらない回は、待たない
			select {
			case <-calls[i].done:
			case <-timer.C:
				late = true
			}
		}
		select {
		case <-calls[i].done:
			out[i].Failed, out[i].Findings = calls[i].err != nil, calls[i].findings
		default:
			out[i].Failed = true
			log.Printf("WARN: attention: source %q did not answer within %s", s.ID, additionWait)
		}
	}
	return out
}

func startAddition(s AttentionSource, cfg *config.AppConfig, now time.Time) *additionCall {
	additionCalls.Lock()
	defer additionCalls.Unlock()
	if call := additionCalls.running[s.ID]; call != nil {
		return call
	}
	call := &additionCall{started: time.Now(), done: make(chan struct{})}
	additionCalls.running[s.ID] = call
	go func() {
		defer func() {
			if p := recover(); p != nil {
				call.err = fmt.Errorf("panic: %v", p)
				log.Printf("ERROR: attention: source %q: %v\n%s", s.ID, call.err, debug.Stack())
			} else if call.err != nil {
				log.Printf("WARN: attention: source %q: %v", s.ID, call.err)
			}
			additionCalls.Lock()
			delete(additionCalls.running, s.ID)
			additionCalls.Unlock()
			close(call.done)
		}()
		call.findings, call.err = s.Collect(cfg, now)
	}()
	return call
}

// ---- ページ ----

// homeNav は、案内の 1 つ。Wide は、スマホでは「その他」の中に入れる物。
type homeNav struct {
	Label, Href, Icon string
	Current, Wide     bool
}

// homeNavMax は、スマホの下の帯に並べる数の上限。
const homeNavMax = 5

// mayOpenPage は、カードの決まりとページの決まりの両方を確かめる。断ったときは応答を書いて ok=false を返す。
func (h *Handler) mayOpenPage(w http.ResponseWriter, r *http.Request, p HomePage) (*RequestContext, bool) {
	if ctx, ok := h.authorizeExtension(w, r, cardEndpoint(p.CardID)); !ok {
		return ctx, false
	}
	return h.authorizeExtension(w, r, Endpoint{CardID: p.CardID, Component: p.Component, Authorize: p.Authorize})
}

// closedSources は、カードの決まりで、この人には見せない項目の ID。
func (h *Handler) closedSources(r *http.Request) (closed []string) {
	plain := r.Clone(r.Context())
	plain.URL.RawQuery = "" // ?agent= は、この返事では使わない
	for _, s := range extensionRegistry.Attention {
		if _, ok := h.authorizeExtension(discardExtensionResponse{http.Header{}}, plain, cardEndpoint(s.CardID)); !ok {
			closed = append(closed, s.ID)
		}
	}
	return closed
}

// homeNavigation は、この人が開けるページだけを並べる。
func (h *Handler) homeNavigation(r *http.Request, base string) (nav []homeNav, more bool) {
	current := r.URL.Query().Get("page")
	nav = []homeNav{
		{Label: "今日", Href: base + "/?view=" + viewHome, Icon: "day", Current: current == ""},
		{Label: "サーバー", Href: base + "/?view=agents_overview", Icon: "server"},
	}
	for _, p := range extensionRegistry.Pages {
		if _, ok := h.mayOpenPage(discardExtensionResponse{http.Header{}}, r, p); ok {
			nav = append(nav, homeNav{Label: p.Label, Href: base + "/?view=" + viewHome + "&page=" + p.ID, Icon: p.Icon, Current: p.ID == current})
		}
	}
	if len(nav) > homeNavMax {
		more = true
		for i := homeNavMax - 1; i < len(nav); i++ {
			nav[i].Wide = true
		}
	}
	return nav, more
}

// openHomePage は、?page= のページを、この人が開けるかを確かめて返す。断ったときは応答を書いて ok=false を返す。
func (h *Handler) openHomePage(w http.ResponseWriter, r *http.Request, id string) (HomePage, *RequestContext, bool) {
	i := slices.IndexFunc(extensionRegistry.Pages, func(p HomePage) bool { return p.ID == id })
	if i < 0 {
		http.NotFound(w, r)
		return HomePage{}, nil, false
	}
	page := extensionRegistry.Pages[i]
	ctx, ok := h.mayOpenPage(w, r, page)
	return page, ctx, ok
}

func renderHomePage(page HomePage, ctx *RequestContext) (body template.HTML, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("ERROR: monitor: home page %q: panic: %v\n%s", page.ID, p, debug.Stack())
			body, ok = "", false
		}
	}()
	body, err := page.Render(ctx)
	if err != nil {
		log.Printf("ERROR: monitor: home page %q: %v", page.ID, err)
		return "", false
	}
	return body, body != ""
}
