package monitor

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// <monitor_base>/card?card=xxx → card_refresh.js からのカードHTML返却
	if r.URL.Path == h.routes.MonitorBase+"/card" {
		h.APICard(w, r)
		return
	}
	// ?export=xxx → ファイルダウンロード
	if exportType := r.URL.Query().Get("export"); exportType != "" {
		if endpoint, ok := endpointByName(extensionRegistry.Exports, exportType); ok {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			h.dispatchExtension(w, r, endpoint)
			return
		}
		h.dispatchExport(w, r, exportType)
		return
	}
	// ?api=xxx → GET API
	if api := r.URL.Query().Get("api"); api != "" {
		if r.Method == http.MethodPost {
			h.dispatchAction(w, r, api)
		} else {
			h.serveReadAPI(w, r, api)
		}
		return
	}
	// ?r2_metrics=1 → PHP互換の旧エンドポイント（shared.js が ?r2_metrics=1 で呼び出す）
	// ?api=r2_metrics と同じ component/card/agent/tenant ゲート。
	if r.URL.Query().Has("r2_metrics") {
		agentID, ok := h.authorizeCardAPI(w, r, "r2_metrics")
		if !ok {
			return
		}
		if h.appCfg.IsLocalAgent(agentID) {
			agentID = ""
		}
		if err := json.NewEncoder(w).Encode(GetR2Metrics(h.appCfg, agentID)); err != nil {
			log.Printf("ERROR: monitor: r2_metrics encode error: %v", err)
		}
		return
	}
	// ?view=home → いま手を打つことだけを出すホーム
	// ?view=agents_overview → 全サーバー概要画面
	// ?view=server_detail → サーバー詳細画面
	// ?view=server_doc|security_doc → docs/infra の設計書ビュー
	if view := r.URL.Query().Get("view"); view != "" {
		if view == "wall" {
			h.renderWallView(w, r)
			return
		}
		if view == viewHome {
			h.renderHome(w, r)
			return
		}
		if view == "agents_overview" {
			h.renderAgentsOverview(w, r)
			return
		}
		if view == "audit_log" {
			h.renderAuditLog(w, r)
			return
		}
		if view == "vendor_console" {
			// Vendor Console 画面は
			// ScreenVendor を持つセッションのみ許可。認可判定を requireVendorScreen に集約。
			if !requireVendorScreen(w, r) {
				return
			}
			h.renderVendorConsole(w, r)
			return
		}
		if view == "server_detail" {
			h.renderServerDetail(w, r)
			return
		}
		h.renderInfraDoc(w, r, view)
		return
	}
	// /monitor/avatar/<username> → アバター画像配信
	if strings.HasPrefix(r.URL.Path, h.routes.MonitorBase+"/avatar/") {
		h.serveAvatar(w, r)
		return
	}
	// 通常ページ
	switch r.URL.Path {
	case h.routes.MonitorBase + "/", h.routes.MonitorBase:
		h.Monitor(w, r)
	default:
		http.NotFound(w, r)
	}
}

// authorizeCardAPI は、カードに紐づく GET API の component → カード → ?agent= の形式 → テナント境界を、
// dispatchAPI と同じ順で確かめる。断ったときは応答を書いて ok=false を返す。
func (h *Handler) authorizeCardAPI(w http.ResponseWriter, r *http.Request, api string) (agentID string, ok bool) {
	if !h.requireAPIComponent(w, r, api) {
		return "", false
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !h.requireAPICard(w, r, api) {
		return "", false
	}
	agentID = strings.TrimSpace(r.URL.Query().Get("agent"))
	if agentID != "" && !isValidAgentID(agentID) {
		http.Error(w, `{"error":"invalid agent"}`, http.StatusBadRequest)
		return "", false
	}
	if agentID != "" && !enforceAgentTenantBoundary(r, agentID) {
		http.Error(w, `{"error":"forbidden agent"}`, http.StatusForbidden)
		return "", false
	}
	return agentID, true
}

// serveReadAPI は、セッションによって見せる範囲を絞る GET API をここで判定してから dispatchAPI へ渡す。
// 拡張の別名（AliasFor）からも、同じ判定を通るようにここを呼ぶ。
func (h *Handler) serveReadAPI(w http.ResponseWriter, r *http.Request, api string) {
	// ntfy の宛先と知っている端末の一覧を含むので、保存（wall_settings_save）と同じく vendor_staff だけが読める。
	if api == "wall_settings" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if requireVendorStaff(w, r) {
			return
		}
	}
	// カード（agentStatusForRequest）と同じく、テナントの利用者には自分のテナントの agent だけを返す。
	if api == "agent_status" {
		if _, ok := h.authorizeCardAPI(w, r, api); !ok {
			return
		}
		if err := json.NewEncoder(w).Encode(agentStatusForRequest(h.appCfg, r)); err != nil {
			log.Printf("ERROR: monitor: api/%s encode error: %v", api, err)
		}
		return
	}
	h.dispatchAPI(w, r, api)
}

// Monitor は入口（/monitor/）。[ui] default_view のホームを開ける人はホームへ、ほかの人は今までの入口へ送る。
func (h *Handler) Monitor(w http.ResponseWriter, r *http.Request) {
	if h.appCfg != nil && h.appCfg.UI.DefaultView == viewHome && mayOpenHome(r) {
		http.Redirect(w, r, h.routes.MonitorBase+"/?view="+viewHome, http.StatusFound)
		return
	}
	http.Redirect(w, r, h.oldEntrance(), http.StatusFound)
}
