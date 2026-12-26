package monitor

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// GET /monitor/?api=attention — いま手を打つこと。
//
// 材料を集め（attention_machines.go）、判定し（internal/attention）、見る人の会社と非表示のカードで絞って返す。
// 画面は、返ってきた物を描くだけにする。何を「手を打つ」「分からない」「正常」と言うかを、画面で決めない。
//
// 材料は、メモリと台ごとの小さなファイル（agentLatestSnapshot）だけから取る。無いときに報告の記録を
// さかのぼって読む関数（latestCollectorForAlerts・loadMergedAgentRecord）は使わない。

// attentionCards は、項目 → 隠すとその項目も見せないカード。
var attentionCards = map[string]string{
	attention.CheckReport:   navmeta.CardSecAgentStatus,
	attention.CheckServices: navmeta.CardSecServices,
	attention.CheckMemory:   navmeta.CardSecResources,
	attention.CheckDisk:     navmeta.CardSecResources,
	attention.CheckDiskFull: navmeta.CardSecStorageForecast,
	attention.CheckLoad:     navmeta.CardSecResources,
	attention.CheckUpdates:  navmeta.CardSecUpdates,
	attention.CheckReboot:   navmeta.CardSecUpdates,
	attention.CheckCert:     navmeta.CardSecSSL,
	attention.CheckBackup:   navmeta.CardSecDatabase,
	attention.CheckJobs:     navmeta.CardSecCronStatus,
}

// attentionViewer は、ログインしている人に見せてよい範囲。
// tenants.toml の無い構成（everyone）では、分ける会社が無いので、死活のカード（agentStatusForRequest）と同じ台を
// 全員に見せる。カードに出ない台（集約の鍵やほかの会社の設定だけで見ている台）は、vendor_staff にだけ見せる。
func attentionViewer(sess auth.Session, everyone bool) attention.Viewer {
	staff := auth.Role(auth.NormalizeRole(sess.Role)) == auth.RoleVendorStaff
	viewer := attention.Viewer{
		All: everyone || staff, Extra: staff, Company: sess.TenantID, Hidden: map[string]bool{},
		Watcher: everyone || staff, Unlisted: staff,
		// 報告を 1 度も受けていない台の詳細は、一覧へ移される（renderServerDetail）。初めから一覧へ送る。
		CanOpen: func(id string) bool {
			return GetAgentLastSeenByID(id) != nil && checkAgentTenantBoundary(sess.Role, sess.TenantID, id)
		},
	}
	modes := normalizeCardModes(sess.CardModes)
	for check, card := range attentionCards {
		viewer.Hidden[check] = modes[card] == "hidden"
	}
	for _, source := range extensionRegistry.Attention {
		viewer.Hidden[attention.Addition{ID: source.ID}.HiddenKey()] = modes[source.CardID] == "hidden"
	}
	return viewer
}

// attentionFor は、now の時点の返事を作る。closed は、この人には見せない、足した項目の ID。
func attentionFor(cfg *config.AppConfig, sess auth.Session, everyone bool, now time.Time, closed ...string) attention.View {
	viewer := attentionViewer(sess, everyone)
	for _, id := range closed {
		viewer.Hidden[attention.Addition{ID: id}.HiddenKey()] = true
	}
	machines := attentionMachines(cfg, everyone, now)
	if !everyone {
		logMachinesWithoutCompany(machines)
	}
	watcher := attentionWatcher()
	watcher.Jobs, watcher.Notify = attentionSchedule(cfg, now)
	return attention.Examine(attention.Input{
		Now: now.In(heartdesk.JST()), Watcher: watcher, Machines: machines, Additions: attentionAdditions(cfg, now),
	}).For(viewer)
}

var loggedWithoutCompany sync.Map

// logMachinesWithoutCompany は、会社の分からない台を、1 台につき 1 回だけログに残す。会社を分ける構成では、
// vendor_staff のほかには見えないので、気づく道を残す。
func logMachinesWithoutCompany(machines []attention.Machine) {
	for _, m := range machines {
		if m.Company.ID != "" {
			continue
		}
		if _, logged := loggedWithoutCompany.LoadOrStore(m.ID, true); !logged {
			log.Printf("WARN: attention: [agent.%q] has no tenant in its ID; only vendor_staff can see it", m.ID)
		}
	}
}

// serveAttentionAPI は ?api=attention に答える。ログインは requireAPICard が確かめている。
func (h *Handler) serveAttentionAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, ok := auth.DefaultSessionManager().SessionFromRequest(r)
	if !ok {
		http.Error(w, `{"error":"login required"}`, http.StatusUnauthorized)
		return
	}
	everyone := len(routing.AllTenants()) == 0
	if err := json.NewEncoder(w).Encode(attentionFor(h.appCfg, sess, everyone, time.Now(), h.closedSources(r)...)); err != nil {
		log.Printf("ERROR: monitor: api/attention encode error: %v", err)
	}
}
