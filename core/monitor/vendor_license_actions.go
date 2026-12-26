package monitor

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	vendorconsole "github.com/ishizakahiroshi/heartdesk/core/vendor_console"
	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/license"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
)

func (h *Handler) actionVendorLicenseIssue(w http.ResponseWriter, r *http.Request) {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		writeActionError(w, "forbidden", http.StatusForbidden)
		return
	}
	agentID := strings.TrimSpace(r.FormValue("agent_id"))
	if agentID == "" {
		writeActionError(w, "agent_id が指定されていません", http.StatusBadRequest)
		return
	}
	idx := strings.Index(agentID, "-")
	if idx < 1 || !isValidAgentID(agentID) {
		writeActionError(w, "不正な agent_id 形式（<tenant_id>-<name> が必要）", http.StatusBadRequest)
		return
	}
	tenantID := agentID[:idx]

	lst, ok := currentLedgerStore()
	if !ok {
		writeActionError(w, "台帳が利用できません（DB 未初期化）", http.StatusServiceUnavailable)
		return
	}

	licenseKey := vendorconsole.GenerateLicenseKey(h.appCfg, agentID, tenantID)
	if licenseKey == "" {
		// 鍵を作れないときは台帳に issue を残さない（実体の無い発行記録を作らない）。
		writeActionError(w, "ライセンス鍵の元になる秘密が設定されていません", http.StatusServiceUnavailable)
		return
	}

	actor := "unknown"
	if u := middleware.GetUser(r.Context()); u != "" {
		actor = u
	}
	licenseActionMu.Lock()
	defer licenseActionMu.Unlock()
	entry := store.LedgerEntry{
		Action:    "issue",
		TenantID:  tenantID,
		AgentID:   agentID,
		Actor:     &actor,
		KeyPrefix: ledgerPtr(tenantID + "." + agentID + "."),
	}
	if err := lst.AppendLedger(r.Context(), tenantID, entry); err != nil {
		log.Printf("ERROR: vendor_license_issue: ledger append: %v", err)
		writeActionError(w, "台帳書き込みエラー: "+err.Error(), http.StatusInternalServerError)
		return
	}
	reinstated, err := reinstateAgent(agentID)
	if err != nil {
		log.Printf("ERROR: vendor_license_issue: end revocation agent=%s: %v", agentID, err)
		writeActionError(w, "失効を解除できませんでした（報告は止まったままです）。もう一度発行してください: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":          true,
		"message":     agentID + " のライセンスキーを発行しました（このキーは一度だけ表示されます）" + reinstated,
		"reinstated":  reinstated != "",
		"license_key": licenseKey,
	})
}

func (h *Handler) actionVendorLicenseRevoke(w http.ResponseWriter, r *http.Request) {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		writeActionError(w, "forbidden", http.StatusForbidden)
		return
	}
	agentID := strings.TrimSpace(r.FormValue("agent_id"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if agentID == "" {
		writeActionError(w, "agent_id が指定されていません", http.StatusBadRequest)
		return
	}
	// 発行と同じ形で確かめる。発行できない形の ID を失効させると、画面から戻せない。
	if !isValidAgentID(agentID) {
		writeActionError(w, "不正な agent_id 形式（<tenant_id>-<name> が必要）", http.StatusBadRequest)
		return
	}
	tenantID := agentID[:strings.Index(agentID, "-")]

	lst, ok := currentLedgerStore()
	if !ok {
		writeActionError(w, "台帳が利用できません（DB 未初期化）", http.StatusServiceUnavailable)
		return
	}

	actor := "unknown"
	if u := middleware.GetUser(r.Context()); u != "" {
		actor = u
	}
	licenseActionMu.Lock()
	defer licenseActionMu.Unlock()
	// 先に受け付けを止める（鍵が漏れたときに、台帳へ書けないことで止まらないのを避ける）。
	if err := setAgentRevoked(agentID, &revokedAgent{RevokedAt: time.Now().In(heartdesk.JST()).Format(time.RFC3339), Actor: actor, Reason: reason}); err != nil {
		log.Printf("ERROR: vendor_license_revoke: save agent=%s: %v", agentID, err)
		writeActionError(w, "失効を保存できませんでした（報告はまだ受け付けています）: "+err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("INFO: vendor_license_revoke: agent=%s actor=%s", agentID, actor)
	if err := lst.AppendLedger(r.Context(), tenantID, store.LedgerEntry{
		Action:   "revoke",
		TenantID: tenantID,
		AgentID:  agentID,
		Actor:    &actor,
		Reason:   ledgerPtr(reason),
	}); err != nil {
		log.Printf("ERROR: vendor_license_revoke: ledger append: %v", err)
		writeActionError(w, agentID+" からの報告は止めましたが、台帳に記録できませんでした: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeActionOK(w, revokedMessage(agentID, h.appCfg))
}

func (h *Handler) actionVendorLicenseOfflineGenerate(w http.ResponseWriter, r *http.Request) {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		writeActionError(w, "forbidden", http.StatusForbidden)
		return
	}
	agentID := strings.TrimSpace(r.FormValue("agent_id"))
	if agentID == "" {
		writeActionError(w, "agent_id が指定されていません", http.StatusBadRequest)
		return
	}
	// オンライン発行と同じ形で確かめる。形の悪い agent_id から台帳・tenants の行やファイル名を作らない。
	if !isValidAgentID(agentID) {
		writeActionError(w, "不正な agent_id 形式（<tenant_id>-<name> が必要）", http.StatusBadRequest)
		return
	}
	expiryDays, _ := strconv.Atoi(r.FormValue("expiry_days"))
	if expiryDays <= 0 {
		expiryDays = 365
	}
	graceDays, _ := strconv.Atoi(r.FormValue("grace_days"))
	if graceDays <= 0 {
		graceDays = 7
	}
	maxAgents, _ := strconv.Atoi(r.FormValue("max_agents"))
	if maxAgents <= 0 {
		maxAgents = 1
	}

	// 台帳に記録できないオフラインライセンスは出さない（一度渡したファイルは取り消せない）。
	lst, ok := currentLedgerStore()
	if !ok {
		writeActionError(w, "台帳が利用できません（DB 未初期化）", http.StatusServiceUnavailable)
		return
	}

	fileData, err := vendorconsole.IssueOfflineLicenseJWT(h.appCfg, agentID, expiryDays, graceDays, maxAgents)
	if err != nil {
		log.Printf("ERROR: vendor_license_offline_generate: error: %v", err)
		writeActionError(w, "ライセンス生成エラー: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if fileData == nil {
		writeActionError(w, "署名鍵が設定されていません（secrets.toml の active_kid を確認してください）", http.StatusServiceUnavailable)
		return
	}

	// 発行したファイルの jti / kid を台帳に残し、あとで突き合わせ・失効できるようにする。読めなければ出さない。
	of, perr := license.ParseOfflineLicense(fileData)
	if perr != nil || of == nil || of.Claims.JTI == "" || of.Header.Kid == "" {
		log.Printf("ERROR: vendor_license_offline_generate: cannot read jti/kid of the issued file: %v", perr)
		writeActionError(w, "発行したライセンスの jti / kid を読めません", http.StatusInternalServerError)
		return
	}

	tenantID := agentID[:strings.Index(agentID, "-")]
	actor := "unknown"
	if u := middleware.GetUser(r.Context()); u != "" {
		actor = u
	}
	// オフライン発行は offline_issue という別の種類で残す（002_ledger_offline_issue.sql で CHECK に足した）。
	// 一覧で通常の発行と見分けられ、jti / kid で発行したファイルと突き合わせられる。
	entry := store.LedgerEntry{
		Action:   ledgerActionOfflineIssue,
		TenantID: tenantID,
		AgentID:  agentID,
		Actor:    &actor,
		JTI:      ledgerPtr(of.Claims.JTI),
		KID:      ledgerPtr(of.Header.Kid),
	}
	licenseActionMu.Lock()
	defer licenseActionMu.Unlock()
	if err := lst.AppendLedger(r.Context(), tenantID, entry); err != nil {
		log.Printf("ERROR: vendor_license_offline_generate: ledger append: %v", err)
		writeActionError(w, "台帳書き込みエラー: "+err.Error(), http.StatusInternalServerError)
		return
	}
	reinstated, err := reinstateAgent(agentID)
	if err != nil {
		log.Printf("ERROR: vendor_license_offline_generate: end revocation agent=%s: %v", agentID, err)
		writeActionError(w, "失効を解除できませんでした（報告は止まったままです）。もう一度発行してください: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"message":  agentID + " のオフラインライセンスを発行しました" + reinstated,
		"data":     base64.StdEncoding.EncodeToString(fileData),
		"filename": "license_" + agentID + license.CurrentIdentity().OfflineFilenameExtension,
	})
}

func (h *Handler) actionVendorLicenseRotationGenerate(w http.ResponseWriter, r *http.Request) {
	if auth.Role(middleware.GetRole(r.Context())) != auth.RoleVendorStaff {
		writeActionError(w, "forbidden", http.StatusForbidden)
		return
	}
	actor := "unknown"
	if u := middleware.GetUser(r.Context()); u != "" {
		actor = u
	}
	kid, pubB64, privB64, err := vendorconsole.GenerateSigningKeyPair()
	if err != nil {
		writeActionError(w, "鍵生成エラー: "+err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("INFO: vendor_license_rotation_generate: kid=%s actor=%s", kid, actor)
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"message":  "新しい署名鍵を生成しました（kid=" + kid + "）",
		"kid":      kid,
		"pub_b64":  pubB64,
		"priv_b64": privB64,
	})
}
