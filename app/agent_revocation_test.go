package app_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/app"
	"github.com/ishizakahiroshi/heartpost/agentsig"
)

const (
	revokedLocalAgent      = "alpha-vps-example"
	revokedAggregatorAgent = "beta-vps-example"
	localReportKey         = "synthetic-local-hmac"
	aggregatorReportKey    = "synthetic-aggregator-hmac"
)

// revocationOptions は、[agent_keys] の Agent と [aggregator_agent_keys] だけの Agent が 1 つずつある構成。
func revocationOptions(t *testing.T) app.Options {
	t.Helper()
	opts := testOptions(t)
	relaxed := false
	opts.Config.AgentReport.StrictLicense = &relaxed
	opts.Config.AgentKeys = map[string]string{revokedLocalAgent: localReportKey, "alpha-vps-other": localReportKey}
	opts.Config.AggregatorAgentKeys = map[string]string{revokedLocalAgent: aggregatorReportKey, revokedAggregatorAgent: aggregatorReportKey}
	opts.Config.AgentAllowedIPs = map[string][]string{}
	for _, id := range []string{revokedLocalAgent, revokedAggregatorAgent, "alpha-vps-other"} {
		opts.Config.AgentAllowedIPs[id] = []string{"192.0.2.1"}
	}
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	opts.Config.VendorLicense.LicenseKey = "alpha.alpha-monitor.synthetic"
	opts.Config.VendorLicense.ActiveKID = "synthetic"
	opts.Config.VendorLicense.SigningKeys = map[string]app.SigningKeyEntry{"synthetic": {
		State:         "active",
		PublicKeyB64:  base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
		PrivateKeyB64: base64.StdEncoding.EncodeToString(priv),
	}}
	opts.LicenseConfig = &app.LicenseConfig{VendorSecret: "synthetic-vendor-material"}
	// opts.Config は自分のテナントの分だけ。ほかのテナント（beta）の設定はファイルから読まれる。
	body := "[agent_report]\nstrict_license = false\n[agent.\"" + revokedAggregatorAgent + "\"]\n[agent_allowed_ips]\n\"" + revokedAggregatorAgent + "\" = [\"192.0.2.1\"]\n"
	if err := os.MkdirAll(filepath.Join(opts.BaseDir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.BaseDir, "config", "config.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return opts
}

func (h *webHarness) agentReport(agentID, key string) int {
	body := `{"agent_id":"` + agentID + `","agent_type":"vps","collectors":{}}`
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := httptest.NewRequest(http.MethodPost, "http://example.com/api/agent/report", strings.NewReader(body))
	r.Header.Set("X-Agent-Id", agentID)
	r.Header.Set("X-Agent-Timestamp", ts)
	r.Header.Set("X-Agent-Signature", agentsig.Compute(key, ts, []byte(body)))
	return h.do(r).Code
}

func (h *webHarness) licenseVerify(agentID, key string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"agent_id": agentID, "license_key": key})
	return h.do(httptest.NewRequest(http.MethodPost, "http://example.com/api/license/verify", strings.NewReader(string(body))))
}

func (h *webHarness) licenseHeartbeat(agentID, token string) int {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/api/license/heartbeat", nil)
	r.Header.Set("X-Agent-Id", agentID)
	r.Header.Set("Authorization", "Bearer "+token)
	return h.do(r).Code
}

func jsonField(t *testing.T, w *httptest.ResponseRecorder, name string) string {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	s, _ := out[name].(string)
	return s
}

// 「失効実行」を押したら、その Agent の報告（どちらの鍵で署名したものも）・ライセンスの確認・トークンの更新が止まる。
// ほかの Agent は止まらない。同じ Agent へ発行し直すと、また受け付ける。
func TestRevokingAnAgentStopsItsReportsUntilItIsIssuedAgain(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	h := newWebHarness(t, revocationOptions(t))
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor", "vendor")
	session, _ := h.login("boss", "synthetic-password")
	issue := func(agentID string) *httptest.ResponseRecorder {
		w := h.postForm(session, "/monitor/?api=vendor_license_issue", url.Values{"agent_id": {agentID}})
		wantStatus(t, w, http.StatusOK, "issue "+agentID)
		return w
	}
	reports := func(want int, when string) {
		t.Helper()
		for _, c := range [][2]string{{revokedLocalAgent, localReportKey}, {revokedLocalAgent, aggregatorReportKey}, {revokedAggregatorAgent, aggregatorReportKey}} {
			if got := h.agentReport(c[0], c[1]); got != want {
				t.Errorf("%s: report of %s signed with %s = %d, want %d", when, c[0], c[1], got, want)
			}
		}
		if got := h.agentReport("alpha-vps-other", localReportKey); got != http.StatusOK {
			t.Errorf("%s: another agent's report = %d, want 200", when, got)
		}
	}

	licenseKey := jsonField(t, issue(revokedLocalAgent), "license_key")
	w := h.licenseVerify(revokedLocalAgent, licenseKey)
	wantStatus(t, w, http.StatusOK, "verify before")
	token := jsonField(t, w, "token")
	if got := h.licenseHeartbeat(revokedLocalAgent, token); got != http.StatusOK {
		t.Fatalf("heartbeat before = %d", got)
	}
	reports(http.StatusOK, "before")

	// 集約用の鍵だけの Agent は台帳に発行の記録が無いが、画面から選べる。
	if list := h.get(session, "/monitor/?api=vendor_licenses").Body.String(); !strings.Contains(list, `"revocable":["alpha-vps-example","alpha-vps-other","beta-vps-example"]`) {
		t.Errorf("the agents that can be revoked are not listed: %s", list)
	}
	for _, id := range []string{revokedLocalAgent, revokedAggregatorAgent} {
		w := h.postForm(session, "/monitor/?api=vendor_license_revoke", url.Values{"agent_id": {id}, "reason": {"synthetic reason"}})
		wantStatus(t, w, http.StatusOK, "revoke "+id)
		// 押し間違えたときの戻し方を、その場で伝える。
		if msg := jsonField(t, w, "message"); !strings.Contains(msg, "新規発行") || strings.Contains(msg, "まだ止まっていません") {
			t.Errorf("revoke message = %q", msg)
		}
	}
	reports(http.StatusForbidden, "revoked")
	wantStatus(t, h.licenseVerify(revokedLocalAgent, licenseKey), http.StatusForbidden, "verify while revoked")
	if got := h.licenseHeartbeat(revokedLocalAgent, token); got != http.StatusForbidden {
		t.Errorf("heartbeat while revoked = %d, want 403", got)
	}
	// 正しいトークンや鍵を持たない相手には、失効しているかどうかを見せない。
	for _, id := range []string{revokedLocalAgent, "alpha-vps-other"} {
		if got := h.licenseHeartbeat(id, "not-a-token"); got != http.StatusBadRequest {
			t.Errorf("heartbeat of %s with a malformed token = %d, want 400", id, got)
		}
		if got := h.agentReport(id, "wrong-key"); got != http.StatusUnauthorized {
			t.Errorf("report of %s with a wrong key = %d, want 401", id, got)
		}
	}
	var list struct {
		Revoked []struct {
			AgentID string `json:"agent_id"`
			Actor   string `json:"actor"`
			Reason  string `json:"reason"`
		} `json:"revoked"`
		Revocable []string `json:"revocable"`
	}
	if err := json.Unmarshal(h.get(session, "/monitor/?api=vendor_licenses").Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Revoked) != 2 || list.Revoked[0].AgentID != revokedLocalAgent || list.Revoked[0].Actor != "boss" || list.Revoked[0].Reason != "synthetic reason" {
		t.Errorf("revoked agents on the screen = %+v", list.Revoked)
	}
	if len(list.Revocable) != 1 || list.Revocable[0] != "alpha-vps-other" {
		t.Errorf("revocable agents after the revocation = %v", list.Revocable)
	}

	for _, id := range []string{revokedLocalAgent, revokedAggregatorAgent} {
		if msg := jsonField(t, issue(id), "message"); !strings.Contains(msg, "失効を解除") {
			t.Errorf("issue message does not say that the revocation ended: %q", msg)
		}
	}
	reports(http.StatusOK, "issued again")
	if got := h.licenseHeartbeat(revokedLocalAgent, token); got != http.StatusOK {
		t.Errorf("heartbeat after issuing again = %d, want 200", got)
	}
}

// 失効は再起動のあとも残る。一覧が壊れていたら、失効を忘れて受け付けるのではなく、起動を止めてファイルを名指しする。
func TestRevocationIsRestoredBeforeTheFirstReport(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := revocationOptions(t)
	writeRevokedAgents(t, opts.BaseDir, `{"alpha-vps-example":{"revoked_at":"2026-12-01T00:00:00+09:00"}}`)
	h := newWebHarness(t, opts)
	if got := h.agentReport(revokedLocalAgent, localReportKey); got != http.StatusForbidden {
		t.Errorf("report of a revoked agent after a restart = %d, want 403", got)
	}
	if got := h.agentReport(revokedAggregatorAgent, aggregatorReportKey); got != http.StatusOK {
		t.Errorf("report of another agent after a restart = %d, want 200", got)
	}
}

func TestUnreadableRevocationListStopsTheStart(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	opts := revocationOptions(t)
	path := writeRevokedAgents(t, opts.BaseDir, `{"alpha-vps-example":`)
	rt, err := app.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.Prepare(context.Background()); err == nil || !strings.Contains(err.Error(), filepath.Base(path)) {
		t.Fatalf("start with an unreadable revocation list: %v", err)
	}
}

func writeRevokedAgents(t *testing.T, baseDir, body string) string {
	t.Helper()
	path := filepath.Join(baseDir, "data", "license", "revoked_agents.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
