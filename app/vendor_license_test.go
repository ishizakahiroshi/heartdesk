package app_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/app"
)

// Vendor Console で発行した鍵を Agent に入れると、/api/license/verify を通ってトークンが取れる。
func TestConsoleIssuedLicenseKeyIsAcceptedFromTheAgent(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	const agentID = "alpha-vps-example"
	opts := testOptions(t)
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	opts.Config.AgentKeys = map[string]string{agentID: "synthetic-agent-hmac"}
	opts.Config.AgentAllowedIPs = map[string][]string{agentID: {"192.0.2.1"}}
	opts.Config.VendorLicense.LicenseKey = "alpha.alpha-monitor.synthetic"
	opts.Config.VendorLicense.ActiveKID = "synthetic"
	opts.Config.VendorLicense.SigningKeys = map[string]app.SigningKeyEntry{"synthetic": {
		State:         "active",
		PublicKeyB64:  base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
		PrivateKeyB64: base64.StdEncoding.EncodeToString(priv),
	}}
	opts.LicenseConfig = &app.LicenseConfig{VendorSecret: "synthetic-vendor-material"}
	h := newWebHarness(t, opts)
	h.addUser("boss", "vendor_staff", "", "synthetic-password", "monitor", "vendor")
	session, _ := h.login("boss", "synthetic-password")

	w := h.postForm(session, "/monitor/?api=vendor_license_issue", url.Values{"agent_id": {agentID}})
	wantStatus(t, w, http.StatusOK, "issue")
	var issued struct {
		LicenseKey string `json:"license_key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"agent_id": agentID, "license_key": issued.LicenseKey})
	w = h.do(httptest.NewRequest(http.MethodPost, "http://example.com/api/license/verify", strings.NewReader(string(body))))
	wantStatus(t, w, http.StatusOK, "verify with the issued key")
}
