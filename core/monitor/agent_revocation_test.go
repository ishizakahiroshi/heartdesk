package monitor

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func revokeForTest(t *testing.T, cfg *config.AppConfig, ledger *fakeLedgerStore, agentID string) *httptest.ResponseRecorder {
	t.Helper()
	installFakeLedger(t, ledger)
	rec := httptest.NewRecorder()
	(&Handler{appCfg: cfg}).actionVendorLicenseRevoke(rec, vendorStaffForm(t, url.Values{"agent_id": {agentID}}))
	return rec
}

func isolateRevocations(t *testing.T) {
	t.Helper()
	t.Setenv("HEARTDESK_BASE_DIR", t.TempDir())
	t.Setenv("HEARTDESK_DATA_DIR", "")
	if err := RestoreRevokedAgents(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		revokedAgentsMu.Lock()
		revokedAgents = map[string]revokedAgent{}
		revokedAgentsMu.Unlock()
	})
}

// 失効は保存したファイルから読み戻せる。保存できないときは、止めたとは言わず、受け付けも変えない。
func TestRevocationIsSavedBeforeItTakesEffect(t *testing.T) {
	isolateRevocations(t)
	if rec := revokeForTest(t, &config.AppConfig{}, &fakeLedgerStore{}, "alpha-host-1"); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	revokedAgentsMu.Lock()
	revokedAgents = map[string]revokedAgent{}
	revokedAgentsMu.Unlock()
	if err := RestoreRevokedAgents(); err != nil || !isAgentRevoked("alpha-host-1") {
		t.Fatalf("after a restart: revoked = %v, err = %v", isAgentRevoked("alpha-host-1"), err)
	}

	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HEARTDESK_BASE_DIR", blocked)
	ledger := &fakeLedgerStore{}
	rec := revokeForTest(t, &config.AppConfig{}, ledger, "alpha-host-2")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "まだ受け付けています") {
		t.Errorf("revoke that could not be saved = %d %s", rec.Code, rec.Body)
	}
	if isAgentRevoked("alpha-host-2") || ledger.count() != 0 {
		t.Error("an unsaved revocation took effect or was recorded in the ledger")
	}
}

// 台帳に書けなくても、報告は止まる。何が済んで何が済んでいないかを伝える。
func TestRevocationHoldsWhenTheLedgerFails(t *testing.T) {
	isolateRevocations(t)
	rec := revokeForTest(t, &config.AppConfig{}, &fakeLedgerStore{appendErr: errors.New("synthetic ledger failure")}, "alpha-host-1")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "報告は止めました") {
		t.Errorf("revoke with a failing ledger = %d %s", rec.Code, rec.Body)
	}
	if !isAgentRevoked("alpha-host-1") {
		t.Error("the reports are still accepted")
	}
}

// 旧形式のトークンの更新も断り、期限を延ばさない。
func TestRevokedAgentCannotRenewALegacyToken(t *testing.T) {
	isolateRevocations(t)
	token, entry := issueLegacyToken("alpha-host-1", &config.AppConfig{})
	t.Cleanup(func() {
		legacyTokensMu.Lock()
		delete(legacyTokens, "alpha-host-1")
		legacyTokensMu.Unlock()
	})
	expires := entry.ExpiresAt
	revokeForTest(t, &config.AppConfig{}, &fakeLedgerStore{}, "alpha-host-1")
	rec := httptest.NewRecorder()
	handleLegacyHeartbeat(rec, "alpha-host-1", token)
	if rec.Code != http.StatusForbidden || !entry.ExpiresAt.Equal(expires) {
		t.Errorf("legacy heartbeat while revoked = %d, extended = %v", rec.Code, !entry.ExpiresAt.Equal(expires))
	}
}

// オフラインの発行も発行なので、失効を解除する（台帳の「有効なライセンス」の数え方と同じ）。
func TestOfflineIssueEndsTheRevocation(t *testing.T) {
	isolateRevocations(t)
	cfg := offlineSigningConfig(t)
	revokeForTest(t, cfg, &fakeLedgerStore{}, "alpha-host-1")
	rec := httptest.NewRecorder()
	(&Handler{appCfg: cfg}).actionVendorLicenseOfflineGenerate(rec, vendorStaffForm(t, url.Values{"agent_id": {"alpha-host-1"}}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "失効を解除") || isAgentRevoked("alpha-host-1") {
		t.Errorf("offline issue = %d, revoked = %v, body %.200s", rec.Code, isAgentRevoked("alpha-host-1"), rec.Body)
	}
}

// 見張りが 2 台の構成では、失効は 1 台ずつ。もう 1 台では止まっていないことを伝える。
func TestRevokeMessageMentionsTheOtherMonitor(t *testing.T) {
	isolateRevocations(t)
	cfg := &config.AppConfig{}
	const other = "もう 1 台の heartdesk では止まっていません"
	if rec := revokeForTest(t, cfg, &fakeLedgerStore{}, "alpha-host-1"); strings.Contains(rec.Body.String(), other) {
		t.Errorf("a single monitor mentions another one: %s", rec.Body)
	}
	cfg.Peer.HealthzURL = "https://monitor-b.example.com/healthz/duty"
	if rec := revokeForTest(t, cfg, &fakeLedgerStore{}, "alpha-host-1"); !strings.Contains(rec.Body.String(), other) {
		t.Errorf("the other monitor is not mentioned: %s", rec.Body)
	}
}

// 失効した Agent も「報告が止まっている」の対象のまま。画面と知らせの名前に「失効中」と付く。
// 知らせの評価だけのプロセスでは、失効の一覧はファイルから読む。
func TestRevokedAgentIsStillJudgedAndIsLabelled(t *testing.T) {
	isolateRevocations(t)
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-host-1": {AgentID: "alpha-host-1", AgentLabel: "Alpha"}, "alpha-host-2": {AgentID: "alpha-host-2"},
	}}
	path := revokedAgentsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"alpha-host-1":{"revoked_at":"2026-12-01T00:00:00+09:00"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for id := range cfg.Agents {
		if err := saveAgentReport(agentReportRecord{AgentID: id, ReceivedAt: time.Now().Format(time.RFC3339)}, 0); err != nil {
			t.Fatal(err)
		}
	}
	live, err := AgentLivenessForAlerts(cfg)
	if err != nil || len(live) != 2 {
		t.Fatalf("%+v %v", live, err)
	}
	if live[0].Label != "Alpha（失効中）" || live[0].Threshold != 15*time.Minute || live[0].LastSeen.IsZero() {
		t.Errorf("revoked agent = %+v", live[0])
	}
	if strings.Contains(live[1].Label, "失効中") {
		t.Errorf("another agent is labelled as revoked: %+v", live[1])
	}
	if got := resolveAgentDisplayLabel(cfg, "alpha-host-1", ""); got != "Alpha（失効中）" {
		t.Errorf("label on the screens = %q", got)
	}
}

// 画面のどこでも、失効した Agent の名前に「（失効中）」が 1 回だけ付く。1 通も報告の無い Agent と、
// Vendor Console の一覧も同じ。
func TestRevokedAgentIsLabelledOnceOnEveryScreen(t *testing.T) {
	isolateRevocations(t)
	agentLastSeenMu.Lock()
	previous := agentLastSeen
	agentLastSeen = map[string]*AgentLastSeen{
		"alpha-host-2": {AgentID: "alpha-host-2", AgentLabel: "Reported", AgentType: "vps", ReceivedAt: time.Now().Add(-time.Hour).Format(time.RFC3339)},
	}
	agentLastSeenMu.Unlock()
	t.Cleanup(func() {
		agentLastSeenMu.Lock()
		agentLastSeen = previous
		agentLastSeenMu.Unlock()
	})
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{
		"alpha-host-1": {AgentID: "alpha-host-1", AgentLabel: "Never", AgentType: "vps"}, // 1 通も報告が無い
		"alpha-host-2": {AgentID: "alpha-host-2", AgentType: "vps"},                      // 名前は報告から取る
	}}
	for id := range cfg.Agents {
		revokeForTest(t, cfg, &fakeLedgerStore{}, id)
	}
	check := func(where, id, label string) {
		t.Helper()
		if strings.Count(label, "（失効中）") != 1 {
			t.Errorf("%s: %s is shown as %q", where, id, label)
		}
	}
	for _, a := range GetAgentStatusForConfig(cfg) {
		check("status", a.AgentID, a.AgentLabel)
	}
	for _, a := range getAgentOverviewForConfig(cfg, "vendor_staff", "") {
		check("overview", a.AgentID, a.AgentLabel)
	}
	for _, a := range vendorVPSAgents(cfg) {
		check("vendor server health", a.agentID, a.label)
	}
	for _, tenant := range buildVendorTenantsResp(cfg).Tenants {
		for _, a := range tenant.Agents {
			check("vendor tenants", a.AgentID, a.Label)
		}
	}
	agents, ok := GetVendorAgents(vendorStaffForm(t, url.Values{}), cfg).(vendorAgentsResp)
	if !ok || len(agents.Agents) != 2 {
		t.Fatalf("vendor agents = %+v", agents)
	}
	for _, a := range agents.Agents {
		check("vendor agents", a.AgentID, a.Label)
	}

	// 組み込む側が呼ぶ「連絡が途絶えた」の知らせ。
	if err := SaveWallSettings(WallSettings{NtfyEnabled: true, NotifyOffline: true, OfflineMinutes: 10}); err != nil {
		t.Fatal(err)
	}
	EvaluateWallOfflineAlerts(cfg)
	wallAlertMu.Lock()
	queue := loadWallAlertStateUnlocked().Queue
	wallAlertMu.Unlock()
	if len(queue) != 1 {
		t.Fatalf("offline notices = %+v", queue)
	}
	check("offline notice", "alpha-host-2", queue[0].Title)
}

// 発行できない形の Agent ID は、失効もさせない（戻す操作が無くなるため）。選ぶ欄にも出さない。
func TestRevokeRefusesAnAgentIDThatCannotBeIssuedAgain(t *testing.T) {
	isolateRevocations(t)
	for _, id := range []string{"Alpha-Host-1", "alphahost", "alpha-host-1/x"} {
		ledger := &fakeLedgerStore{}
		if rec := revokeForTest(t, &config.AppConfig{}, ledger, id); rec.Code != http.StatusBadRequest || isAgentRevoked(id) || ledger.count() != 0 {
			t.Errorf("revoke %q = %d %s", id, rec.Code, rec.Body)
		}
		if got := revocableAgentIDs(nil, &config.AppConfig{AgentKeys: map[string]string{id: "synthetic", "alpha-host-9": "synthetic"}}); len(got) != 1 || got[0] != "alpha-host-9" {
			t.Errorf("agents to choose from = %q", got)
		}
	}
}

// 「失効」の欄は、失効中の Agent と戻し方を出し、結果の文を読み直したあとの画面にも残す。
func TestRevokeTabShowsHowToUndo(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for the card render test")
	}
	program := `
const fs=require('fs'),vm=require('vm'),assert=require('assert');
let card,posted='',question='',revoked=[];
const list=()=>({entries:[],revoked,revocable:revoked.length?[]:['alpha-host-1']});
const handlers={},field={value:'alpha-host-1'};
const node=sel=>({value:'',dataset:{},addEventListener(_,f){handlers[sel]=f}});
const el={innerHTML:'',_vlmTab:'revoke',querySelectorAll:()=>[],querySelector:s=>s==='#vlm-revoke-agent'?field:node(s)};
const window={escHtml:s=>String(s==null?'':s).replace(/</g,'&lt;'),confirmModal(m){question=m;return Promise.resolve(true)},
  loadJsonCard(e,_,render){render(e,list())}};
const c={window,URLSearchParams,Promise,CardRegistry:{register(_,x){card=x}},document:{getElementById(){return null}},
  fetch(url,init){posted=url+' '+init.body;revoked=[{agent_id:'alpha-host-1',revoked_at:'synthetic time',actor:'boss',reason:'<b>'}];
    return Promise.resolve({json:()=>({ok:true,message:'synthetic result'})})}};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),c);
card.wrap(el,list());
assert(el.innerHTML.includes('失効中の Agent はありません')&&el.innerHTML.includes('<option value="alpha-host-1">'),el.innerHTML);
assert(el.innerHTML.includes('［新規発行］で同じ Agent ID を発行すると'),el.innerHTML);
handlers['#vlm-revoke-btn']();
setTimeout(()=>{
  assert(question.includes('alpha-host-1 からの報告を、今から受け付けなくします'),question);
  assert(posted.includes('vendor_license_revoke agent_id=alpha-host-1'),posted);
  assert(el.innerHTML.includes('synthetic result')&&el.innerHTML.includes('data-agent="alpha-host-1">再発行して戻す'),el.innerHTML);
  assert(!el.innerHTML.includes('<b>'),el.innerHTML);
},20);
`
	script := filepath.Join("..", "..", "web", "static", "js", "cards", "vendor_licenses.js")
	if out, err := exec.Command(node, "-e", program, script).CombinedOutput(); err != nil {
		t.Fatalf("revoke tab: %v\n%s", err, out)
	}
}

// 評価だけのプロセスでも、agent_silent より先に作る知らせの名前に「失効中」が付く。長い名前を縮めても切れない。
func TestNoticesOfARevokedAgentKeepTheMark(t *testing.T) {
	isolateRevocations(t)
	cfg := &config.AppConfig{Agents: map[string]config.AgentConfig{"alpha-host-1": {AgentLabel: strings.Repeat("x", 80)}}}
	if err := setAgentRevoked("alpha-host-1", &revokedAgent{}); err != nil {
		t.Fatal(err)
	}
	revokedAgentsMu.Lock()
	revokedAgents = map[string]revokedAgent{} // 画面とは別のプロセス
	revokedAgentsMu.Unlock()
	if digests, err := ReadRevokedAgentsForAlerts(cfg, alerts.DigestStatus{}); err != nil || len(digests) != 0 {
		t.Fatalf("%+v %v", digests, err)
	}
	if got, want := agentNoticeLabel(cfg, "alpha-host-1", 40), strings.Repeat("x", 40)+"…（失効中）"; got != want {
		t.Errorf("label = %q, want %q", got, want)
	}
}
