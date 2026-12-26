package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	heartdesk "github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
)

// Agent の失効（Vendor Console の「失効実行」）。
//
// 失効した Agent は、報告（[agent_keys]・[aggregator_agent_keys] のどちらで署名したものも）・
// ライセンスの確認・トークンの更新を断る。同じ Agent へ発行し直すと解除する。
//
// 一覧は data/license/revoked_agents.json に置き、再起動をまたいで残す。台帳（license_ledger）からは
// 決めない。以前の版は台帳に書くだけで報告を止めなかったので、台帳から決めると、版を上げただけで
// 動いているサーバーの見張りが止まる。

// revokedAgent は失効した Agent 1 つの記録。
type revokedAgent struct {
	RevokedAt string `json:"revoked_at"`
	Actor     string `json:"actor,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

var (
	// licenseActionMu は発行と失効を 1 つずつ行う（一覧と台帳の順が入れ替わらないように）。
	licenseActionMu sync.Mutex

	revokedAgentsMu sync.RWMutex
	revokedAgents   = map[string]revokedAgent{}
)

func revokedAgentsPath() string { return heartdesk.Path("data/license/revoked_agents.json") }

func readRevokedAgents() (map[string]revokedAgent, error) {
	out := map[string]revokedAgent{}
	path := revokedAgentsPath()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read revoked agents: %w", err)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse revoked agents %s: %w", path, err)
	}
	return out, nil
}

// RestoreRevokedAgents は起動時に失効の一覧を読む。読めないときはエラーを返し、起動を止める
// （空とみなすと、失効した Agent の報告をまた受け付けてしまう）。
func RestoreRevokedAgents() error {
	// 読む前に鍵を取る。読んだあとに失効が入ると、古い一覧で上書きしてしまう。
	revokedAgentsMu.Lock()
	defer revokedAgentsMu.Unlock()
	list, err := readRevokedAgents()
	if err != nil {
		return err
	}
	revokedAgents = list
	return nil
}

// ReadRevokedAgentsForAlerts は、知らせの評価の初めに失効の一覧を読み直す。評価だけのプロセスには画面の操作が
// 届かない。agent_silent（AgentLivenessForAlerts）より先に作る知らせの名前にも「失効中」を付けるため、まとめて送る
// 知らせの出どころのうち、最初に登録する。知らせは返さない。
func ReadRevokedAgentsForAlerts(*config.AppConfig, alerts.DigestStatus) ([]alerts.Digest, error) {
	if err := RestoreRevokedAgents(); err != nil {
		log.Printf("WARN: alerts: %v", err)
	}
	return nil, nil
}

func isAgentRevoked(agentID string) bool {
	revokedAgentsMu.RLock()
	defer revokedAgentsMu.RUnlock()
	_, ok := revokedAgents[agentID]
	return ok
}

// setAgentRevoked は失効の一覧に足す（entry が nil なら外す）。ファイルに書けたときだけ、受け付けを変える。
func setAgentRevoked(agentID string, entry *revokedAgent) error {
	revokedAgentsMu.Lock()
	defer revokedAgentsMu.Unlock()
	next := make(map[string]revokedAgent, len(revokedAgents)+1)
	for id, e := range revokedAgents {
		next[id] = e
	}
	if entry != nil {
		next[agentID] = *entry
	} else {
		delete(next, agentID)
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	path := revokedAgentsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := alerts.WriteFileAtomic(path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	revokedAgents = next
	return nil
}

// reinstateAgent は、発行し直した Agent の失効を解除する。失効していなければ何もしない。
// 戻り値は、画面の文の後ろに足す説明（解除したときだけ）。
func reinstateAgent(agentID string) (string, error) {
	if !isAgentRevoked(agentID) {
		return "", nil
	}
	if err := setAgentRevoked(agentID, nil); err != nil {
		return "", err
	}
	return "。失効を解除したので、次の報告から受け付けます", nil
}

// revokedMessage は失効したときに画面へ出す文。戻し方と、見張りが 2 台なら止まっていない側を伝える。
func revokedMessage(agentID string, cfg *config.AppConfig) string {
	msg := agentID + " を失効しました。この Agent からの報告は、今から受け付けません。" +
		"押し間違えたときは、［新規発行］で同じ Agent ID を発行すると、また受け付けます"
	if cfg != nil && cfg.Peer.Configured() {
		msg += "。もう 1 台の heartdesk では止まっていません。止めるには、そちらでも失効してください"
	}
	return msg
}

type vendorRevokedAgent struct {
	AgentID   string `json:"agent_id"`
	RevokedAt string `json:"revoked_at"`
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
}

// revokedAgentRows は失効中の Agent を、画面に出す形で返す。
func revokedAgentRows() []vendorRevokedAgent {
	revokedAgentsMu.RLock()
	defer revokedAgentsMu.RUnlock()
	out := make([]vendorRevokedAgent, 0, len(revokedAgents))
	for id, e := range revokedAgents {
		at := e.RevokedAt
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			at = heartdesk.FormatDatetime(t.In(heartdesk.JST()))
		}
		out = append(out, vendorRevokedAgent{AgentID: id, RevokedAt: at, Actor: e.Actor, Reason: e.Reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentID < out[j].AgentID })
	return out
}

// revocableAgentIDs は、失効できる Agent（まだ失効していないもの）を返す。
// 台帳に発行の記録があるもののほか、報告が届いたもの・鍵が設定にあるものを含む。
// 集約用の鍵だけで届く Agent は、この画面で発行した記録が無い。
func revocableAgentIDs(ledger []store.LedgerEntry, cfg *config.AppConfig) []string {
	ids := map[string]bool{}
	for _, e := range ledger {
		if isLedgerIssueAction(e.Action) {
			ids[e.AgentID] = true
		}
	}
	for _, seen := range agentLastSeenSnapshot() {
		ids[seen.AgentID] = true
	}
	cfgs := []*config.AppConfig{cfg}
	tenants := []string{config.DefaultTenantID}
	for _, t := range routing.AllTenants() {
		tenants = append(tenants, t.TenantID)
	}
	for _, id := range tenants {
		if c, err := config.CachedAppConfigForTenant(id); err == nil {
			cfgs = append(cfgs, c)
		}
	}
	for _, c := range cfgs {
		if c == nil {
			continue
		}
		for id := range c.AgentKeys {
			ids[id] = true
		}
		for id := range c.AggregatorAgentKeys {
			ids[id] = true
		}
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		if isValidAgentID(id) && !isAgentRevoked(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
