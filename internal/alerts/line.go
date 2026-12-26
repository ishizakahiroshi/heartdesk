package alerts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// lineDefaultRules は、[line] rules を書かないときに LINE へ送るルール。すぐ見てほしい物だけにする。
var lineDefaultRules = append([]string{"access_changed", "state_changed_unattended", "state_gap", RulePeerMonitorDown, RuleAgentSilent, RuleAgentResourceHigh}, slices.Concat(egressRules, lanRules)...)

// lineMaxRunes は 1 通の長さの上限（LINE の上限は 5,000 文字）。
const lineMaxRunes = 1000

// lineNotifier は、知らせを LINE の公式アカウントから 1 人へ送る通知経路。
// 設定（[line] の to と channel_access_token）が無ければ、何もしない。
type lineNotifier struct {
	mu      sync.RWMutex
	conf    config.LineConfig
	apiBase string // 試験で差し替える
	client  *http.Client
}

func newLineNotifier() *lineNotifier {
	return &lineNotifier{
		apiBase: "https://api.line.me",
		client: &http.Client{
			Timeout: 10 * time.Second,
			// 鍵を付けた依頼を、別の場所へ送り直さない。
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (l *lineNotifier) Prepare(cfg *config.AppConfig) {
	conf := config.LineConfig{}
	if cfg != nil {
		conf = cfg.Line
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conf = conf
}

// HasDestination は、このルールを LINE へ送る設定になっているかを返す。
func (l *lineNotifier) HasDestination(ruleID string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	rules := l.conf.Rules
	if len(rules) == 0 {
		rules = lineDefaultRules
	}
	return strings.TrimSpace(l.conf.To) != "" && strings.TrimSpace(l.conf.ChannelAccessToken) != "" && slices.Contains(rules, ruleID)
}

func (l *lineNotifier) Notify(ruleID, message string) DeliveryResult {
	if !l.HasDestination(ruleID) {
		return DeliveryResult{}
	}
	if err := l.push(message); err != nil {
		log.Printf("alerts: send LINE for %s failed: %v", ruleID, err)
		return DeliveryResult{Attempted: true}
	}
	return DeliveryResult{Attempted: true, Delivered: true}
}

func (l *lineNotifier) push(message string) error {
	l.mu.RLock()
	conf := l.conf
	l.mu.RUnlock()
	if text := []rune(message); len(text) > lineMaxRunes {
		message = string(text[:lineMaxRunes]) + "…"
	}
	body, err := json.Marshal(map[string]any{
		"to":       strings.TrimSpace(conf.To),
		"messages": []map[string]string{{"type": "text", "text": message}},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, l.apiBase+"/v2/bot/message/push", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(conf.ChannelAccessToken))
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		// 返事の中身は残さない。宛先の番号が入ることがある。
		return fmt.Errorf("LINE returned HTTP %d", resp.StatusCode)
	}
	return nil
}
