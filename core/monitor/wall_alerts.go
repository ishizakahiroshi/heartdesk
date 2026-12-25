package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

type wallAlertState struct {
	SentEventKeys    map[string]string              `json:"sent_event_keys"`
	OfflineAgents    map[string]string              `json:"offline_agents"`
	ResourceBreaches map[string]resourceBreachState `json:"resource_breaches,omitempty"`
}

var (
	wallAlertMu          sync.Mutex
	wallNtfyHTTPClient   = &http.Client{Timeout: 5 * time.Second}
	wallAlertNowFn       = time.Now
	wallNtfySendOverride func(settings WallSettings, title, message, priority, tags string) error
)

func wallAlertStatePath() string {
	return heartdesk.Path("data/json/wall_alert_state.json")
}

func loadWallAlertStateUnlocked() wallAlertState {
	st := wallAlertState{
		SentEventKeys:    map[string]string{},
		OfflineAgents:    map[string]string{},
		ResourceBreaches: map[string]resourceBreachState{},
	}
	raw, err := os.ReadFile(wallAlertStatePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	if st.SentEventKeys == nil {
		st.SentEventKeys = map[string]string{}
	}
	if st.OfflineAgents == nil {
		st.OfflineAgents = map[string]string{}
	}
	if st.ResourceBreaches == nil {
		st.ResourceBreaches = map[string]resourceBreachState{}
	}
	return st
}

func saveWallAlertStateUnlocked(st wallAlertState) {
	// Prune event dedupe keys older than 72 hours.
	cutoff := wallAlertNowFn().Add(-72 * time.Hour)
	for k, ts := range st.SentEventKeys {
		if t, err := time.Parse(time.RFC3339, ts); err == nil && t.Before(cutoff) {
			delete(st.SentEventKeys, k)
		}
	}
	p := wallAlertStatePath()
	_ = os.MkdirAll(filepath.Dir(p), 0750)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

// SendWallNtfy sends a notification via ntfy HTTP API when configured.
func SendWallNtfy(settings WallSettings, title, message, priority, tags string) error {
	if wallNtfySendOverride != nil {
		return wallNtfySendOverride(settings, title, message, priority, tags)
	}
	if !settings.NtfyEnabled {
		return nil
	}
	baseURL := strings.TrimRight(strings.TrimSpace(settings.NtfyURL), "/")
	topic := strings.Trim(strings.TrimSpace(settings.NtfyTopic), "/")
	if baseURL == "" || topic == "" {
		return fmt.Errorf("ntfy の URL と topic が未設定です")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("ntfy URL が不正です")
	}
	endpoint := baseURL + "/" + url.PathEscape(topic)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(message))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if title != "" {
		req.Header.Set("Title", sanitizeHeaderValue(title))
	}
	if priority != "" {
		req.Header.Set("Priority", sanitizeHeaderValue(priority))
	}
	if tags != "" {
		req.Header.Set("Tags", sanitizeHeaderValue(tags))
	}
	if tok := settings.ResolveNtfyToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := wallNtfyHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// EvaluateWallAlertsOnReport inspects an incoming agent report for recovery,
// unrecognized SSH logins, all-SSH logins, and sudo events.
func EvaluateWallAlertsOnReport(cfg *config.AppConfig, record agentReportRecord) {
	settings := LoadWallSettings()
	// 資源しきい値は ntfy の有無によらず判定する（無効時はログに残る）。
	evaluateResourceThresholdsOnReport(cfg, settings, record)
	if !settings.NtfyEnabled {
		return
	}
	label := resolveAgentDisplayLabel(cfg, record.AgentID, record.AgentLabel)
	if label == "" {
		label = record.AgentID
	}

	wallAlertMu.Lock()
	defer wallAlertMu.Unlock()
	st := loadWallAlertStateUnlocked()
	nowStr := wallAlertNowFn().In(heartdesk.JST()).Format(time.RFC3339)
	changed := false

	// 1. Recovery notification if this agent was previously marked offline.
	if settings.NotifyOffline {
		if offlineSince, wasOffline := st.OfflineAgents[record.AgentID]; wasOffline {
			title := fmt.Sprintf("%s が復旧しました", label)
			msg := fmt.Sprintf("%s からの連絡が再開しました（途絶検知: %s）", label, offlineSince)
			if err := SendWallNtfy(settings, title, msg, "default", "white_check_mark"); err != nil {
				log.Printf("WARN: wall_alerts: recovery notify failed agent=%s: %v", record.AgentID, err)
			} else {
				delete(st.OfflineAgents, record.AgentID)
				changed = true
			}
		}
	}

	// 2. Inspect activity / ssh events for unknown SSH, all SSH, and sudo.
	events := extractReportWallEvents(record)
	for _, ev := range events {
		switch ev.Event {
		case "ssh_login":
			dev, known := MatchesKnownDevice(settings.KnownDevices, ev.Host, ev.IP, ev.User)
			if known && dev.Role == "machine" {
				// Automated machine-to-machine syncs do not trigger login notifications.
				continue
			}
			if !known && settings.NotifyUnknownSSH {
				key := fmt.Sprintf("unknown_ssh|%s|%s|%s|%s", record.AgentID, ev.TS, ev.IP, ev.User)
				if _, already := st.SentEventKeys[key]; !already {
					src := formatEventSource(ev.Host, ev.IP)
					title := fmt.Sprintf("見覚えのない入室: %s", label)
					msg := fmt.Sprintf("%s に登録外の端末（%s）から %s で入室がありました（%s）", label, src, nonEmpty(ev.User, "unknown"), ev.TS)
					if dev.Role == "inactive" {
						title = fmt.Sprintf("休止経路から入室: %s", label)
						msg = fmt.Sprintf("%s に休止経路（%s / %s）から %s で入室がありました（%s）", label, nonEmpty(dev.Label, ev.User), src, nonEmpty(ev.User, "unknown"), ev.TS)
					}
					if err := SendWallNtfy(settings, title, msg, "high", "rotating_light"); err != nil {
						log.Printf("WARN: wall_alerts: unknown ssh notify failed agent=%s: %v", record.AgentID, err)
					} else {
						st.SentEventKeys[key] = nowStr
						changed = true
					}
				}
			} else if known && settings.NotifyAllSSH {
				key := fmt.Sprintf("all_ssh|%s|%s|%s|%s", record.AgentID, ev.TS, ev.IP, ev.User)
				if _, already := st.SentEventKeys[key]; !already {
					src := formatEventSource(ev.Host, ev.IP)
					title := fmt.Sprintf("SSH 入室: %s", label)
					msg := fmt.Sprintf("%s に %s から %s が入室しました（%s）", label, src, nonEmpty(ev.User, "unknown"), ev.TS)
					if err := SendWallNtfy(settings, title, msg, "default", "key"); err == nil {
						st.SentEventKeys[key] = nowStr
						changed = true
					}
				}
			}
		case "sudo":
			if settings.NotifySudo {
				key := fmt.Sprintf("sudo|%s|%s|%s|%s", record.AgentID, ev.TS, ev.User, ev.Command)
				if _, already := st.SentEventKeys[key]; !already {
					title := fmt.Sprintf("sudo 実行: %s", label)
					msg := fmt.Sprintf("%s で %s が sudo を実行しました: %s（%s）", label, nonEmpty(ev.User, "unknown"), ev.Command, ev.TS)
					if err := SendWallNtfy(settings, title, msg, "default", "shield"); err == nil {
						st.SentEventKeys[key] = nowStr
						changed = true
					}
				}
			}
		}
	}

	if changed {
		saveWallAlertStateUnlocked(st)
	}
}

// EvaluateWallOfflineAlerts checks all known agents and notifies once when any
// agent has not reported for >= settings.OfflineMinutes.
//
// Deprecated: heartdesk itself never calls this function (no scheduler job or
// handler runs it), so the wall's ntfy "offline" notice is not sent, and neither
// is the recovery notice in EvaluateWallAlertsOnReport, which only follows an
// offline mark recorded here. The alert that runs is the agent_silent rule
// (internal/alerts/agent_silent.go), whose wait is [agent_health] (15 minutes
// by default), not the wall's OfflineMinutes. It is kept only for applications
// that embed heartdesk and may call it; it will be removed once no caller is left.
func EvaluateWallOfflineAlerts(cfg *config.AppConfig) {
	settings := LoadWallSettings()
	if !settings.NtfyEnabled || !settings.NotifyOffline {
		return
	}
	now := wallAlertNowFn().In(heartdesk.JST())
	statuses := GetAgentStatusForConfig(cfg)

	wallAlertMu.Lock()
	defer wallAlertMu.Unlock()
	st := loadWallAlertStateUnlocked()
	changed := false

	for _, a := range statuses {
		if a.ReceivedAt == "" {
			continue
		}
		recAt, err := time.Parse(time.RFC3339, a.ReceivedAt)
		if err != nil {
			continue
		}
		ageMin := int(now.Sub(recAt).Minutes())
		if ageMin >= settings.OfflineMinutes {
			if _, already := st.OfflineAgents[a.AgentID]; !already {
				label := resolveAgentDisplayLabel(cfg, a.AgentID, a.AgentLabel)
				if label == "" {
					label = a.AgentID
				}
				title := fmt.Sprintf("%s から %d 分以上連絡がありません", label, settings.OfflineMinutes)
				msg := fmt.Sprintf("%s の最終連絡は %s（%d 分前）です。停止している可能性があります。", label, recAt.In(heartdesk.JST()).Format("15:04"), ageMin)
				if err := SendWallNtfy(settings, title, msg, "high", "warning"); err != nil {
					log.Printf("WARN: wall_alerts: offline notify failed agent=%s: %v", a.AgentID, err)
				} else {
					st.OfflineAgents[a.AgentID] = now.Format(time.RFC3339)
					changed = true
				}
			}
		}
	}
	if changed {
		saveWallAlertStateUnlocked(st)
	}
}

func formatEventSource(host, ip string) string {
	host = strings.TrimSpace(host)
	ip = strings.TrimSpace(ip)
	switch {
	case host != "" && ip != "":
		return fmt.Sprintf("%s (%s)", host, ip)
	case host != "":
		return host
	case ip != "":
		return ip
	default:
		return "unknown"
	}
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
