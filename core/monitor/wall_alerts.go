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
	"sync/atomic"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

type wallAlertState struct {
	SentEventKeys map[string]string `json:"sent_event_keys"`
	OfflineAgents map[string]string `json:"offline_agents"`
	// Queue は、送ると決めてまだ届いていない知らせ（古い順）。送るのは flushWallNotices。
	Queue []wallNotice `json:"queue,omitempty"`
	// Skipped は、Queue が上限を超えたために省いた数（次に送るときに件数だけを知らせる）。
	Skipped int `json:"skipped,omitempty"`
	// Held は、もう 1 台の中央が知らせている間に送らず控えた知らせ（notify_when = "peer_down"）。
	Held []wallNotice `json:"held,omitempty"`
	// ResourceBreaches は、CPU などがしきい値を超えている間の状態（サーバー|指標 → 状態）。
	ResourceBreaches map[string]resourceBreachState `json:"resource_breaches,omitempty"`
}

// wallNotice は ntfy の知らせ 1 件。
type wallNotice struct {
	ID       string    `json:"id"`
	At       time.Time `json:"at"`
	Title    string    `json:"title"`
	Message  string    `json:"message"`
	Priority string    `json:"priority,omitempty"`
	Tags     string    `json:"tags,omitempty"`
}

const (
	// wallQueueMax・wallHeldMax は、送る前の知らせと控えの数の上限。
	wallQueueMax = 200
	wallHeldMax  = 500
	// wallQueueKeep は、届かない知らせを送り直す長さ。
	wallQueueKeep = 24 * time.Hour
	// wallFlushBatch は、送れた分を状態に書くまでに続けて送る数。
	wallFlushBatch = 20
)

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
		if !os.IsNotExist(err) {
			log.Printf("WARN: wall_alerts: read state failed: %v", err)
		}
		return st
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		log.Printf("WARN: wall_alerts: state file is unreadable, starting from an empty one: %v", err)
	}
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

func saveWallAlertStateUnlocked(st wallAlertState) error {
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
		return err
	}
	return replaceFile(p, data) // スケジューラが別のプロセスから読む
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

// wallHasDestination は、監視ボードの知らせの送り先が設定されているかを返す。
func wallHasDestination(settings WallSettings) bool {
	u, err := url.Parse(strings.TrimSpace(settings.NtfyURL))
	return settings.NtfyEnabled && err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
		strings.Trim(strings.TrimSpace(settings.NtfyTopic), "/") != ""
}

// add は知らせを 1 件、送る列へ入れる（wallAlertMu を持って呼ぶ）。もう 1 台の中央が知らせている間は
// 知らせない役なら、控えのほうへ入れる。どちらでも、呼び出し側は「送信済み」の印を同じだけ進める
// （届くまでの送り直しは、列のほうが受け持つ）。役と控える長さの正本は internal/alerts/peer.go。
func (st *wallAlertState) add(cfg *config.AppConfig, title, message, priority, tags string) {
	now := wallAlertNowFn()
	n := wallNotice{ID: newWallNoticeID(now), At: now, Title: title, Message: message, Priority: priority, Tags: tags}
	if !alerts.HoldWallForPeer(cfg, now) {
		st.enqueue(n)
		return
	}
	st.Held = append(st.Held, n)
	if over := len(st.Held) - wallHeldMax; over > 0 {
		st.Held = append([]wallNotice(nil), st.Held[over:]...)
	}
	log.Printf("wall_alerts: held (the other monitor is on duty): %s", title)
}

func (st *wallAlertState) enqueue(n wallNotice) {
	st.Queue = append(st.Queue, n)
	if over := len(st.Queue) - wallQueueMax; over > 0 {
		st.Queue = append([]wallNotice(nil), st.Queue[over:]...)
		st.Skipped += over
	}
}

var wallNoticeSeq atomic.Uint64

func newWallNoticeID(now time.Time) string {
	return fmt.Sprintf("%x-%x", now.UnixNano(), wallNoticeSeq.Add(1))
}

// releaseHeld は、相手が知らせなくなったあとの最初の報告で、控えた知らせを送る列へ移す。
// 相手がもう送ったはずの古い物は捨てる。状態を変えたら true（wallAlertMu を持って呼ぶ）。
func (st *wallAlertState) releaseHeld(cfg *config.AppConfig) bool {
	if len(st.Held) == 0 {
		return false
	}
	now := wallAlertNowFn()
	holding, start := alerts.HoldWallForPeer(cfg, now), alerts.HeldSince(cfg, now)
	var left []wallNotice
	changed := false
	for _, n := range st.Held {
		switch {
		case n.At.Before(start):
			changed = true
		case holding:
			left = append(left, n)
		default:
			changed = true
			n.Message = fmt.Sprintf("%s（もう 1 台の中央が知らせていないため、こちらから送ります。%s の分）", n.Message, n.At.In(heartdesk.JST()).Format("15:04"))
			st.enqueue(n)
		}
	}
	st.Held = left
	return changed
}

// ---- 送る係 ----
//
// 送り先が遅い・応答しないときに、報告の受け口を待たせない。決めるところ（wallAlertMu の中）は
// ファイルの読み書きだけにし、送るのはロックの外で、プロセスに 1 つだけ動かす。

var wallFlush struct {
	mu    sync.Mutex
	again atomic.Bool
	// unsaved は、送れたのに状態へ書けなかった知らせ（同じ知らせを何度も送らない）。mu で守る。
	unsaved map[string]bool
}

// kickWallFlush は、送る係を裏で動かす。もう動いていれば、終わる前にもう一度列を見させる。
func kickWallFlush() {
	wallFlush.again.Store(true)
	go func() {
		for wallFlush.again.Load() {
			if !wallFlush.mu.TryLock() {
				return // 動いている係が、again を見てもう一周する
			}
			wallFlush.again.Store(false)
			flushWallNotices()
			wallFlush.mu.Unlock()
		}
	}()
}

// flushWallNotices は列の知らせを古い順に送る（wallFlush.mu を持って呼ぶ）。1 件でも失敗したら、
// その回は打ち切る（残りは次の報告のときに送る）。
func flushWallNotices() {
	settings := LoadWallSettings()
	if !settings.NtfyEnabled {
		return
	}
	for {
		wallAlertMu.Lock()
		st := loadWallAlertStateUnlocked()
		wallAlertMu.Unlock()
		batch := append([]wallNotice(nil), st.Queue[:min(len(st.Queue), wallFlushBatch)]...)
		if len(batch) == 0 {
			return
		}
		var sendErr error
		skipped := st.Skipped
		if skipped > 0 {
			sendErr = SendWallNtfy(settings, "監視ボードの知らせを省きました", fmt.Sprintf("知らせが多すぎたため、古いほうから %d 件を送っていません。監視ボードで確かめてください", skipped), "high", "warning")
			if sendErr != nil {
				skipped = 0
			}
		}
		sent := map[string]bool{}
		for id := range wallFlush.unsaved {
			sent[id] = true
		}
		for _, n := range batch {
			if sendErr != nil {
				break
			}
			if sent[n.ID] {
				continue
			}
			if sendErr = SendWallNtfy(settings, n.Title, n.Message, n.Priority, n.Tags); sendErr == nil {
				sent[n.ID] = true
			}
		}
		if sendErr != nil {
			log.Printf("WARN: wall_alerts: notify failed, the rest waits for the next report: %v", sendErr)
		}

		wallAlertMu.Lock()
		st = loadWallAlertStateUnlocked()
		now := wallAlertNowFn()
		left := st.Queue[:0]
		for _, n := range st.Queue {
			if !sent[n.ID] && now.Sub(n.At) <= wallQueueKeep {
				left = append(left, n)
			}
		}
		st.Queue = left
		st.Skipped = max(st.Skipped-skipped, 0)
		saveErr := saveWallAlertStateUnlocked(st)
		wallAlertMu.Unlock()
		wallFlush.unsaved = nil
		if saveErr != nil {
			log.Printf("WARN: wall_alerts: save state failed: %v", saveErr)
			wallFlush.unsaved = sent
		}
		if sendErr != nil || saveErr != nil {
			return
		}
	}
}

// EvaluateWallAlertsOnReport inspects an incoming agent report for recovery,
// unrecognized SSH logins, all-SSH logins, and sudo events, and sends the notices
// before it returns. The report handler does not call it: it decides with
// queueWallAlertsOnReport and lets kickWallFlush send in the background.
func EvaluateWallAlertsOnReport(cfg *config.AppConfig, record agentReportRecord) {
	if queueWallAlertsOnReport(cfg, record) {
		wallFlush.mu.Lock()
		defer wallFlush.mu.Unlock()
		flushWallNotices()
	}
}

// queueWallAlertsOnReport decides which notices the report causes and queues them.
// It reports whether anything is waiting to be sent.
func queueWallAlertsOnReport(cfg *config.AppConfig, record agentReportRecord) bool {
	settings := LoadWallSettings()
	// 資源しきい値は ntfy の有無によらず判定する（無効時はログに残る）。
	evaluateResourceThresholdsOnReport(cfg, settings, record)
	if !settings.NtfyEnabled {
		return false
	}
	label := resolveAgentDisplayLabel(cfg, record.AgentID, record.AgentLabel)
	if label == "" {
		label = record.AgentID
	}

	wallAlertMu.Lock()
	defer wallAlertMu.Unlock()
	st := loadWallAlertStateUnlocked()
	nowStr := wallAlertNowFn().In(heartdesk.JST()).Format(time.RFC3339)
	changed := st.releaseHeld(cfg)

	// 1. Recovery notification if this agent was previously marked offline.
	if settings.NotifyOffline {
		if offlineSince, wasOffline := st.OfflineAgents[record.AgentID]; wasOffline {
			title := fmt.Sprintf("%s が復旧しました", label)
			msg := fmt.Sprintf("%s からの連絡が再開しました（途絶検知: %s）", label, offlineSince)
			st.add(cfg, title, msg, "default", "white_check_mark")
			delete(st.OfflineAgents, record.AgentID)
			changed = true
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
					st.add(cfg, title, msg, "high", "rotating_light")
					st.SentEventKeys[key] = nowStr
					changed = true
				}
			} else if known && settings.NotifyAllSSH {
				key := fmt.Sprintf("all_ssh|%s|%s|%s|%s", record.AgentID, ev.TS, ev.IP, ev.User)
				if _, already := st.SentEventKeys[key]; !already {
					src := formatEventSource(ev.Host, ev.IP)
					title := fmt.Sprintf("SSH 入室: %s", label)
					msg := fmt.Sprintf("%s に %s から %s が入室しました（%s）", label, src, nonEmpty(ev.User, "unknown"), ev.TS)
					st.add(cfg, title, msg, "default", "key")
					st.SentEventKeys[key] = nowStr
					changed = true
				}
			}
		case "sudo":
			if settings.NotifySudo {
				key := fmt.Sprintf("sudo|%s|%s|%s|%s", record.AgentID, ev.TS, ev.User, ev.Command)
				if _, already := st.SentEventKeys[key]; !already {
					title := fmt.Sprintf("sudo 実行: %s", label)
					msg := fmt.Sprintf("%s で %s が sudo を実行しました: %s（%s）", label, nonEmpty(ev.User, "unknown"), ev.Command, ev.TS)
					st.add(cfg, title, msg, "default", "shield")
					st.SentEventKeys[key] = nowStr
					changed = true
				}
			}
		}
	}

	if changed {
		if err := saveWallAlertStateUnlocked(st); err != nil {
			log.Printf("WARN: wall_alerts: save state failed: %v", err)
		}
	}
	return len(st.Queue) > 0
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

	wallFlush.mu.Lock()
	defer wallFlush.mu.Unlock()
	defer flushWallNotices() // wallAlertMu を放したあとに送る
	wallAlertMu.Lock()
	defer wallAlertMu.Unlock()
	st := loadWallAlertStateUnlocked()
	changed := st.releaseHeld(cfg)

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
				label := a.AgentLabel // GetAgentStatusForConfig が、出す名前に直してある
				if label == "" {
					label = a.AgentID
				}
				title := fmt.Sprintf("%s から %d 分以上連絡がありません", label, settings.OfflineMinutes)
				msg := fmt.Sprintf("%s の最終連絡は %s（%d 分前）です。停止している可能性があります。", label, recAt.In(heartdesk.JST()).Format("15:04"), ageMin)
				st.add(cfg, title, msg, "high", "warning")
				st.OfflineAgents[a.AgentID] = now.Format(time.RFC3339)
				changed = true
			}
		}
	}
	if changed {
		if err := saveWallAlertStateUnlocked(st); err != nil {
			log.Printf("WARN: wall_alerts: save state failed: %v", err)
		}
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
