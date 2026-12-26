package monitor

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/auth"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/middleware"
)

// WallActivitySession represents an active SSH session on a server.
type WallActivitySession struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	PID         int      `json:"pid"`
	LocalUser   string   `json:"local_user"`
	RemoteUser  string   `json:"remote_user,omitempty"`
	RemoteIP    string   `json:"remote_ip,omitempty"`
	RemoteHost  string   `json:"remote_host,omitempty"`
	DeviceLabel string   `json:"device_label,omitempty"`
	DeviceIcon  string   `json:"device_icon,omitempty"`
	DeviceColor string   `json:"device_color,omitempty"`
	DeviceRole  string   `json:"device_role,omitempty"`
	KnownDevice bool     `json:"known_device"`
	ElapsedSec  int64    `json:"elapsed_sec,omitempty"`
	Commands    []string `json:"commands,omitempty"`
}

// WallAIProcess represents a running AI agent/CLI process on a server.
type WallAIProcess struct {
	PID         int     `json:"pid"`
	Name        string  `json:"name"`
	User        string  `json:"user"`
	ElapsedSec  int64   `json:"elapsed_sec"`
	CPUPercent  float64 `json:"cpu_percent,omitempty"`
	MemPercent  float64 `json:"mem_percent,omitempty"`
	RSSMB       float64 `json:"rss_mb,omitempty"`
	TotalRSSMB  float64 `json:"total_rss_mb,omitempty"`
	CPUTimeSec  int64   `json:"cpu_time_sec,omitempty"`
	CPUDeltaSec int64   `json:"cpu_delta_sec,omitempty"`
	IdleSec     int64   `json:"idle_sec,omitempty"`
	State       string  `json:"state,omitempty"`  // "active" | "idle" | "stale_idle" | "bridge"
	Role        string  `json:"role,omitempty"`   // "interactive" | "bridge" | "background"
	Origin      string  `json:"origin,omitempty"` // "tty:pts/2" | "tmux:rc" | "ssh:pts/1" | "background"
	ChildCount  int     `json:"child_count,omitempty"`
	Summary     string  `json:"summary,omitempty"`
}

// WallEvent represents a timeline/history event for a server (SSH login/logout, sudo, AI).
type WallEvent struct {
	TS          string `json:"ts"`
	TimeDisplay string `json:"time_display"`
	MinuteOfDay int    `json:"minute_of_day"` // 0..1439 in JST
	Event       string `json:"event"`         // "ssh_login" | "ssh_logout" | "sudo" | "ai_start"
	User        string `json:"user,omitempty"`
	RemoteUser  string `json:"remote_user,omitempty"`
	IP          string `json:"ip,omitempty"`
	Host        string `json:"host,omitempty"`
	DeviceLabel string `json:"device_label,omitempty"`
	DeviceIcon  string `json:"device_icon,omitempty"`
	DeviceColor string `json:"device_color,omitempty"`
	DeviceRole  string `json:"device_role,omitempty"`
	KnownDevice bool   `json:"known_device"`
	TargetUser  string `json:"target_user,omitempty"`
	Command     string `json:"command,omitempty"`
	Method      string `json:"method,omitempty"`
}

// WallSparkPoint represents a timestamped metric percentage for sparklines and 24h charts.
type WallSparkPoint struct {
	TS     string  `json:"ts"`
	Minute int     `json:"minute"` // minute of day (0..1439) for 24h charts
	Value  float64 `json:"value"`
	// MinutesAgo is the age of the reading. The 24h chart places the point by it, so a
	// server whose readings stopped does not show the last one as the current value.
	MinutesAgo int `json:"minutes_ago"`
}

func newWallSparkPoint(ts, now time.Time, value float64) WallSparkPoint {
	tLoc := ts.In(heartdesk.JST())
	return WallSparkPoint{
		TS:         tLoc.Format("15:04"),
		Minute:     tLoc.Hour()*60 + tLoc.Minute(),
		Value:      round1(value),
		MinutesAgo: int(now.Sub(ts).Minutes()),
	}
}

// WallAISpan represents an AI activity interval on the 24h timeline.
type WallAISpan struct {
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
	Label       string `json:"label"`
}

// WallMachineSyncSummary aggregates automated machine-to-machine SSH syncs
// (role="machine") so they are hidden from login pills/timelines and shown only
// as compact latest-success timestamps.
type WallMachineSyncSummary struct {
	Label           string `json:"label"`
	User            string `json:"user,omitempty"`
	CountToday      int    `json:"count_today"`
	LastTS          string `json:"last_ts"`
	LastTimeDisplay string `json:"last_time_display"`
}

// WallServerSummary is one server card/row in S-01 / S-03 / S-04 / S-05.
type WallServerSummary struct {
	AgentID           string                   `json:"agent_id"`
	Label             string                   `json:"label"`
	Subtitle          string                   `json:"subtitle,omitempty"`
	AgentType         string                   `json:"agent_type"`
	Status            string                   `json:"status"` // "ok" | "warn" | "bad"
	StatusReason      string                   `json:"status_reason"`
	Stale             bool                     `json:"stale"`
	LastSeenAt        string                   `json:"last_seen_at,omitempty"`
	LastSeenDisplay   string                   `json:"last_seen_display"`
	LastSeenSec       int64                    `json:"last_seen_sec"`
	CPUPercent        *float64                 `json:"cpu_percent,omitempty"`
	MemPercent        *float64                 `json:"mem_percent,omitempty"`
	DiskPercent       *float64                 `json:"disk_percent,omitempty"`
	DiskSummary       string                   `json:"disk_summary,omitempty"` // Windows の全ドライブの空き
	Metrics           *WallServerMetrics       `json:"metrics,omitempty"`
	CPUSpark          []float64                `json:"cpu_spark,omitempty"`
	MemSpark          []float64                `json:"mem_spark,omitempty"`
	ActiveSSHCount    int                      `json:"active_ssh_count"`
	ActiveSSHSessions []WallActivitySession    `json:"active_ssh_sessions,omitempty"`
	ActiveAICount     int                      `json:"active_ai_count"`
	LongestAISec      int64                    `json:"longest_ai_sec,omitempty"`
	TotalAIRSSMB      float64                  `json:"total_ai_rss_mb,omitempty"`
	WorkingAICount    int                      `json:"working_ai_count,omitempty"`
	IdleAICount       int                      `json:"idle_ai_count,omitempty"`
	StaleIdleAICount  int                      `json:"stale_idle_ai_count,omitempty"`
	BridgeAICount     int                      `json:"bridge_ai_count,omitempty"`
	ActiveAIProcesses []WallAIProcess          `json:"active_ai_processes,omitempty"`
	SudoToday         int                      `json:"sudo_today"`
	UnknownSSHCount   int                      `json:"unknown_ssh_count"`
	LatestUnknownSSH  *WallEvent               `json:"latest_unknown_ssh,omitempty"`
	TodayEvents       []WallEvent              `json:"today_events,omitempty"`
	TodayAISpans      []WallAISpan             `json:"today_ai_spans,omitempty"`
	MachineSyncs      []WallMachineSyncSummary `json:"machine_syncs,omitempty"`
	// MetricsNote / ActivityNote say how old the CPU/memory/disk values and the live
	// session list are ("3時間前の値"). Empty while they are as recent as the last contact.
	MetricsNote  string `json:"metrics_note,omitempty"`
	ActivityNote string `json:"activity_note,omitempty"`

	// awakeSilent: the machine is on (awake_with) but this agent stopped reporting.
	awakeSilent bool
}

// WallAlertBanner is shown at the top of the board when an anomaly needs attention.
type WallAlertBanner struct {
	Kind       string `json:"kind"`     // "unknown_ssh" | "offline" | "file_stale"
	AgentID    string `json:"agent_id"` // empty for "file_stale"
	AgentLabel string `json:"agent_label"`
	Time       string `json:"time"`
	Message    string `json:"message"`
	MatchHost  string `json:"match_host,omitempty"`
	MatchIP    string `json:"match_ip,omitempty"`
}

// WallCounts holds summary pill counts.
type WallCounts struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Bad  int `json:"bad"`
}

// WallSummaryResponse is returned by GET ?api=wall_summary.
type WallSummaryResponse struct {
	GeneratedAt   string              `json:"generated_at"`
	UpdatedTime   string              `json:"updated_time"`
	NowMinute     int                 `json:"now_minute"`
	Counts        WallCounts          `json:"counts"`
	BannerEnabled bool                `json:"banner_enabled"`
	Alerts        []WallAlertBanner   `json:"alerts"`
	Servers       []WallServerSummary `json:"servers"`
	// Siblings is present only when a valid sibling_metrics.json exists
	// in the data directory (see wall_metrics.go).
	Siblings *WallSiblingMetrics `json:"siblings,omitempty"`
	// FileWatches is present only when [[watch_files]] is configured (see file_watch.go).
	FileWatches []WallFileWatch `json:"file_watches,omitempty"`
}

// WallDetailResponse is returned by GET ?api=wall_detail&agent=<id>.
type WallDetailResponse struct {
	GeneratedAt string            `json:"generated_at"`
	Server      WallServerSummary `json:"server"`
	CPU24h      []WallSparkPoint  `json:"cpu_24h"`
	Mem24h      []WallSparkPoint  `json:"mem_24h"`
	// Temp24h holds CPU package temperature (°C). Reports without
	// thermal data contribute no point, so it may be shorter than
	// CPU24h/Mem24h or empty.
	Temp24h       []WallSparkPoint      `json:"temp_24h"`
	Sessions      []WallActivitySession `json:"sessions"`
	AIProcesses   []WallAIProcess       `json:"ai_processes"`
	Events        []WallEvent           `json:"events"`
	RetentionDays int                   `json:"retention_days"`
}

// WallPageData is passed to web/templates/wall.html.
type WallPageData struct {
	PageTitle      string
	AppName        string
	MonitorBase    string
	StaticBase     string
	AssetVersion   string
	FaviconPath    string
	CSRFToken      string
	CompactDefault bool
	CurrentUser    string
	CurrentRole    string
}

// rawActivityCollector mirrors heartpost/collector/vps/activity.Result.
type rawActivityCollector struct {
	CollectedAt string `json:"collected_at"`
	Sessions    []struct {
		ID         string   `json:"id"`
		Kind       string   `json:"kind"`
		PID        int      `json:"pid"`
		LocalUser  string   `json:"local_user"`
		RemoteUser string   `json:"remote_user"`
		RemoteIP   string   `json:"remote_ip"`
		RemoteHost string   `json:"remote_host"`
		ElapsedSec int64    `json:"elapsed_sec"`
		Commands   []string `json:"commands"`
	} `json:"sessions"`
	AIProcesses []struct {
		PID         int     `json:"pid"`
		Name        string  `json:"name"`
		User        string  `json:"user"`
		ElapsedSec  int64   `json:"elapsed_sec"`
		CPUPercent  float64 `json:"cpu_percent"`
		MemPercent  float64 `json:"mem_percent"`
		RSSMB       float64 `json:"rss_mb"`
		TotalRSSMB  float64 `json:"total_rss_mb"`
		CPUTimeSec  int64   `json:"cpu_time_sec"`
		CPUDeltaSec int64   `json:"cpu_delta_sec"`
		IdleSec     int64   `json:"idle_sec"`
		State       string  `json:"state"`
		Role        string  `json:"role"`
		Origin      string  `json:"origin"`
		ChildCount  int     `json:"child_count"`
		Summary     string  `json:"summary"`
	} `json:"ai_processes"`
	Events []struct {
		TS         string `json:"ts"`
		Event      string `json:"event"`
		User       string `json:"user"`
		RemoteUser string `json:"remote_user"`
		IP         string `json:"ip"`
		Host       string `json:"host"`
		TargetUser string `json:"target_user"`
		Command    string `json:"command"`
		Method     string `json:"method"`
	} `json:"events"`
	Summary struct {
		ActiveSSHSessions int   `json:"active_ssh_sessions"`
		ActiveAIProcesses int   `json:"active_ai_processes"`
		LongestAISec      int64 `json:"longest_ai_sec"`
		SudoToday         int   `json:"sudo_today"`
	} `json:"summary"`
}

type rawSSHCollector struct {
	Events []struct {
		TS     string `json:"ts"`
		Event  string `json:"event"`
		User   string `json:"user"`
		IP     string `json:"ip"`
		Port   string `json:"port"`
		Method string `json:"method"`
	} `json:"events"`
}

type rawProcessEntry struct {
	User    string `json:"user"`
	PID     string `json:"pid"`
	CPU     string `json:"cpu"`
	Mem     string `json:"mem"`
	Time    string `json:"time"`
	Command string `json:"command"`
}

var defaultWallAINames = []string{
	"claude", "codex", "gemini", "antigravity", "opencode", "aider", "goose", "hermes",
}

// renderWallView renders ?view=wall (S-01..S-06 standalone dark-theme wall board).
func (h *Handler) renderWallView(w http.ResponseWriter, r *http.Request) {
	csrfToken := auth.EnsureCSRFCookie(w, r)
	compact := r.URL.Query().Get("compact") == "1" || r.URL.Query().Get("mode") == "split"
	prefix := auth.TrustedProxyPrefix(r)
	data := WallPageData{
		PageTitle:      "サーバー監視 | " + CurrentMonitorIdentity().AppName,
		AppName:        CurrentMonitorIdentity().AppName,
		MonitorBase:    prefix + h.routes.MonitorBase,
		StaticBase:     prefix + h.routes.StaticBase,
		AssetVersion:   h.systemInfo.AssetVersion,
		FaviconPath:    prefix + h.routes.MonitorFaviconPath(),
		CSRFToken:      csrfToken,
		CompactDefault: compact,
		CurrentUser:    middleware.GetUser(r.Context()),
		CurrentRole:    middleware.GetRole(r.Context()),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	middleware.SetHTMLSecurityHeaders(w)
	if err := h.tmpl.ExecuteTemplate(w, "wall", data); err != nil {
		log.Printf("ERROR: monitor: wall template error: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// GetWallSummary builds the S-01 / S-03 / S-05 summary payload for all tenant-visible agents.
func (h *Handler) GetWallSummary(r *http.Request) WallSummaryResponse {
	now := time.Now().In(heartdesk.JST())
	settings := LoadWallSettings()
	items := h.agentOverviewForRequest(r)

	resp := WallSummaryResponse{
		GeneratedAt:   now.Format(time.RFC3339),
		UpdatedTime:   now.Format("15:04"),
		NowMinute:     now.Hour()*60 + now.Minute(),
		BannerEnabled: settings.BannerEnabled,
		Alerts:        []WallAlertBanner{},
		Servers:       make([]WallServerSummary, 0, len(items)),
		Siblings:      loadSiblingMetrics(now),
		FileWatches:   wallFileWatches(h.appCfg, now),
	}

	for _, item := range items {
		summary := buildWallServerSummary(h.appCfg, item, settings, now)
		resp.Servers = append(resp.Servers, summary)
		switch summary.Status {
		case "bad":
			resp.Counts.Bad++
		case "warn":
			resp.Counts.Warn++
		default:
			resp.Counts.OK++
		}
		if summary.LatestUnknownSSH != nil {
			ev := summary.LatestUnknownSSH
			msg := fmt.Sprintf("%s %s に登録外の端末（%s）から入室", ev.TimeDisplay, summary.Label, formatEventSource(ev.Host, ev.IP))
			if ev.DeviceRole == "inactive" {
				actor := ev.DeviceLabel
				if actor == "" {
					actor = ev.User
				}
				msg = fmt.Sprintf("%s %s に休止経路（%s / %s）から入室", ev.TimeDisplay, summary.Label, actor, formatEventSource(ev.Host, ev.IP))
			}
			resp.Alerts = append(resp.Alerts, WallAlertBanner{
				Kind:       "unknown_ssh",
				AgentID:    summary.AgentID,
				AgentLabel: summary.Label,
				Time:       ev.TimeDisplay,
				Message:    msg,
				MatchHost:  ev.Host,
				MatchIP:    ev.IP,
			})
		}
		if summary.Stale && summary.Status == "bad" {
			msg := fmt.Sprintf("%s から %d 分以上連絡がありません", summary.Label, settings.OfflineMinutes)
			if summary.awakeSilent {
				msg = fmt.Sprintf("%s は起きているのに、%d 分報告が届いていません", summary.Label, summary.LastSeenSec/60)
			}
			resp.Alerts = append(resp.Alerts, WallAlertBanner{
				Kind:       "offline",
				AgentID:    summary.AgentID,
				AgentLabel: summary.Label,
				Time:       summary.LastSeenDisplay,
				Message:    msg,
			})
		}
	}
	for _, f := range resp.FileWatches {
		if f.bad() {
			resp.Counts.Bad++
			resp.Alerts = append(resp.Alerts, WallAlertBanner{Kind: "file_stale", AgentLabel: f.Label, Message: f.Label + ": " + f.Text})
		}
	}

	return resp
}

// GetWallDetail builds the S-02 detail payload for one server.
func (h *Handler) GetWallDetail(r *http.Request, agentID string) (WallDetailResponse, int) {
	now := time.Now().In(heartdesk.JST())
	settings := LoadWallSettings()
	items := h.agentOverviewForRequest(r)
	var target *AgentOverviewItem
	for i := range items {
		if items[i].AgentID == agentID {
			target = &items[i]
			break
		}
	}
	if target == nil {
		return WallDetailResponse{}, http.StatusNotFound
	}

	summary := buildWallServerSummary(h.appCfg, *target, settings, now)

	// 24h resource time series.
	from24 := now.Add(-24 * time.Hour)
	reports := loadGraphReports(agentID, from24, now, 300)
	sort.Slice(reports, func(i, j int) bool { return reports[i].ts.Before(reports[j].ts) })
	cpu24 := make([]WallSparkPoint, 0, len(reports))
	mem24 := make([]WallSparkPoint, 0, len(reports))
	for _, rep := range reports {
		// 欄の無い報告は点を置かない（0% に落ちた線にしない）。
		if v := rep.sys.CPU.UsagePercent; v != nil {
			cpu24 = append(cpu24, newWallSparkPoint(rep.ts, now, *v))
		}
		if v := rep.sys.Memory.UsagePercent; v != nil {
			mem24 = append(mem24, newWallSparkPoint(rep.ts, now, *v))
		}
	}

	// Recent events up to RetentionDays (newest first), excluding machine sync noise.
	rec, _ := loadMergedAgentRecord(agentID)
	cutoff := now.AddDate(0, 0, -settings.RetentionDays)
	events, _ := loadMergedWallEventsSplit(agentID, rec, settings.KnownDevices, cutoff, 120)
	// Sort newest first for S-02 detail panel.
	sort.Slice(events, func(i, j int) bool { return events[i].TS > events[j].TS })

	return WallDetailResponse{
		GeneratedAt:   now.Format(time.RFC3339),
		Server:        summary,
		CPU24h:        cpu24,
		Mem24h:        mem24,
		Temp24h:       buildTemp24h(reports, now),
		Sessions:      summary.ActiveSSHSessions,
		AIProcesses:   summary.ActiveAIProcesses,
		Events:        events,
		RetentionDays: settings.RetentionDays,
	}, http.StatusOK
}

// driveUsage は、/ が無くドライブに分かれている機械（Windows）の、いちばん埋まっている
// ドライブの使用率と、全部のドライブの空きの 1 行を返す。ほかの機械では nil と空。
func driveUsage(sys systemCollectorResult) (*float64, string) {
	var fullest *float64
	var parts []string
	for _, d := range sys.Disk {
		if !strings.HasSuffix(d.MountPoint, ":") {
			continue
		}
		if v := round1(d.UsagePercent); fullest == nil || v > *fullest {
			fullest = &v
		}
		parts = append(parts, fmt.Sprintf("%s 空き %s（使用 %.0f%%）", d.MountPoint, humanBytesReport(d.AvailableKB*1024), d.UsagePercent))
	}
	return fullest, strings.Join(parts, "・")
}

func buildWallServerSummary(cfg *config.AppConfig, item AgentOverviewItem, settings WallSettings, now time.Time) WallServerSummary {
	label := item.AgentLabel
	if label == "" {
		label = item.AgentID
	}
	sub := resolveAgentDisplayIP(cfg, item.AgentID)

	var lastSeenSec int64 = -1
	lastSeenDisplay := "未受信"
	awakeSilent := false
	if item.ReceivedAt != "" {
		if t, err := time.Parse(time.RFC3339, item.ReceivedAt); err == nil {
			diff := int64(now.Sub(t).Seconds())
			if diff < 0 {
				diff = 0
			}
			lastSeenSec = diff
			lastSeenDisplay = formatElapsedAgo(diff)
			awakeSilent = awakeButSilent(cfg, item.AgentID, item.AgentType, t, now)
		}
	}

	stale := lastSeenSec < 0 || lastSeenSec >= int64(settings.OfflineMinutes*60) || awakeSilent

	// Reports are partial: each one carries only the collectors that were due. Use the
	// newest value of every collector instead of the newest report.
	rec, _ := loadMergedAgentRecord(item.AgentID)
	var cpuPct, memPct, diskPct *float64
	diskSummary := ""
	var metrics *WallServerMetrics
	if rec != nil {
		if sys, ok := decodeSystemCollectorResult(rec.Collectors["system"]); ok {
			metrics = buildWallServerMetrics(sys)
			if v := sys.CPU.UsagePercent; v != nil {
				cpuPct = f64p(round1(*v))
			}
			if v := sys.Memory.UsagePercent; v != nil {
				memPct = f64p(round1(*v))
			}
			for _, d := range sys.Disk {
				if d.MountPoint == "/" {
					dv := round1(d.UsagePercent)
					diskPct = &dv
					break
				}
			}
			if diskPct == nil {
				diskPct, diskSummary = driveUsage(sys)
			}
			if sub == "" && sys.Host.OSName != "" {
				sub = strings.TrimSpace(sys.Host.OSName + " " + sys.Host.OSVersion)
			}
		}
	}

	// 1-hour sparkline points (max 24 points).
	cpuSpark, memSpark := loadWallSparklines(item.AgentID, now.Add(-1*time.Hour), now, 24)
	if len(cpuSpark) == 0 && cpuPct != nil {
		cpuSpark = []float64{*cpuPct}
	}
	if len(memSpark) == 0 && memPct != nil {
		memSpark = []float64{*memPct}
	}

	// Extract live SSH sessions and AI processes from activity collector (or fallback to process collector).
	sessions, aiProcs, actSummary := extractLiveActivity(rec, settings.KnownDevices)

	// Today's events (since 00:00 JST) for timeline + unknown SSH + sudo count.
	// Machine-sync events (role="machine") are separated into MachineSyncs before
	// applying the 100-event timeline cap so frequent machine syncs never crowd out human/AI events.
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, heartdesk.JST())
	todayEvents, machineSyncs := loadMergedWallEventsSplit(item.AgentID, rec, settings.KnownDevices, dayStart, 100)

	sudoToday := actSummary.SudoToday
	countedSudo := 0
	unknownCount := 0
	var latestUnknown *WallEvent
	for i := range todayEvents {
		ev := todayEvents[i]
		if ev.Event == "sudo" {
			countedSudo++
		}
		if ev.Event == "ssh_login" && !ev.KnownDevice {
			unknownCount++
			evCopy := ev
			latestUnknown = &evCopy
		}
	}
	if countedSudo > sudoToday {
		sudoToday = countedSudo
	}
	// Also flag any currently active unknown/inactive SSH session.
	for _, s := range sessions {
		if !s.KnownDevice {
			if latestUnknown == nil {
				latestUnknown = &WallEvent{
					TS:          now.Format(time.RFC3339),
					TimeDisplay: now.Format("15:04"),
					MinuteOfDay: now.Hour()*60 + now.Minute(),
					Event:       "ssh_login",
					User:        s.LocalUser,
					RemoteUser:  s.RemoteUser,
					IP:          s.RemoteIP,
					Host:        s.RemoteHost,
					DeviceLabel: s.DeviceLabel,
					DeviceIcon:  s.DeviceIcon,
					DeviceColor: s.DeviceColor,
					DeviceRole:  s.DeviceRole,
					KnownDevice: false,
				}
			}
			if unknownCount == 0 {
				unknownCount = 1
			}
		}
	}

	longestAI := int64(0)
	var longestAIState string
	var totalAIRSS float64
	workingAI := 0
	idleAI := 0
	staleIdleAI := 0
	bridgeAI := 0
	var staleIdleRSS float64
	for _, p := range aiProcs {
		memMB := p.TotalRSSMB
		if memMB <= 0 {
			memMB = p.RSSMB
		}
		totalAIRSS += memMB
		if p.Role == "bridge" {
			bridgeAI++
			if p.State == "active" {
				workingAI++
			}
			continue
		}
		if p.ElapsedSec > longestAI {
			longestAI = p.ElapsedSec
			longestAIState = p.State
		}
		switch p.State {
		case "active":
			workingAI++
		case "stale_idle":
			staleIdleAI++
			staleIdleRSS += memMB
		default:
			idleAI++
		}
	}
	if longestAI == 0 && bridgeAI == 0 && actSummary.LongestAISec > 0 {
		longestAI = actSummary.LongestAISec
	}

	// Build AI spans on today's timeline from currently active AI processes.
	nowMin := now.Hour()*60 + now.Minute()
	var aiSpans []WallAISpan
	for _, p := range aiProcs {
		durMin := int(p.ElapsedSec / 60)
		if durMin < 5 {
			durMin = 5
		}
		startMin := nowMin - durMin
		if startMin < 0 {
			startMin = 0
		}
		aiSpans = append(aiSpans, WallAISpan{
			StartMinute: startMin,
			EndMinute:   nowMin,
			Label:       p.Name,
		})
	}

	// Determine status & reason per S-01 / S-03 specification.
	status := "ok"
	reason := "正常"
	switch {
	// 1 度も届いていない機械（鍵や許可の間違い）と、見覚えのない入室のあとに黙った機械は、停止中にしない。
	// 同じ機械の別の報告が届いている（awake_with）なら、電源は入っているので、停止中にしない。
	case stale && cfg.IsIntermittentAgent(item.AgentID) && lastSeenSec >= 0 && unknownCount == 0 && !awakeSilent:
		reason = "停止中"
	case stale:
		status = "bad"
		if lastSeenSec < 0 {
			reason = "未受信"
		} else if awakeSilent {
			reason = fmt.Sprintf("起きているのに連絡なし %d分", lastSeenSec/60)
		} else {
			reason = fmt.Sprintf("連絡なし %d分", lastSeenSec/60)
		}
	case unknownCount > 0:
		status = "bad"
		if latestUnknown != nil && latestUnknown.DeviceRole == "inactive" {
			reason = "休止経路から入室"
		} else {
			reason = "見覚えのない入室"
		}
	case memPct != nil && *memPct >= float64(settings.MemWarnPercent):
		status = "warn"
		reason = fmt.Sprintf("メモリ %.0f%%", *memPct)
	case cpuPct != nil && *cpuPct >= float64(settings.CPUWarnPercent):
		status = "warn"
		reason = fmt.Sprintf("CPU %.0f%%", *cpuPct)
	case staleIdleAI > 0:
		status = "warn"
		if staleIdleRSS > 0 {
			reason = fmt.Sprintf("AI 放置 %d件 (%.0fMB)", staleIdleAI, math.Round(staleIdleRSS))
		} else {
			reason = fmt.Sprintf("AI 放置 %d件", staleIdleAI)
		}
	case longestAI >= int64(settings.AIWarnMinutes*60):
		status = "warn"
		switch longestAIState {
		case "active":
			reason = fmt.Sprintf("AI 稼働中 %s", formatDurationJA(longestAI))
		case "idle":
			reason = fmt.Sprintf("AI 待機 %s", formatDurationJA(longestAI))
		default:
			reason = fmt.Sprintf("AI %s", formatDurationJA(longestAI))
		}
	}

	return WallServerSummary{
		AgentID:           item.AgentID,
		Label:             label,
		Subtitle:          sub,
		AgentType:         item.AgentType,
		Status:            status,
		StatusReason:      reason,
		Stale:             stale,
		LastSeenAt:        item.ReceivedAt,
		LastSeenDisplay:   lastSeenDisplay,
		LastSeenSec:       lastSeenSec,
		CPUPercent:        cpuPct,
		MemPercent:        memPct,
		DiskPercent:       diskPct,
		DiskSummary:       diskSummary,
		Metrics:           metrics,
		CPUSpark:          cpuSpark,
		MemSpark:          memSpark,
		ActiveSSHCount:    len(sessions),
		ActiveSSHSessions: sessions,
		ActiveAICount:     len(aiProcs),
		LongestAISec:      longestAI,
		TotalAIRSSMB:      round1(totalAIRSS),
		WorkingAICount:    workingAI,
		IdleAICount:       idleAI,
		StaleIdleAICount:  staleIdleAI,
		BridgeAICount:     bridgeAI,
		ActiveAIProcesses: aiProcs,
		SudoToday:         sudoToday,
		UnknownSSHCount:   unknownCount,
		LatestUnknownSSH:  latestUnknown,
		TodayEvents:       todayEvents,
		TodayAISpans:      aiSpans,
		MachineSyncs:      machineSyncs,
		MetricsNote:       overviewMetricsNote(item.AgentID, now),
		ActivityNote:      staleValueNote(item.AgentID, now, "activity"),
		awakeSilent:       awakeSilent,
	}
}

func loadWallSparklines(agentID string, from, to time.Time, maxPoints int) ([]float64, []float64) {
	reports := loadGraphReports(agentID, from, to, maxPoints*2)
	if len(reports) == 0 {
		return nil, nil
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].ts.Before(reports[j].ts) })
	if len(reports) > maxPoints {
		reports = reports[len(reports)-maxPoints:]
	}
	cpu := make([]float64, 0, len(reports))
	mem := make([]float64, 0, len(reports))
	for _, r := range reports {
		if v := r.sys.CPU.UsagePercent; v != nil {
			cpu = append(cpu, round1(*v))
		}
		if v := r.sys.Memory.UsagePercent; v != nil {
			mem = append(mem, round1(*v))
		}
	}
	return cpu, mem
}

func extractLiveActivity(rec *agentReportRecord, knownDevices []WallKnownDevice) ([]WallActivitySession, []WallAIProcess, struct {
	LongestAISec int64
	SudoToday    int
}) {
	var summary struct {
		LongestAISec int64
		SudoToday    int
	}
	if rec == nil || rec.Collectors == nil {
		return nil, nil, summary
	}

	if raw, ok := rec.Collectors["activity"]; ok && len(raw) > 0 {
		var act rawActivityCollector
		if err := json.Unmarshal(raw, &act); err == nil {
			sessions := make([]WallActivitySession, 0, len(act.Sessions))
			for _, s := range act.Sessions {
				dev, known := MatchesKnownDevice(knownDevices, s.RemoteHost, s.RemoteIP, s.LocalUser)
				if known && dev.Role == "machine" {
					// Machine-to-machine syncs are hidden from live login pills.
					continue
				}
				sessions = append(sessions, WallActivitySession{
					ID:          s.ID,
					Kind:        s.Kind,
					PID:         s.PID,
					LocalUser:   s.LocalUser,
					RemoteUser:  s.RemoteUser,
					RemoteIP:    s.RemoteIP,
					RemoteHost:  s.RemoteHost,
					DeviceLabel: dev.Label,
					DeviceIcon:  dev.Icon,
					DeviceColor: dev.Color,
					DeviceRole:  dev.Role,
					KnownDevice: known,
					ElapsedSec:  s.ElapsedSec,
					Commands:    s.Commands,
				})
			}
			aiProcs := make([]WallAIProcess, 0, len(act.AIProcesses))
			for _, p := range act.AIProcesses {
				aiProcs = append(aiProcs, WallAIProcess{
					PID:         p.PID,
					Name:        p.Name,
					User:        p.User,
					ElapsedSec:  p.ElapsedSec,
					CPUPercent:  p.CPUPercent,
					MemPercent:  p.MemPercent,
					RSSMB:       p.RSSMB,
					TotalRSSMB:  p.TotalRSSMB,
					CPUTimeSec:  p.CPUTimeSec,
					CPUDeltaSec: p.CPUDeltaSec,
					IdleSec:     p.IdleSec,
					State:       p.State,
					Role:        p.Role,
					Origin:      p.Origin,
					ChildCount:  p.ChildCount,
					Summary:     p.Summary,
				})
			}
			summary.LongestAISec = act.Summary.LongestAISec
			summary.SudoToday = act.Summary.SudoToday
			return sessions, aiProcs, summary
		}
	}

	// Fallback: detect AI processes from standard heartpost "process" collector.
	if raw, ok := rec.Collectors["process"]; ok && len(raw) > 0 {
		var entries []rawProcessEntry
		if err := json.Unmarshal(raw, &entries); err == nil {
			var aiProcs []WallAIProcess
			for _, e := range entries {
				matched := matchFallbackAIProcess(e.Command)
				if matched == "" {
					continue
				}
				pid, _ := strconv.Atoi(e.PID)
				cpuF, _ := strconv.ParseFloat(e.CPU, 64)
				memF, _ := strconv.ParseFloat(e.Mem, 64)
				aiProcs = append(aiProcs, WallAIProcess{
					PID:        pid,
					Name:       matched,
					User:       e.User,
					CPUPercent: cpuF,
					MemPercent: memF,
					Summary:    truncateStr(e.Command, 120),
				})
			}
			return nil, aiProcs, summary
		}
	}
	return nil, nil, summary
}

func matchFallbackAIProcess(cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	base0 := strings.ToLower(filepath.Base(strings.TrimPrefix(fields[0], "-")))
	if base0 == "grep" || base0 == "rg" || base0 == "heartpost-agent" {
		return ""
	}
	for _, pat := range defaultWallAINames {
		if base0 == pat || strings.HasPrefix(base0, pat+"-") {
			return pat
		}
	}
	if base0 == "node" || base0 == "bun" || base0 == "python" || base0 == "python3" {
		for _, tok := range fields[1:min(len(fields), 4)] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			b := strings.ToLower(filepath.Base(tok))
			for _, pat := range defaultWallAINames {
				if b == pat || b == pat+".js" || b == pat+".mjs" || strings.Contains(strings.ToLower(tok), "/"+pat+"/") {
					return pat
				}
			}
		}
	}
	return ""
}

func extractReportWallEvents(rec agentReportRecord) []WallEvent {
	var out []WallEvent
	if raw, ok := rec.Collectors["activity"]; ok && len(raw) > 0 {
		var act rawActivityCollector
		if err := json.Unmarshal(raw, &act); err == nil {
			for _, ev := range act.Events {
				if we, ok := normalizeWallEvent(ev.TS, ev.Event, ev.User, ev.RemoteUser, ev.IP, ev.Host, ev.TargetUser, ev.Command, ev.Method, nil); ok {
					out = append(out, we)
				}
			}
		}
	}
	if raw, ok := rec.Collectors["ssh"]; ok && len(raw) > 0 {
		var sshRes rawSSHCollector
		if err := json.Unmarshal(raw, &sshRes); err == nil {
			for _, ev := range sshRes.Events {
				kind := ""
				switch ev.Event {
				case "accepted":
					kind = "ssh_login"
				case "disconnect":
					kind = "ssh_logout"
				default:
					continue
				}
				if we, ok := normalizeWallEvent(ev.TS, kind, ev.User, "", ev.IP, "", "", "", ev.Method, nil); ok {
					out = append(out, we)
				}
			}
		}
	}
	return out
}

func loadMergedWallEvents(agentID string, latestRec *agentReportRecord, knownDevices []WallKnownDevice, since time.Time, limit int) []WallEvent {
	events, _ := loadMergedWallEventsSplit(agentID, latestRec, knownDevices, since, limit)
	return events
}

func loadMergedWallEventsSplit(agentID string, latestRec *agentReportRecord, knownDevices []WallKnownDevice, since time.Time, limit int) ([]WallEvent, []WallMachineSyncSummary) {
	seen := make(map[string]struct{})
	var all []WallEvent
	machineByKey := make(map[string]*WallMachineSyncSummary)
	add := func(we WallEvent) {
		t, err := time.Parse(time.RFC3339, we.TS)
		if err != nil || t.Before(since) {
			return
		}
		if we.Event == "ssh_login" || we.Event == "ssh_logout" {
			dev, known := MatchesKnownDevice(knownDevices, we.Host, we.IP, we.User)
			we.KnownDevice = known
			we.DeviceLabel = dev.Label
			we.DeviceIcon = dev.Icon
			we.DeviceColor = dev.Color
			we.DeviceRole = dev.Role
		} else {
			we.KnownDevice = true
		}
		key := we.TS + "|" + we.Event + "|" + we.User + "|" + we.IP + "|" + we.Command
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		if we.KnownDevice && we.DeviceRole == "machine" && (we.Event == "ssh_login" || we.Event == "ssh_logout") {
			if we.Event == "ssh_login" {
				label := we.DeviceLabel
				if label == "" {
					label = we.User
				}
				mKey := label + "|" + we.User
				ms, ok := machineByKey[mKey]
				if !ok {
					ms = &WallMachineSyncSummary{
						Label: label,
						User:  we.User,
					}
					machineByKey[mKey] = ms
				}
				ms.CountToday++
				if we.TS > ms.LastTS {
					ms.LastTS = we.TS
					ms.LastTimeDisplay = we.TimeDisplay
				}
			}
			return
		}
		all = append(all, we)
	}

	// 1. Persisted event streams (activity.jsonl + ssh.jsonl).
	dir := agentEventDirPath(agentID)
	for _, stream := range []string{"activity", "ssh"} {
		path := filepath.Join(dir, stream+".jsonl")
		for _, ev := range readWallEventsJSONL(path, stream, knownDevices) {
			add(ev)
		}
	}

	// 2. Latest report snapshot (covers reports not yet flushed or tests using in-memory state).
	if latestRec != nil {
		for _, ev := range extractReportWallEvents(*latestRec) {
			add(ev)
		}
	}

	sort.Slice(all, func(i, j int) bool { return all[i].TS < all[j].TS })
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	var machineSyncs []WallMachineSyncSummary
	if len(machineByKey) > 0 {
		machineSyncs = make([]WallMachineSyncSummary, 0, len(machineByKey))
		for _, ms := range machineByKey {
			machineSyncs = append(machineSyncs, *ms)
		}
		sort.Slice(machineSyncs, func(i, j int) bool {
			if machineSyncs[i].Label != machineSyncs[j].Label {
				return machineSyncs[i].Label < machineSyncs[j].Label
			}
			return machineSyncs[i].User < machineSyncs[j].User
		})
	}
	return all, machineSyncs
}

// wallEventTailBytes is how much of an event stream readWallEventsJSONL reads, from the end.
const wallEventTailBytes = 512 * 1024

func readWallEventsJSONL(path, stream string, knownDevices []WallKnownDevice) []WallEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	// Read tail up to 512KB so huge logs never stall the UI.
	if st, err := f.Stat(); err == nil && st.Size() > wallEventTailBytes {
		_, _ = f.Seek(st.Size()-wallEventTailBytes, 0)
	}
	var out []WallEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		evType := eventString(m, "event")
		if stream == "ssh" {
			switch evType {
			case "accepted":
				evType = "ssh_login"
			case "disconnect":
				evType = "ssh_logout"
			default:
				continue
			}
		}
		if we, ok := normalizeWallEvent(
			eventString(m, "ts"),
			evType,
			eventString(m, "user"),
			eventString(m, "remote_user"),
			eventString(m, "ip"),
			eventString(m, "host"),
			eventString(m, "target_user"),
			eventString(m, "command"),
			eventString(m, "method"),
			knownDevices,
		); ok {
			out = append(out, we)
		}
	}
	return out
}

func normalizeWallEvent(ts, evType, user, remoteUser, ip, host, targetUser, command, method string, knownDevices []WallKnownDevice) (WallEvent, bool) {
	if ts == "" || evType == "" {
		return WallEvent{}, false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return WallEvent{}, false
	}
	tLoc := t.In(heartdesk.JST())
	known := true
	devLabel := ""
	devIcon := ""
	devColor := ""
	devRole := ""
	if (evType == "ssh_login" || evType == "ssh_logout") && knownDevices != nil {
		dev, ok := MatchesKnownDevice(knownDevices, host, ip, user)
		known = ok
		devLabel = dev.Label
		devIcon = dev.Icon
		devColor = dev.Color
		devRole = dev.Role
	}
	return WallEvent{
		TS:          tLoc.Format(time.RFC3339),
		TimeDisplay: tLoc.Format("15:04"),
		MinuteOfDay: tLoc.Hour()*60 + tLoc.Minute(),
		Event:       evType,
		User:        user,
		RemoteUser:  remoteUser,
		IP:          ip,
		Host:        host,
		DeviceLabel: devLabel,
		DeviceIcon:  devIcon,
		DeviceColor: devColor,
		DeviceRole:  devRole,
		KnownDevice: known,
		TargetUser:  targetUser,
		Command:     command,
		Method:      method,
	}, true
}

// ---- POST action handlers for Wall View (S-06) ----

type wallSettingsSaveRequest struct {
	NotifyUnknownSSH       bool   `json:"notify_unknown_ssh"`
	NotifyOffline          bool   `json:"notify_offline"`
	NotifyAllSSH           bool   `json:"notify_all_ssh"`
	NotifySudo             bool   `json:"notify_sudo"`
	NotifyHighLoadOrLongAI bool   `json:"notify_high_load_or_long_ai"`
	BannerEnabled          bool   `json:"banner_enabled"`
	OfflineMinutes         int    `json:"offline_minutes"`
	MemWarnPercent         int    `json:"mem_warn_percent"`
	CPUWarnPercent         int    `json:"cpu_warn_percent"`
	AIWarnMinutes          int    `json:"ai_warn_minutes"`
	RetentionDays          int    `json:"retention_days"`
	NtfyEnabled            bool   `json:"ntfy_enabled"`
	NtfyURL                string `json:"ntfy_url"`
	NtfyTopic              string `json:"ntfy_topic"`
	NtfyTokenFile          string `json:"ntfy_token_file"`
	NtfyToken              string `json:"ntfy_token"`
	ClearNtfyToken         bool   `json:"clear_ntfy_token"`
}

func (h *Handler) handleWallSettingsSave(w http.ResponseWriter, r *http.Request) {
	var req wallSettingsSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeActionError(w, "リクエスト形式が不正です", http.StatusBadRequest)
		return
	}
	cur := LoadWallSettings()
	cur.NotifyUnknownSSH = req.NotifyUnknownSSH
	cur.NotifyOffline = req.NotifyOffline
	cur.NotifyAllSSH = req.NotifyAllSSH
	cur.NotifySudo = req.NotifySudo
	cur.NotifyHighLoadOrLongAI = req.NotifyHighLoadOrLongAI
	cur.BannerEnabled = req.BannerEnabled
	cur.OfflineMinutes = req.OfflineMinutes
	cur.MemWarnPercent = req.MemWarnPercent
	cur.CPUWarnPercent = req.CPUWarnPercent
	cur.AIWarnMinutes = req.AIWarnMinutes
	cur.RetentionDays = req.RetentionDays
	cur.NtfyEnabled = req.NtfyEnabled
	cur.NtfyURL = req.NtfyURL
	cur.NtfyTopic = req.NtfyTopic
	cur.NtfyTokenFile = req.NtfyTokenFile
	if req.ClearNtfyToken {
		cur.NtfyToken = ""
	} else if strings.TrimSpace(req.NtfyToken) != "" {
		cur.NtfyToken = strings.TrimSpace(req.NtfyToken)
	}
	if err := SaveWallSettings(cur); err != nil {
		writeActionError(w, "設定の保存に失敗しました", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"message":  "通知設定を保存しました",
		"settings": LoadWallSettings().ToView(),
	})
}

func (h *Handler) handleWallKnownDeviceAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label     string `json:"label"`
		Icon      string `json:"icon"`
		Color     string `json:"color"`
		Role      string `json:"role"`
		MatchHost string `json:"match_host"`
		MatchIP   string `json:"match_ip"`
		MatchUser string `json:"match_user"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeActionError(w, "リクエスト形式が不正です", http.StatusBadRequest)
		return
	}
	dev, err := AddWallKnownDeviceWithRole(req.Label, req.Icon, req.Color, req.Role, req.MatchHost, req.MatchIP, req.MatchUser)
	if err != nil {
		writeActionError(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"message": "知っている端末に登録しました",
		"device":  dev,
	})
}

func (h *Handler) handleWallKnownDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Label     string `json:"label"`
		Icon      string `json:"icon"`
		Color     string `json:"color"`
		Role      string `json:"role"`
		MatchHost string `json:"match_host"`
		MatchIP   string `json:"match_ip"`
		MatchUser string `json:"match_user"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeActionError(w, "リクエスト形式が不正です", http.StatusBadRequest)
		return
	}
	dev, err := UpdateWallKnownDeviceWithRole(req.ID, req.Label, req.Icon, req.Color, req.Role, req.MatchHost, req.MatchIP, req.MatchUser)
	if err != nil {
		writeActionError(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"message": "端末の印を更新しました",
		"device":  dev,
	})
}

func (h *Handler) handleWallKnownDeviceDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeActionError(w, "リクエスト形式が不正です", http.StatusBadRequest)
		return
	}
	if err := DeleteWallKnownDevice(req.ID); err != nil {
		writeActionError(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"message": "端末を削除しました",
	})
}

func (h *Handler) handleWallNtfyTest(w http.ResponseWriter, r *http.Request) {
	settings := LoadWallSettings()
	if !settings.NtfyEnabled {
		writeActionError(w, "ntfy 通知が OFF になっています。先に ON にして保存してください。", http.StatusBadRequest)
		return
	}
	nowStr := time.Now().In(heartdesk.JST()).Format("15:04:05")
	if err := SendWallNtfy(settings, "heartdesk 監視ボード テスト通知", "サーバー監視ボードからの疎通テストです（"+nowStr+"）", "default", "white_check_mark"); err != nil {
		writeActionError(w, "ntfy 送信に失敗しました: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"message": "テスト通知を送信しました",
	})
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func formatElapsedAgo(sec int64) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%d 秒前", sec)
	case sec < 3600:
		return fmt.Sprintf("%d 分前", sec/60)
	case sec < 86400:
		return fmt.Sprintf("%d 時間前", sec/3600)
	default:
		return fmt.Sprintf("%d 日前", sec/86400)
	}
}

func formatDurationJA(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%d秒", sec)
	}
	mins := sec / 60
	if mins < 60 {
		return fmt.Sprintf("%d分", mins)
	}
	h := mins / 60
	m := mins % 60
	if m == 0 {
		return fmt.Sprintf("%d時間", h)
	}
	return fmt.Sprintf("%d時間%d分", h, m)
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
