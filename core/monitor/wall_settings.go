package monitor

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// WallKnownDevice represents a trusted client device or actor (Tailscale node name,
// IP/CIDR, and/or SSH user) with an optional visual mark (icon + color) for the wall view.
type WallKnownDevice struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Icon      string `json:"icon,omitempty"`       // e.g. "💻", "👤", "📱", "🔧", "🤖"
	Color     string `json:"color,omitempty"`      // "blue" | "green" | "purple" | "amber"
	Role      string `json:"role,omitempty"`       // "actor" (default) | "machine" (hidden+summary) | "inactive" (red alert)
	MatchHost string `json:"match_host,omitempty"` // short hostname or FQDN (case-insensitive)
	MatchIP   string `json:"match_ip,omitempty"`   // exact IP or CIDR
	MatchUser string `json:"match_user,omitempty"` // optional SSH local or remote user
	AddedAt   string `json:"added_at,omitempty"`
}

// WallSettings stores notification toggles, status thresholds, ntfy delivery
// configuration, and the trusted device allowlist for the wall-view board (S-06).
type WallSettings struct {
	NotifyUnknownSSH       bool              `json:"notify_unknown_ssh"`
	NotifyOffline          bool              `json:"notify_offline"`
	NotifyAllSSH           bool              `json:"notify_all_ssh"`
	NotifySudo             bool              `json:"notify_sudo"`
	NotifyHighLoadOrLongAI bool              `json:"notify_high_load_or_long_ai"`
	BannerEnabled          bool              `json:"banner_enabled"`
	OfflineMinutes         int               `json:"offline_minutes"`
	MemWarnPercent         int               `json:"mem_warn_percent"`
	CPUWarnPercent         int               `json:"cpu_warn_percent"`
	AIWarnMinutes          int               `json:"ai_warn_minutes"`
	RetentionDays          int               `json:"retention_days"`
	NtfyEnabled            bool              `json:"ntfy_enabled"`
	NtfyURL                string            `json:"ntfy_url,omitempty"`
	NtfyTopic              string            `json:"ntfy_topic,omitempty"`
	NtfyTokenFile          string            `json:"ntfy_token_file,omitempty"`
	NtfyToken              string            `json:"ntfy_token,omitempty"`
	KnownDevices           []WallKnownDevice `json:"known_devices"`
}

// WallSettingsView is the browser-safe representation returned by GET ?api=wall_settings.
// Raw bearer tokens are never returned to the frontend.
type WallSettingsView struct {
	NotifyUnknownSSH       bool              `json:"notify_unknown_ssh"`
	NotifyOffline          bool              `json:"notify_offline"`
	NotifyAllSSH           bool              `json:"notify_all_ssh"`
	NotifySudo             bool              `json:"notify_sudo"`
	NotifyHighLoadOrLongAI bool              `json:"notify_high_load_or_long_ai"`
	BannerEnabled          bool              `json:"banner_enabled"`
	OfflineMinutes         int               `json:"offline_minutes"`
	MemWarnPercent         int               `json:"mem_warn_percent"`
	CPUWarnPercent         int               `json:"cpu_warn_percent"`
	AIWarnMinutes          int               `json:"ai_warn_minutes"`
	RetentionDays          int               `json:"retention_days"`
	NtfyEnabled            bool              `json:"ntfy_enabled"`
	NtfyURL                string            `json:"ntfy_url"`
	NtfyTopic              string            `json:"ntfy_topic"`
	NtfyTokenFile          string            `json:"ntfy_token_file"`
	HasNtfyToken           bool              `json:"has_ntfy_token"`
	KnownDevices           []WallKnownDevice `json:"known_devices"`
}

var wallSettingsMu sync.RWMutex

func wallSettingsPath() string {
	return heartdesk.Path("data/json/wall_settings.json")
}

// DefaultWallSettings returns conservative defaults matching the wall-view mockup:
// only unrecognized SSH logins and offline alerts are ON by default.
func DefaultWallSettings() WallSettings {
	return WallSettings{
		NotifyUnknownSSH:       true,
		NotifyOffline:          true,
		NotifyAllSSH:           false,
		NotifySudo:             false,
		NotifyHighLoadOrLongAI: false,
		BannerEnabled:          true,
		OfflineMinutes:         5,
		MemWarnPercent:         85,
		CPUWarnPercent:         85,
		AIWarnMinutes:          120,
		RetentionDays:          30,
		NtfyEnabled:            false,
		KnownDevices:           []WallKnownDevice{},
	}
}

func normalizeWallSettings(s WallSettings) WallSettings {
	if s.OfflineMinutes <= 0 || s.OfflineMinutes > 1440 {
		s.OfflineMinutes = 5
	}
	if s.MemWarnPercent <= 0 || s.MemWarnPercent > 100 {
		s.MemWarnPercent = 85
	}
	if s.CPUWarnPercent <= 0 || s.CPUWarnPercent > 100 {
		s.CPUWarnPercent = 85
	}
	if s.AIWarnMinutes <= 0 || s.AIWarnMinutes > 10080 {
		s.AIWarnMinutes = 120
	}
	if s.RetentionDays <= 0 || s.RetentionDays > 365 {
		s.RetentionDays = 30
	}
	s.NtfyURL = strings.TrimSpace(s.NtfyURL)
	s.NtfyTopic = strings.TrimSpace(s.NtfyTopic)
	s.NtfyTokenFile = strings.TrimSpace(s.NtfyTokenFile)
	s.NtfyToken = strings.TrimSpace(s.NtfyToken)
	if s.KnownDevices == nil {
		s.KnownDevices = []WallKnownDevice{}
	}
	return s
}

// LoadWallSettings reads wall_settings.json or returns DefaultWallSettings if absent.
func LoadWallSettings() WallSettings {
	wallSettingsMu.RLock()
	defer wallSettingsMu.RUnlock()
	return loadWallSettingsUnlocked()
}

func loadWallSettingsUnlocked() WallSettings {
	def := DefaultWallSettings()
	raw, err := os.ReadFile(wallSettingsPath())
	if err != nil {
		return def
	}
	// Unmarshal over defaults so omitted fields keep safe default values.
	s := def
	if err := json.Unmarshal(raw, &s); err != nil {
		return def
	}
	return normalizeWallSettings(s)
}

// SaveWallSettings persists wall_settings.json atomically with mode 0600.
func SaveWallSettings(s WallSettings) error {
	wallSettingsMu.Lock()
	defer wallSettingsMu.Unlock()
	return saveWallSettingsUnlocked(normalizeWallSettings(s))
}

func saveWallSettingsUnlocked(s WallSettings) error {
	p := wallSettingsPath()
	if err := os.MkdirAll(filepath.Dir(p), 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ToView converts WallSettings into a frontend-safe view without raw tokens.
func (s WallSettings) ToView() WallSettingsView {
	devices := make([]WallKnownDevice, len(s.KnownDevices))
	copy(devices, s.KnownDevices)
	return WallSettingsView{
		NotifyUnknownSSH:       s.NotifyUnknownSSH,
		NotifyOffline:          s.NotifyOffline,
		NotifyAllSSH:           s.NotifyAllSSH,
		NotifySudo:             s.NotifySudo,
		NotifyHighLoadOrLongAI: s.NotifyHighLoadOrLongAI,
		BannerEnabled:          s.BannerEnabled,
		OfflineMinutes:         s.OfflineMinutes,
		MemWarnPercent:         s.MemWarnPercent,
		CPUWarnPercent:         s.CPUWarnPercent,
		AIWarnMinutes:          s.AIWarnMinutes,
		RetentionDays:          s.RetentionDays,
		NtfyEnabled:            s.NtfyEnabled,
		NtfyURL:                s.NtfyURL,
		NtfyTopic:              s.NtfyTopic,
		NtfyTokenFile:          s.NtfyTokenFile,
		HasNtfyToken:           s.NtfyToken != "" || s.NtfyTokenFile != "",
		KnownDevices:           devices,
	}
}

// ResolveNtfyToken returns the bearer token from NtfyTokenFile (preferred) or NtfyToken.
func (s WallSettings) ResolveNtfyToken() string {
	if s.NtfyTokenFile != "" {
		if raw, err := os.ReadFile(s.NtfyTokenFile); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok
			}
		}
	}
	return strings.TrimSpace(s.NtfyToken)
}

// AddWallKnownDevice appends a known device/actor if not already matched and saves settings.
func AddWallKnownDevice(label, icon, color, matchHost, matchIP, matchUser string) (WallKnownDevice, error) {
	return AddWallKnownDeviceWithRole(label, icon, color, "", matchHost, matchIP, matchUser)
}

// AddWallKnownDeviceWithRole appends a known device/actor with an explicit role ("actor" | "machine" | "inactive").
func AddWallKnownDeviceWithRole(label, icon, color, role, matchHost, matchIP, matchUser string) (WallKnownDevice, error) {
	label = strings.TrimSpace(label)
	icon = sanitizeWallIcon(icon)
	color = normalizeWallColor(color)
	role = normalizeWallDeviceRole(role)
	matchHost = normalizeHostForMatch(matchHost)
	matchIP = strings.TrimSpace(matchIP)
	matchUser = strings.TrimSpace(matchUser)
	if matchHost == "" && matchIP == "" && matchUser == "" {
		return WallKnownDevice{}, fmt.Errorf("端末名（match_host）・IP（match_ip）・ユーザー名（match_user）のいずれかを指定してください")
	}
	if matchIP != "" {
		if _, _, err := net.ParseCIDR(matchIP); err != nil && net.ParseIP(matchIP) == nil {
			return WallKnownDevice{}, fmt.Errorf("IP または CIDR の形式が不正です: %s", matchIP)
		}
	}
	if label == "" {
		switch {
		case matchHost != "":
			label = matchHost
		case matchIP != "":
			label = matchIP
		default:
			label = matchUser
		}
	}

	wallSettingsMu.Lock()
	defer wallSettingsMu.Unlock()
	s := loadWallSettingsUnlocked()
	for i, d := range s.KnownDevices {
		sameHost := matchHost != "" && normalizeHostForMatch(d.MatchHost) == matchHost
		sameIP := matchIP != "" && strings.EqualFold(strings.TrimSpace(d.MatchIP), matchIP)
		sameUser := strings.EqualFold(strings.TrimSpace(d.MatchUser), matchUser)
		if (sameHost || sameIP || (matchHost == "" && matchIP == "" && matchUser != "")) && sameUser {
			// Update label/icon/color/role if explicitly supplied on re-register.
			if label != "" {
				s.KnownDevices[i].Label = label
			}
			if icon != "" {
				s.KnownDevices[i].Icon = icon
			}
			if color != "" {
				s.KnownDevices[i].Color = color
			}
			if role != "" {
				s.KnownDevices[i].Role = role
			}
			if err := saveWallSettingsUnlocked(s); err != nil {
				return WallKnownDevice{}, err
			}
			return s.KnownDevices[i], nil
		}
	}
	dev := WallKnownDevice{
		ID:        newWallDeviceID(),
		Label:     label,
		Icon:      icon,
		Color:     color,
		Role:      role,
		MatchHost: matchHost,
		MatchIP:   matchIP,
		MatchUser: matchUser,
		AddedAt:   time.Now().In(heartdesk.JST()).Format(time.RFC3339),
	}
	s.KnownDevices = append(s.KnownDevices, dev)
	if err := saveWallSettingsUnlocked(s); err != nil {
		return WallKnownDevice{}, err
	}
	return dev, nil
}

// UpdateWallKnownDevice updates an existing known device's display mark and match criteria.
func UpdateWallKnownDevice(id, label, icon, color, matchHost, matchIP, matchUser string) (WallKnownDevice, error) {
	return UpdateWallKnownDeviceWithRole(id, label, icon, color, "", matchHost, matchIP, matchUser)
}

// UpdateWallKnownDeviceWithRole updates an existing known device including its role.
func UpdateWallKnownDeviceWithRole(id, label, icon, color, role, matchHost, matchIP, matchUser string) (WallKnownDevice, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return WallKnownDevice{}, fmt.Errorf("device id is required")
	}
	label = strings.TrimSpace(label)
	icon = sanitizeWallIcon(icon)
	color = normalizeWallColor(color)
	role = normalizeWallDeviceRole(role)
	matchHost = normalizeHostForMatch(matchHost)
	matchIP = strings.TrimSpace(matchIP)
	matchUser = strings.TrimSpace(matchUser)
	if matchHost == "" && matchIP == "" && matchUser == "" {
		return WallKnownDevice{}, fmt.Errorf("端末名・IP・ユーザー名のいずれかを指定してください")
	}
	if matchIP != "" {
		if _, _, err := net.ParseCIDR(matchIP); err != nil && net.ParseIP(matchIP) == nil {
			return WallKnownDevice{}, fmt.Errorf("IP または CIDR の形式が不正です: %s", matchIP)
		}
	}
	if label == "" {
		if matchHost != "" {
			label = matchHost
		} else if matchIP != "" {
			label = matchIP
		} else {
			label = matchUser
		}
	}

	wallSettingsMu.Lock()
	defer wallSettingsMu.Unlock()
	s := loadWallSettingsUnlocked()
	for i, d := range s.KnownDevices {
		if d.ID == id {
			s.KnownDevices[i].Label = label
			s.KnownDevices[i].Icon = icon
			s.KnownDevices[i].Color = color
			if role != "" {
				s.KnownDevices[i].Role = role
			}
			s.KnownDevices[i].MatchHost = matchHost
			s.KnownDevices[i].MatchIP = matchIP
			s.KnownDevices[i].MatchUser = matchUser
			if err := saveWallSettingsUnlocked(s); err != nil {
				return WallKnownDevice{}, err
			}
			return s.KnownDevices[i], nil
		}
	}
	return WallKnownDevice{}, fmt.Errorf("指定された端末が見つかりません")
}

func sanitizeWallIcon(icon string) string {
	icon = strings.TrimSpace(icon)
	if icon == "" {
		return "👤"
	}
	// Limit to at most 4 runes (handles emoji + variation selectors safely).
	runes := []rune(icon)
	if len(runes) > 4 {
		runes = runes[:4]
	}
	return string(runes)
}

func normalizeWallColor(color string) string {
	switch strings.ToLower(strings.TrimSpace(color)) {
	case "green", "purple", "amber", "blue":
		return strings.ToLower(strings.TrimSpace(color))
	default:
		return "blue"
	}
}

func normalizeWallDeviceRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "machine", "inactive", "actor":
		return strings.ToLower(strings.TrimSpace(role))
	default:
		return ""
	}
}

// DeleteWallKnownDevice removes a known device by ID and saves settings.
func DeleteWallKnownDevice(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("device id is required")
	}
	wallSettingsMu.Lock()
	defer wallSettingsMu.Unlock()
	s := loadWallSettingsUnlocked()
	out := make([]WallKnownDevice, 0, len(s.KnownDevices))
	removed := false
	for _, d := range s.KnownDevices {
		if d.ID == id {
			removed = true
			continue
		}
		out = append(out, d)
	}
	if !removed {
		return fmt.Errorf("指定された端末が見つかりません")
	}
	s.KnownDevices = out
	return saveWallSettingsUnlocked(s)
}

func newWallDeviceID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "dev-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("dev-%d", time.Now().UnixNano())
}

func normalizeHostForMatch(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if idx := strings.IndexByte(h, '.'); idx > 0 {
		h = h[:idx]
	}
	return h
}

// MatchesKnownDevice returns the matching WallKnownDevice if host/ip/user is trusted.
// More specific rules (matching both device and SSH user) take precedence over device-only rules.
// Rules with role="inactive" are fail-closed: when matched, they take precedence over active rules
// and return (matchedDevice, false) so the caller flags them as untrusted/red with the inactive label.
// Loopback addresses are always considered local/known.
func MatchesKnownDevice(devices []WallKnownDevice, host, ip, user string) (WallKnownDevice, bool) {
	cleanIP := strings.TrimSpace(ip)
	if parsed := net.ParseIP(cleanIP); parsed != nil && parsed.IsLoopback() {
		return WallKnownDevice{Label: "localhost", Icon: "🏠", Color: "green", Role: "actor", MatchIP: cleanIP}, true
	}
	normHost := normalizeHostForMatch(host)
	parsedIP := net.ParseIP(cleanIP)
	normUser := strings.ToLower(strings.TrimSpace(user))

	var best WallKnownDevice
	bestScore := 0
	var inactiveBest WallKnownDevice
	inactiveScore := 0

	for _, d := range devices {
		hasDeviceRule := d.MatchHost != "" || d.MatchIP != ""
		hasUserRule := strings.TrimSpace(d.MatchUser) != ""

		deviceMatched := false
		if normHost != "" && d.MatchHost != "" && normalizeHostForMatch(d.MatchHost) == normHost {
			deviceMatched = true
		}
		if !deviceMatched && parsedIP != nil && d.MatchIP != "" {
			if _, cidr, err := net.ParseCIDR(d.MatchIP); err == nil {
				if cidr.Contains(parsedIP) {
					deviceMatched = true
				}
			} else if dIP := net.ParseIP(d.MatchIP); dIP != nil && dIP.Equal(parsedIP) {
				deviceMatched = true
			}
		}

		userMatched := hasUserRule && normUser != "" && strings.EqualFold(strings.TrimSpace(d.MatchUser), normUser)

		score := 0
		switch {
		case hasDeviceRule && hasUserRule:
			if deviceMatched && userMatched {
				score = 3 // Most specific: device + user
			}
		case hasDeviceRule:
			if deviceMatched {
				score = 2
			}
		case hasUserRule:
			if userMatched {
				score = 1
			}
		}
		if score == 0 {
			continue
		}
		role := normalizeWallDeviceRole(d.Role)
		if role == "inactive" {
			if score > inactiveScore {
				inactiveBest = d
				inactiveBest.Role = "inactive"
				if inactiveBest.Icon == "" {
					inactiveBest.Icon = "⚠️"
				}
				if inactiveBest.Color == "" {
					inactiveBest.Color = "amber"
				}
				inactiveScore = score
			}
			continue
		}
		if score > bestScore {
			best = d
			best.Role = role
			if best.Icon == "" {
				best.Icon = "👤"
			}
			if best.Color == "" {
				best.Color = "blue"
			}
			bestScore = score
		}
	}
	if inactiveScore > 0 {
		return inactiveBest, false
	}
	if bestScore > 0 {
		return best, true
	}
	return WallKnownDevice{}, false
}
