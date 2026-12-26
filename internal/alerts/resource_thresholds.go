package alerts

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
)

// ResourceMetricDef は資源しきい値監視の 1 指標の定義。
// ID は通知ルール ID（alert_rules.json の rules キー・画面表示・宛先の絞り込みで使う）、
// Key は resource_thresholds の defaults / servers.*.thresholds で使う設定キー。
type ResourceMetricDef struct {
	ID               string
	Key              string
	Label            string
	Unit             string
	DefaultThreshold float64
	// LocalOnly は heartdesk 自身のプロセス指標（agent 報告には無い）。
	LocalOnly bool
}

// ResourceMetricDefs は資源指標の正本表。ローカル評価（resource.go）と
// agent 報告評価（core/monitor）はこの表を共有し、指標の追加はここへ 1 行足す。
var ResourceMetricDefs = []ResourceMetricDef{
	{ID: "cpu_high", Key: "cpu_percent", Label: "CPU高騰", Unit: "%", DefaultThreshold: 85},
	{ID: "memory_high", Key: "memory_percent", Label: "メモリ高騰", Unit: "%", DefaultThreshold: 90},
	{ID: "disk_high", Key: "disk_percent", Label: "ディスク逼迫", Unit: "%", DefaultThreshold: 92},
	{ID: "swap_high", Key: "swap_percent", Label: "スワップ逼迫", Unit: "%", DefaultThreshold: 50},
	{ID: "load_high", Key: "load_ratio", Label: "load高騰", Unit: "倍", DefaultThreshold: 2.0},
	{ID: "temp_high", Key: "temp_celsius", Label: "CPU温度高騰", Unit: "°C", DefaultThreshold: 85},
	{ID: "self_cpu_high", Key: "self_cpu_percent", Label: "heartdesk自身のCPU高騰", Unit: "%", DefaultThreshold: 50, LocalOnly: true},
	{ID: "self_memory_high", Key: "self_memory_percent", Label: "heartdesk自身のメモリ逼迫", Unit: "%", DefaultThreshold: 85, LocalOnly: true},
}

// ResourceMetricDefByID はルール ID から指標定義を返す。
func ResourceMetricDefByID(id string) (ResourceMetricDef, bool) {
	for _, d := range ResourceMetricDefs {
		if d.ID == id {
			return d, true
		}
	}
	return ResourceMetricDef{}, false
}

// ResourceThresholds は alert_rules.json の "resource_thresholds" 節。
// プログラムを変えずに JSON 編集だけで調整できるよう、しきい値はここへ外出しする。
//
//	"resource_thresholds": {
//	  "enabled": true,                  // 全体の ON/OFF（省略時 ON）
//	  "sustain_sec": 900,               // 超過が続いてから発報する秒数（省略時 900）
//	  "cooldown_sec": 21600,            // 再発報までの秒数（省略時 21600）
//	  "notify_recovery": true,          // 復帰通知（省略時 ON）
//	  "defaults": { "cpu_percent": 85, "temp_celsius": 85 },
//	  "servers": {
//	    "local":        { "enabled": true },
//	    "host-1":       { "enabled": false },
//	    "host-2":       { "thresholds": { "disk_percent": 80 } }
//	  }
//	}
//
// servers に書かれていないサーバーは defaults（無ければ組み込み既定値）で有効。
// サーバー ID は agent ID。heartdesk 自身が動くホストのローカル指標は "local"。
type ResourceThresholds struct {
	Enabled        *bool                               `json:"enabled,omitempty"`
	SustainSec     *int                                `json:"sustain_sec,omitempty"`
	CooldownSec    *int                                `json:"cooldown_sec,omitempty"`
	NotifyRecovery *bool                               `json:"notify_recovery,omitempty"`
	Defaults       map[string]float64                  `json:"defaults,omitempty"`
	Servers        map[string]ResourceServerThresholds `json:"servers,omitempty"`
}

// ResourceServerThresholds はサーバー 1 台分の上書き。書かれた項目だけが defaults に勝つ。
type ResourceServerThresholds struct {
	Enabled    *bool              `json:"enabled,omitempty"`
	SustainSec *int               `json:"sustain_sec,omitempty"`
	Thresholds map[string]float64 `json:"thresholds,omitempty"`
}

const (
	defaultResourceSustainSec  = 900
	defaultResourceCooldownSec = 21600
	// LocalServerID はローカル指標（collect_resources の CSV）のサーバー ID。
	LocalServerID = "local"
)

// ResolvedThreshold は 1 サーバー・1 指標について解決済みの判定条件。
type ResolvedThreshold struct {
	Threshold      float64
	Enabled        bool
	SustainSec     int
	CooldownSec    int
	NotifyRecovery bool
}

func validThreshold(v float64) bool {
	return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0)
}

// Resolve はサーバー・指標の判定条件を決める。
// しきい値の優先順位: サーバー別上書き > 画面ルールのしきい値（uiThreshold、0 は未設定）
// > defaults > 組み込み既定値。不正な値（0 以下・NaN）は書かれていないものとして扱う。
func (t ResourceThresholds) Resolve(serverID string, def ResourceMetricDef, uiThreshold float64) ResolvedThreshold {
	r := ResolvedThreshold{
		Threshold:      def.DefaultThreshold,
		Enabled:        true,
		SustainSec:     defaultResourceSustainSec,
		CooldownSec:    defaultResourceCooldownSec,
		NotifyRecovery: true,
	}
	if t.Enabled != nil {
		r.Enabled = *t.Enabled
	}
	if t.SustainSec != nil && *t.SustainSec >= 0 {
		r.SustainSec = *t.SustainSec
	}
	if t.CooldownSec != nil && *t.CooldownSec >= 0 {
		r.CooldownSec = *t.CooldownSec
	}
	if t.NotifyRecovery != nil {
		r.NotifyRecovery = *t.NotifyRecovery
	}
	if v, ok := t.Defaults[def.Key]; ok && validThreshold(v) {
		r.Threshold = v
	}
	if validThreshold(uiThreshold) {
		r.Threshold = uiThreshold
	}
	if srv, ok := t.Servers[serverID]; ok {
		if srv.Enabled != nil && !*srv.Enabled {
			r.Enabled = false
		}
		if srv.SustainSec != nil && *srv.SustainSec >= 0 {
			r.SustainSec = *srv.SustainSec
		}
		if v, ok := srv.Thresholds[def.Key]; ok && validThreshold(v) {
			r.Threshold = v
		}
	}
	return r
}

// LoadResourceThresholds は alert_rules.json から resource_thresholds 節だけを読む。
// ファイルが無い・節が無い場合は空の設定（= 全指標が既定値で有効）を返す。
// JSON として壊れている場合は error を返す（呼び出し側がログに残して既定値で続ける）。
func LoadResourceThresholds(path string) (ResourceThresholds, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ResourceThresholds{}, nil
		}
		return ResourceThresholds{}, err
	}
	return ParseResourceThresholds(data)
}

// ParseResourceThresholds は alert_rules.json の中身から resource_thresholds 節だけを読む。
func ParseResourceThresholds(data []byte) (ResourceThresholds, error) {
	var file struct {
		ResourceThresholds ResourceThresholds `json:"resource_thresholds"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return ResourceThresholds{}, fmt.Errorf("parse resource_thresholds: %w", err)
	}
	return file.ResourceThresholds, nil
}

// FormatResourceValue は指標値を通知文言向けに整形する。
func FormatResourceValue(def ResourceMetricDef, v float64) string {
	if def.Key == "load_ratio" {
		return fmt.Sprintf("%.2f%s", v, def.Unit)
	}
	return fmt.Sprintf("%.1f%s", v, def.Unit)
}
