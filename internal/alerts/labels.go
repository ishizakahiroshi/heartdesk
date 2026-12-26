package alerts

// ruleLabels は rule ID → 画面と同じ日本語ラベル。
//
// 正典は core/monitor の AlertRuleDefs だが、**internal/alerts から core/monitor は
// 参照しない**（依存の向きが逆になる。判定ロジックを共有したときも internal/nclog を
// 挟んだ）。ここは表示名だけの写しなので小さな重複を許し、ズレは
// core/monitor 側の parity テストで検出する。
var ruleLabels = map[string]string{
	"agent_silent":                "報告が止まった",
	"peer_monitor_down":           "もう 1 台の中央が止まった",
	"access_changed":              "鍵・入れる人の変化",
	"state_changed_unattended":    "だれもいない時の変化",
	"state_gap":                   "変化の記録の抜け",
	"egress_new_peer":             "初めての相手への通信",
	"egress_volume":               "いつもより多い通信",
	"egress_scan":                 "ほかの機械を調べて回る動き",
	"egress_gap":                  "外へ出た通信の記録の抜け",
	"lan_sweep":                   "家の網を調べて回る動き",
	"lan_knock":                   "使っていない入り口をたたいた機器",
	"lan_new_device":              "台帳に無い機器",
	"lan_gap":                     "家の網の見張りの抜け",
	"inventory_changed":           "構成変更",
	"inventory_stale":             "構成情報の鮮度切れ",
	"inventory_collection_failed": "構成情報の取得失敗・一部未確認",
	"security_updates_pending":    "セキュリティ更新の取り残し",
	"reboot_required":             "再起動待ち（新しいカーネル）",
	"updates_collection_failed":   "更新の一覧の取得失敗",
	"agent_resource_high":         "サーバーのメモリ・ディスクの逼迫",
	"cpu_high":                    "CPU高騰",
	"memory_high":                 "メモリ高騰",
	"disk_high":                   "ディスク逼迫",
	"swap_high":                   "スワップ逼迫",
	"load_high":                   "load高騰",
	"temp_high":                   "CPU温度高騰",
	"self_cpu_high":               "heartdesk自身のCPU高騰",
	"self_memory_high":            "heartdesk自身のメモリ逼迫",
	"service_down_nginx":          "サービス停止 (nginx)",
	"service_down_mariadb":        "サービス停止 (mariadb)",
	"threat_score_critical":       "脅威スコア100到達",
	"nc_user_created":             "Nextcloud 新規ユーザー作成",
	"nc_user_first_login":         "Nextcloud 新規ユーザー初回ログイン",
	"nc_mass_access":              "Nextcloud 大量取得",
	"nc_mass_delete":              "Nextcloud 大量削除",
	"nc_folder_sweep":             "Nextcloud 多数フォルダ巡回",
	"nc_new_ip_access":            "Nextcloud 初めての接続元からの取得",
	"nc_off_hours_access":         "Nextcloud 夜間・土日の取得",
	"nc_public_link_burst":        "Nextcloud 公開リンクへの集中アクセス",
	"nc_service_new_ip":           "Nextcloud 連携アカウントの見知らぬ接続元",
	"nc_service_volume":           "Nextcloud 連携アカウントの大量取得",
	"integration_http_error":      "連携アプリのHTTPエラー",
}

// NotifyRuleLabels は通知の見出しに使うラベル表の写しを返す。
//
// **照合専用**（core/monitor 側のテストが画面のラベルとのズレを見る）。
// internal/alerts から core/monitor は参照できない（core/monitor →
// internal/scheduler/daemon → internal/alerts の循環になる）ので、
// 突き合わせは参照できる側から行う。
func NotifyRuleLabels() map[string]string {
	out := make(map[string]string, len(ruleLabels))
	for k, v := range ruleLabels {
		out[k] = v
	}
	return out
}

// RuleLabel は通知の見出しに載せる件名を返す。未知の rule ID は ID をそのまま出す
// （知らないルールが来たときに件名が空になるより、ID が見えるほうが追える）。
// 追加の通知経路（RegisterNotifier）が見出しを作るときにも使う。
func RuleLabel(ruleID string) string {
	if label, ok := ruleLabels[ruleID]; ok {
		return label
	}
	return ruleID
}
