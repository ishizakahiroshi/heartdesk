package monitor

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func alertRulesPath(cfg *config.AppConfig) string {
	if cfg != nil && strings.TrimSpace(cfg.Alerts.RulesFile) != "" {
		return strings.TrimSpace(cfg.Alerts.RulesFile)
	}
	return heartdesk.Path("data/json/alert_rules.json")
}

// alertStatePath はスケジューラ（internal/alerts）が書く state ファイルと同じパスを返す。
// 画面が別のパスを読むと「発報中」の表示が実際の状態と食い違うため、パスの決め方は共有する。
func alertStatePath(cfg *config.AppConfig) string {
	return alerts.StatePath(cfg)
}

// loadAlertRuntimeStates はスケジューラの state ファイルから、ルールごとの「発報中」を取り出す。
// 読めない・旧形式の場合は空（何も評価されていない扱い）を返す。
func loadAlertRuntimeStates(cfg *config.AppConfig) map[string]AlertRuleRuntime {
	runtime := map[string]AlertRuleRuntime{}
	st := alerts.ReadState(alertStatePath(cfg))
	for ruleID, active := range st.Active {
		runtime[ruleID] = AlertRuleRuntime{Active: active, Evaluated: true}
	}
	return runtime
}

var alertRulesMu sync.RWMutex

// AlertRuleDefOrder はルール定義の表示順
var AlertRuleDefOrder = []string{
	"agent_silent",
	"peer_monitor_down",
	"access_changed",
	"state_changed_unattended",
	"state_gap",
	"egress_new_peer",
	"egress_volume",
	"egress_scan",
	"egress_gap",
	"lan_sweep",
	"lan_knock",
	"lan_new_device",
	"lan_gap",
	"inventory_changed",
	"inventory_stale",
	"inventory_collection_failed",
	"security_updates_pending",
	"reboot_required",
	"updates_collection_failed",
	"agent_resource_high",
	"cpu_high",
	"memory_high",
	"disk_high",
	"swap_high",
	"load_high",
	"temp_high",
	"self_cpu_high",
	"self_memory_high",
	"service_down_nginx",
	"service_down_mariadb",
	"threat_score_critical",
	"nc_user_created",
	"nc_user_first_login",
	"nc_mass_access",
	"nc_mass_delete",
	"nc_folder_sweep",
	"nc_new_ip_access",
	"nc_off_hours_access",
	"nc_public_link_burst",
	"nc_service_new_ip",
	"nc_service_volume",
	"integration_http_error",
}

// ncCountThresholdMax は Nextcloud の取得ルール（件数で判定する）のしきい値の上限。
const ncCountThresholdMax = 100000

// AlertRuleDefs はアラートルールの静的定義
var AlertRuleDefs = map[string]AlertRuleDef{
	// 判定は heartpost の liveness（internal/alerts/agent_silent.go）。しきい値は画面の
	// Agent の赤い表示と同じ値（config の [agent_health]）。このルールだけ、設定に書く前から有効。
	"agent_silent": {
		Label: "報告が止まった", Desc: "サーバー（Agent）からの報告が止まった。止まったときに 1 回、戻ったときに 1 回。待つ時間は設定ファイルの [agent_health]（書いていなければ 15 分）",
		DefaultEnabled: true, DefaultNotifyRecovery: true,
	},
	// 判定は internal/alerts/peer.go。相手を設定していなければ、何も起きない。
	"peer_monitor_down": {
		Label: "もう 1 台の中央が止まった", Desc: "同じ報告を受けているもう 1 台の中央が応答しない。止まったときに 1 回、戻ったときに 1 回。設定ファイルに [peer] を書いたときだけ",
		DefaultEnabled: true, DefaultNotifyRecovery: true,
	},
	// 端末が送る設定の写し（host_state・access_state）を前と比べた結果（core/monitor/state_events.go）。
	// 写しを送っていないサーバーでは、何も起きない。
	"access_changed": {
		Label: "鍵・入れる人の変化", Desc: "鍵・入れる人・管理者の権限・SSH の決まり・遠隔操作が変わった。だれかが入っていた時の変化も知らせ、その時に入っていた人を添える。サーバー 1 台につき、評価 1 回で 1 通",
		DefaultEnabled: true,
	},
	"state_changed_unattended": {
		Label: "だれもいない時の変化", Desc: "登録した端末からだれも入っておらず、自動更新も動いていない時間（だれがいたか分からない時を含む）に、受け口・定時の仕事・決まりのファイルなどが変わった",
		DefaultEnabled: true,
	},
	"state_gap": {
		Label: "変化の記録の抜け", Desc: "設定の写しが 30 分以上取れていない・端末で見る係が止まっている・端末が報告を捨てた・変化が多すぎて記録や評価をしきれない",
		DefaultEnabled: true,
	},
	// 端末が送る、外へ出た通信（egress）から分かること（core/monitor/egress_events.go）。
	// egress を送っていないサーバーでは、何も起きない。
	"egress_new_peer": {
		Label: "初めての相手への通信", Desc: "サーバーから、まだ覚えていない相手へ通信が出た。初めの 7 日（設定ファイルの [egress] learn_days）は相手を覚えるだけで、覚え終わったときに 1 回知らせる。「いつもより多い通信」と合わせて、1 台につき 12 時間に 1 通、全部で 1 日 2 通まで（残りは次の 1 通に入れる）",
		DefaultEnabled: true,
	},
	"egress_volume": {
		Label: "いつもより多い通信", Desc: "1 時間に外へ出た量が、その相手のこれまでの最大の 5 倍と 50 MB の大きい方を超えた。相手を覚えている間は知らせない",
		DefaultEnabled: true,
	},
	"egress_scan": {
		Label: "ほかの機械を調べて回る動き", Desc: "1 分に新しい相手が 40 組を超えた（外の 500 台までの、名前引き・Web・時刻合わせの番号だけなら「初めての相手」のほうで知らせる）。または 10 分のうちに、1 人の利用者で家や会社の網の中の新しい相手が 20 台を超えた。「記録の抜け」と合わせて、全部で 1 日 3 通、1 台では 2 通、片方の種類だけでは 2 通まで",
		DefaultEnabled: true,
	},
	"egress_gap": {
		Label: "外へ出た通信の記録の抜け", Desc: "数える表が消えていた・書き換えられていた・数が消されていた、いっぱいになって相手を分けられなかった、30 分以上数えられていない、通信の報告だけが 60 分来ない、端末か中央が記録を残しきれない",
		DefaultEnabled: true,
	},
	// 家の網につながっているサーバーが送る、ほかの機器の動き（lan_watch。core/monitor/lan_events.go）。
	// lan_watch を送っていないサーバーでは、何も起きない。
	"lan_sweep": {
		Label: "家の網を調べて回る動き", Desc: "家の網の機器 1 台が、15 分か 1 日のうちに、多くの番地を探した。ほかの見張りの「調べて回る動き」「記録の抜け」と合わせて、全部で 1 日 3 通まで",
		DefaultEnabled: true,
	},
	"lan_knock": {
		Label: "使っていない入り口をたたいた機器", Desc: "家の網の機器 1 台が、サーバーのだれも待ち受けていない番号へつなごうとした。遠隔操作やファイル共有など乗っ取りに使われやすい番号か、3 つ以上の番号の時だけ。ほかは画面に出す",
		DefaultEnabled: true,
	},
	"lan_new_device": {
		Label: "台帳に無い機器", Desc: "家の網に、台帳に無い機器がつながった。初めの 7 日（設定ファイルの [lan_watch] learn_days）は覚えるだけで、覚え終わったときに 1 回知らせる。「初めての相手への通信」と合わせて、全部で 1 日 2 通まで",
		DefaultEnabled: true,
	},
	"lan_gap": {
		Label: "家の網の見張りの抜け", Desc: "数える表が消えていた・書き換えられていた、いっぱいになった、30 分以上数えられていない、家の網の報告だけが 60 分来ない、端末か中央が記録を残しきれない",
		DefaultEnabled: true,
	},
	"inventory_changed":           {Label: "構成変更", Desc: "前回成功時からの構成差分。収集失敗は削除とみなさない"},
	"inventory_stale":             {Label: "構成情報の鮮度切れ", Desc: "構成情報の採取から2時間超"},
	"inventory_collection_failed": {Label: "構成情報の取得失敗・一部未確認", Desc: "権限不足や取得エラーを通知"},
	"security_updates_pending":    {Label: "セキュリティ更新の取り残し", Desc: "Ubuntu のセキュリティ更新（*-security）が入っていない。残っている更新が変わったときに 1 回"},
	"reboot_required":             {Label: "再起動待ち（新しいカーネル）", Desc: "動いているカーネルが入っている最新と違う。新しいカーネルごとに 1 回"},
	"updates_collection_failed":   {Label: "更新の一覧の取得失敗", Desc: "Agent が apt の更新の一覧を読めなかった。0 件とは扱わない。同じ理由なら 1 日 1 回"},
	// 判定は下の memory_high などと同じ（しきい値・続いた時間・再発報も）。ここは LINE とメールへ送るかどうかだけ。
	// 設定ファイルに書いていなければ、画面にも出さない（core/monitor/resource_events.go）。
	"agent_resource_high": {
		Label: "サーバーのメモリ・ディスクの逼迫", Desc: "設定ファイルの [alerts] agent_resources に書いた指標が、下の「メモリ高騰」「ディスク逼迫」などのしきい値を超えたまま続いている。全部のサーバーを 1 通にまとめる。「ほかの機械を調べて回る動き」などと合わせて、全部で 1 日 3 通、この種類と「抜け」の知らせだけでは 2 通まで。戻ったことは知らせない",
		DefaultEnabled: true,
	},
	"cpu_high": {
		Label: "CPU高騰", Desc: "ホストCPU使用率（ローカル+各サーバー）", HasThreshold: true, HasRecovery: true, HasSustain: true,
		DefaultThreshold: 85, DefaultCooldownSec: 21600,
	},
	"memory_high": {
		Label: "メモリ高騰", Desc: "使用量/合計メモリ", HasThreshold: true, HasRecovery: true, HasSustain: true,
		DefaultThreshold: 90, DefaultCooldownSec: 21600,
	},
	"disk_high": {
		Label: "ディスク逼迫", Desc: "使用量/合計ディスク（最大マウント）", HasThreshold: true, HasRecovery: true, HasSustain: true,
		DefaultThreshold: 92, DefaultCooldownSec: 21600,
	},
	"swap_high": {
		Label: "スワップ逼迫", Desc: "スワップ使用率", HasThreshold: true, HasRecovery: true, HasSustain: true,
		DefaultThreshold: 50, DefaultCooldownSec: 21600,
	},
	"load_high": {
		Label: "load高騰", Desc: "load5/コア数（倍）", HasThreshold: true, HasRecovery: true, HasSustain: true,
		ThresholdMax: 16, DefaultThreshold: 2, DefaultCooldownSec: 21600,
	},
	"temp_high": {
		Label: "CPU温度高騰", Desc: "CPUパッケージ温度（°C、センサーがある場合）", HasThreshold: true, HasRecovery: true, HasSustain: true,
		ThresholdMax: 120, DefaultThreshold: 85, DefaultCooldownSec: 21600,
	},
	"self_cpu_high": {
		Label: "heartdesk自身のCPU高騰", Desc: "自プロセスCPU（1コア=100%）", HasThreshold: true, HasRecovery: true, HasSustain: true,
		ThresholdMax: 1600, DefaultThreshold: 50, DefaultCooldownSec: 21600,
	},
	"self_memory_high": {
		Label: "heartdesk自身のメモリ逼迫", Desc: "自プロセスのメモリ上限比", HasThreshold: true, HasRecovery: true, HasSustain: true,
		DefaultThreshold: 85, DefaultCooldownSec: 21600,
	},
	"service_down_nginx": {
		Label: "サービス停止 (nginx)", Desc: "nginx稼働状態", HasSustain: true,
	},
	"service_down_mariadb": {
		Label: "サービス停止 (mariadb)", Desc: "mariadb稼働状態", HasSustain: true,
	},
	"threat_score_critical": {
		Label: "脅威スコア100到達", Desc: "最大脅威スコア値", HasThreshold: true, HasRecovery: true,
	},
	"nc_user_created": {
		Label: "Nextcloud 新規ユーザー作成", Desc: "audit.log の User created",
	},
	"nc_user_first_login": {
		Label: "Nextcloud 新規ユーザー初回ログイン", Desc: "作成後最初の Login successful",
	},
	// 以下は audit.log の取得記録を 1 時間の窓で数えるルール（internal/alerts/nc_file_access.go）。
	// 既定値は internal/alerts の ncFADefaults と同じ値にしておく。
	// しきい値は 1 以上の整数（nc_service_volume だけは 0＝判定しない も可）。
	"nc_mass_access": {
		Label: "Nextcloud 大量取得", Desc: "1人の直近60分の取得件数",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 300, DefaultCooldownSec: 10800,
	},
	"nc_mass_delete": {
		Label: "Nextcloud 大量削除", Desc: "1人の直近60分の削除件数（連携アカウントは対象外）",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 300, DefaultCooldownSec: 10800,
	},
	"nc_folder_sweep": {
		// 数えられるフォルダは 1 人 1 窓あたり alerts 側の上限まで。それより大きいしきい値は届かない。
		Label: "Nextcloud 多数フォルダ巡回", Desc: "1人の直近60分に取得したフォルダ数",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: alerts.NCFileAccessMaxFoldersPerUser, IntegerThreshold: true,
		DefaultThreshold: 50, DefaultCooldownSec: 10800,
	},
	"nc_new_ip_access": {
		Label: "Nextcloud 初めての接続元からの取得", Desc: "過去30日に使っていない接続元からの直近60分の取得件数・集計開始から3日は判定しない",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 50, DefaultCooldownSec: 10800,
	},
	"nc_off_hours_access": {
		Label: "Nextcloud 夜間・土日の取得", Desc: "直近60分のうち JST 22:00〜06:00・土日の取得件数",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 100, DefaultCooldownSec: 86400,
	},
	"nc_public_link_burst": {
		Label: "Nextcloud 公開リンクへの集中アクセス", Desc: "公開リンク1本への直近60分のアクセス数",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 50, DefaultCooldownSec: 10800,
	},
	"nc_service_new_ip": {
		Label: "Nextcloud 連携アカウントの見知らぬ接続元", Desc: "連携アカウントが過去30日に使っていない接続元からの直近60分の記録数・集計開始から3日は判定しない",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 1, DefaultCooldownSec: 86400,
	},
	"nc_service_volume": {
		Label: "Nextcloud 連携アカウントの大量取得", Desc: "連携アカウントの直近60分の取得件数・0 は判定しない",
		HasThreshold: true, ThresholdMin: 0, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 0, DefaultCooldownSec: 10800,
	},
	// 連携アプリ自身が受領書で「失敗した」と申告した HTTP エラー（internal/alerts/integration_http_error.go）。
	// 既定は無効（保存されていないルールは無効）。継続秒は使わない。
	"integration_http_error": {
		Label: "連携アプリのHTTPエラー", Desc: "受領書と突き合わせた連携アプリ自身のHTTPエラー件数・対象と送信元ごとに通知",
		HasThreshold: true, ThresholdMin: 1, ThresholdMax: ncCountThresholdMax, IntegerThreshold: true,
		DefaultThreshold: 1, DefaultCooldownSec: 10800,
	},
}

// LoadAlertRules は alert_rules.json を読み込む。
// ファイルに書かれていないルールのうち、初めから有効なもの（AlertRuleDef.DefaultEnabled）は、
// 有効として返す（評価側が動かしているとおりに画面へ出す）。
func LoadAlertRules(cfg *config.AppConfig) AlertRulesFile {
	alertRulesMu.RLock()
	defer alertRulesMu.RUnlock()

	raw, _ := os.ReadFile(alertRulesPath(cfg)) // 読めなければ、何も書いていないのと同じ
	return parseAlertRules(raw)
}

// parseAlertRules は alert_rules.json の中身を読む。読めなければ、何も書いていないのと同じに扱う。
func parseAlertRules(raw []byte) AlertRulesFile {
	var f AlertRulesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return withDefaultEnabledRules(AlertRulesFile{
			Rules:      map[string]AlertRuleConfig{},
			Recipients: []AlertRecipient{},
		})
	}
	if f.Rules == nil {
		f.Rules = map[string]AlertRuleConfig{}
	}
	if f.Recipients == nil {
		f.Recipients = []AlertRecipient{}
	}
	return withDefaultEnabledRules(f)
}

// defaultAlertRuleConfig は、保存されていないルールの初期値を返す。
func defaultAlertRuleConfig(ruleID string, def AlertRuleDef) AlertRuleConfig {
	cfg := AlertRuleConfig{
		Threshold:      def.DefaultThreshold,
		CooldownSec:    def.DefaultCooldownSec,
		Enabled:        def.DefaultEnabled,
		NotifyRecovery: def.DefaultNotifyRecovery,
	}
	// 資源しきい値の指標は未保存でも有効（判定側も同じ扱い）。
	if _, isResource := alerts.ResourceMetricDefByID(ruleID); isResource {
		cfg.SustainSec = 900
		cfg.Enabled = true
		cfg.NotifyRecovery = true
	}
	return cfg
}

// withDefaultEnabledRules は、保存されていないルールのうち初めから有効なものを f.Rules に足す。
// 画面でそのまま保存しても無効にならないようにするため。保存されているルール（無効にした
// ものを含む）は変えない。
func withDefaultEnabledRules(f AlertRulesFile) AlertRulesFile {
	for ruleID, def := range AlertRuleDefs {
		if _, saved := f.Rules[ruleID]; saved {
			continue
		}
		if cfg := defaultAlertRuleConfig(ruleID, def); cfg.Enabled {
			f.Rules[ruleID] = cfg
		}
	}
	return f
}

// saveAlertRulesFile は alert_rules.json に書き込む（書き込みロック済みで呼ぶこと）
func saveAlertRulesFile(cfg *config.AppConfig, f AlertRulesFile) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	// smtp_pass（平文のパスワード）を含むので、所有者だけが読み書きできる権限にする。
	// 書きかけで壊すと scheduler の評価が止まり smtp の設定も読めなくなるため、
	// 一時ファイルに書いて Sync してから置き換える（置き換えたファイルは 0600）。
	return alerts.WriteFileAtomic(alertRulesPath(cfg), data, 0o600)
}

// loadAlertRulesFileForUpdate は保存前に既存の alert_rules.json を読む（書き込みロック済みで呼ぶこと）。
// ファイルが無い・空のときは空の構造体を返す。読めるが JSON として壊れているときは error を返す
// （黙って空から作り直すと、画面が扱わない smtp などの設定を失うため）。
func loadAlertRulesFileForUpdate(cfg *config.AppConfig) (AlertRulesFile, error) {
	var f AlertRulesFile
	raw, err := os.ReadFile(alertRulesPath(cfg))
	if err != nil {
		if os.IsNotExist(err) {
			return f, nil
		}
		return f, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return f, nil
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return AlertRulesFile{}, fmt.Errorf("既存の設定ファイルを解析できません: %w", err)
	}
	return f, nil
}

// SaveAlertRules はアラートルール設定を保存する
func SaveAlertRules(cfg *config.AppConfig, payload map[string]map[string]string) (ok bool, errors []string) {
	alertRulesMu.Lock()
	defer alertRulesMu.Unlock()

	f, loadErr := loadAlertRulesFileForUpdate(cfg)
	if loadErr != nil {
		return false, []string{"保存に失敗しました: " + loadErr.Error()}
	}
	if f.Rules == nil {
		f.Rules = map[string]AlertRuleConfig{}
	}

	// 画面が扱わないルール（account_lockout など internal/alerts だけが読むもの）を消さないよう、
	// 既存のルールを引き継いだうえで、画面が扱うルールだけを上書きする。
	newRules := make(map[string]AlertRuleConfig, len(f.Rules))
	for id, r := range f.Rules {
		newRules[id] = r
	}
	hideResources := len(alerts.AgentResourceMetrics(cfg)) == 0
	for _, ruleID := range AlertRuleDefOrder {
		def := AlertRuleDefs[ruleID]
		vals, sent := payload[ruleID]
		cfg, saved := f.Rules[ruleID]

		if !sent {
			// フォームにこのルールの項目が無い（ルールを足す前に開いた画面から保存した等）。
			// エラーにせず、保存済みの値を残す。保存済みでなければ既定値にする
			// （初めから有効なルールは有効のまま。それ以外は無効）。
			if !saved {
				if hideResources && ruleID == alerts.RuleAgentResourceHigh {
					continue // 画面に出していないルールは、書き足さない
				}
				cfg = defaultAlertRuleConfig(ruleID, def)
			}
			newRules[ruleID] = cfg
			continue
		}

		if def.HasThreshold {
			maxTh := 100.0
			if def.ThresholdMax > 0 {
				maxTh = def.ThresholdMax
			}
			th, err := strconv.ParseFloat(vals["threshold"], 64)
			if err != nil || th < def.ThresholdMin || th > maxTh || (def.IntegerThreshold && th != math.Trunc(th)) {
				errors = append(errors, fmt.Sprintf("%s: しきい値が不正です", ruleID))
				continue
			}
			cfg.Threshold = th
		}
		if def.HasRecovery {
			maxRv := 100.0
			if def.ThresholdMax > 0 {
				maxRv = def.ThresholdMax
			}
			rv, err := strconv.ParseFloat(vals["recovery"], 64)
			if err != nil || rv < 0 || rv > maxRv {
				errors = append(errors, fmt.Sprintf("%s: 復旧値が不正です", ruleID))
				continue
			}
			cfg.Recovery = rv
		}
		if def.HasSustain {
			ss, err := strconv.Atoi(vals["sustain_sec"])
			if err != nil || ss < 0 || ss > 86400 {
				errors = append(errors, fmt.Sprintf("%s: 継続秒が不正です", ruleID))
				continue
			}
			cfg.SustainSec = ss
		}
		cd, err := strconv.Atoi(vals["cooldown_sec"])
		if err != nil || cd < 0 || cd > 86400 {
			errors = append(errors, fmt.Sprintf("%s: クールダウン秒が不正です", ruleID))
			continue
		}
		cfg.CooldownSec = cd
		cfg.Enabled = vals["enabled"] == "1"
		cfg.NotifyRecovery = vals["notify_recovery"] == "1"
		newRules[ruleID] = cfg
	}

	if len(errors) > 0 {
		return false, errors
	}

	f.Rules = newRules
	if err := saveAlertRulesFile(cfg, f); err != nil {
		return false, []string{"保存に失敗しました: " + err.Error()}
	}
	return true, nil
}

// SaveAlertRecipients は通知先一覧を保存する
func SaveAlertRecipients(cfg *config.AppConfig, recipients []AlertRecipient) (ok bool, errors []string) {
	alertRulesMu.Lock()
	defer alertRulesMu.Unlock()

	f, loadErr := loadAlertRulesFileForUpdate(cfg)
	if loadErr != nil {
		return false, []string{"保存に失敗しました: " + loadErr.Error()}
	}

	reEmail := regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	now := time.Now().In(heartdesk.JST()).Format("2006-01-02 15:04:05")

	for i, r := range recipients {
		if strings.TrimSpace(r.Name) == "" {
			errors = append(errors, fmt.Sprintf("%d行目: 名前は必須です", i+1))
			continue
		}
		if !reEmail.MatchString(r.Email) {
			errors = append(errors, fmt.Sprintf("%d行目: メールアドレスが不正です", i+1))
			continue
		}
		if r.ID == "" {
			recipients[i].ID = fmt.Sprintf("%d", time.Now().UnixNano())
		}
		recipients[i].UpdatedAt = now
	}
	if len(errors) > 0 {
		return false, errors
	}

	f.Recipients = recipients
	if err := saveAlertRulesFile(cfg, f); err != nil {
		return false, []string{"保存に失敗しました: " + err.Error()}
	}
	return true, nil
}

// bytesToHuman はバイト数を人間可読文字列に変換する
func bytesToHuman(b float64) string {
	if b >= 1073741824 {
		return fmt.Sprintf("%.1fGB", b/1073741824)
	}
	return fmt.Sprintf("%.0fMB", b/1048576)
}

// kbToHuman はKB単位を人間可読文字列に変換する
func kbToHuman(kb float64) string {
	if kb >= 1048576 {
		return fmt.Sprintf("%.1fGB", kb/1048576)
	}
	return fmt.Sprintf("%.0fMB", kb/1024)
}

// GetNotificationRulesAPIData はライブデータとルール設定をマージして返す
// PHP api/notification_rules.php api_notification_rules() 相当
func GetNotificationRulesAPIData(cfg *config.AppConfig) NotificationRulesAPIData {
	f := LoadAlertRules(cfg)

	// アラート状態ファイルを読む
	runtime := loadAlertRuntimeStates(cfg)

	// メモリ
	memRaw := heartdesk.Run("free -b 2>/dev/null")
	if memRaw != "" {
		if m := regexp.MustCompile(`Mem:\s+(\d+)\s+(\d+)`).FindStringSubmatch(memRaw); m != nil {
			total, _ := strconv.ParseFloat(m[1], 64)
			used, _ := strconv.ParseFloat(m[2], 64)
			if total > 0 {
				memPct := math.Round(used/total*1000) / 10
				label := fmt.Sprintf("%s / %s (%.1f%%)", bytesToHuman(used), bytesToHuman(total), memPct)
				rt := runtime["memory_high"]
				rt.LastValue = label
				rt.Evaluated = true
				if !rt.Active {
					th := 90.0
					if r, ok := f.Rules["memory_high"]; ok && r.Threshold > 0 {
						th = r.Threshold
					}
					rt.Active = memPct >= th
				}
				runtime["memory_high"] = rt
			}
		}
	}

	// ディスク
	diskRaw := heartdesk.Run("df -P / 2>/dev/null | tail -1")
	if diskRaw != "" {
		// Filesystem 1024-blocks Used Available Capacity% Mounted
		if m := regexp.MustCompile(`\s+(\d+)\s+(\d+)\s+\d+\s+(\d+)%\s`).FindStringSubmatch(" " + diskRaw); m != nil {
			totalKB, _ := strconv.ParseFloat(m[1], 64)
			usedKB, _ := strconv.ParseFloat(m[2], 64)
			diskPct, _ := strconv.ParseFloat(m[3], 64)
			if totalKB > 0 {
				label := fmt.Sprintf("%s / %s (%d%%)", kbToHuman(usedKB), kbToHuman(totalKB), int(diskPct))
				rt := runtime["disk_high"]
				rt.LastValue = label
				rt.Evaluated = true
				if !rt.Active {
					th := 92.0
					if r, ok := f.Rules["disk_high"]; ok && r.Threshold > 0 {
						th = r.Threshold
					}
					rt.Active = diskPct >= th
				}
				runtime["disk_high"] = rt
			}
		}
	}

	// サービス状態
	svcOut := heartdesk.Run("systemctl is-active nginx mariadb 2>/dev/null")
	svcLines := strings.Split(strings.TrimSpace(svcOut), "\n")
	svcs := []string{"nginx", "mariadb"}
	for i, svc := range svcs {
		ruleID := "service_down_" + svc
		status := "unknown"
		if i < len(svcLines) {
			status = strings.TrimSpace(svcLines[i])
		}
		rt := runtime[ruleID]
		rt.LastValue = status
		if status != "" && status != "unknown" {
			rt.Evaluated = true
			if !rt.Active {
				rt.Active = status != "active"
			}
		}
		rt.ValueType = "service"
		runtime[ruleID] = rt
	}

	// 脅威スコア最大値
	scoreCSV := heartdesk.Path("data/csv/threat_score.csv")
	if lines, err := os.ReadFile(scoreCSV); err == nil {
		maxScore := 0
		for i, line := range strings.Split(string(lines), "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.SplitN(line, ",", 4)
			if len(parts) >= 3 {
				if s, err := strconv.Atoi(strings.TrimSpace(parts[2])); err == nil && s > maxScore {
					maxScore = s
				}
			}
		}
		rt := runtime["threat_score_critical"]
		rt.LastValue = strconv.Itoa(maxScore)
		rt.Evaluated = true
		if !rt.Active {
			th := 100
			if r, ok := f.Rules["threat_score_critical"]; ok && r.Threshold > 0 {
				th = int(r.Threshold)
			}
			rt.Active = maxScore >= th
		}
		runtime["threat_score_critical"] = rt
	}

	return NotificationRulesAPIData{
		Rules:   f.Rules,
		Runtime: runtime,
	}
}

// GetNotificationRulesCardData はカードテンプレート用データを返す
func GetNotificationRulesCardData(cfg *config.AppConfig) NotificationRulesCardData {
	f := LoadAlertRules(cfg)
	enabled := 0
	for _, r := range f.Recipients {
		if r.Enabled {
			enabled++
		}
	}
	// 端末の見張りのルールは、送る端末が 1 台も無い間は出さない（起きないので、画面を変えない）。
	order := slices.DeleteFunc(slices.Clone(AlertRuleDefOrder), func(id string) bool {
		return (slices.Contains(EgressAlertRuleIDs, id) && !alerts.EgressRecorded()) || (slices.Contains(LanAlertRuleIDs, id) && !alerts.LanRecorded())
	})
	data := NotificationRulesCardData{
		DefOrder:     order,
		Defs:         AlertRuleDefs,
		Rules:        f.Rules,
		Recipients:   f.Recipients,
		EnabledCount: enabled,
	}
	missing, at := alerts.NoDestination()
	for _, id := range missing {
		if f.Rules[id].Enabled {
			data.NoDestination = append(data.NoDestination, alerts.RuleLabel(id))
		}
	}
	data.NoDestinationAt = heartdesk.FormatDatetime(at.In(heartdesk.JST()))
	if len(alerts.AgentResourceMetrics(cfg)) == 0 {
		data.DefOrder = slices.DeleteFunc(slices.Clone(data.DefOrder), func(id string) bool { return id == alerts.RuleAgentResourceHigh })
	}
	return data
}
