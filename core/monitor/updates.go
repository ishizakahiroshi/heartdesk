package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/attention"
	"github.com/ishizakahiroshi/heartdesk/internal/command"
	"github.com/ishizakahiroshi/heartdesk/internal/scheduler/ondemand"
)

// GetUpdatesData はシステムアップデート情報を取得する（api_legacy.php handle_updates 相当）。
// agentID が指定された場合は、該当 Agent の最新レポートに含まれる updates collector を返す。
// レポート未受信 / FreeBSD（updates 非対応）の場合は Unavailable=true を返す。
func GetUpdatesData(agentID ...string) UpdatesData {
	if len(agentID) > 0 && agentID[0] != "" {
		return withInventory(updatesDataFromAgentReport(agentID[0]), agentID[0])
	}
	// unattended-upgrades サービス状態
	updateSvc := heartdesk.Run("systemctl is-active unattended-upgrades 2>/dev/null")

	// auto update設定値
	updateAuto := heartdesk.Run("apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null")
	if updateAuto == "" {
		updateAuto = `APT::Periodic::Unattended-Upgrade "0";`
	}

	// アップグレード可能パッケージ一覧
	updateList, listStatus, listError := localUpgradableList()

	// unattended-upgrades ログ末尾 30行
	updateLog := heartdesk.Run("tail -30 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null")

	// 最終インストール時刻（history.log の mtime — install/upgrade 実行時のみ更新）
	updateLast := formatStatMtime(heartdesk.Run("stat -c '%y' /var/log/apt/history.log 2>/dev/null"))
	// 最終リスト更新時刻（apt-get update が成功するたびに touch される stamp ファイル）
	updateListLast := formatStatMtime(heartdesk.Run("stat -c '%y' /var/lib/apt/periodic/update-success-stamp 2>/dev/null"))

	// Ubuntu バージョン
	ubuntuVer := heartdesk.Run("lsb_release -ds 2>/dev/null")
	if ubuntuVer == "" {
		ubuntuVer = readOSPrettyName()
	}

	// 自動更新が有効か（サービスactive かつ設定値 "1"）
	autoEnabled := strings.TrimSpace(updateSvc) == "active" && strings.Contains(updateAuto, `"1"`)

	// カーネル情報
	k := GetKernel()

	// apt-mark hold で明示的に保留されたパッケージ一覧
	heldRaw := heartdesk.Run("apt-mark showhold 2>/dev/null")
	var heldPackages []string
	if heldRaw != "" {
		for _, line := range strings.Split(heldRaw, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				heldPackages = append(heldPackages, line)
			}
		}
	}

	d := UpdatesData{
		UpdateSvc:      updateSvc,
		UpdateAuto:     updateAuto,
		AutoEnabled:    autoEnabled,
		UpdateCount:    len(updateList),
		UpdateList:     updateList,
		UpdateLog:      updateLog,
		UpdateLast:     updateLast,
		UpdateListLast: updateListLast,
		UbuntuVer:      ubuntuVer,
		KernelCurrent:  k.Current,
		KernelLatest:   k.Latest,
		KernelOutdated: k.Outdated,
		HeldCount:      len(heldPackages),
		HeldPackages:   heldPackages,
		IsLocal:        true,

		UpdateListStatus: listStatus,
		UpdateListError:  listError,
	}
	d.withSecurity()
	return d
}

// aptListTimeout は apt list --upgradable の上限時間（heartdesk.Run と同じ。テストで短くする）。
var aptListTimeout = 10 * time.Second

// aptListRunner は apt list の実行役（テストで差し替える）。heartdesk.Run は失敗を空文字にするので、
// 読めなかったことを「更新なし」と見分けられない。
var aptListRunner command.Runner = command.ExecRunner{}

// localUpgradableList は、この機械で更新できるパッケージの行と、読めたかどうかを返す。
// 戻り値は (行, "ok"|"error", 理由)。印と理由は、Agent が報告に入れる物と同じ（heartpost の updates）。
func localUpgradableList() ([]string, string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), aptListTimeout)
	defer cancel()
	raw, err := aptListRunner.Run(ctx, command.Spec{
		Name:    "apt_list_upgradable",
		Command: "bash",
		// パイプでつながない。つなぐと、apt が失敗しても後ろのコマンドの成功で終わる。
		// exec で bash を apt に置き換える。置き換えないと、上限時間で止まるのは bash だけで、
		// 固まった apt が出力を握ったまま残り、それが終わるまで画面が開かない。
		Args:    []string{"-c", "exec apt list --upgradable 2>/dev/null"},
		Timeout: aptListTimeout,
	})
	if err != nil {
		var exit *exec.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, "error", "timeout"
		case errors.Is(err, exec.ErrNotFound), errors.As(err, &exit) && exit.ExitCode() == 127:
			return nil, "error", "not_found"
		default:
			return nil, "error", "failed"
		}
	}
	// 「名前/配布元 …」の行だけを数える。見出しと、混ざって届く bash の警告（ロケールなど）を除く。
	// 名前の形は細かく見ない。見慣れない名前の更新を落とすと、「更新なし」に見える。
	var list []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if name, _, ok := strings.Cut(line, "/"); ok && name != "" && !strings.ContainsAny(name, " \t:") {
			list = append(list, line)
		}
	}
	return list, "ok", ""
}

// withSecurity は UpdateList から、配布元が *-security の更新を数えて詰める。
// 一覧が取れなかった報告（UpdateListStatus が "error"）では数えない（0 件に見せない）。
func (d *UpdatesData) withSecurity() {
	d.SecurityList = nil
	d.SecurityCount = 0
	if d.UpdateListStatus == "error" {
		return
	}
	d.SecurityList = securityUpdates(d.UpdateList)
	d.SecurityCount = len(d.SecurityList)
}

// securityUpdates は apt list --upgradable の行のうち、セキュリティの修正を返す（attention.SecurityUpdates）。
func securityUpdates(lines []string) []string { return attention.SecurityUpdates(lines) }

// updatesDataFromAgentReport は agentID の最新レポートから updates collector を取り出して
// UpdatesData に詰め直す。受信なし / FreeBSD等で updates が含まれない場合は Unavailable=true。
func updatesDataFromAgentReport(agentID string) UpdatesData {
	raw, ok := GetAgentLatestCollector(agentID, "updates")
	if !ok || !collectorObject(raw, "update_count") {
		return UpdatesData{Unavailable: true}
	}
	d, ok := updatesDataFromRaw(raw)
	if !ok {
		return UpdatesData{Unavailable: true}
	}
	return d
}

// updatesDataFromRaw は Agent が送った updates collector の JSON を UpdatesData にする。
// 読めない・件数が負なら false。
func updatesDataFromRaw(raw json.RawMessage) (UpdatesData, bool) {
	var d UpdatesData
	if err := json.Unmarshal(raw, &d); err != nil || d.UpdateCount < 0 {
		return UpdatesData{}, false
	}
	// IsLocal は明示的に false（リモート Agent）にする
	d.IsLocal = false
	d.withSecurity()
	return d, true
}

// latestUpdatesFromHistory は、保存された報告の記録から agentID の最新の updates を返す。
// 通知の評価は scheduler（Monitor とは別のプロセス）で動き、Monitor の手元の最新値
// （GetAgentLatestCollector）を持たないので、保存した値と記録を読む。
// 戻り値: (データ, 見つかったか, 記録を読めなかったか)。
func latestUpdatesFromHistory(agentID string) (UpdatesData, bool, error) {
	raw, found, err := latestCollectorForAlerts(agentID, "updates", updatesEventsNow())
	if err != nil {
		return UpdatesData{}, false, err
	}
	if found && collectorObject(raw, "update_count") {
		if d, ok := updatesDataFromRaw(raw); ok {
			return d, true, nil
		}
	}
	return UpdatesData{}, false, nil
}

// formatStatMtime は `stat -c '%y'` の出力（例: "2026-04-15 12:34:56.123456789 +0900"）から
// "YYYY-MM-DD HH:MM:SS" を抽出する。空入力は空文字を返す。
func formatStatMtime(statOut string) string {
	if statOut == "" {
		return ""
	}
	parts := strings.Fields(statOut)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + " " + strings.SplitN(parts[1], ".", 2)[0]
}

func humanGiB(bytes int64) string {
	if bytes <= 0 {
		return ""
	}
	return fmt.Sprintf("%.2f GiB", float64(bytes)/(1024*1024*1024))
}

func readCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "model name") {
			continue
		}
		if idx := strings.Index(line, ":"); idx >= 0 {
			return strings.TrimSpace(line[idx+1:])
		}
	}
	return ""
}

func readCPUCores() int {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	cores := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "processor") {
			cores++
		}
	}
	return cores
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "PRETTY_NAME=") {
			continue
		}
		return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
	}
	return ""
}

// RunAptUpdate は apt-get update（パッケージリスト更新）をバックグラウンドで開始する
func RunAptUpdate() {
	go func() {
		cmd := exec.Command("sudo", "/usr/bin/apt-get", "update")
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Run(); err != nil {
			log.Printf("ERROR: monitor: apt-get update failed: %v", err)
		}
	}()
}

// RunAptUpgrade は apt-get upgrade を managed モードでバックグラウンド実行する
func RunAptUpgrade() {
	go func() {
		if err := ondemand.RunAptUpgradeManaged(context.Background(), nil, "upgrade"); err != nil {
			log.Printf("ERROR: monitor: apt upgrade managed failed: %v", err)
		}
	}()
}

// RunAptFullUpgrade は apt-get full-upgrade を managed モードでバックグラウンド実行する
func RunAptFullUpgrade() {
	go func() {
		if err := ondemand.RunAptUpgradeManaged(context.Background(), nil, "full-upgrade"); err != nil {
			log.Printf("ERROR: monitor: apt full-upgrade managed failed: %v", err)
		}
	}()
}

// ToggleAutoUpdate は unattended-upgrades を有効/無効にする
func ToggleAutoUpdate(enable bool) error {
	val := "0"
	if enable {
		val = "1"
	}
	content := fmt.Sprintf(
		"APT::Periodic::Update-Package-Lists \"%s\";\nAPT::Periodic::Unattended-Upgrade \"%s\";\n",
		val, val,
	)
	// 設定ファイル書き込み（stdin 経由で tee に渡し、改行を正しく保つ）
	cmd := exec.Command("sudo", "/usr/bin/tee", "/etc/apt/apt.conf.d/20auto-upgrades")
	cmd.Stdin = strings.NewReader(content)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return err
	}
	// サービス制御（ベストエフォート: 権限不足でも設定変更は反映済みなので無視）
	if enable {
		_ = exec.Command("sudo", "/usr/bin/systemctl", "enable", "unattended-upgrades").Run()
		_ = exec.Command("sudo", "/usr/bin/systemctl", "start", "unattended-upgrades").Run()
	} else {
		_ = exec.Command("sudo", "/usr/bin/systemctl", "stop", "unattended-upgrades").Run()
		_ = exec.Command("sudo", "/usr/bin/systemctl", "disable", "unattended-upgrades").Run()
	}
	return nil
}
