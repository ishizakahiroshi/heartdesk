package ondemand

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/r2"
)

const (
	defaultBackupDir         = "/var/backups/mariadb"
	defaultLocalRetentionDay = 7
	defaultR2RetentionDay    = 30
	defaultMaxRetries        = 2
	defaultOCCPHP            = "/usr/bin/php"
	defaultOCCPath           = "/var/www/nextcloud/occ"
	defaultConfigPHP         = "/var/www/nextcloud/config/config.php"
	defaultR2Profile         = "r2"
	defaultR2Bucket          = "nextcloud-backups"
	defaultR2Prefix          = "backups"
	defaultAWSCmd            = "/usr/local/bin/aws"
	defaultHeartbeatPath     = "data/csv/mariadb_backup_last.csv"
)

// defaultBackupLogPath は HEARTDESK_BASE_DIR 基準の既定のログ出力先。
func defaultBackupLogPath() string {
	return heartdesk.PathOrDefault("data/logs/mariadb-backup.log")
}

// maintenanceOffTimeout は、バックアップ後にメンテナンスモードを解除するコマンドの上限時間。
const maintenanceOffTimeout = 2 * time.Minute

// maintenanceOutputBytes は、occ の出力のうちログへ残す末尾の最大バイト数。
const maintenanceOutputBytes = 4096

// runMaintenanceCmd は occ maintenance:mode を呼ぶ実体（テストで差し替える）。
var runMaintenanceCmd = runToLog

// packagesHalfInstalled は、入れ替えの途中で止まったパッケージがあるかを dpkg に聞く（読むだけ。テストで差し替える）。
// 聞けないとき（dpkg の無いホストなど）は false を返す。
var packagesHalfInstalled = func(ctx context.Context) bool {
	queryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maintenanceOffTimeout)
	defer cancel()
	out, err := exec.CommandContext(queryCtx, "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\n").Output()
	return err == nil && anyHalfInstalled(string(out))
}

// anyHalfInstalled は、1 行に 1 パッケージの db:Status-Abbrev（「ii 」「iFR」など）を読む。
// 2 文字目が状態（H: half-installed、U: unpacked、F: half-configured）、3 文字目の R は入れ直しが要る印。
func anyHalfInstalled(statuses string) bool {
	for _, s := range strings.Split(statuses, "\n") {
		if len(s) >= 2 && strings.ContainsRune("HUF", rune(s[1])) || len(s) >= 3 && s[2] == 'R' {
			return true
		}
	}
	return false
}

// maintenanceOff は Nextcloud のメンテナンスモードを解除する。
// 画面からの実行では ctx が要求の ctx なので、接続が切れると取り消される。解除まで
// 取り消されると Nextcloud がメンテナンス画面のまま残るため、取り消しを引き継がない
// ctx に上限時間を付けて呼ぶ。
func maintenanceOff(ctx context.Context, logw io.Writer) error {
	offCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maintenanceOffTimeout)
	defer cancel()
	return runMaintenanceCmd(offCtx, logw, "sudo", "-n", "-u", "www-data", defaultOCCPHP, defaultOCCPath, "maintenance:mode", "--off")
}

// holdMaintenance は Nextcloud をメンテナンスモードにし、終わったときに呼ぶ後始末を返す。
// 後始末は表示を戻す。ただし、更新が閉じたまま残した（前からか、控えの間に）ときに、入れ替えが
// 途中のパッケージがあれば戻さない。更新の途中の失敗で閉じてある Nextcloud が利用者に見えてしまう。
// 途中かどうかは、そのときの dpkg に聞く。更新の記録だけで決めると、人が直したあとも古い記録が残り、
// dpkg だけで決めると、更新と関係のない壊れたパッケージで、控えが成功しても閉じたままになる。
func holdMaintenance(ctx context.Context, logw io.Writer, logLine func(level, msg string)) (release func()) {
	logLine("", "Nextcloud メンテナンスモードを有効化します...")
	before := readState(defaultAptStatePath())
	// 出力はいったん手元で受ける。ログへ直に流すと、ログを書けないだけで --on が失敗したことになり、
	// 実際には入った表示を戻さずに終わってしまう。
	out := &tailBuffer{max: maintenanceOutputBytes}
	err := runMaintenanceCmd(ctx, out, "sudo", "-n", "-u", "www-data", defaultOCCPHP, defaultOCCPath, "maintenance:mode", "--on")
	_, _ = logw.Write(out.buf)
	if err != nil {
		logLine("WARN", "メンテナンスモード ON に失敗しました。継続します: "+err.Error())
		return func() {}
	}
	wasOn := maintenanceAlreadyOn(out.String())
	logLine("", "Nextcloud メンテナンスモード ON 完了")
	return func() {
		after := readState(defaultAptStatePath())
		if (wasOn || after.StartedAt != before.StartedAt) && after.MaintenanceLeft && packagesHalfInstalled(ctx) {
			logLine("WARN", "入れ替えが途中のパッケージがあるため、Nextcloud メンテナンスモードを解除しません（更新が成功するか、dpkg を直したあとの控えで解除します）")
			return
		}
		logLine("", "Nextcloud メンテナンスモードを解除します...")
		if err := maintenanceOff(ctx, logw); err != nil {
			logLine("ERROR", "Nextcloud メンテナンスモード OFF に失敗しました: "+err.Error())
		} else {
			logLine("", "Nextcloud メンテナンスモード OFF 完了")
		}
	}
}

// BackupMariaDB は backup_mariadb.sh 相当の処理を Go で実行する。
func BackupMariaDB(ctx context.Context, cfg *config.SchedulerConfig) error {
	now := time.Now()
	stamp := now.Format("20060102_1504")
	backupDir := defaultBackupDir
	logPath := defaultBackupLogPath()
	heartbeatPath := heartdesk.Path(defaultHeartbeatPath)
	if cfg != nil && strings.TrimSpace(cfg.BackupOutputDir) != "" {
		backupDir = strings.TrimSpace(cfg.BackupOutputDir)
	}
	if cfg != nil && strings.TrimSpace(cfg.BackupLogPath) != "" {
		logPath = strings.TrimSpace(cfg.BackupLogPath)
	}
	if cfg != nil && strings.TrimSpace(cfg.BackupHeartbeatPath) != "" {
		heartbeatPath = strings.TrimSpace(cfg.BackupHeartbeatPath)
	}

	// 既定のログ置き場（HEARTDESK_BASE_DIR 配下）は初回実行時に存在しないことがあるため作る。
	if err := os.MkdirAll(filepath.Dir(logPath), 0o770); err != nil {
		return fmt.Errorf("backup log dir create failed: %w", err)
	}
	logf, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o660)
	if err != nil {
		return fmt.Errorf("open backup log failed: %w", err)
	}
	defer logf.Close()

	logLine := func(level, msg string) {
		ts := time.Now().Format("2006-01-02 15:04:05")
		prefix := ""
		switch level {
		case "ERROR":
			prefix = "[ERROR] "
		case "WARN":
			prefix = "[WARN] "
		}
		_, _ = io.WriteString(logf, fmt.Sprintf("[%s] %s%s\n", ts, prefix, msg))
	}

	start := time.Now()
	logLine("", "=== MariaDB バックアップ開始 ===")

	if err := os.MkdirAll(backupDir, 0o770); err != nil {
		logLine("ERROR", "バックアップディレクトリ作成失敗: "+err.Error())
		writeBackupHeartbeat(logLine, heartbeatPath, "fail", "", 0, time.Since(start), "mkdir failed")
		return err
	}

	if _, err := exec.LookPath("zstd"); err != nil {
		logLine("ERROR", "zstd コマンドが見つかりません")
		writeBackupHeartbeat(logLine, heartbeatPath, "fail", "", 0, time.Since(start), "zstd not found")
		return fmt.Errorf("zstd not found: %w", err)
	}

	backupFile := filepath.Join(backupDir, "mariadb_full_"+stamp+".sql.zst")
	configBackup := filepath.Join(backupDir, "config_"+stamp+".php")

	defer holdMaintenance(ctx, logf, logLine)()

	maxRetries := intEnv("SCHED_BACKUP_MAX_RETRIES", defaultMaxRetries)
	var fileSize int64
	ok := false
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			logLine("WARN", fmt.Sprintf("バックアップ失敗のためリトライします（%d/%d）", attempt, maxRetries))
		}
		if err := runDumpZstd(ctx, logf, backupFile); err != nil {
			logLine("ERROR", "mariadb-dump または zstd の実行に失敗しました: "+err.Error())
			_ = os.Remove(backupFile)
			continue
		}
		fi, err := os.Stat(backupFile)
		if err != nil || fi.Size() <= 0 {
			logLine("ERROR", "バックアップファイルが0バイトです。失敗とみなします。")
			_ = os.Remove(backupFile)
			continue
		}
		fileSize = fi.Size()
		logLine("", fmt.Sprintf("データベースダンプ完了: %s (%s)", backupFile, humanBytes(fileSize)))
		ok = true
		break
	}
	if !ok {
		logLine("ERROR", "バックアップに失敗しました。リトライ上限を超えました。")
		writeBackupHeartbeat(logLine, heartbeatPath, "fail", filepath.Base(backupFile), fileSize, time.Since(start), "dump failed")
		return fmt.Errorf("backup dump failed after retries")
	}

	configPath := stringEnv("SCHED_BACKUP_CONFIG_PATH", defaultConfigPHP)
	if fi, err := os.Stat(configPath); err == nil && !fi.IsDir() {
		if err := runToLog(ctx, logf, "sudo", "-n", "cp", configPath, configBackup); err != nil {
			logLine("ERROR", "config.php バックアップに失敗しました: "+err.Error())
		} else {
			if user := strings.TrimSpace(os.Getenv("USER")); user != "" {
				_ = runToLog(ctx, logf, "sudo", "-n", "chown", user+":"+user, configBackup)
			}
			logLine("", "config.php バックアップ完了: "+configBackup)
		}
	} else {
		logLine("WARN", "config.php が見つかりません: "+configPath)
	}

	uploadToR2(ctx, logf, backupFile, configBackup, logLine, cfg)
	cleanupLocalBackups(backupDir, logLine)
	cleanupR2Backups(ctx, logf, logLine, cfg)

	elapsed := time.Since(start)
	logLine("", fmt.Sprintf("バックアップ完了: %s (%s, %d秒)", backupFile, humanBytes(fileSize), int(elapsed.Seconds())))
	logLine("", "=== MariaDB バックアップ正常終了 ===")
	writeBackupHeartbeat(logLine, heartbeatPath, "success", filepath.Base(backupFile), fileSize, elapsed, "")
	return nil
}

func runDumpZstd(ctx context.Context, logw io.Writer, outPath string) error {
	out, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer out.Close()

	dumpCmd := exec.CommandContext(ctx, "sudo", "-n", "/usr/bin/mariadb-dump",
		"--all-databases", "--single-transaction", "--routines", "--triggers", "--events")
	zstdCmd := exec.CommandContext(ctx, "zstd", "-T0")

	pipe, err := dumpCmd.StdoutPipe()
	if err != nil {
		return err
	}
	dumpCmd.Stderr = logw
	zstdCmd.Stdin = pipe
	zstdCmd.Stdout = out
	zstdCmd.Stderr = logw

	if err := zstdCmd.Start(); err != nil {
		return err
	}
	if err := dumpCmd.Start(); err != nil {
		_ = pipe.Close()
		_ = zstdCmd.Wait()
		return err
	}
	// 読み口は zstd に渡した分だけを残す。親が持ったままだと、zstd が先に終わった（ディスクが一杯など）
	// ときに mariadb-dump が書き込みで止まり続け、メンテナンス表示が解除されない。
	_ = pipe.Close()
	dumpErr, zstdErr := dumpCmd.Wait(), zstdCmd.Wait()
	if dumpErr != nil {
		dumpErr = fmt.Errorf("mariadb-dump: %w", dumpErr)
	}
	if zstdErr != nil {
		zstdErr = fmt.Errorf("zstd: %w", zstdErr)
	}
	return errors.Join(zstdErr, dumpErr)
}

func runToLog(ctx context.Context, logw io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = logw
	cmd.Stderr = logw
	return cmd.Run()
}

func uploadToR2(ctx context.Context, logw io.Writer, backupFile, configBackup string, logLine func(string, string), cfg *config.SchedulerConfig) {
	awsCmd := stringEnv("SCHED_R2_AWS_CMD", defaultAWSCmd)
	if _, err := os.Stat(awsCmd); err != nil {
		if p, lpErr := exec.LookPath("aws"); lpErr == nil {
			awsCmd = p
		} else {
			logLine("WARN", "AWS CLI が見つからないため R2 アップロードをスキップします")
			return
		}
	}

	profile := stringEnv("SCHED_R2_PROFILE", defaultR2Profile)
	endpoint := stringEnv("SCHED_R2_ENDPOINT", "")
	if endpoint == "" && cfg != nil {
		endpoint = r2.EndpointURL(cfg.R2AccountID)
	}
	if endpoint == "" {
		logLine("WARN", "R2 endpoint 未設定のためアップロードをスキップします")
		return
	}

	bucket := stringEnv("SCHED_R2_BUCKET", defaultR2Bucket)
	prefix := strings.Trim(strings.TrimSpace(stringEnv("SCHED_R2_PREFIX", defaultR2Prefix)), "/")
	base := "s3://" + bucket + "/" + prefix
	common := []string{"--profile", profile, "--endpoint-url", endpoint}

	logLine("", "R2へDBダンプをアップロード中...")
	argsDB := append([]string{"s3", "cp", backupFile, base + "/db/" + filepath.Base(backupFile)}, common...)
	if err := runToLog(ctx, logw, awsCmd, argsDB...); err != nil {
		logLine("ERROR", "R2へのDBアップロードに失敗しました: "+err.Error())
	} else {
		logLine("", "R2アップロード完了（DB）")
	}

	if fi, err := os.Stat(configBackup); err == nil && !fi.IsDir() {
		logLine("", "R2へconfig.phpをアップロード中...")
		argsCfg := append([]string{"s3", "cp", configBackup, base + "/config/" + filepath.Base(configBackup)}, common...)
		if err := runToLog(ctx, logw, awsCmd, argsCfg...); err != nil {
			logLine("ERROR", "R2へのconfigアップロードに失敗しました: "+err.Error())
		} else {
			logLine("", "R2アップロード完了（config）")
		}
	}
}

func cleanupLocalBackups(backupDir string, logLine func(string, string)) {
	retention := intEnv("SCHED_BACKUP_LOCAL_RETENTION_DAYS", defaultLocalRetentionDay)
	threshold := time.Now().AddDate(0, 0, -retention)
	patterns := []string{"*.sql.zst", "config_*.php"}
	deleted := 0
	for _, p := range patterns {
		files, _ := filepath.Glob(filepath.Join(backupDir, p))
		for _, f := range files {
			fi, err := os.Stat(f)
			if err != nil || fi.ModTime().After(threshold) {
				continue
			}
			if os.Remove(f) == nil {
				deleted++
			}
		}
	}
	if deleted > 0 {
		logLine("", fmt.Sprintf("ローカル: %d 件の古いバックアップを削除しました（%d日以上前）", deleted, retention))
	}
}

func cleanupR2Backups(ctx context.Context, logw io.Writer, logLine func(string, string), cfg *config.SchedulerConfig) {
	awsCmd := stringEnv("SCHED_R2_AWS_CMD", defaultAWSCmd)
	if _, err := os.Stat(awsCmd); err != nil {
		if p, lpErr := exec.LookPath("aws"); lpErr == nil {
			awsCmd = p
		} else {
			return
		}
	}
	profile := stringEnv("SCHED_R2_PROFILE", defaultR2Profile)
	endpoint := stringEnv("SCHED_R2_ENDPOINT", "")
	if endpoint == "" && cfg != nil {
		endpoint = r2.EndpointURL(cfg.R2AccountID)
	}
	if endpoint == "" {
		return
	}
	bucket := stringEnv("SCHED_R2_BUCKET", defaultR2Bucket)
	prefix := strings.Trim(strings.TrimSpace(stringEnv("SCHED_R2_PREFIX", defaultR2Prefix)), "/")
	base := "s3://" + bucket + "/" + prefix
	retention := intEnv("SCHED_BACKUP_R2_RETENTION_DAYS", defaultR2RetentionDay)
	threshold := time.Now().AddDate(0, 0, -retention).Format("20060102")
	common := []string{"--profile", profile, "--endpoint-url", endpoint}

	deleteInPath := func(path string) int {
		listArgs := append([]string{"s3", "ls", path}, common...)
		cmd := exec.CommandContext(ctx, awsCmd, listArgs...)
		out, err := cmd.Output()
		if err != nil {
			return 0
		}
		deleted := 0
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			filename := fields[len(fields)-1]
			dateToken := regexp.MustCompile(`\d{8}`).FindString(filename)
			if dateToken == "" || dateToken >= threshold {
				continue
			}
			rmArgs := append([]string{"s3", "rm", path + filename}, common...)
			if runToLog(ctx, logw, awsCmd, rmArgs...) == nil {
				deleted++
			}
		}
		return deleted
	}

	dbDeleted := deleteInPath(base + "/db/")
	cfgDeleted := deleteInPath(base + "/config/")
	total := dbDeleted + cfgDeleted
	if total > 0 {
		logLine("", fmt.Sprintf("R2: %d 件の古いバックアップを削除しました（%d日以上前）", total, retention))
	}
}

func writeBackupHeartbeat(logLine func(string, string), path, status, file string, size int64, elapsed time.Duration, msg string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
		logLine("WARN", "heartbeat ディレクトリ作成失敗: "+err.Error())
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o660)
	if err != nil {
		logLine("WARN", "heartbeat 書き込み失敗: "+err.Error())
		return
	}
	defer f.Close()

	info, _ := f.Stat()
	w := csv.NewWriter(f)
	if info == nil || info.Size() == 0 {
		_ = w.Write([]string{"timestamp", "status", "file", "size_bytes", "elapsed_sec", "message"})
	}
	_ = w.Write([]string{
		time.Now().Format(time.RFC3339),
		status,
		file,
		strconv.FormatInt(size, 10),
		strconv.Itoa(int(elapsed.Seconds())),
		msg,
	})
	w.Flush()
}

func intEnv(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func stringEnv(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func humanBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	unit := []string{"B", "KB", "MB", "GB", "TB"}
	size := float64(n)
	idx := 0
	for size >= 1024 && idx < len(unit)-1 {
		size /= 1024
		idx++
	}
	return fmt.Sprintf("%.1f %s", size, unit[idx])
}
