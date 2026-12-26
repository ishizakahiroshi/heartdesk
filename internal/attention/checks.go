// Package attention は、サーバーごとに見る項目の名前と並び、「いま手を打つこと」の判定を 1 か所に持つ。
// 設定に書く名前と、判定・画面で使う名前がずれないようにするための package で、標準ライブラリだけを使う。
// 判定は、ファイル・時計・通信に触らない。材料と時刻は、呼ぶ側（core/monitor の attention_*.go）が渡す。
// internal/config がこの package を取り込むので、config と、config を使う package（internal/alerts など）は
// ここから取り込めない（取り込みの輪になる）。設定から決める値は、呼ぶ側が渡す。
package attention

import "slices"

// 項目の名前。設定ファイル（[agent."<id>"] not_measured）に書く名前でもあるので、
// 変えると、書いてある設定が効かなくなる。
const (
	CheckReport   = "report"    // 報告が届いているか
	CheckServices = "services"  // サービスが動いているか
	CheckMemory   = "memory"    // メモリの使用率
	CheckDisk     = "disk"      // ディスクの使用率
	CheckDiskFull = "disk_full" // ディスクの空きが無くなる日
	CheckLoad     = "load"      // CPU・スワップ・負荷・温度
	CheckUpdates  = "updates"   // セキュリティ更新の残り
	CheckReboot   = "reboot"    // 再起動待ち
	CheckCert     = "cert"      // 証明書の期限
	CheckBackup   = "backup"    // 控え（バックアップ）の新しさ
	CheckJobs     = "jobs"      // 定時の仕事
)

// checks は全項目。この並びが、項目を並べて出すときの順番になる。
var checks = []string{
	CheckReport,
	CheckServices,
	CheckMemory,
	CheckDisk,
	CheckDiskFull,
	CheckLoad,
	CheckUpdates,
	CheckReboot,
	CheckCert,
	CheckBackup,
	CheckJobs,
}

// Checks は全項目の名前を、決まった並びで返す（写しなので、書き換えてよい）。
func Checks() []string {
	return slices.Clone(checks)
}

// Known は name が項目の名前かを返す。大文字・小文字と前後の空白も区別する。
func Known(name string) bool {
	return slices.Contains(checks, name)
}
