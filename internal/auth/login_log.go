package auth

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// LoginLogPath は既定のログイン監査ログパスを返す。HEARTDESK_BASE_DIR/log/heartdesk_login_events.jsonl
// （BASE_DIR 未設定なら /var/lib/heartdesk/log/heartdesk_login_events.jsonl）。
// 環境変数 HEARTDESK_LOGIN_LOG_PATH で上書きできる（LoginLogResolvedPath を参照）。
func LoginLogPath() string {
	return heartdesk.PathOrDefault("log/heartdesk_login_events.jsonl")
}

// LoginLogResolvedPath は実際に読み書きするログインログのパスを返す。
// HEARTDESK_LOGIN_LOG_PATH が設定されていればそれを、無ければ LoginLogPath を使う。
func LoginLogResolvedPath() string {
	if p := strings.TrimSpace(heartdesk.Env("HEARTDESK_LOGIN_LOG_PATH")); p != "" {
		return p
	}
	return LoginLogPath()
}

// LoginLogEntry は1件のログインイベント記録
type LoginLogEntry struct {
	Time    string `json:"time"`   // RFC3339
	Result  string `json:"result"` // "success" / "fail"
	User    string `json:"user"`   // ユーザー名（失敗時は入力値）
	IP      string `json:"ip"`
	UA      string `json:"ua"`
	PwStats string `json:"pw_stats,omitempty"` // 失敗時のみ: パスワード統計
	Reason  string `json:"reason,omitempty"`   // "totp_fail" / "lockout" / "bad_credential"
}

var loginLogMu sync.Mutex

// loginLogFieldMaxRunes は 1 項目（User・UA）に残す長さの上限。
// 認証前の入力がそのまま入るので、1 行が読み手の上限を超えないように切り詰める。
const loginLogFieldMaxRunes = 256

func truncateRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

func AppendLoginLog(e LoginLogEntry) {
	if e.Time == "" {
		e.Time = time.Now().Format(time.RFC3339)
	}
	e.User = truncateRunes(e.User, loginLogFieldMaxRunes)
	e.UA = truncateRunes(e.UA, loginLogFieldMaxRunes)
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')

	loginLogMu.Lock()
	defer loginLogMu.Unlock()
	path := LoginLogResolvedPath()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		log.Printf("auth: login log open %s failed: %v", path, err)
		return
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		log.Printf("auth: login log write %s failed: %v", path, err)
	}
}
