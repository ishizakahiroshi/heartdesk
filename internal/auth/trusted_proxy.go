package auth

import (
	"net/http"

	"github.com/ishizakahiroshi/heartdesk/internal/clientip"
)

// trustedProxy 層。
//
// 判定の本体は internal/clientip にある（監査ログの audit からも同じ判定を使うため）。
// X-Real-IP / X-Forwarded-For は、直接の TCP 接続元（RemoteAddr）が信頼できる
// リバースプロキシ（nginx 等）であるときに限り採用する。信頼プロキシは既定で
// ループバックのみ。追加は [security].trusted_proxies を起動時に SetTrustedProxies で登録する。

// SetTrustedProxies は信頼するリバースプロキシの IP / CIDR を登録する（起動時に 1 回）。
func SetTrustedProxies(entries []string) { clientip.SetTrustedProxies(entries) }

// isTrustedProxy は host（ポートなし IP 文字列）が信頼プロキシ範囲かを返す。
func isTrustedProxy(host string) bool { return clientip.IsTrustedProxy(host) }

// IsTrustedProxy は host（ポートなし IP 文字列）が信頼プロキシ範囲かを返す。
// TrustedClientIP がヘッダを採るかどうかと同じ基準（ループバック + trusted_proxies）。
func IsTrustedProxy(host string) bool { return clientip.IsTrustedProxy(host) }

// remoteAddrHost は r.RemoteAddr から host 部（ポート除去）を返す。
func remoteAddrHost(r *http.Request) string { return clientip.RemoteAddrHost(r) }

// TrustedClientIP はクライアント IP を信頼境界を考慮して返す（clientip.FromRequest と同じ）。
func TrustedClientIP(r *http.Request) string { return clientip.FromRequest(r) }
