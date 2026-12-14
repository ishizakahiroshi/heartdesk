package auth

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"

	"github.com/ishizakahiroshi/heartdesk/internal/audit"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// loginTenants は tenants.toml のテナント一覧を返す（テストで差し替える）。
// 一覧が空（tenants.toml が無い構成）のときは、ログイン時のテナントの決め方を今までどおりにする。
var loginTenants = routing.AllTenants

// errLoginTenant は、利用者の所属テナントとログインの宛先が合わないなどの理由で、ログインを断ったことを表す。
var errLoginTenant = errors.New("auth: login refused by the tenant check")

// userTenantIDPattern は users.toml の tenant_id の形（agent_id の先頭のテナント ID と同じ文字種）。
var userTenantIDPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

const userTenantIDMaxLen = 64

// normalizeUserTenantID は users.toml の tenant_id を小文字・前後の空白なしにそろえ、形を確かめる。空は空のまま返す。
func normalizeUserTenantID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	if id == "" {
		return "", nil
	}
	if len(id) > userTenantIDMaxLen || !userTenantIDPattern.MatchString(id) {
		return "", fmt.Errorf("tenant_id %q の形が不正です（英小文字・数字・_ だけ、%d 文字まで）", raw, userTenantIDMaxLen)
	}
	return id, nil
}

func isTenantRole(role string) bool {
	return Role(NormalizeRole(role)) != RoleVendorStaff
}

func tenantKnown(tenants []routing.TenantConfig, id string) bool {
	for _, t := range tenants {
		if strings.TrimSpace(t.TenantID) == id {
			return true
		}
	}
	return false
}

// checkUserTenant は、tenants.toml を使う構成（tenants が空でない）で、テナントの利用者が
// tenants.toml に在る所属テナントを持っているかを確かめる。vendor_staff と、tenants.toml が無い構成は確かめない。
func checkUserTenant(role, tenantID string, tenants []routing.TenantConfig) error {
	id, err := normalizeUserTenantID(tenantID)
	if err != nil {
		return err
	}
	if len(tenants) == 0 || !isTenantRole(role) {
		return nil
	}
	if id == "" {
		return fmt.Errorf("tenants.toml を使う構成では、role=%s の利用者に所属テナント（tenant_id）が要ります", NormalizeRole(role))
	}
	if !tenantKnown(tenants, id) {
		return fmt.Errorf("tenant_id %q は tenants.toml にありません", id)
	}
	return nil
}

// CheckUserTenantForRole は、画面から利用者を作る・ロールを変えるときに、そのロールと所属テナントの組み合わせを確かめる。
// tenants.toml を使う構成では、テナントの利用者（tenant_admin / tenant_user）に tenants.toml に在る tenant_id を求める。
// 起動時の検証（ValidateAll）と同じ規則なので、画面の操作で次の起動を止める users.toml を作らない。
func CheckUserTenantForRole(role, tenantID string) error {
	return checkUserTenant(role, tenantID, loginTenants())
}

// validateUserTenants は、起動時に users.toml の全利用者の所属テナントを確かめる。
func validateUserTenants(users []User, tenants []routing.TenantConfig) error {
	for _, u := range users {
		if err := checkUserTenant(u.Role, u.TenantID, tenants); err != nil {
			return fmt.Errorf("users.toml: ユーザー %q: %w", u.Username, err)
		}
	}
	return nil
}

// sessionTenantForLogin は、ログインで作るセッションのテナントを決める。
//
// tenants.toml を使う構成では、テナントの利用者のテナントは users.toml の tenant_id で決める。
// ログインの宛先（Host・パスの先頭）は利用者が決められる値なので、照合だけに使い、
// 別のテナントの宛先だったときはログインを断る。どのテナントにも合わない宛先（IP の直打ちなど）は、
// 登録のテナントでセッションを作る。tenant_id が無い・tenants.toml に無いときも断る。
//
// tenants.toml が無い構成と vendor_staff は、今までどおり宛先から決める（tenants.toml が無ければ空）。
func sessionTenantForLogin(r *http.Request, user User, tenants []routing.TenantConfig) (string, error) {
	hostTenant := ""
	if tc := routing.TenantForRequest(r, tenants); tc != nil {
		hostTenant = strings.TrimSpace(tc.TenantID)
	}
	if len(tenants) == 0 || !isTenantRole(user.Role) {
		return hostTenant, nil
	}
	if err := checkUserTenant(user.Role, user.TenantID, tenants); err != nil {
		return "", fmt.Errorf("%w: %v", errLoginTenant, err)
	}
	own, _ := normalizeUserTenantID(user.TenantID)
	if hostTenant != "" && hostTenant != own {
		return "", fmt.Errorf("%w: user tenant %q, request tenant %q", errLoginTenant, own, hostTenant)
	}
	return own, nil
}

// refuseLoginByTenant は、所属テナントの照合でログインを断るときに、記録を残して汎用のエラーを出し、true を返す。
// パスワード・Nextcloud の経路では、TOTP の画面へ回す前に呼ぶ（別テナントの宛先では第 2 要素へも進ませない）。
func (h *HTTPHandler) refuseLoginByTenant(w http.ResponseWriter, r *http.Request, user User, ip string) bool {
	_, err := sessionTenantForLogin(r, user, loginTenants())
	if err == nil {
		return false
	}
	log.Printf("auth: login refused (tenant) user=%s ip=%s: %v", user.Username, ip, err)
	AppendLoginLog(LoginLogEntry{Result: "fail", User: user.Username, IP: ip, UA: r.UserAgent(), Reason: "tenant_refused"})
	audit.LogRequest(r, "LOGIN_FAILED", user.Username, user.Role, "fail", "tenant_refused", nil)
	h.renderLogin(w, r, genericLoginError, "")
	return true
}
