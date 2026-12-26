package auth

import (
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/audit"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/httpsec"
	"github.com/ishizakahiroshi/heartdesk/internal/routing"
)

// pwStats は失敗ログ用にパスワードの統計的特徴を返す（平文は含まない）。
func pwStats(pw string) string {
	if pw == "" {
		return "empty"
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	var kinds []string
	if hasLower {
		kinds = append(kinds, "lower")
	}
	if hasUpper {
		kinds = append(kinds, "upper")
	}
	if hasDigit {
		kinds = append(kinds, "digit")
	}
	if hasSymbol {
		kinds = append(kinds, "symbol")
	}
	return fmt.Sprintf("len=%d kinds=%s", len([]rune(pw)), strings.Join(kinds, "+"))
}

const genericLoginError = "ログインに失敗しました。入力内容を確認してください。"
const noAccessScreensError = "利用可能なアプリがありません。管理者にお問い合わせください。"

// LoginPageData は login.html に渡す表示データ。
type LoginPageData struct {
	LoginTitle    string
	LoginSubtitle string
	Next          string
	CSRFToken     string
	Error         string
	Info          string
	StaticBase    string
	AssetVersion  string // 静的アセットのキャッシュバスティング用ビルドID
	IconPath      string
	LoginPath     string
	NCSessionPath string
	Stage         string
	Username      string
	ChallengeID   string
	SystemInfo    config.SystemInfoData
}

type PasswordPageData struct {
	CSRFToken            string
	StaticBase           string
	AssetVersion         string // 静的アセットのキャッシュバスティング用ビルドID
	Path                 string
	CurrentUser          string
	Message              string
	Error                string
	BackURL              string
	Settings2FAPath      string
	SettingsPasswordPath string
}

type TwoFASettingsPageData struct {
	CSRFToken            string
	StaticBase           string
	AssetVersion         string // 静的アセットのキャッシュバスティング用ビルドID
	Path                 string
	CurrentUser          string
	Enabled              bool
	Secret               string
	ProvisioningURI      string
	Message              string
	Error                string
	BackURL              string
	Settings2FAPath      string
	SettingsPasswordPath string
}

type AuditLogPageData struct {
	StaticBase           string
	AssetVersion         string // 静的アセットのキャッシュバスティング用ビルドID
	CurrentUser          string
	BackURL              string
	Settings2FAPath      string
	SettingsPasswordPath string
	AdminAuditLogPath    string
	Rows                 []audit.Event
	FilterUser           string
	FilterEvent          string
	FilterResult         string
	FilterQuery          string
	FilterFrom           string
	FilterTo             string
	FilterLimit          int
	Error                string
}

// HTTPHandler はログイン/ログアウトを提供する。
type HTTPHandler struct {
	tmpl       *template.Template
	routes     routing.Config
	appCards   config.CardsConfig
	systemInfo config.SystemInfoData
}

// NewHTTPHandler は認証ハンドラを生成する。
func NewHTTPHandler(tmpl *template.Template, routes routing.Config, appCards config.CardsConfig, systemInfo config.SystemInfoData) *HTTPHandler {
	DefaultSessionManager().setAppCards(appCards)
	return &HTTPHandler{tmpl: tmpl, routes: routes, appCards: appCards, systemInfo: systemInfo}
}

// Login は GET/POST ログインを処理する。
func (h *HTTPHandler) Login(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.renderLogin(w, r, "", "")
	case http.MethodPost:
		// ログインは認証前に届くので、本文の大きさを CSRF の照合（ParseForm）より前に絞る。
		r.Body = http.MaxBytesReader(w, r.Body, loginMaxBodyBytes)
		h.loginPost(w, r)
	default:
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// loginMaxBodyBytes はログインの POST 本文の上限。
const loginMaxBodyBytes = 16 << 10

// loginMaxUsernameBytes は受け付ける username の長さの上限（バイト）。
// これを超える入力は lockout の表・ログ・ログイン履歴へ載せずに断る。
const loginMaxUsernameBytes = 128

// Logout は POST ログアウトを処理する。
func (h *HTTPHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := VerifyCSRF(r); err != nil {
		http.Error(w, "403 Forbidden: CSRF token mismatch", http.StatusForbidden)
		return
	}
	sessionMgr := DefaultSessionManager()
	if c, err := r.Cookie(sessionCookieName()); err == nil && c.Value != "" {
		if sess, ok := sessionMgr.Get(c.Value); ok {
			log.Printf("auth: logout user=%s ip=%s", sess.Username, ClientIP(r))
			audit.LogRequest(r, "LOGOUT", sess.Username, sess.Role, "success", "logout", nil)
		}
		sessionMgr.Delete(c.Value)
	}
	sessionMgr.ClearCookie(w, r)
	clearChallengeCookie(w, r)
	// ログアウト時は heartdesk_csrf を再発行せず明示クリアし、
	// セッション束縛トークンを残さない。次のログイン画面表示で新規発行される。
	ClearCSRFCookie(w, r)
	http.Redirect(w, r, h.routes.LoginPath, http.StatusFound)
}

func (h *HTTPHandler) loginPost(w http.ResponseWriter, r *http.Request) {
	if err := VerifyCSRF(r); err != nil {
		h.renderLogin(w, r, "セッションが無効です。再度ログインしてください。", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderLogin(w, r, "入力の解析に失敗しました。", "")
		return
	}
	stage := strings.TrimSpace(r.FormValue("stage"))
	if stage == "totp" {
		h.loginPostTOTP(w, r)
		return
	}
	h.loginPostCredential(w, r)
}

func (h *HTTPHandler) loginPostCredential(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	if len(username) > loginMaxUsernameBytes {
		h.renderLogin(w, r, genericLoginError, "")
		return
	}
	password := r.FormValue("password")
	next := h.routes.SanitizeNext(r.FormValue("next"))
	lockout := DefaultLockoutManager()
	ip := ClientIP(r)
	user, _, err := checkCredential(username, ip, func(time.Time) (User, error) {
		return DefaultStore().Authenticate(username, password)
	})
	if errors.Is(err, errCredentialCheckLocked) {
		log.Printf("auth: login blocked (lockout) user=%s ip=%s", username, ip)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: username, IP: ip, UA: r.UserAgent(), Reason: "lockout"})
		audit.LogRequest(r, "LOGIN_FAILED", username, "", "fail", "lockout", nil)
		h.renderLogin(w, r, genericLoginError, "")
		return
	}
	if err != nil {
		log.Printf("auth: login failed user=%s user_len=%d pw=%s ip=%s",
			username, len([]rune(username)), pwStats(password), ip)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: username, IP: ip, UA: r.UserAgent(), PwStats: pwStats(password), Reason: "bad_credential"})
		audit.LogRequest(r, "LOGIN_FAILED", username, "", "fail", "bad_credential", nil)
		h.renderLogin(w, r, genericLoginError, "")
		return
	}

	// 所属テナントと宛先が合わなければ、TOTP の画面へも進ませずに断る。
	if h.refuseLoginByTenant(w, r, user, ip) {
		return
	}

	if h.beginTOTPChallengeIfEnabled(w, r, user, next) {
		return
	}

	// TOTP 無効ユーザーはここで access_screens チェック。
	// 明示的空配列/省略どちらも「全画面不可」扱い。ロックアウトは発生させない。
	if len(user.AccessScreens) == 0 {
		log.Printf("auth: login blocked (no access screens) user=%s ip=%s", user.Username, ip)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: user.Username, IP: ip, UA: r.UserAgent(), Reason: "no_access_screens"})
		audit.LogRequest(r, "LOGIN_FAILED", user.Username, user.Role, "fail", "no_access_screens", nil)
		h.renderLogin(w, r, noAccessScreensError, "")
		return
	}

	if err := h.completeLogin(w, r, user, next); err != nil {
		log.Printf("auth: session create failed: %v", err)
		audit.LogRequest(r, "LOGIN_FAILED", user.Username, user.Role, "fail", "session_create_failed", nil)
		h.renderLogin(w, r, "ログイン処理に失敗しました。", "")
		return
	}
	lockout.RegisterSuccess(user.Username, ip)
	log.Printf("auth: login success user=%s ip=%s", user.Username, ip)
	AppendLoginLog(LoginLogEntry{Result: "success", User: user.Username, IP: ip, UA: r.UserAgent()})
	audit.LogRequest(r, "LOGIN", user.Username, user.Role, "success", "password_login_success", nil)
}

// beginTOTPChallengeIfEnabled は、利用者が 2FA を有効にしていれば TOTP の入力画面へ回して true を返す。
// パスワードの経路と Nextcloud の経路の両方から呼ぶ（どちらの経路でも第 2 要素を通す）。
func (h *HTTPHandler) beginTOTPChallengeIfEnabled(w http.ResponseWriter, r *http.Request, user User, next string) bool {
	if !DefaultTOTPManager().IsEnabled(user.Username) {
		return false
	}
	challenge, err := DefaultLoginChallengeManager().Create(user, next, ClientIP(r), r.UserAgent())
	if err != nil {
		log.Printf("auth: challenge create failed: %v", err)
		audit.LogRequest(r, "LOGIN_FAILED", user.Username, user.Role, "fail", "challenge_create_failed", nil)
		h.renderLogin(w, r, "ログイン処理に失敗しました。", "")
		return true
	}
	setChallengeCookie(w, r, challenge.ID)
	h.renderLoginWithChallenge(w, r, challenge, "", "認証アプリの6桁コードを入力してください。")
	return true
}

func (h *HTTPHandler) loginPostTOTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.FormValue("challenge_id"))
	if id == "" {
		if c, err := r.Cookie(CurrentIdentity().LoginChallengeCookieName); err == nil {
			id = strings.TrimSpace(c.Value)
		}
	}
	challenge, ok := DefaultLoginChallengeManager().Get(id)
	if !ok {
		clearChallengeCookie(w, r)
		h.renderLogin(w, r, "2段階認証の有効期限が切れました。再度ログインしてください。", "")
		return
	}
	code := strings.TrimSpace(r.FormValue("totp_code"))
	lockout := DefaultLockoutManager()
	ip := ClientIP(r)
	// セッション固定 / チャレンジ盗用対策: チャレンジ発行時の IP と一致しない端末からの
	// 消費を拒否する。UA 不一致は誤検知が多いため警告ログのみ（拒否しない）。
	if challenge.IP != "" && challenge.IP != ip {
		log.Printf("auth: totp challenge IP mismatch user=%s issued_ip=%s consume_ip=%s",
			challenge.User.Username, challenge.IP, ip)
		DefaultLoginChallengeManager().Delete(challenge.ID)
		clearChallengeCookie(w, r)
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "challenge_ip_mismatch", nil)
		h.renderLogin(w, r, "2段階認証の有効期限が切れました。再度ログインしてください。", "")
		return
	}
	if ua := strings.TrimSpace(r.UserAgent()); challenge.UserAgent != "" && ua != "" && challenge.UserAgent != ua {
		log.Printf("auth: totp challenge UA mismatch user=%s (警告のみ)", challenge.User.Username)
	}
	_, locked, err := checkCredential(challenge.User.Username, ip, func(now time.Time) (User, error) {
		if !DefaultTOTPManager().Verify(challenge.User.Username, code, now) {
			return User{}, ErrTOTPCodeInvalid
		}
		return User{}, nil
	})
	if errors.Is(err, errCredentialCheckLocked) {
		DefaultLoginChallengeManager().Delete(challenge.ID)
		clearChallengeCookie(w, r)
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "lockout", nil)
		h.renderLogin(w, r, genericLoginError, "")
		return
	}
	if err != nil {
		log.Printf("auth: totp failed user=%s ip=%s code_len=%d locked=%v",
			challenge.User.Username, ip, len([]rune(code)), locked)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: challenge.User.Username, IP: ip, UA: r.UserAgent(), Reason: "totp_fail"})
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "totp_fail", nil)
		if locked {
			DefaultLoginChallengeManager().Delete(challenge.ID)
			clearChallengeCookie(w, r)
			h.renderLogin(w, r, genericLoginError, "")
			return
		}
		h.renderLoginWithChallenge(w, r, challenge, genericLoginError, "")
		return
	}

	// TOTP 成功後、最新のユーザー情報を再取得して無効化/権限変更を即時反映する。
	// challenge.User はパスワード検証時点（最大 challenge TTL 5分前）のスナップショットのため、
	// その間に管理者が disabled 化・access_screens 縮小・role 変更を行っても反映されない。
	// 資格情報経路（Authenticate）には存在する Disabled 拒否が TOTP 消費経路には無いのを揃える。
	freshUser, ok := DefaultStore().GetUser(challenge.User.Username)
	// パスワードを照合したあとにハッシュが差し替えられていたら、古いパスワードで通った人なので断る。
	if !ok || freshUser.Disabled || freshUser.PasswordHash != challenge.User.PasswordHash {
		log.Printf("auth: login blocked (user disabled/removed or password replaced) user=%s ip=%s (totp)", challenge.User.Username, ip)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: challenge.User.Username, IP: ip, UA: r.UserAgent(), Reason: "disabled"})
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "disabled", nil)
		DefaultLoginChallengeManager().Delete(challenge.ID)
		clearChallengeCookie(w, r)
		h.renderLogin(w, r, genericLoginError, "")
		return
	}

	// TOTP 成功後に access_screens チェック。攻撃者には判別できないタイミングなので情報漏洩にならない。
	// 明示的空配列/省略どちらも「全画面不可」扱い。ロックアウトは発生させない。
	if len(freshUser.AccessScreens) == 0 {
		log.Printf("auth: login blocked (no access screens) user=%s ip=%s (totp)", challenge.User.Username, ip)
		AppendLoginLog(LoginLogEntry{Result: "fail", User: challenge.User.Username, IP: ip, UA: r.UserAgent(), Reason: "no_access_screens"})
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "no_access_screens", nil)
		DefaultLoginChallengeManager().Delete(challenge.ID)
		clearChallengeCookie(w, r)
		h.renderLogin(w, r, noAccessScreensError, "")
		return
	}

	// TOTP の入力の要求の宛先でも、所属テナントとの照合をやり直す。
	// チャレンジは画面を書く前に消す（Cookie を消す指示を応答の頭に載せるため）。
	if _, err := sessionTenantForLogin(r, freshUser, loginTenants()); err != nil {
		DefaultLoginChallengeManager().Delete(challenge.ID)
		clearChallengeCookie(w, r)
		h.refuseLoginByTenant(w, r, freshUser, ip)
		return
	}

	if err := h.completeLogin(w, r, freshUser, challenge.Next); err != nil {
		log.Printf("auth: complete login failed: %v", err)
		audit.LogRequest(r, "LOGIN_FAILED", challenge.User.Username, challenge.User.Role, "fail", "session_create_failed", nil)
		h.renderLoginWithChallenge(w, r, challenge, "ログイン処理に失敗しました。", "")
		return
	}
	lockout.RegisterSuccess(challenge.User.Username, ip)
	log.Printf("auth: login success user=%s ip=%s (totp)", challenge.User.Username, ip)
	AppendLoginLog(LoginLogEntry{Result: "success", User: challenge.User.Username, IP: ip, UA: r.UserAgent()})
	audit.LogRequest(r, "LOGIN", challenge.User.Username, challenge.User.Role, "success", "totp_login_success", nil)
	DefaultLoginChallengeManager().Delete(challenge.ID)
	clearChallengeCookie(w, r)
}

func (h *HTTPHandler) completeLogin(w http.ResponseWriter, r *http.Request, user User, next string) error {
	// セッションのテナントは、tenants.toml を使う構成では users.toml の所属テナントで決める
	// （宛先の Host は利用者が決められる値なので、照合だけに使う。sessionTenantForLogin）。
	tenantID, err := sessionTenantForLogin(r, user, loginTenants())
	if err != nil {
		return err
	}

	sessionMgr := DefaultSessionManager()
	s, err := sessionMgr.create(user, user, ClientIP(r), r.UserAgent(), h.appCards, tenantID)
	if err != nil {
		return err
	}
	sessionMgr.SetCookie(w, r, s.ID)
	// 新セッションに束縛された CSRF トークンを
	// 明示的に再発行し、ログイン前の使い回しトークンを無効化する。新セッション Cookie は
	// まだ r から読めないため、束縛トークンを直接渡して Cookie へ書く。
	setCSRFCookie(w, r, s.CSRFToken)
	http.Redirect(w, r, next, http.StatusFound)
	return nil
}

func (h *HTTPHandler) renderLogin(w http.ResponseWriter, r *http.Request, errMsg, infoMsg string) {
	if _, ok := DefaultSessionManager().SessionFromRequest(r); ok {
		http.Redirect(w, r, h.routes.SanitizeNext(r.URL.Query().Get("next")), http.StatusFound)
		return
	}

	next := h.routes.SanitizeNext(r.URL.Query().Get("next"))
	if r.Method == http.MethodPost {
		next = h.routes.SanitizeNext(r.FormValue("next"))
	}
	token := EnsureCSRFCookie(w, r)
	stage := "password"
	challengeID := ""
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	if c, err := r.Cookie(CurrentIdentity().LoginChallengeCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if challenge, ok := DefaultLoginChallengeManager().Get(c.Value); ok {
			stage = "totp"
			challengeID = challenge.ID
			username = challenge.User.Username
			if next == h.routes.MonitorHome() {
				next = challenge.Next
			}
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	httpsec.SetHTMLSecurityHeaders(w)
	data := LoginPageData{
		LoginTitle:    CurrentIdentity().LoginTitle,
		LoginSubtitle: CurrentIdentity().LoginSubtitle,
		Next:          next,
		CSRFToken:     token,
		Error:         errMsg,
		Info:          infoMsg,
		StaticBase:    h.routes.StaticBase,
		AssetVersion:  h.systemInfo.AssetVersion,
		IconPath:      h.routes.IconPath(),
		LoginPath:     h.routes.LoginPath,
		NCSessionPath: ncSessionLinkFor(ncSessionBaseURL(), next),
		Stage:         stage,
		Username:      username,
		ChallengeID:   challengeID,
		SystemInfo:    h.systemInfo,
	}
	if err := h.tmpl.ExecuteTemplate(w, "login", data); err != nil {
		log.Printf("auth: login template error: %v", err)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
	}
}

func (h *HTTPHandler) renderLoginWithChallenge(w http.ResponseWriter, r *http.Request, challenge loginChallenge, errMsg, infoMsg string) {
	token := EnsureCSRFCookie(w, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	httpsec.SetHTMLSecurityHeaders(w)
	data := LoginPageData{
		LoginTitle:    CurrentIdentity().LoginTitle,
		LoginSubtitle: CurrentIdentity().LoginSubtitle,
		Next:          challenge.Next,
		CSRFToken:     token,
		Error:         errMsg,
		Info:          infoMsg,
		StaticBase:    h.routes.StaticBase,
		AssetVersion:  h.systemInfo.AssetVersion,
		IconPath:      h.routes.IconPath(),
		LoginPath:     h.routes.LoginPath,
		Stage:         "totp",
		Username:      challenge.User.Username,
		ChallengeID:   challenge.ID,
		SystemInfo:    h.systemInfo,
	}
	if err := h.tmpl.ExecuteTemplate(w, "login", data); err != nil {
		log.Printf("auth: login template error: %v", err)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
	}
}

// SettingsPassword はログインユーザーのパスワード変更画面。
func (h *HTTPHandler) SettingsPassword(w http.ResponseWriter, r *http.Request) {
	sess, ok := DefaultSessionManager().SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, h.routes.LoginPath, http.StatusFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.renderPasswordPage(w, r, sess, "", "")
	case http.MethodPost:
		if err := VerifyCSRF(r); err != nil {
			h.renderPasswordPage(w, r, sess, "", "CSRFトークンが不正です。")
			return
		}
		if err := r.ParseForm(); err != nil {
			h.renderPasswordPage(w, r, sess, "", "入力の解析に失敗しました。")
			return
		}
		current := r.FormValue("current_password")
		next := r.FormValue("new_password")
		confirm := r.FormValue("confirm_password")
		if len(next) < 8 {
			h.renderPasswordPage(w, r, sess, "", "新しいパスワードは8文字以上で入力してください。")
			return
		}
		if PasswordTooLong(next) {
			h.renderPasswordPage(w, r, sess, "", PasswordTooLongMessage+"。")
			return
		}
		if next != confirm {
			h.renderPasswordPage(w, r, sess, "", "確認用パスワードが一致しません。")
			return
		}
		verifiedHash, err := VerifyCurrentPassword(sess.Username, current, ClientIP(r))
		if err != nil {
			if errors.Is(err, ErrCurrentPasswordLocked) {
				h.renderPasswordPage(w, r, sess, "", CurrentPasswordLockedMessage)
				return
			}
			h.renderPasswordPage(w, r, sess, "", "現在のパスワードが正しくありません。")
			return
		}
		// 他端末・他ブラウザの既存セッションは強制無効化し、自端末（現セッション）だけを残す。
		if err := DefaultSessionManager().ChangePassword(sess.Username, verifiedHash, next, sess.ID); errors.Is(err, errPasswordReplaced) {
			h.renderPasswordPage(w, r, sess, "", err.Error()+"。")
			return
		} else if err != nil {
			h.renderPasswordPage(w, r, sess, "", "パスワード更新に失敗しました。")
			return
		}
		audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "password_changed", nil)
		h.renderPasswordPage(w, r, sess, "パスワードを更新しました。", "")
	default:
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// ErrCurrentPasswordLocked は、現在のパスワードの照合が失敗の回数の上限に達して止まっていることを表す。
var ErrCurrentPasswordLocked = errors.New("auth: current password check is locked")

// CurrentPasswordLockedMessage は、照合が止まっているときに利用者へ出す文言。
const CurrentPasswordLockedMessage = "失敗の回数が上限に達しました。しばらくしてから再度お試しください。"

// VerifyCurrentPassword はパスワード変更の前に「現在のパスワード」を照合する。
// ログインと同じ lockout を使い、ロック中は照合せずに ErrCurrentPasswordLocked を返す。
// 照合の失敗は lockout に数え、成功したら数をリセットする（ログインの成功と同じ扱い）。
// 成功したら、照合したハッシュを返す。書き換えるときに ChangePassword へ渡す。
func VerifyCurrentPassword(username, current, ip string) (verifiedHash string, err error) {
	u, locked, err := checkCredential(username, ip, func(time.Time) (User, error) {
		return DefaultStore().Authenticate(username, current)
	})
	if errors.Is(err, errCredentialCheckLocked) {
		log.Printf("auth: current password check blocked (lockout) user=%s ip=%s", username, ip)
		return "", ErrCurrentPasswordLocked
	}
	if err != nil {
		if locked {
			log.Printf("auth: current password check locked user=%s ip=%s", username, ip)
		}
		return "", err
	}
	DefaultLockoutManager().RegisterSuccess(username, ip)
	return u.PasswordHash, nil
}

// 2FA を切る操作の結果。
var (
	// ErrTOTPDisableLocked は、コードの照合が失敗の回数の上限に達して止まっていることを表す。
	ErrTOTPDisableLocked = errors.New("auth: totp disable is locked")
	// ErrTOTPCodeInvalid は、コードが空か合わなかったことを表す。
	ErrTOTPCodeInvalid = errors.New("auth: totp code is invalid")
	// ErrTOTPNotEnabled は、2FA が有効でないことを表す。
	ErrTOTPNotEnabled = errors.New("auth: totp is not enabled")
)

// TOTPDisableCodeInvalidMessage は、2FA を切るときのコードが合わなかったときの文言。
const TOTPDisableCodeInvalidMessage = "認証コードが正しくありません。2FAを無効化するには、認証アプリの6桁のコードを入力してください。"

// TOTPNotEnabledMessage は、2FA が有効でないときの文言。
const TOTPNotEnabledMessage = "2FAは有効ではありません。"

// errCredentialCheckLocked は、失敗の回数の上限に達していて照合しなかったことを表す。
var errCredentialCheckLocked = errors.New("auth: credential check is locked")

// credentialBeforeVerifyHook はテスト用。照合の直前に呼ぶ（本番では nil）。
var credentialBeforeVerifyHook func()

// credentialLocks は「ロック中か」「照合」「失敗を数える」を、利用者ごとに 1 つずつ順に行うための鍵。
// 同じ利用者への要求が重なっても、前の要求の失敗が数えられてから次の要求がロック中かを見る。
// 鍵は使っている間だけ表に置き、使い終わったら消す（表は増え続けない）。
var credentialLocks = newUserLocks()

// checkCredential は verify（パスワードか 6 桁のコードの照合）を、lockout の上限の回数までに限って行う。
// ロック中は照合せずに errCredentialCheckLocked を返す。照合の失敗は lockout に数え、その失敗で
// ロックが掛かったら locked=true を返す。成功の記録（RegisterSuccess）は、ログインでは後の確認が
// 済んでから行うので、呼び出し側に任せる。
// 利用者の一覧に無い名前も同じ道を通す（応答の差で、その名前があるかを分からせないため）。
func checkCredential(username, ip string, verify func(now time.Time) (User, error)) (user User, locked bool, err error) {
	unlock := credentialLocks.lock(username)
	defer unlock()
	now := time.Now()
	lockout := DefaultLockoutManager()
	if lockout.IsLocked(username, ip, now) {
		return User{}, true, errCredentialCheckLocked
	}
	if credentialBeforeVerifyHook != nil {
		credentialBeforeVerifyHook()
	}
	user, err = verify(now)
	if err != nil {
		locked, _ = lockout.RegisterFailure(username, ip, now)
	}
	return user, locked, err
}

type userLocks struct {
	mu    sync.Mutex
	locks map[string]*userLock
}

type userLock struct {
	mu   sync.Mutex
	refs int
}

func newUserLocks() *userLocks {
	return &userLocks{locks: map[string]*userLock{}}
}

// lock は username の鍵を取り、外す関数を返す。
func (l *userLocks) lock(username string) func() {
	key := strings.TrimSpace(strings.ToLower(username))
	l.mu.Lock()
	ul, ok := l.locks[key]
	if !ok {
		ul = &userLock{}
		l.locks[key] = ul
	}
	ul.refs++
	l.mu.Unlock()
	ul.mu.Lock()
	return func() {
		ul.mu.Unlock()
		l.mu.Lock()
		ul.refs--
		if ul.refs == 0 {
			delete(l.locks, key)
		}
		l.mu.Unlock()
	}
}

// DisableTOTPWithCode は、認証アプリのいまの 6 桁のコードが合ったときだけ 2FA を無効にする。
// セッションを得ただけの人が 2FA を外せないようにするため。ログインと同じ lockout を使い、
// ロック中は照合せずに ErrTOTPDisableLocked を返す。照合の失敗は lockout に数える。
// 認証アプリの端末をなくした利用者は、管理者のリセット（Settings2FAReset）で外す。
func DisableTOTPWithCode(username, code, ip string) error {
	mgr := DefaultTOTPManager()
	if !mgr.IsEnabled(username) {
		return ErrTOTPNotEnabled
	}
	_, locked, err := checkCredential(username, ip, func(now time.Time) (User, error) {
		if !mgr.DisableAfterVerify(username, strings.TrimSpace(code), now) {
			return User{}, ErrTOTPCodeInvalid
		}
		return User{}, nil
	})
	if errors.Is(err, errCredentialCheckLocked) {
		log.Printf("auth: totp disable blocked (lockout) user=%s ip=%s", username, ip)
		return ErrTOTPDisableLocked
	}
	if err != nil {
		if locked {
			log.Printf("auth: totp disable locked user=%s ip=%s", username, ip)
		}
		return err
	}
	DefaultLockoutManager().RegisterSuccess(username, ip)
	return nil
}

func (h *HTTPHandler) renderPasswordPage(w http.ResponseWriter, r *http.Request, sess Session, msg, errMsg string) {
	token := EnsureCSRFCookie(w, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	httpsec.SetHTMLSecurityHeaders(w)
	data := PasswordPageData{
		CSRFToken:            token,
		StaticBase:           h.routes.StaticBase,
		AssetVersion:         h.systemInfo.AssetVersion,
		Path:                 h.routes.SettingsPasswordPath,
		CurrentUser:          sess.Username,
		Message:              msg,
		Error:                errMsg,
		BackURL:              h.routes.MonitorHome(),
		Settings2FAPath:      h.routes.Settings2FAPath,
		SettingsPasswordPath: h.routes.SettingsPasswordPath,
	}
	if err := h.tmpl.ExecuteTemplate(w, "settings_password", data); err != nil {
		log.Printf("auth: settings_password template error: %v", err)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
	}
}

// TOTPRegenerateWhileEnabledMessage は、2FA が有効なあいだに秘密鍵の生成を求められたときの文言。
const TOTPRegenerateWhileEnabledMessage = "2FAが有効なあいだは秘密鍵を作り直せません。作り直すときは、先に2FAを無効化してください。"

// Settings2FA はログインユーザーの2FA設定画面。
func (h *HTTPHandler) Settings2FA(w http.ResponseWriter, r *http.Request) {
	sess, ok := DefaultSessionManager().SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, h.routes.LoginPath, http.StatusFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.render2FASettingsPage(w, r, sess, "", "")
	case http.MethodPost:
		if err := VerifyCSRF(r); err != nil {
			h.render2FASettingsPage(w, r, sess, "", "CSRFトークンが不正です。")
			return
		}
		if err := r.ParseForm(); err != nil {
			h.render2FASettingsPage(w, r, sess, "", "入力の解析に失敗しました。")
			return
		}
		action := strings.TrimSpace(r.FormValue("action"))
		mgr := DefaultTOTPManager()
		switch action {
		case "generate":
			secret, err := GenerateTOTPSecret()
			if err != nil {
				h.render2FASettingsPage(w, r, sess, "", "2FA秘密鍵の生成に失敗しました。")
				return
			}
			if !mgr.SetSecretIfNotEnabled(sess.Username, secret) {
				h.render2FASettingsPage(w, r, sess, "", TOTPRegenerateWhileEnabledMessage)
				return
			}
			audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "totp_secret_generated", nil)
			h.render2FASettingsPage(w, r, sess, "秘密鍵を生成しました。コード確認後に有効化してください。", "")
			return
		case "enable":
			secret, enabled, ok := mgr.Get(sess.Username)
			if !ok || secret == "" {
				h.render2FASettingsPage(w, r, sess, "", "先に秘密鍵を生成してください。")
				return
			}
			if enabled {
				h.render2FASettingsPage(w, r, sess, "2FAはすでに有効です。", "")
				return
			}
			code := strings.TrimSpace(r.FormValue("totp_code"))
			// 検証＋有効化を TOTPManager に一本化し、
			// 有効化に使った消費カウンタを LastCounter へ記録する（直後のログインで再利用不可）。
			if !mgr.EnableAfterVerify(sess.Username, code, time.Now()) {
				h.render2FASettingsPage(w, r, sess, "", "認証コードが正しくありません。")
				return
			}
			audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "totp_enabled", nil)
			h.render2FASettingsPage(w, r, sess, "2FAを有効化しました。", "")
			return
		case "disable":
			// 2FA を切るには、認証アプリのいまのコードが要る（セッションだけでは外せない）。
			if err := DisableTOTPWithCode(sess.Username, r.FormValue("totp_code"), ClientIP(r)); err != nil {
				switch {
				case errors.Is(err, ErrTOTPNotEnabled):
					h.render2FASettingsPage(w, r, sess, "", TOTPNotEnabledMessage)
				case errors.Is(err, ErrTOTPDisableLocked):
					audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "fail", "totp_disable_locked", nil)
					h.render2FASettingsPage(w, r, sess, "", CurrentPasswordLockedMessage)
				default:
					audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "fail", "totp_disable_code_invalid", nil)
					h.render2FASettingsPage(w, r, sess, "", TOTPDisableCodeInvalidMessage)
				}
				return
			}
			audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "totp_disabled", nil)
			h.render2FASettingsPage(w, r, sess, "2FAを無効化しました。", "")
			return
		default:
			h.render2FASettingsPage(w, r, sess, "", "不正な操作です。")
			return
		}
	default:
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (h *HTTPHandler) render2FASettingsPage(w http.ResponseWriter, r *http.Request, sess Session, msg, errMsg string) {
	token := EnsureCSRFCookie(w, r)
	secret, enabled, ok := DefaultTOTPManager().Get(sess.Username)
	if !ok {
		secret = ""
		enabled = false
	}
	// 有効化した後の秘密鍵は画面に出さない（出すのは、生成して有効化するまでのあいだだけ）。
	// セッションを得ただけの人に、第 2 要素の鍵を渡さないため。
	if enabled {
		secret = ""
	}
	provisioningURI := ""
	if secret != "" {
		provisioningURI = TOTPProvisioningURI(CurrentIdentity().TOTPIssuer, sess.Username, secret)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	httpsec.SetHTMLSecurityHeaders(w)
	data := TwoFASettingsPageData{
		CSRFToken:            token,
		StaticBase:           h.routes.StaticBase,
		AssetVersion:         h.systemInfo.AssetVersion,
		Path:                 h.routes.Settings2FAPath,
		CurrentUser:          sess.Username,
		Enabled:              enabled,
		Secret:               secret,
		ProvisioningURI:      provisioningURI,
		Message:              msg,
		Error:                errMsg,
		BackURL:              h.routes.MonitorHome(),
		Settings2FAPath:      h.routes.Settings2FAPath,
		SettingsPasswordPath: h.routes.SettingsPasswordPath,
	}
	if err := h.tmpl.ExecuteTemplate(w, "settings_2fa", data); err != nil {
		log.Printf("auth: settings_2fa template error: %v", err)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
	}
}

// requireVendorStaffRole はセッションの role が vendor_staff であることを要求する。
// 権限不足なら 403 を書いて false を返す（呼び出し元は false で即 return すること）。
// auth は middleware を import できない（循環依存）ため、セッションの role で判定する。
func requireVendorStaffRole(w http.ResponseWriter, r *http.Request) bool {
	sess, ok := DefaultSessionManager().SessionFromRequest(r)
	if !ok || Role(NormalizeRole(sess.Role)) != RoleVendorStaff {
		http.Error(w, "403 Forbidden: vendor_staff 権限が必要です", http.StatusForbidden)
		return false
	}
	return true
}

// AdminUnlock はロック中ユーザーを手動解除する。
func (h *HTTPHandler) AdminUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireVendorStaffRole(w, r) {
		return
	}
	if err := VerifyCSRF(r); err != nil {
		http.Error(w, "403 Forbidden: CSRF token mismatch", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	if username == "" {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	if sess, ok := DefaultSessionManager().SessionFromRequest(r); ok {
		audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "user_unlock", map[string]string{
			"target_user": username,
		})
	}
	DefaultLockoutManager().Unlock(username)
	http.Redirect(w, r, h.routes.AdminAuditLogPath, http.StatusFound)
}

// Settings2FAReset は管理者がユーザーの2FAを強制リセットする。
func (h *HTTPHandler) Settings2FAReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireVendorStaffRole(w, r) {
		return
	}
	if err := VerifyCSRF(r); err != nil {
		http.Error(w, "403 Forbidden: CSRF token mismatch", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(strings.ToLower(r.FormValue("username")))
	if username == "" {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	if sess, ok := DefaultSessionManager().SessionFromRequest(r); ok {
		audit.LogRequest(r, "SETTINGS_CHANGE", sess.Username, sess.Role, "success", "user_2fa_reset", map[string]string{
			"target_user": username,
		})
	}
	DefaultTOTPManager().Reset(username)
	// 管理者による TOTP リセットは「漏洩懸念で 2FA を打ち直す」
	// 典型シナリオなので、対象ユーザーの全セッションを強制無効化する。
	// 実行者自身を含めて全消し（exceptID="" ）。
	DefaultSessionManager().DeleteByUsername(username, "")
	http.Redirect(w, r, h.routes.AdminAuditLogPath, http.StatusFound)
}

// AdminAuditLog は監査ログの閲覧・フィルタ・エクスポート画面。
func (h *HTTPHandler) AdminAuditLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, ok := DefaultSessionManager().SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, h.routes.LoginPath, http.StatusFound)
		return
	}
	// 監査ログの全件閲覧は vendor_staff のみ（monitor 画面権の tenant_admin による
	// 他テナント・全ユーザーの監査ログ閲覧＝情報漏洩を防ぐ）。
	if Role(NormalizeRole(sess.Role)) != RoleVendorStaff {
		http.Error(w, "403 Forbidden: vendor_staff 権限が必要です", http.StatusForbidden)
		return
	}

	q := r.URL.Query()
	limit := parseAuditLimit(q.Get("limit"))
	from := parseAuditTime(q.Get("from"))
	to := parseAuditTime(q.Get("to"))

	rows, err := audit.List(audit.Filter{
		User:   q.Get("user"),
		Event:  q.Get("event"),
		Result: q.Get("result"),
		Query:  q.Get("q"),
		From:   from,
		To:     to,
		Limit:  limit,
	})
	if err != nil {
		log.Printf("auth: audit log read error: %v", err)
	}

	if strings.EqualFold(strings.TrimSpace(q.Get("export")), "csv") {
		if err != nil {
			// 読めなかった分を空の正常な CSV に見せない。
			http.Error(w, "500 Internal Server Error: 監査ログの読み込みに失敗しました", http.StatusInternalServerError)
			return
		}
		h.exportAuditCSV(w, rows)
		return
	}

	redirectQuery := r.URL.Query()
	redirectQuery.Del("export")
	redirectQuery.Set("view", "audit_log")
	http.Redirect(w, r, h.routes.MonitorBase+"/?"+redirectQuery.Encode(), http.StatusFound)
}

func (h *HTTPHandler) exportAuditCSV(w http.ResponseWriter, rows []audit.Event) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit_log.csv"`)
	// Monitor の監査 CSV と同じ書き出し（BOM と数式インジェクション対策）を使う。
	if err := audit.WriteCSV(w, rows); err != nil {
		log.Printf("auth: audit CSV write error: %v", err)
	}
}

func parseAuditLimit(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 200
	}
	if n > 5000 {
		return 5000
	}
	return n
}

func parseAuditTime(raw string) *time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	t, err := heartdesk.ParseTimestamp(s)
	if err != nil {
		return nil
	}
	return &t
}

func roleLabel(role string) string {
	switch Role(role) {
	case RoleVendorStaff:
		return "ベンダー運用者"
	case RoleTenantAdmin:
		return "テナント管理者"
	case RoleTenantUser:
		return "テナント利用者"
	}
	return "-"
}

func setChallengeCookie(w http.ResponseWriter, r *http.Request, challengeID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CurrentIdentity().LoginChallengeCookieName,
		Value:    strings.TrimSpace(challengeID),
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   loginChallengeCookieAge,
	})
}

func clearChallengeCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     CurrentIdentity().LoginChallengeCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
