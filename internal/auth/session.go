package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
	"github.com/ishizakahiroshi/heartdesk/internal/authz"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
	"github.com/ishizakahiroshi/heartdesk/internal/navmeta"
)

const (
	// セッション cookie 名（AuthZ スキーマ v2）
	defaultSessionCookieName = "heartdesk_session_v2"
	defaultSessionTTL        = 8 * time.Hour
)

// Session はログインセッション情報。
type Session struct {
	ID                string
	UserID            string
	Username          string
	Name              string
	Role              string   // vendor_staff / tenant_admin / tenant_user
	AccessScreens     []string // 許可画面IDリスト（monitor / vendor）
	CardModes         map[string]string
	ChildCardModes    map[string]map[string]string
	ActionPermissions map[string]bool
	ClientIP          string
	UserAgent         string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	// CSRFToken はこのセッションに束縛された CSRF トークン。ダブルサブミットの Cookie 値はこの値と
	// 一致しなければならず、別セッションのトークンは VerifyCSRF で拒否される。
	CSRFToken string
	// TenantID はログイン時に解決したテナント ID。tenant_admin の監査ログ閲覧で
	// テナント境界をサーバー側強制するために使う（クライアント指定は信用しない）。
	TenantID string
	// cookieExpiresAt は、ブラウザに渡した Cookie が切れる時刻（ExpiresAt と違い、使うだけでは延びない）。
	cookieExpiresAt time.Time
	// basis / policy / cards は、このセッションの権限のもとになった設定。Get が今の設定と比べる。
	basis  sessionBasis
	policy authz.Resolved
	cards  config.CardsConfig
}

// sessionBasis は users.toml のうち、変わったら入り直してもらう値。
type sessionBasis struct {
	role         string
	screens      string
	tenantID     string
	passwordMark [sha256.Size]byte // password_hash そのものはセッションに持たせない
}

func basisOf(u User) sessionBasis {
	screens := slices.Clone(u.AccessScreens)
	slices.Sort(screens)
	return sessionBasis{
		role:         NormalizeRole(u.Role),
		screens:      strings.Join(screens, ","),
		tenantID:     strings.TrimSpace(u.TenantID),
		passwordMark: passwordMark(u.PasswordHash),
	}
}

func passwordMark(hash string) [sha256.Size]byte { return sha256.Sum256([]byte(hash)) }

// remember は、権限のもとになった設定をセッションに残す。policy には、このセッションに載せた物を渡す。
func (s *Session) remember(u User, cards config.CardsConfig, policy authz.Resolved) {
	s.basis = basisOf(u)
	s.cards = cards
	s.policy = clonePolicy(policy)
}

// changedSinceLogin は、ログインのあとに設定ファイルの側で権限かパスワードが変わったかを返す。
func (s *Session) changedSinceLogin(u User) bool {
	return basisOf(u) != s.basis ||
		!reflect.DeepEqual(resolvePolicy(s.TenantID, s.Username, s.Role, s.cards), s.policy)
}

func clonePolicy(p authz.Resolved) authz.Resolved {
	out := authz.Resolved{
		CardModes:         maps.Clone(p.CardModes),
		ChildCardModes:    maps.Clone(p.ChildCardModes),
		ActionPermissions: maps.Clone(p.ActionPermissions),
	}
	for id, modes := range out.ChildCardModes {
		out.ChildCardModes[id] = maps.Clone(modes)
	}
	return out
}

// SessionManager はインメモリセッション管理。
type SessionManager struct {
	mu         sync.RWMutex
	sessions   map[string]Session
	cookieName string
	ttl        time.Duration
	// appCards は config.toml の [cards]。信頼済みプロキシのセッション（ログインを通らない）の表示の決定に使う。
	appCards config.CardsConfig
}

// sessionUserLookup は、Get が今の users.toml の利用者を引くためのフック（テストで差し替える）。
var sessionUserLookup = func(username string) (User, bool) {
	return DefaultStore().GetUser(username)
}

var (
	defaultSessionOnce sync.Once
	defaultSessionMgr  *SessionManager
)

// DefaultSessionManager は共有セッションマネージャを返す。
func DefaultSessionManager() *SessionManager {
	defaultSessionOnce.Do(func() {
		ttl := defaultSessionTTL
		if v := strings.TrimSpace(heartdesk.Env("HEARTDESK_SESSION_TTL_HOURS")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				ttl = time.Duration(n) * time.Hour
			}
		}
		defaultSessionMgr = &SessionManager{
			sessions:   map[string]Session{},
			cookieName: sessionCookieName(),
			ttl:        ttl,
		}
	})
	return defaultSessionMgr
}

// TTL は現在のセッション有効期限を返す。
func (m *SessionManager) TTL() time.Duration {
	return m.ttl
}

// Create はユーザーから新規セッションを生成して保存する。
// appCards / tenantID と authz 配下の TOML を用いて tenant -> agent -> user のマージを適用する。
//
// u の役割や画面は、組み込む側が users.toml と違う値にしてよい。あとで変わったかどうかは、
// いまの users.toml の利用者をもとに比べる。
func (m *SessionManager) Create(u User, ip, ua string, appCards config.CardsConfig, tenantID string) (Session, error) {
	basis := u
	if cur, ok := sessionUserLookup(u.Username); ok {
		basis = cur
	}
	return m.create(u, basis, ip, ua, appCards, tenantID)
}

// create は Create の本体。basis は、権限が変わったかを Get が比べるもとになる利用者。
// ログインでは、パスワードを照合したその利用者を渡す（照合のあとに users.toml が変わったら、次の Get で切れる）。
func (m *SessionManager) create(u, basis User, ip, ua string, appCards config.CardsConfig, tenantID string) (Session, error) {
	id, err := newSessionID()
	if err != nil {
		return Session{}, err
	}
	csrfToken, err := newCSRFToken()
	if err != nil {
		return Session{}, err
	}

	// access_screens は users.toml の明示指定のみを信頼する。
	// 空/省略は「全画面不可」を意味する（role 既定値フォールバックは廃止）。
	// なお本 Create は http.go 側で空チェック後に呼ばれる想定。
	accessScreens := append([]string(nil), u.AccessScreens...)

	role := NormalizeRole(u.Role)
	resolved := resolvePolicy(tenantID, u.Username, role, appCards)

	now := time.Now()
	s := Session{
		ID:                id,
		UserID:            u.ID,
		Username:          u.Username,
		Name:              u.Name,
		Role:              role,
		AccessScreens:     append([]string(nil), accessScreens...),
		CardModes:         resolved.CardModes,
		ChildCardModes:    resolved.ChildCardModes,
		ActionPermissions: resolved.ActionPermissions,
		ClientIP:          ip,
		UserAgent:         ua,
		CreatedAt:         now,
		ExpiresAt:         now.Add(m.ttl),
		CSRFToken:         csrfToken,
		TenantID:          tenantID,
	}
	s.remember(basis, appCards, resolved)
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	return s, nil
}

// resolvePolicy は、利用者のカードの表示と操作の可否を設定ファイルから決める。
func resolvePolicy(tenantID, username, role string, appCards config.CardsConfig) authz.Resolved {
	resolved := authz.Resolve(authz.ResolveInput{
		TenantID:                tenantID,
		Username:                username,
		AllCardIDs:              navmeta.AllCardIDs(),
		SystemCardDefaults:      appCards.Defaults,
		SystemChildCardDefaults: appCards.ChildDefaults,
		SystemDefaultMode:       appCards.DefaultMode,
		RoleDefaultActions:      roleDefaultActions(role),
	})
	// heartdesk 自身のログイン履歴は、全テナントの利用者名と IP を含み、記録にテナントの欄が無いので絞れない。
	// 設定によらず vendor_staff 以外には隠す（カードを隠すと、画面・API・export がまとめて断る）。
	if Role(NormalizeRole(role)) != RoleVendorStaff {
		resolved.CardModes[navmeta.CardSecLoginHistory] = "hidden"
	}
	return resolved
}

// setAppCards は config.toml の [cards] を渡す。
func (m *SessionManager) setAppCards(cards config.CardsConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appCards = cards
}

// roleDefaultActions は role に対する全アクションの既定可否マップを返す。
func roleDefaultActions(role string) map[string]bool {
	out := make(map[string]bool, len(actionClasses))
	for action := range actionClasses {
		out[action] = DefaultActionAllowed(role, action)
	}
	return out
}

// Get は sessionID の有効セッションを取得し、スライディング延長する。
//
// 使い続ける画面のログインは切れないので、設定ファイルを手で直した分もここで効かせる。
// users.toml から消えた・止められた・役割や画面や所属テナントやパスワードが変わった利用者と、
// 「禁止」「非表示」が変わった利用者のセッションは捨て、入り直してもらう（利用者管理の画面から
// 変えたときと同じ）。設定ファイルはどれも短いキャッシュ越しに読むので、毎回比べても軽い。
func (m *SessionManager) Get(sessionID string) (Session, bool) {
	if strings.TrimSpace(sessionID) == "" {
		return Session{}, false
	}
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[sessionID]
	if !ok {
		return Session{}, false
	}
	if now.After(s.ExpiresAt) {
		delete(m.sessions, sessionID)
		return Session{}, false
	}

	// username 空セッションは保護的に拒否。
	if strings.TrimSpace(s.Username) == "" {
		delete(m.sessions, sessionID)
		return Session{}, false
	}
	u, exists := sessionUserLookup(s.Username)
	if !exists || u.Disabled {
		delete(m.sessions, sessionID)
		return Session{}, false
	}
	if s.changedSinceLogin(u) {
		log.Printf("auth: session ended because the settings of the user changed user=%s", s.Username)
		delete(m.sessions, sessionID)
		return Session{}, false
	}

	// アクティブ利用時は有効期限を延長
	s.ExpiresAt = now.Add(m.ttl)
	m.sessions[sessionID] = s
	return s, true
}

// Delete はセッションを削除する。
func (m *SessionManager) Delete(sessionID string) {
	if sessionID == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

// DeleteByUsername は指定 username に紐付く全セッションを走査削除する。
// exceptID が非空のとき、その ID のセッションだけは残す（自端末でのパスワード
// 変更時に「他端末だけログアウトさせたい」用途）。戻り値は削除件数。
//
// admin の Disable / DeleteUser / role 変更 / access_screens 変更 / TOTP リセットの直後に呼び、
// 権限変更・盗難疑いを即時セッションへ反映する。本人のパスワード変更には ChangePassword を使う。
func (m *SessionManager) DeleteByUsername(username, exceptID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteByUsernameLocked(username, exceptID)
}

// errPasswordReplaced は、読んだあとに users.toml のパスワードが別の所で変わっていたことを表す。
var errPasswordReplaced = errors.New("パスワードが別の所で変更されています。ログインし直してください")

// ChangePassword は本人のパスワードを変え、keepID（操作中の画面）以外のその人のセッションを消す。
// verifiedHash は「現在のパスワード」を照合したハッシュ（VerifyCurrentPassword の戻り値）。
// 書き換えと後始末は m.mu を持ったまま続けて行う。間に同じ画面のほかの要求が入ると、Get が
// 「パスワードが変わった」と見て、残すはずのセッションまで切ってしまう。
// users.toml のハッシュがそれと違えば、照合のあと（または読み置きが切れる前）に管理者が差し替えたので、上書きしない。
func (m *SessionManager) ChangePassword(username, verifiedHash, password, keepID string) error {
	hash, err := hashNewPassword(username, password) // 時間のかかる計算は m.mu の外で済ませる
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	found := ""
	err = DefaultStore().replacePasswordHash(username, hash, func(current string) bool {
		found = current
		return current == verifiedHash
	})
	if errors.Is(err, errPasswordReplaced) && VerifyPassword(found, password) {
		return nil // 同じ変更が続けて 2 回届いた（ボタンの二度押しなど）。1 回目で済んでいる
	}
	if err != nil {
		return err
	}
	m.deleteByUsernameLocked(username, keepID)
	return nil
}

// upgradePasswordHash は、照合できた旧方式のハッシュを、同じパスワードの新しいハッシュに置き換える。
// パスワードは変わっていないので、その人の開いている画面も、2 段階認証のコードを待つログインも切らない。
func (m *SessionManager) upgradePasswordHash(store *UserStore, username, oldHash, newHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := store.replacePasswordHash(username, newHash, func(current string) bool { return current == oldHash }); err != nil {
		return err
	}
	for id, s := range m.sessions {
		if strings.EqualFold(strings.TrimSpace(s.Username), username) && s.basis.passwordMark == passwordMark(oldHash) {
			s.basis.passwordMark = passwordMark(newHash)
			m.sessions[id] = s
		}
	}
	DefaultLoginChallengeManager().upgradePasswordHash(username, oldHash, newHash)
	return nil
}

func (m *SessionManager) deleteByUsernameLocked(username, exceptID string) int {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return 0
	}
	removed := 0
	for id, s := range m.sessions {
		if strings.ToLower(strings.TrimSpace(s.Username)) != key {
			continue
		}
		if id == exceptID {
			// 残すセッションは、いまのパスワードで入ったものとして扱う。
			if u, ok := sessionUserLookup(s.Username); ok {
				s.basis.passwordMark = basisOf(u).passwordMark
				m.sessions[id] = s
			}
			continue
		}
		delete(m.sessions, id)
		removed++
	}
	return removed
}

type requestSessionKey struct{}

// WithSession は、入口で確かめたセッションを要求に載せる。その要求の中の SessionFromRequest は
// 同じ物を返す。引き直すと、途中で設定が変わってセッションが切れたときに、「セッションが無い」と
// 見た判定が「非表示」や「禁止」を飛ばしてしまう。
func WithSession(ctx context.Context, s Session) context.Context {
	return context.WithValue(ctx, requestSessionKey{}, s)
}

// SessionFromRequest は、入口で確かめたセッション（WithSession）か、Cookie（または信頼済み
// ループバックプロキシ）からセッションを引く。
func (m *SessionManager) SessionFromRequest(r *http.Request) (Session, bool) {
	if s, ok := r.Context().Value(requestSessionKey{}).(Session); ok {
		return s, true
	}
	if c, err := r.Cookie(m.cookieName); err == nil && c.Value != "" {
		if s, ok := m.Get(c.Value); ok {
			return s, true
		}
	}
	s, ok := trustedProxySession(r)
	if !ok {
		return Session{}, false
	}
	// ログインを通らないので、「禁止」と「非表示」をここで付ける。設定の利用者名は小文字で引く（ログインと同じ）。
	m.mu.RLock()
	cards := m.appCards
	m.mu.RUnlock()
	resolved := resolvePolicy(s.TenantID, strings.ToLower(s.Username), s.Role, cards)
	s.CardModes = resolved.CardModes
	s.ChildCardModes = resolved.ChildCardModes
	s.ActionPermissions = resolved.ActionPermissions
	return s, true
}

// CSRFTokenForRequest はリクエストのセッションに束縛された CSRF トークンを返す。
// セッションが無い（未ログイン）場合は ("", false) を返す。VerifyCSRF /
// EnsureCSRFCookie がセッション束縛を判定するために使う。
func (m *SessionManager) CSRFTokenForRequest(r *http.Request) (string, bool) {
	s, ok := m.SessionFromRequest(r)
	if !ok || strings.TrimSpace(s.CSRFToken) == "" {
		return "", false
	}
	return s.CSRFToken, true
}

// RenewSessionCookies は、使い続けている間に Cookie だけが先に切れないように、残りが有効期限の半分を
// 切ったら、セッションと CSRF の Cookie を同じ値で出し直す。サーバー側の期限は Get が使うたびに延ばしている。
// Cookie のセッションが無い要求（信頼済みプロキシ経由など）では何もしない。
func RenewSessionCookies(w http.ResponseWriter, r *http.Request) {
	m := DefaultSessionManager()
	c, err := r.Cookie(m.cookieName)
	if err != nil {
		return
	}
	s, ok := m.Get(c.Value)
	if !ok || time.Until(s.cookieExpiresAt) >= m.ttl/2 {
		return
	}
	m.SetCookie(w, r, s.ID)
	setCSRFCookie(w, r, s.CSRFToken)
}

// SetCookie はセッションクッキーを設定する。
func (m *SessionManager) SetCookie(w http.ResponseWriter, r *http.Request, sessionID string) {
	m.mu.Lock()
	if s, ok := m.sessions[sessionID]; ok {
		s.cookieExpiresAt = time.Now().Add(m.ttl)
		m.sessions[sessionID] = s
	}
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
}

// ClearCookie はセッションクッキーを削除する。
func (m *SessionManager) ClearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func newSessionID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return false
}

// ClientIP は Nginx プロキシ環境を考慮してクライアントIPを返す。
//
// trustedProxy 層（TrustedClientIP）経由で解決する。
// RemoteAddr が信頼プロキシ（loopback / 登録 nginx）のときのみ X-Real-IP を採用し、
// :8765 直結時はヘッダを無視して RemoteAddr を使う。
func ClientIP(r *http.Request) string {
	return TrustedClientIP(r)
}

func sessionCookieName() string {
	if v := heartdesk.Env("HEARTDESK_SESSION_COOKIE_NAME"); v != "" {
		return v
	}
	return defaultSessionCookieName
}
