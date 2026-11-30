package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

const (
	totpDigits = 6
	totpPeriod = 30
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret は Base32 形式の秘密鍵を生成する。
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return b32.EncodeToString(raw), nil
}

// verifyTOTP は TOTP コードを検証する（±window ステップ許容）。
//
// パッケージ内限定（package-private）。
// 外部はリプレイ防止カウンタを記録する Manager 経由（Verify / EnableAfterVerify）を使う。
// 本関数はカウンタを記録しないため、auth パッケージ内の補助用途に限定する。
//
//nolint:unused // Manager 経由統一により現状未使用。素の検証ロジックの内部リファレンスとして残す。
func verifyTOTP(secret, code string, now time.Time, window int) bool {
	_, ok := verifyTOTPCounter(secret, code, now, window)
	return ok
}

// verifyTOTPCounter は一致した HOTP カウンタ値と検証成否を返す。
// リプレイ防止（使用済みカウンタの拒否）のため、一致したカウンタを呼び出し元へ返す。
func verifyTOTPCounter(secret, code string, now time.Time, window int) (int64, bool) {
	secret = strings.TrimSpace(strings.ToUpper(secret))
	code = strings.TrimSpace(code)
	if secret == "" || len(code) != totpDigits {
		return 0, false
	}
	key, err := b32.DecodeString(secret)
	if err != nil || len(key) == 0 {
		return 0, false
	}
	counter := now.Unix() / totpPeriod
	for i := -window; i <= window; i++ {
		c := counter + int64(i)
		if code == hotpCode(key, c) {
			return c, true
		}
	}
	return 0, false
}

func hotpCode(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := int(sum[len(sum)-1] & 0x0f)
	value := (int(sum[offset])&0x7f)<<24 |
		(int(sum[offset+1])&0xff)<<16 |
		(int(sum[offset+2])&0xff)<<8 |
		(int(sum[offset+3]) & 0xff)
	mod := value % 1000000
	return fmt.Sprintf("%06d", mod)
}

// TOTPProvisioningURI は authenticator 用 otpauth URI を返す。
func TOTPProvisioningURI(issuer, username, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = CurrentIdentity().TOTPIssuer
	}
	label := url.PathEscape(issuer + ":" + username)
	q := url.Values{}
	q.Set("secret", strings.TrimSpace(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

type totpEntry struct {
	Secret  string
	Enabled bool
	// LastCounter はリプレイ防止用に受理済みの最大 HOTP カウンタを保持する。
	LastCounter int64
}

// TOTPManager は 2FA 状態を保持し、config/totp.toml（0600）に永続化する。
// 永続化により、プロセス再起動で 2FA が静かに無効化される問題を防ぐ。
type TOTPManager struct {
	mu    sync.RWMutex
	users map[string]totpEntry
	path  string
	// loadErr は totp.toml が在るのに読めなかった・解釈できなかったときの理由。
	// nil 以外のあいだは、誰の 2FA も外さず（IsEnabled は true・Verify は false）、
	// ファイルへの書き戻しもしない（読めなかった利用者の秘密鍵を消さないため）。
	loadErr error
}

var (
	totpOnce sync.Once
	totpMgr  *TOTPManager
)

// DefaultTOTPManager は共有 TOTP マネージャを返す。
func DefaultTOTPManager() *TOTPManager {
	totpOnce.Do(func() {
		totpMgr = &TOTPManager{
			users: map[string]totpEntry{},
			path:  heartdesk.Path("config/totp.toml"),
		}
		totpMgr.mu.Lock()
		totpMgr.loadLocked()
		totpMgr.mu.Unlock()
	})
	return totpMgr
}

// --- 永続化（config/totp.toml） ---

type totpPersistRow struct {
	Username    string `toml:"username"`
	Secret      string `toml:"secret"`
	Enabled     bool   `toml:"enabled"`
	LastCounter int64  `toml:"last_counter"`
}

type totpPersistFile struct {
	Users []totpPersistRow `toml:"users"`
}

// readTOTPFile は totp.toml を読む。ファイルが無いのは正常（空の状態）として nil を返す。
// それ以外の読み込み・解釈の失敗はエラーにする。
func readTOTPFile(path string) (totpPersistFile, error) {
	var f totpPersistFile
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return f, nil
		}
		return f, fmt.Errorf("read %s: %w", path, err)
	}
	if err := toml.Unmarshal(raw, &f); err != nil {
		return totpPersistFile{}, fmt.Errorf("decode %s: %w", path, err)
	}
	return f, nil
}

// ValidateTOTPFile は起動時に totp.toml が読めるかを確かめる。ファイルが無いのは正常。
// 在るのに読めない・壊れているときはエラーを返す（起動を止めるため）。
func ValidateTOTPFile() error {
	// Path は場所が決まっていないと log.Fatal するので、起動時の確認では PathOrDefault を使う
	// （場所が決まっていれば同じ値になる）。
	if _, err := readTOTPFile(heartdesk.PathOrDefault("config/totp.toml")); err != nil {
		return fmt.Errorf("totp.toml を読めません（2FA の設定を守るため起動を止めます）: %w", err)
	}
	return nil
}

// loadLocked は永続化ファイルから状態を読み込む（mu 保持下で呼ぶ）。
// 未作成は正常。読めない・壊れているときは loadErr に残し、以後は 2FA を外さず書き戻さない。
func (m *TOTPManager) loadLocked() {
	if m.path == "" {
		return
	}
	f, err := readTOTPFile(m.path)
	if err != nil {
		m.loadErr = err
		log.Printf("auth: totp persist load error (2FA fails closed and totp.toml is not rewritten): %v", err)
		return
	}
	for _, r := range f.Users {
		key := strings.TrimSpace(strings.ToLower(r.Username))
		if key == "" {
			continue
		}
		m.users[key] = totpEntry{
			Secret:      strings.TrimSpace(strings.ToUpper(r.Secret)),
			Enabled:     r.Enabled,
			LastCounter: r.LastCounter,
		}
	}
}

// saveLocked は状態を 0600 でアトミックに永続化する（mu 保持下で呼ぶ）。
func (m *TOTPManager) saveLocked() {
	if m.path == "" {
		return
	}
	if m.loadErr != nil {
		// 読めなかった中身を、メモリ上の（欠けた）状態で上書きしない。
		log.Printf("auth: totp persist skipped because totp.toml could not be loaded: %v", m.loadErr)
		return
	}
	f := totpPersistFile{}
	for k, e := range m.users {
		f.Users = append(f.Users, totpPersistRow{
			Username:    k,
			Secret:      e.Secret,
			Enabled:     e.Enabled,
			LastCounter: e.LastCounter,
		})
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(f); err != nil {
		log.Printf("auth: totp persist encode error: %v", err)
		return
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("auth: totp persist mkdir error: %v", err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".totp-*.tmp")
	if err != nil {
		log.Printf("auth: totp persist temp error: %v", err)
		return
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		log.Printf("auth: totp persist write error: %v", err)
		return
	}
	if err := tmp.Close(); err != nil {
		log.Printf("auth: totp persist close error: %v", err)
		return
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		log.Printf("auth: totp persist chmod error: %v", err)
		return
	}
	if err := os.Rename(tmpPath, m.path); err != nil {
		log.Printf("auth: totp persist rename error: %v", err)
		return
	}
	renamed = true
}

// SetSecret はユーザーの秘密鍵を保存する（Enable 指定可能）。
func (m *TOTPManager) SetSecret(username, secret string, enable bool) {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" || strings.TrimSpace(secret) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return
	}
	m.setSecretLocked(key, secret, enable)
}

func (m *TOTPManager) setSecretLocked(key, secret string, enable bool) {
	// 秘密鍵を再設定する場合はリプレイ防止カウンタをリセットする。
	m.users[key] = totpEntry{
		Secret:  strings.TrimSpace(strings.ToUpper(secret)),
		Enabled: enable,
	}
	m.saveLocked()
}

// SetSecretIfNotEnabled は、2FA がまだ有効でない利用者にだけ、有効化前の新しい秘密鍵を置く。
// 2FA が有効なとき（と totp.toml を読めなかったとき）は何もせず false を返す。
// 有効な 2FA を「秘密鍵の生成」で黙って外さないため。
func (m *TOTPManager) SetSecretIfNotEnabled(username, secret string) bool {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" || strings.TrimSpace(secret) == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return false
	}
	if entry, ok := m.users[key]; ok && entry.Enabled {
		return false
	}
	m.setSecretLocked(key, secret, false)
	return true
}

// Get はユーザーの TOTP 設定を返す。
// totp.toml を読めなかったときは、秘密鍵は返さず「有効」として返す（2FA を外さない側へ倒す）。
func (m *TOTPManager) Get(username string) (secret string, enabled bool, ok bool) {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return "", false, false
	}
	m.mu.RLock()
	entry, exists := m.users[key]
	broken := m.loadErr != nil
	m.mu.RUnlock()
	if broken {
		return "", true, true
	}
	if !exists {
		return "", false, false
	}
	return entry.Secret, entry.Enabled, true
}

// IsEnabled はユーザーの TOTP 有効状態を返す。
func (m *TOTPManager) IsEnabled(username string) bool {
	_, enabled, ok := m.Get(username)
	return ok && enabled
}

// Verify はユーザーの TOTP コードを検証する。
// リプレイ防止のため、一致した HOTP カウンタが受理済み最大カウンタ以下なら拒否する
// （RFC 6238: ウィンドウ内の使用済みコードの再利用を不可とする）。
func (m *TOTPManager) Verify(username, code string, now time.Time) bool {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return false
	}
	entry, ok := m.users[key]
	if !ok || !entry.Enabled {
		return false
	}
	counter, valid := verifyTOTPCounter(entry.Secret, code, now, 1)
	if !valid {
		return false
	}
	if counter <= entry.LastCounter {
		// 使用済み（または巻き戻り）カウンタ → リプレイとして拒否
		return false
	}
	entry.LastCounter = counter
	m.users[key] = entry
	m.saveLocked()
	return true
}

// EnableAfterVerify は 2FA 有効化フロー専用の検証＋有効化を 1 操作で行う。
//
// 有効化はまだ Enabled=false の秘密鍵に対して
// 行うため Verify（Enabled 必須）は使えない。本メソッドは未有効の秘密鍵に対して
// verifyTOTPCounter で検証し、成功時に消費カウンタを LastCounter へ記録したうえで
// Enabled=true にする。これにより有効化に使ったコードが直後のログインで再利用できない。
// 素の VerifyTOTP（カウンタ記録なし）を有効化経路から排除するための統一入口。
func (m *TOTPManager) EnableAfterVerify(username, code string, now time.Time) bool {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return false
	}
	entry, ok := m.users[key]
	if !ok || strings.TrimSpace(entry.Secret) == "" {
		return false
	}
	counter, valid := verifyTOTPCounter(entry.Secret, code, now, 1)
	if !valid {
		return false
	}
	if counter <= entry.LastCounter {
		return false
	}
	entry.LastCounter = counter
	entry.Enabled = true
	m.users[key] = entry
	m.saveLocked()
	return true
}

// Disable はユーザーの2FAを無効化する。
func (m *TOTPManager) Disable(username string) {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return
	}
	entry, ok := m.users[key]
	if ok {
		entry.Enabled = false
		m.users[key] = entry
		m.saveLocked()
	}
}

// DisableAfterVerify は、有効な 2FA を、いまの TOTP コードが合ったときだけ無効にする。
// 照合と無効化を同じロックの中で行い、使ったカウンタを LastCounter へ記録する
// （ログインに使ったコードの使い回しや、同じコードでの二重の操作を断る）。
// 2FA が有効でないとき・totp.toml を読めなかったときは何もせず false を返す。
func (m *TOTPManager) DisableAfterVerify(username, code string, now time.Time) bool {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return false
	}
	entry, ok := m.users[key]
	if !ok || !entry.Enabled {
		return false
	}
	counter, valid := verifyTOTPCounter(entry.Secret, code, now, 1)
	if !valid || counter <= entry.LastCounter {
		return false
	}
	entry.LastCounter = counter
	entry.Enabled = false
	m.users[key] = entry
	m.saveLocked()
	return true
}

// Reset はユーザーの2FA情報を削除する。
func (m *TOTPManager) Reset(username string) {
	key := strings.TrimSpace(strings.ToLower(username))
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return
	}
	delete(m.users, key)
	m.saveLocked()
}
