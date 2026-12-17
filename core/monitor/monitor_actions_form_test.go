package monitor

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// newMultipartRequest は画面側の JS と同じ形（FormData を fetch の body に渡す）の
// POST を作る。content-type は multipart/form-data になる。
func newMultipartRequest(t *testing.T, values map[string]string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range values {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField(%s): %v", k, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/?api=save_alert_rules", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// TestParseActionForm_Multipart は multipart/form-data の値が r.Form に載ることを見る。
// これが落ちると通知設定カードの保存が「しきい値が不正です」で全滅する
// （multipart の値を ParseForm だけで受けると空になる問題の回帰検査）。
func TestParseActionForm_Multipart(t *testing.T) {
	req := newMultipartRequest(t, map[string]string{
		"action":                              "save_alert_rules",
		"alert_rules[memory_high][threshold]": "85",
		"alert_rules[memory_high][enabled]":   "1",
	})

	if err := parseActionForm(req); err != nil {
		t.Fatalf("parseActionForm: %v", err)
	}
	if got := req.Form.Get("alert_rules[memory_high][threshold]"); got != "85" {
		t.Errorf("threshold = %q, want %q", got, "85")
	}
	if got := req.Form.Get("alert_rules[memory_high][enabled]"); got != "1" {
		t.Errorf("enabled = %q, want %q", got, "1")
	}
}

// TestParseActionForm_Urlencoded は従来の urlencoded も引き続き受けられることを見る。
func TestParseActionForm_Urlencoded(t *testing.T) {
	body := "alert_rules%5Bmemory_high%5D%5Bthreshold%5D=90&ban_ips%5B%5D=192.0.2.1"
	req := httptest.NewRequest(http.MethodPost, "/?api=save_alert_rules", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if err := parseActionForm(req); err != nil {
		t.Fatalf("parseActionForm: %v", err)
	}
	if got := req.Form.Get("alert_rules[memory_high][threshold]"); got != "90" {
		t.Errorf("threshold = %q, want %q", got, "90")
	}
	if got := req.Form["ban_ips[]"]; len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("ban_ips[] = %v, want [192.0.2.1]", got)
	}
}

// TestParseActionForm_AfterEarlierParseForm は CSRF 検証などが先に r.ParseForm() を
// 呼んで r.Form を非 nil にしていても、multipart の値が拾えることを見る。
// この順序が実際の経路（auth.VerifyCSRF → action handler）で起きる。
func TestParseActionForm_AfterEarlierParseForm(t *testing.T) {
	req := newMultipartRequest(t, map[string]string{
		"alert_rules[disk_high][threshold]": "92",
	})

	// 先行して呼ばれた側を再現する。multipart なので body は読まれず r.Form は空になる。
	_ = req.ParseForm()
	if got := req.Form.Get("alert_rules[disk_high][threshold]"); got != "" {
		t.Fatalf("前提が崩れている: ParseForm だけで値が取れてしまった (%q)", got)
	}

	if err := parseActionForm(req); err != nil {
		t.Fatalf("parseActionForm: %v", err)
	}
	if got := req.Form.Get("alert_rules[disk_high][threshold]"); got != "92" {
		t.Errorf("threshold = %q, want %q", got, "92")
	}
}

// postRecipientsForm は通知先の保存（save_alert_recipients）を urlencoded で送る。
func postRecipientsForm(t *testing.T, cfg *config.AppConfig, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/?api=save_alert_recipients", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	(&Handler{appCfg: cfg}).actionSaveAlertRecipients(rec, req)
	return rec
}

// TestActionSaveAlertRecipients_RejectsTooMany は通知先の番号が上限以上の入力を、
// 保存処理へ進まずに 400 で拒否することを見る（番号の分だけ領域を確保しない）。
func TestActionSaveAlertRecipients_RejectsTooMany(t *testing.T) {
	for _, idx := range []string{"100", "1000000"} {
		cfg := newPersistConfig(t)
		form := url.Values{}
		form.Set("recipients["+idx+"][name]", "Ops")
		form.Set("recipients["+idx+"][email]", "ops@example.com")

		rec := postRecipientsForm(t, cfg, form)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("idx=%s: status = %d, want %d", idx, rec.Code, http.StatusBadRequest)
		}
		if f := readSavedRules(t, cfg); len(f.Recipients) != 1 || f.Recipients[0].Email != "ops@example.com" || f.Recipients[0].ID != "1" {
			t.Errorf("idx=%s: a rejected request must not change the saved recipients, got %+v", idx, f.Recipients)
		}
	}
}

// TestActionSaveAlertRecipients_AcceptsLastIndex は上限のすぐ下の番号（99）は受け付けることを見る。
func TestActionSaveAlertRecipients_AcceptsLastIndex(t *testing.T) {
	cfg := newPersistConfig(t)
	idx := strconv.Itoa(maxAlertRecipients - 1)
	form := url.Values{}
	form.Set("recipients["+idx+"][name]", "Dev")
	form.Set("recipients["+idx+"][email]", "dev@example.com")

	rec := postRecipientsForm(t, cfg, form)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	if f := readSavedRules(t, cfg); len(f.Recipients) != 1 || f.Recipients[0].Email != "dev@example.com" {
		t.Fatalf("recipients = %+v, want only dev@example.com", f.Recipients)
	}
}

// TestActionSaveAlertRecipients_KeepsRuleSelection は、画面が送る形（FormData＝multipart）の
// recipients[<idx>][rules][<ruleId>] が、受信者ごとのルールの選択として保存されることを見る。
// 選択の無い受信者は rules を持たない（nil・空は「全ルールを受け取る」）。
func TestActionSaveAlertRecipients_KeepsRuleSelection(t *testing.T) {
	cfg := newPersistConfig(t)
	req := newMultipartRequest(t, map[string]string{
		"action":                                "save_alert_recipients",
		"recipients[0][id]":                     "1",
		"recipients[0][name]":                   "Ops",
		"recipients[0][email]":                  "ops@example.com",
		"recipients[0][enabled]":                "1",
		"recipients[0][rules][memory_high]":     "1",
		"recipients[0][rules][agent_silent]":    "1",
		"recipients[0][rules][no_such_rule]":    "1", // 画面が出さない ID は捨てる
		"recipients[1][name]":                   "Dev",
		"recipients[1][email]":                  "dev@example.com",
		"recipients[1][enabled]":                "1",
		"recipients[1][rules][disk_high]":       "0", // チェックボックスの値（"1"）以外は選択に数えない
		"recipients[1][rules][account_lockout]": "1", // 画面が扱わないルールも受け付けない
	})
	rec := httptest.NewRecorder()

	(&Handler{appCfg: cfg}).actionSaveAlertRecipients(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("status = %d body = %s, want 200 and ok", rec.Code, rec.Body.String())
	}
	f := readSavedRules(t, cfg)
	if len(f.Recipients) != 2 {
		t.Fatalf("recipients = %+v, want 2", f.Recipients)
	}
	ops, dev := f.Recipients[0], f.Recipients[1]
	if ops.Email != "ops@example.com" || len(ops.Rules) != 2 || !ops.Rules["memory_high"] || !ops.Rules["agent_silent"] {
		t.Errorf("ops = %+v, want rules memory_high and agent_silent only", ops)
	}
	if dev.Email != "dev@example.com" || dev.Rules != nil {
		t.Errorf("dev = %+v, want no rules (receives every rule)", dev)
	}

	// 選択の無い受信者は、ファイルに rules を書かない（internal/alerts は無い・空を「全ルール」と読む）。
	var raw struct {
		Recipients []map[string]json.RawMessage `json:"recipients"`
	}
	if err := json.Unmarshal([]byte(mustReadFile(t, cfg.Alerts.RulesFile)), &raw); err != nil {
		t.Fatal(err)
	}
	if _, has := raw.Recipients[1]["rules"]; has {
		t.Errorf("recipient without a selection wrote rules: %s", raw.Recipients[1]["rules"])
	}

	// 画面は保存した選択を読み直して、同じチェックを付ける（往復で保たれる）。
	card := GetNotificationRulesCardData(cfg)
	if len(card.Recipients) != 2 || !card.Recipients[0].Rules["memory_high"] || card.Recipients[0].Rules["disk_high"] {
		t.Errorf("card recipients = %+v, want the saved selection back", card.Recipients)
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
