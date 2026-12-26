package authz

import (
	"os"
	"path/filepath"
	"testing"
)

// 手で直したファイルに書き間違いがあっても、利用者の「禁止」と「非表示」を外さない。
func TestPolicyFilesKeepLastReadableSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HEARTDESK_CONFIG_DIR", dir)
	reset := func() { ResetActionsCache(); ResetCardsCache() }
	reset()
	t.Cleanup(reset)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	expire := func() {
		actionsTenantsCache.expire()
		actionsUserCache.expire()
		cardsTenantsCache.expire()
		cardsUserCache.expire()
	}
	resolve := func() Resolved {
		return Resolve(ResolveInput{
			TenantID: "alpha", Username: "alice",
			AllCardIDs:         []string{"sec-disk", "sec-nginx-log"},
			RoleDefaultActions: map[string]bool{"search_ip": true, "nginx_log": true},
		})
	}
	files := map[string]string{
		"actions_tenants.toml": "[tenants.alpha.actions]\nnginx_log = false\n",
		"actions_user.toml":    "[users.alice]\ndeny = [\"search_ip\"]\n",
		"cards_tenants.toml":   "[tenants.alpha.cards]\nsec-disk = \"hidden\"\n",
		"cards_user.toml":      "[users.alice]\nhide_cards = [\"sec-nginx-log\"]\n",
	}
	check := func(when string) {
		t.Helper()
		got := resolve()
		if got.ActionPermissions["nginx_log"] || got.ActionPermissions["search_ip"] {
			t.Errorf("%s: denied actions became allowed: %v", when, got.ActionPermissions)
		}
		if got.CardModes["sec-disk"] != "hidden" || got.CardModes["sec-nginx-log"] != "hidden" {
			t.Errorf("%s: hidden cards became visible: %v", when, got.CardModes)
		}
	}
	for name, body := range files {
		write(name, body)
	}
	if err := ValidatePolicyFiles(); err != nil {
		t.Fatal(err)
	}
	check("valid files")

	for name, body := range files {
		write(name, body+"[users.bob\n")
	}
	expire()
	check("broken files")

	// 画面から利用者の設定を保存しても、壊れている別のファイルの内容は捨てない。
	write("actions_user.toml", files["actions_user.toml"])
	if err := SetUserDenyActions("bob", []string{"search_ip"}); err != nil {
		t.Fatal(err)
	}
	check("after saving another user")

	// 直せば読み直す。消せば空に戻る。
	for name := range files {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	expire()
	if got := resolve(); !got.ActionPermissions["search_ip"] || got.CardModes["sec-disk"] != "full" {
		t.Errorf("removed files must mean no restrictions: %+v", got)
	}
}
