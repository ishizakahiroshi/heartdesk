package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedFrontendScriptOrder(t *testing.T) {
	raw, err := fs.ReadFile(Templates(), "layout.html")
	if err != nil {
		t.Fatal(err)
	}
	previous := -1
	for _, marker := range []string{"/js/shared_utils.js", "/js/shared.js", "/js/card_runtime.js", "/js/card_refresh.js", "/js/card_jump.js", "{{range .CardJSModules}}", "/js/monitor_page.js"} {
		index := strings.Index(string(raw), marker)
		if index < 0 || index < previous {
			t.Fatalf("missing or reordered script: %s", marker)
		}
		previous = index
	}
}

func TestEmbeddedButtonsHaveExplicitType(t *testing.T) {
	buttons := regexp.MustCompile(`(?is)<button\b[^>]*>`)
	typeAttribute := regexp.MustCompile(`(?i)\s+type\s*=`)
	err := fs.WalkDir(Templates(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		raw, err := fs.ReadFile(Templates(), path)
		if err != nil {
			return err
		}
		for _, tag := range buttons.FindAllString(string(raw), -1) {
			if !typeAttribute.MatchString(tag) {
				t.Errorf("%s: button has no explicit type", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestButtonTypeAttributeDoesNotAcceptDataType(t *testing.T) {
	typeAttribute := regexp.MustCompile(`(?i)\s+type\s*=`)
	for _, tag := range []string{`<button>`, `<button data-type="button">`, `<button x-type="button">`} {
		if typeAttribute.MatchString(tag) {
			t.Fatalf("non-type attribute accepted as an explicit button type: %s", tag)
		}
	}
	for _, tag := range []string{`<button type="button">`, `<button TYPE = "submit">`} {
		if !typeAttribute.MatchString(tag) {
			t.Fatalf("explicit type rejected: %s", tag)
		}
	}
}

// 監視ボードの通知設定には、送る処理の無い項目（連絡の途絶・負荷）のスイッチを出さない。
// 保存してある値を消さないよう、wall.js が名前で読み書きする欄はすべて残す。
func TestWallSettingsFormOffersOnlyNotificationsThatAreSent(t *testing.T) {
	page, err := fs.ReadFile(Templates(), "wall.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := fs.ReadFile(Static(), "js/wall.js")
	if err != nil {
		t.Fatal(err)
	}
	form := string(page)
	form = form[strings.Index(form, `<form id="wall-settings-form"`):]
	form = form[:strings.Index(form, "</form>")]
	for _, row := range regexp.MustCompile(`(?s)<label class="wall-toggle-row">.*?</label>`).FindAllString(form, -1) {
		for _, name := range []string{"notify_offline", "notify_high_load_or_long_ai"} {
			if strings.Contains(row, `name="`+name+`"`) {
				t.Errorf("the settings offer %s, but nothing sends it", name)
			}
		}
	}
	names := regexp.MustCompile(`\bf\.([a-z_]+)\.(?:checked|value) = [^;]*\bs\.`).FindAllStringSubmatch(string(script), -1)
	if len(names) < 10 {
		t.Fatalf("found only %d settings fields in wall.js", len(names))
	}
	for _, m := range names {
		if !strings.Contains(form, `name="`+m[1]+`"`) {
			t.Errorf("wall.js reads the field %s, but the form does not have it", m[1])
		}
	}
}

// 設定を読めない利用者のページでは、設定のボタンが最初から hidden になっている。wall.js は画面を
// 切り替えるたびに hidden を付け直すので、最初に隠れていたボタンを出さないことを、すべての代入で守る。
func TestWallScriptNeverRevealsTheSettingsButton(t *testing.T) {
	raw, err := fs.ReadFile(Static(), "js/wall.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if !strings.Contains(script, "const settingsAllowed = !el.settingsBtn.hidden;") {
		t.Error("wall.js does not remember whether the page hid the settings button")
	}
	assigns := regexp.MustCompile(`settingsBtn\.hidden = ([^;]*);`).FindAllStringSubmatch(script, -1)
	if len(assigns) == 0 {
		t.Fatal("wall.js no longer switches the settings button; update this test")
	}
	for _, m := range assigns {
		if !strings.HasSuffix(m[1], "|| !settingsAllowed") {
			t.Errorf("settingsBtn.hidden = %s can reveal a button that the page hid", m[1])
		}
	}
}
