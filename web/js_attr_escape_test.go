package web

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// on* 属性（onclick など）の中の JS 文字列へ値を入れるときは、escapeJsAttr（JS 文字列として逃がしてから
// HTML 属性として逃がす）を通す。escapeHtml だけでは属性値の文字参照が復号されて JS 文字列を抜けられ、
// escapeJsString だけでは " が属性を閉じる。
var (
	// '...onclick="foo(\'' + X + '\')"...' の形
	jsAttrSingle = regexp.MustCompile(`\\'' \+ ([^+]+?) \+ '\\'`)
	// "...onclick=\"foo('" + X + "')\"..." の形
	jsAttrDouble = regexp.MustCompile(`'" \+ ([^+]+?) \+ "'`)
	onAttr       = regexp.MustCompile(`on[a-z]+=`)
	safeJsExpr   = regexp.MustCompile(`^(escapeJsAttr\(.*\)|ipJs\d*)$`)
	ipJsAssign   = regexp.MustCompile(`\bipJs\d*\s*=\s*([^,;]+)`)
)

func TestInlineHandlerStringsUseEscapeJsAttr(t *testing.T) {
	checked := 0
	err := fs.WalkDir(Static(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".js") {
			return nil
		}
		raw, err := fs.ReadFile(Static(), path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(raw), "\n") {
			for _, m := range ipJsAssign.FindAllStringSubmatch(line, -1) {
				if !strings.HasPrefix(strings.TrimSpace(m[1]), "escapeJsAttr(") {
					t.Errorf("%s:%d: ipJs must be assigned from escapeJsAttr: %s", path, i+1, strings.TrimSpace(m[0]))
				}
			}
			// 属性値を組み立てる行と、loginHistoryRowToggleAttrs などへ渡す式の行を見る。
			if !onAttr.MatchString(line) && !strings.Contains(line, "RowToggleAttrs(") {
				continue
			}
			for _, re := range []*regexp.Regexp{jsAttrSingle, jsAttrDouble} {
				for _, m := range re.FindAllStringSubmatch(line, -1) {
					checked++
					expr := strings.TrimSpace(m[1])
					if !safeJsExpr.MatchString(expr) {
						t.Errorf("%s:%d: value in an inline handler JS string must use escapeJsAttr: %s", path, i+1, expr)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no inline handler strings found; the pattern no longer matches the sources")
	}
}

// escapeJsAttr の出力を、ブラウザと同じ順（属性値の文字参照の復号 → JS の文字列リテラル）で読み戻し、
// 元の値に戻ること・属性や文字列を抜けないことを確かめる。node が無い端末では飛ばす。
func TestEscapeJsAttrRoundTrip(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found")
	}
	src, err := fs.ReadFile(Static(), "js/shared_utils.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
var payloads = ["203.0.113.1", "a');x();//", "x\" onmouseover=y z=\"", "a&#39;);x();//", "a\\');x();//", "</script><b>", "a\nb", " "];
if (typeof escapeJsAttr !== 'function') { console.log('MISSING'); process.exit(3); }
for (var i = 0; i < payloads.length; i++) {
	var p = payloads[i];
	var attr = escapeJsAttr(p);
	if (/["<>]/.test(attr)) { console.log('RAW-META ' + i); process.exit(4); }
	var decoded = attr.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
	var got = (new Function("return '" + decoded + "';"))();
	if (got !== p) { console.log('MISMATCH ' + i); process.exit(5); }
}
console.log('OK');
`
	path := filepath.Join(t.TempDir(), "escape_js_attr_check.js")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, path)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("escapeJsAttr round trip failed: %v: %s", err, out)
	}
}
