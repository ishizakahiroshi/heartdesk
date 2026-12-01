package web

import (
	"fmt"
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
	// 属性の中の JS 文字列を開いて値をつなぐ所（上の 2 つの形の始まり）。始まりの数だけ
	// 上の形で読めないときは、連結（a + b）や行をまたぐ組み立てで検査を素通りしている。
	jsAttrSingleOpen = regexp.MustCompile(`\\'' \+`)
	jsAttrDoubleOpen = regexp.MustCompile(`'" \+`)
)

// handlerLines は on* 属性や RowToggleAttrs( を含む行を返す。行末が + で終わる（次の行へ式が続く）
// ときは、続く行をつないで 1 つの式として返す。
func handlerLines(src string) []struct {
	no   int
	text string
} {
	lines := strings.Split(src, "\n")
	var out []struct {
		no   int
		text string
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if !onAttr.MatchString(line) && !strings.Contains(line, "RowToggleAttrs(") {
			continue
		}
		text := line
		j := i
		for strings.HasSuffix(strings.TrimSpace(lines[j]), "+") && j+1 < len(lines) {
			j++
			text = strings.TrimRight(text, " \t\r") + " " + strings.TrimSpace(lines[j])
		}
		out = append(out, struct {
			no   int
			text string
		}{i + 1, text})
	}
	return out
}

// inlineHandlerProblems は 1 つの JS ファイルの中の、on* 属性の JS 文字列へ入る値の問題を返す。
// checked は形どおりに読めた値の数。
func inlineHandlerProblems(path, src string) (problems []string, checked int) {
	for i, line := range strings.Split(src, "\n") {
		for _, m := range ipJsAssign.FindAllStringSubmatch(line, -1) {
			if !strings.HasPrefix(strings.TrimSpace(m[1]), "escapeJsAttr(") {
				problems = append(problems, fmt.Sprintf("%s:%d: ipJs must be assigned from escapeJsAttr: %s", path, i+1, strings.TrimSpace(m[0])))
			}
		}
	}
	// 属性値を組み立てる行と、loginHistoryRowToggleAttrs などへ渡す式の行を見る。
	for _, hl := range handlerLines(src) {
		pairs := []struct{ open, full *regexp.Regexp }{{jsAttrSingleOpen, jsAttrSingle}, {jsAttrDoubleOpen, jsAttrDouble}}
		for _, p := range pairs {
			matches := p.full.FindAllStringSubmatch(hl.text, -1)
			for _, m := range matches {
				checked++
				expr := strings.TrimSpace(m[1])
				if !safeJsExpr.MatchString(expr) {
					problems = append(problems, fmt.Sprintf("%s:%d: value in an inline handler JS string must use escapeJsAttr: %s", path, hl.no, expr))
				}
			}
			// 始まりがあるのに上の形で読めない所は、1 つの escapeJsAttr(...) の値にまとめる。
			if opens := len(p.open.FindAllStringIndex(hl.text, -1)); opens > len(matches) {
				problems = append(problems, fmt.Sprintf("%s:%d: inline handler JS string is built in a form this check cannot read (%d unread); pass a single escapeJsAttr(...) value", path, hl.no, opens-len(matches)))
			}
		}
	}
	return problems, checked
}

// 検査そのものが、連結や行をまたぐ組み立てを見逃さないこと（合成の JS で確かめる）。
func TestInlineHandlerCheckCatchesUnreadableForms(t *testing.T) {
	bad := map[string]string{
		"concat-single": `html += '<a onclick="f(\'' + escapeJsAttr(a) + b + '\')">x</a>';`,
		"concat-double": `html += "<a onclick=\"f('" + escapeJsAttr(a) + b + "')\">x</a>";`,
		"split-line":    "html += '<a onclick=\"f(\\'' +\n    escapeHtml(a) + '\\')\">x</a>';",
		"plain-escape":  `html += '<a onclick="f(\'' + escapeHtml(a) + '\')">x</a>';`,
	}
	for name, src := range bad {
		if problems, _ := inlineHandlerProblems(name+".js", src); len(problems) == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
	good := map[string]string{
		"single":     `html += '<a onclick="f(\'' + escapeJsAttr(a) + '\')">x</a>';`,
		"double":     `html += "<a onclick=\"f('" + escapeJsAttr(a) + "')\">x</a>";`,
		"split-line": "html += '<a onclick=\"f(\\'' +\n    escapeJsAttr(a) + '\\')\">x</a>';",
	}
	for name, src := range good {
		problems, checked := inlineHandlerProblems(name+".js", src)
		if len(problems) != 0 || checked != 1 {
			t.Errorf("%s: problems=%v checked=%d, want none and 1", name, problems, checked)
		}
	}
}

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
		problems, n := inlineHandlerProblems(path, string(raw))
		checked += n
		for _, p := range problems {
			t.Error(p)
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
