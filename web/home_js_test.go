package web

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ホームは、今の画面の大きな JS と CSS を読み込まない。返事の文字を HTML として入れない。
func TestHomeStandsAlone(t *testing.T) {
	page, err := fs.ReadFile(Templates(), "home.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shared.js", "shared.css", "shared_utils.js"} {
		if strings.Contains(string(page), name) {
			t.Errorf("home.html loads %s", name)
		}
	}
	script, err := fs.ReadFile(Static(), "js/home.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(string(script), word) {
			t.Errorf("home.js uses %s", word)
		}
	}
	if !strings.Contains(string(script), "'X-Requested-With': 'XMLHttpRequest'") {
		t.Error("home.js does not ask for a 401 when the login has expired")
	}
}

// 返事から出す物を決める所を、node で確かめる。node が無い端末では飛ばす。
func TestHomeDecidesWhatToShow(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found")
	}
	src, err := fs.ReadFile(Static(), "js/home.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
const assert = require('assert');
const now = '2026-12-26T09:10:00+09:00';
assert.equal(clock('2026-12-26T09:05:00+09:00', now), '9:05');
assert.equal(clock('2026-12-22T09:05:00+09:00', now), '12月22日（火）9:05');
assert.equal(clock('', now), '');
assert.equal(later('2026-12-26T23:59:30+09:00', 60), '2026-12-27T00:00:30+09:00');
assert.equal(later('2026-12-26T00:00:30Z', 30), '2026-12-26T00:01:00Z');
assert.deepEqual([30, 60, 3600, 86400].map(agoText), ['1 分以内', '1 分前', '1 時間前', '1 日前']);

const item = (key, kind, state) => ({ key, kind_title: kind, state: state || 'act', alert_rules: ['r_' + kind] });
const ten = Array.from({ length: 10 }, (_, i) => item('a' + i, 'same'));
assert.equal(foldItems(ten).length, 10);
const rows = foldItems([item('s', 'same', 'stopped'), ...ten, item('b', 'other')]);
assert.deepEqual(rows.map((r) => r.length), [1, 10, 1]);
assert.equal(asked(ten[0], ['x', 'r_same']), true);
assert.equal(asked(ten[0], []), false);
const look = (measured_at, title) => JSON.stringify(lookOf({ generated_at: measured_at, checked_at: measured_at, machines: [measured_at], items: [{ title, measured_at }] }));
assert.equal(look('1', 'a'), look('2', 'a'));
assert.notEqual(look('1', 'a'), look('1', 'b'));

const place = (id, label, note) => ({ machine: { id, name: 'host-' + id }, label, note });
assert.deepEqual(unknownTexts([place('1', 'A', 'x'), place('2', 'A', 'x'), place('1', 'B', 'x'), place('1', 'C', 'y')]),
  ['host-1 のA・B。x。', 'host-2 のA。x。', 'host-1 のC。y。']);
assert.deepEqual(unknownTexts([place('1', 'A', 'x'), place('2', 'A', 'x')]), ['host-1、host-2 のA。x。']);

const view = { generated_at: now, valid_sec: 180, checked_at: '2026-12-26T09:08:00+09:00', checked_late: false, machines: [
  { name: 'host-1', last_report: '2026-12-10T08:00:00+09:00', cells: [{ check: 'report', state: 'stopped' }] },
  { name: 'host-2', last_report: now, cells: [{ check: 'report', state: 'ok' }, { check: 'disk', state: 'act' }] } ] };
assert.equal(checkedText(view, now), '最後に確かめた時刻 9:08（2 分前）。');
assert.equal(lateText(view, now), 'host-1だけ、最後の報告が 12月10日（木）8:00 です。');
assert.equal(trouble(null, 0, ''), '');
assert.equal(trouble(null, 0, 'error'), 'lost');
assert.equal(trouble(view, 180, 'error'), '');
assert.equal(trouble(view, 181, ''), 'lost');
assert.equal(trouble(view, 0, 'login'), 'login');
console.log('OK');
`
	path := filepath.Join(t.TempDir(), "home_check.js")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("%v: %s", err, out)
	}
}
