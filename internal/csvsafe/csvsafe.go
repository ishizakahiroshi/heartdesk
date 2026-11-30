// Package csvsafe は、CSV の書き出しで共通に使う数式インジェクション対策と BOM を持つ。
// core/monitor の各 export と、auth・audit の監査 CSV が同じ規則で書くための小さな package。
package csvsafe

// BOM は UTF-8 の BOM（Excel 互換）。書き換えないこと。
var BOM = []byte{0xEF, 0xBB, 0xBF}

// Cell は CSV インジェクション対策（= + - @ 先頭に ' を前置）をした値を返す。
func Cell(s string) string {
	if len(s) == 0 {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	return s
}
