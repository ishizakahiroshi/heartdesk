// Package csvsafe は、CSV の書き出しで共通に使う数式インジェクション対策と BOM を持つ。
// core/monitor の各 export と、auth・audit の監査 CSV が同じ規則で書くための小さな package。
package csvsafe

// BOM は UTF-8 の BOM（Excel 互換）。書き換えないこと。
var BOM = []byte{0xEF, 0xBB, 0xBF}

// Cell は CSV インジェクション対策（= + - @ とタブ・CR の先頭に ' を前置）をした値を返す。
// 表計算ソフトは先頭のタブや CR を読み飛ばしてから式として解釈することがあるため、それも対象にする。
func Cell(s string) string {
	if len(s) == 0 {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
