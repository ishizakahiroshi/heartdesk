package csvsafe

import "testing"

func TestCellPrefixesFormulaStarts(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"=1+1", "'=1+1"},
		{"+1", "'+1"},
		{"-1", "'-1"},
		{"@example", "'@example"},
		// 表計算ソフトは先頭のタブと CR を読み飛ばしてから式として解釈することがあるので、同じく無害にする。
		{"\t=1", "'\t=1"},
		{"\r=1", "'\r=1"},
		{"\t", "'\t"},
		{"plain", "plain"},
		{"", ""},
		{" =1", " =1"},
		{"'already", "'already"},
	} {
		if got := Cell(tc.in); got != tc.want {
			t.Fatalf("Cell(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}
