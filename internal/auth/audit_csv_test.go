package auth

import (
	"bytes"
	"encoding/csv"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/audit"
)

// /admin/audit-log?export=csv も Monitor 側と同じく、数式として解釈されうるセルを無害化する。
func TestExportAuditCSVEscapesFormulaCells(t *testing.T) {
	rows := []audit.Event{{
		Time:    "2026-01-02T03:04:05+09:00",
		Event:   "LOGIN_FAILED",
		User:    "=hyperlink(\"https://example.com/\",\"x\")",
		IP:      "198.51.100.7",
		Query:   "+sum(1,2)",
		Result:  "fail",
		Message: "@synthetic",
	}}
	rec := httptest.NewRecorder()
	(&HTTPHandler{}).exportAuditCSV(rec, rows)

	body := bytes.TrimPrefix(rec.Body.Bytes(), []byte{0xEF, 0xBB, 0xBF})
	records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}
	for i, cell := range records[1] {
		if cell == "" {
			continue
		}
		switch cell[0] {
		case '=', '+', '-', '@':
			t.Fatalf("column %d (%s) starts with a formula character: %q", i, records[0][i], cell)
		}
	}
	if got := records[1][2]; !strings.HasPrefix(got, "'=") {
		t.Fatalf("user cell = %q, want prefixed with a quote", got)
	}
}
