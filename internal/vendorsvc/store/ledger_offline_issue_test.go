package store_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store"
	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store/migrations"
)

func strPtr(s string) *string { return &s }

// Q31 / U4-B6: 台帳は、オフライン発行を offline_issue という別の種類で残せる。
func TestLedgerAcceptsOfflineIssue(t *testing.T) {
	s := openTestDB(t)
	ctx := context.Background()
	if err := s.Ledger.AppendLedger(ctx, "alpha", store.LedgerEntry{
		Action:  "offline_issue",
		AgentID: "alpha-host-1",
		JTI:     strPtr("synthetic-jti-1"),
		KID:     strPtr("synthetic-kid-1"),
	}); err != nil {
		t.Fatalf("AppendLedger(offline_issue): %v", err)
	}
	got, err := s.Ledger.GetByJTI(ctx, "alpha", "synthetic-jti-1")
	if err != nil || got == nil || got.Action != "offline_issue" {
		t.Fatalf("GetByJTI = %+v, %v; want the offline_issue row", got, err)
	}
	// 種類の制約そのものは残す（知らない種類は入らない）。
	if err := s.Ledger.AppendLedger(ctx, "alpha", store.LedgerEntry{Action: "bogus", AgentID: "alpha-host-1"}); err == nil {
		t.Fatal("unknown action was accepted; the CHECK constraint must remain")
	}
}

// Q31: 001 だけを当てた古い vendor.db を開くと、行・ID の続き・索引を保ったまま offline_issue を許す形へ移る。
// 外部キーの親が無い古い行（外部キーが一部の接続でしか効いていなかった頃の行）があっても、移行で止まらない。
func TestLedgerOfflineIssueMigrationKeepsExistingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vendor.db")
	ctx := context.Background()

	// 001 だけを当てた DB を作る（外部キーは既定の OFF のまま）。
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := migrations.FS.ReadFile("001_initial.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now')))`,
		string(initial),
		`INSERT INTO schema_version (version) VALUES (1)`,
		`INSERT INTO tenants (id, name, type, created_at, updated_at) VALUES ('alpha', 'alpha', 'monitor_owned', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO license_ledger (tenant_id, agent_id, action, key_prefix, issued_at) VALUES ('alpha', 'alpha-host-1', 'issue', 'alpha.alpha-host-1.', '2026-01-01T00:00:00Z')`,
		`INSERT INTO license_ledger (tenant_id, agent_id, action, reason, issued_at) VALUES ('alpha', 'alpha-host-1', 'revoke', 'synthetic', '2026-01-02T00:00:00Z')`,
		`INSERT INTO license_ledger (tenant_id, agent_id, action, issued_at) VALUES ('orphan', 'orphan-host-1', 'issue', '2026-01-03T00:00:00Z')`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("prepare v1 db: %v", err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := vendorsvc.OpenDB(path)
	if err != nil {
		t.Fatalf("OpenDB (migration from v1): %v", err)
	}
	t.Cleanup(func() { db.Close() })

	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM license_ledger`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("ledger rows after migration = %d, want 3", rows)
	}
	var prefix, reason string
	if err := db.QueryRow(`SELECT key_prefix FROM license_ledger WHERE id = 1`).Scan(&prefix); err != nil || prefix != "alpha.alpha-host-1." {
		t.Fatalf("row 1 key_prefix = %q, %v", prefix, err)
	}
	if err := db.QueryRow(`SELECT reason FROM license_ledger WHERE id = 2`).Scan(&reason); err != nil || reason != "synthetic" {
		t.Fatalf("row 2 reason = %q, %v", reason, err)
	}

	lst := store.NewLedgerStore(db)
	if err := lst.AppendLedger(ctx, "alpha", store.LedgerEntry{Action: "offline_issue", AgentID: "alpha-host-2", JTI: strPtr("synthetic-jti-2"), KID: strPtr("synthetic-kid-2")}); err != nil {
		t.Fatalf("AppendLedger(offline_issue) after migration: %v", err)
	}
	var newID int64
	if err := db.QueryRow(`SELECT id FROM license_ledger WHERE jti = 'synthetic-jti-2'`).Scan(&newID); err != nil {
		t.Fatal(err)
	}
	if newID <= 3 {
		t.Fatalf("new row id = %d, want > 3 (AUTOINCREMENT must continue after the old rows)", newID)
	}

	for _, idx := range []string{"idx_ledger_tenant_time", "idx_ledger_jti", "idx_ledger_action_time"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ? AND tbl_name = 'license_ledger'`, idx).Scan(&n); err != nil || n != 1 {
			t.Fatalf("index %s on license_ledger: count = %d, %v", idx, n, err)
		}
	}
	var tmp int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'license_ledger_new'`).Scan(&tmp); err != nil || tmp != 0 {
		t.Fatalf("temporary table left behind: %d, %v", tmp, err)
	}

	// 移行のあとも、どの接続でも外部キーが効いている。
	conns := make([]*sql.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		var fk int
		if err := c.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("conn %d: foreign_keys = %d, %v; want 1", i, fk, err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}

	// もう一度開いても、移行を二度当てない。
	db.Close()
	again, err := vendorsvc.OpenDB(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()
	if err := again.QueryRow(`SELECT COUNT(*) FROM license_ledger`).Scan(&rows); err != nil || rows != 4 {
		t.Fatalf("rows after reopen = %d, %v; want 4", rows, err)
	}
}
