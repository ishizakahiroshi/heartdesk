package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ishizakahiroshi/heartdesk/internal/vendorsvc/store/migrations"
)

// migrationNameRe はマイグレーションファイル名の命名規則（3桁連番 + アンダースコア）。
var migrationNameRe = regexp.MustCompile(`^\d{3}_`)

// MigrateUp は schema_version テーブルを使い、未適用の SQL マイグレーションを順次実行する。
// 冪等であり、何度呼んでも安全。1ファイル = 1トランザクション。
func MigrateUp(db *sql.DB) error {
	// schema_version テーブルを作成（存在しない場合のみ）
	const createVersion = `CREATE TABLE IF NOT EXISTS schema_version (
		version    INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT (datetime('now'))
	);`
	if _, err := db.Exec(createVersion); err != nil {
		return fmt.Errorf("store.MigrateUp: create schema_version: %w", err)
	}

	// 現在の最大バージョンを取得
	var currentVersion int
	row := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`)
	if err := row.Scan(&currentVersion); err != nil {
		return fmt.Errorf("store.MigrateUp: get current version: %w", err)
	}

	// embed.FS から *.sql ファイルを列挙
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("store.MigrateUp: readdir migrations: %w", err)
	}

	// ファイル名昇順でソート（001_, 002_, ...）
	var sqlFiles []fs.DirEntry
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			sqlFiles = append(sqlFiles, e)
		}
	}
	sort.Slice(sqlFiles, func(i, j int) bool {
		return sqlFiles[i].Name() < sqlFiles[j].Name()
	})

	for _, entry := range sqlFiles {
		name := entry.Name()
		// 命名規則（3桁連番 + "_"）を強制する。違反は明示エラーにして気づけるようにする。
		if !migrationNameRe.MatchString(name) {
			return fmt.Errorf("store.MigrateUp: migration file %q violates naming convention (expected ^\\d{3}_)", name)
		}
		// ファイル名先頭3桁をバージョンとして解釈（例: "001_initial.sql" → 1）
		fileVersion, err := strconv.Atoi(name[:3])
		if err != nil {
			return fmt.Errorf("store.MigrateUp: parse version from %q: %w", name, err)
		}

		// 適用済みはスキップ
		if fileVersion <= currentVersion {
			continue
		}

		// SQL ファイルを読み込む
		content, err := migrations.FS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("store.MigrateUp: read %q: %w", name, err)
		}

		if strings.HasPrefix(string(content), foreignKeysOffDirective) {
			if err := applyMigrationWithoutForeignKeys(db, name, string(content), fileVersion); err != nil {
				return err
			}
			continue
		}

		// トランザクション内で実行
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("store.MigrateUp: begin tx for %q: %w", name, err)
		}

		if _, err := tx.Exec(string(content)); err != nil {
			tx.Rollback() //nolint:errcheck
			return fmt.Errorf("store.MigrateUp: exec %q: %w", name, err)
		}

		if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (?)`, fileVersion); err != nil {
			tx.Rollback() //nolint:errcheck
			return fmt.Errorf("store.MigrateUp: insert version %d: %w", fileVersion, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store.MigrateUp: commit %q: %w", name, err)
		}
	}

	return nil
}

// foreignKeysOffDirective を 1 行目に持つマイグレーションは、外部キーを止めた 1 本の接続で当てる。
// 表を作り直して CHECK を変えるときに使う（SQLite は CHECK をその場で変えられない）。
// 外部キーを効かせたまま行を移すと、親の無い古い行が 1 つあるだけで移行が止まり、起動できなくなるため
// （SQLite の「表の作り直し」の手順: 外部キーを止める → トランザクション → 作り直し → コミット → 戻す）。
const foreignKeysOffDirective = "-- heartdesk:migrate foreign_keys=off"

// applyMigrationWithoutForeignKeys は、1 本の接続で外部キーを止め、マイグレーションと版の記録を
// 1 つのトランザクションで当てる。終わったら（失敗しても）外部キーを戻し、戻せなければその接続を捨てる
// （外部キーの止まった接続をプールへ返さないため）。
func applyMigrationWithoutForeignKeys(db *sql.DB, name, content string, fileVersion int) (err error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store.MigrateUp: conn for %q: %w", name, err)
	}
	defer func() {
		if _, rerr := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`); rerr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			if err == nil {
				err = fmt.Errorf("store.MigrateUp: restore foreign_keys after %q: %w", name, rerr)
			}
		}
		_ = conn.Close()
	}()

	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("store.MigrateUp: foreign_keys off for %q: %w", name, err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.MigrateUp: begin tx for %q: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx, content); err != nil {
		tx.Rollback() //nolint:errcheck
		return fmt.Errorf("store.MigrateUp: exec %q: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?)`, fileVersion); err != nil {
		tx.Rollback() //nolint:errcheck
		return fmt.Errorf("store.MigrateUp: insert version %d: %w", fileVersion, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.MigrateUp: commit %q: %w", name, err)
	}
	return nil
}
