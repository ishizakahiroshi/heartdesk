package ondemand

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupPathsSameMinute(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 5, 3, 12, 34, 0, 0, time.UTC)
	db, cfg := backupPaths(dir, now)
	db2, cfg2 := backupPaths(dir, now)
	if db == db2 || cfg == cfg2 {
		t.Fatal("backup name reused")
	}
	for _, pair := range [][2]string{{db, cfg}, {db2, cfg2}} {
		name := filepath.Base(pair[0])
		stamp := strings.TrimSuffix(strings.TrimPrefix(name, "mariadb_full_"), ".sql.zst")
		if !strings.HasPrefix(stamp, "20260503_1234_") ||
			pair[0] != filepath.Join(dir, "mariadb_full_"+stamp+".sql.zst") ||
			pair[1] != filepath.Join(dir, "config_"+stamp+".php") {
			t.Fatal("incompatible backup pair")
		}
	}
}

func TestWriteNewBackupPreservesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "previous.sql.zst")
	size, err := writeNewBackup(path, func(f *os.File) error {
		_, err := f.WriteString("first")
		return err
	})
	if err != nil || size != 5 {
		t.Fatalf("first backup: size=%d err=%v", size, err)
	}
	_, err = writeNewBackup(path, func(*os.File) error {
		t.Fatal("opened the previous backup for writing")
		return nil
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected an existing file error, got %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "first" {
		t.Fatal("previous backup lost")
	}
}

func TestWriteNewBackupRemovesFailedOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config_test.php")
	failed := errors.New("copy failed")
	_, err := writeNewBackup(path, func(f *os.File) error {
		if _, err := f.WriteString("partial"); err != nil {
			return err
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial backup left behind")
	}
	if _, err := writeNewBackup(path, func(*os.File) error { return nil }); err == nil {
		t.Fatal("empty backup accepted")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty backup left behind")
	}
}

func TestWriteNewBackupPreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.sql.zst")
	failed := errors.New("dump failed")
	_, err := writeNewBackup(path, func(*os.File) error {
		if err := os.Rename(path, path+".moved"); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
			return err
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("unexpected error: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "other" {
		t.Fatal("replacement lost")
	}
}
