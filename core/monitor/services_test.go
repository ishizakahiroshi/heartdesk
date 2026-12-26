package monitor

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestNextcloudOCCArgsRunsAsWWWData(t *testing.T) {
	got := nextcloudOCCArgs("maintenance:mode", "--on")
	want := []string{"-n", "-u", "www-data", "/usr/bin/php", "/var/www/nextcloud/occ", "maintenance:mode", "--on"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("nextcloudOCCArgs() = %#v, want %#v", got, want)
	}
}

// go が入っていないサーバー（作った実行ファイルだけを置く本番機）でも、ほかのサービスの版は出す。
func TestGetVersionsWithoutGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell scripts as fake commands")
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"nginx":   "echo 'nginx version: nginx/1.2.3' >&2",
		"mariadb": "echo 'mariadb from 11.4.2-MariaDB'",
		"go":      "exit 127",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HEARTDESK_BASE_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	got := getVersions()
	if got["nginx"] != "1.2.3" || got["mariadb"] != "11.4.2" {
		t.Fatalf("versions = %v, want nginx 1.2.3 and mariadb 11.4.2", got)
	}
}
