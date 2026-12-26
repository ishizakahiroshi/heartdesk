package ondemand

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// このテストの実行ファイルの写しを sudo・zstd という名前で PATH に置き、外部コマンドの代わりにする。
func init() {
	switch strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") {
	case "sudo": // mariadb-dump の代わり。パイプの容量よりずっと多く書く。
		chunk := bytes.Repeat([]byte("x"), 64<<10)
		for i := 0; i < 160; i++ {
			if _, err := os.Stdout.Write(chunk); err != nil {
				os.Exit(1)
			}
		}
		os.Exit(0)
	case "zstd":
		if os.Getenv("HEARTDESK_TEST_ZSTD_FAILS") == "1" { // 書き込み先のディスクが一杯になったのと同じ形
			_, _ = io.CopyN(io.Discard, os.Stdin, 1024)
			os.Exit(1)
		}
		_, _ = io.Copy(os.Stdout, os.Stdin)
		os.Exit(0)
	}
}

func installFakeDumpCommands(t *testing.T) {
	t.Helper()
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"sudo", "zstd"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		if err := os.WriteFile(filepath.Join(dir, name), self, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func TestRunDumpZstdWritesTheWholeDump(t *testing.T) {
	installFakeDumpCommands(t)
	out := filepath.Join(t.TempDir(), "dump.zst")
	if err := runDumpZstd(context.Background(), io.Discard, out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(160 * 64 << 10); info.Size() != want {
		t.Fatalf("size = %d, want %d", info.Size(), want)
	}
}

// zstd が先に落ちたら、mariadb-dump を待ち続けずに失敗を返す
// （待ち続けると、Nextcloud がメンテナンス表示のまま残る）。
func TestRunDumpZstdReturnsWhenZstdFailsFirst(t *testing.T) {
	installFakeDumpCommands(t)
	t.Setenv("HEARTDESK_TEST_ZSTD_FAILS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := runDumpZstd(ctx, io.Discard, filepath.Join(t.TempDir(), "dump.zst"))
	if ctx.Err() != nil {
		t.Fatal("runDumpZstd did not return until the context was canceled")
	}
	if err == nil || !strings.Contains(err.Error(), "zstd") {
		t.Fatalf("err = %v, want the zstd failure", err)
	}
}
