package auth

import (
	"os"
	"path/filepath"
	"testing"
)

// 実行中に手で足した行が検証で弾かれる状態で、ほかの利用者の表示名やパスワードを変えても、
// users.toml を書き直して手で足した行を消さない（書き込みを止めてエラーを返す）。
func TestMutateDoesNotRewriteUsersFileWithInvalidRow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.toml")
	initial := `
[[users]]
id = "alice"
username = "alice"
name = "Alice"
password_hash = "bcrypt$dummy"
role = "vendor_staff"
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &UserStore{path: path, users: map[string]User{}}
	if _, ok := s.GetUser("alice"); !ok {
		t.Fatalf("alice missing after initial load")
	}

	// 手で新しい行を足す。password_hash に bcrypt$ を付け忘れている（検証で弾かれる）。
	edited := initial + `
[[users]]
id = "bob"
username = "bob"
name = "Bob"
password_hash = "$2b$10$syntheticsyntheticsyntheticsyntheticsyntheticsynthet"
role = "tenant_user"
`
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateName("alice", "Alice Renamed"); err == nil {
		t.Fatalf("UpdateName succeeded while users.toml has an invalid row; want an error")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != edited {
		t.Fatalf("users.toml was rewritten while it had an invalid row:\n%s", got)
	}
}

// 読み込めない（存在しない以外の理由の）ときも、キャッシュだけで書き直さない。
func TestMutateDoesNotRewriteWhenUsersFileUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.toml")
	// ディレクトリを users.toml として指すと、ReadFile が IsNotExist 以外で失敗する。
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil || os.IsNotExist(err) {
		t.Skip("fixture did not make users.toml unreadable on this platform")
	}
	s := &UserStore{path: path, users: map[string]User{
		"alice": {ID: "alice", Username: "alice", Name: "Alice", PasswordHash: "bcrypt$dummy", Role: string(RoleVendorStaff)},
	}}
	if err := s.UpdateName("alice", "Alice Renamed"); err == nil {
		t.Fatalf("UpdateName succeeded while users.toml could not be read; want an error")
	}
}

// 正しい行だけのときは、これまでどおり書き込める。
func TestMutateStillWritesValidUsersFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.toml")
	initial := `
[[users]]
id = "alice"
username = "alice"
name = "Alice"
password_hash = "bcrypt$dummy"
role = "vendor_staff"
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &UserStore{path: path, users: map[string]User{}}
	if err := s.UpdateName("alice", "Alice Renamed"); err != nil {
		t.Fatalf("UpdateName: %v", err)
	}
	u, ok := s.GetUser("alice")
	if !ok || u.Name != "Alice Renamed" {
		t.Fatalf("alice = %+v, want renamed", u)
	}
}
