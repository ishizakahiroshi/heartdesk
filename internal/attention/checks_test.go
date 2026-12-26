package attention

import (
	"slices"
	"testing"
)

func TestChecksKeepTheirNamesAndOrder(t *testing.T) {
	want := []string{"report", "services", "memory", "disk", "disk_full", "load", "updates", "reboot", "cert", "backup", "jobs"}
	got := Checks()
	if !slices.Equal(got, want) {
		t.Fatalf("Checks() = %v, want %v", got, want)
	}
	for _, name := range want {
		if !Known(name) {
			t.Errorf("Known(%q) = false", name)
		}
	}

	// 受け取った側が並べ替えても、元の並びは変わらない。
	slices.Reverse(got)
	if again := Checks(); !slices.Equal(again, want) {
		t.Fatalf("a caller changed the shared list: %v", again)
	}
}

func TestKnownRejectsOtherNames(t *testing.T) {
	for _, name := range []string{"", "Backup", " backup", "backups", "disk-full", "diskfull"} {
		if Known(name) {
			t.Errorf("Known(%q) = true", name)
		}
	}
}
