package ondemand

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

// Nextcloud のメンテナンス表示を、何も入れ替えていない失敗では戻し、
// 残っているかどうかを状態ファイルへ実際のとおりに書く。
func TestAptUpgradeMaintenanceModeAfterEachOutcome(t *testing.T) {
	cases := []struct {
		name     string
		failing  string // この文字列を含むコマンドを失敗させる
		wantOff  bool
		wantLeft bool
		wantErr  bool
	}{
		{name: "success", wantOff: true},
		{name: "maintenance on fails", failing: "--on", wantErr: true},
		{name: "apt-get update fails", failing: "apt-get update", wantOff: true, wantErr: true},
		{name: "upgrade fails halfway", failing: "-y upgrade", wantLeft: true, wantErr: true},
		{name: "maintenance off fails", failing: "--off", wantOff: true, wantLeft: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			t.Setenv("HEARTDESK_BASE_DIR", base)
			if err := heartdesk.ConfigureOperationalIdentity(&heartdesk.OperationalIdentityConfig{AptUpdateLockPath: filepath.Join(base, "apt.lock")}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = heartdesk.ConfigureOperationalIdentity(nil) })
			origOCC := occScriptPath
			occScriptPath = filepath.Join(base, "occ")
			t.Cleanup(func() { occScriptPath = origOCC })
			if err := os.WriteFile(occScriptPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			calls := installFakeAptExec(t, func(c recordedCmd) (string, int) {
				if tc.failing != "" && strings.Contains(c.line(), tc.failing) {
					return "synthetic failure\n", 100
				}
				return "", 0
			})

			err := RunAptUpgradeManaged(context.Background(), nil, "upgrade")
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
			off := false
			for _, c := range *calls {
				off = off || strings.Contains(c.line(), "maintenance:mode --off")
			}
			if off != tc.wantOff {
				t.Errorf("maintenance:mode --off called = %v, want %v", off, tc.wantOff)
			}
			raw, readErr := os.ReadFile(defaultAptStatePath())
			if readErr != nil {
				t.Fatal(readErr)
			}
			var state aptState
			if err := json.Unmarshal(raw, &state); err != nil {
				t.Fatal(err)
			}
			if state.MaintenanceLeft != tc.wantLeft {
				t.Errorf("maintenance_left_on = %v, want %v", state.MaintenanceLeft, tc.wantLeft)
			}
		})
	}
}

// 失敗が続いても、控えが間に入っても、入れ替えが途中の Nextcloud は開けない。
// 入れ替えが途中でなければ、次に成功した更新か控えが必ず開ける（閉じたまま残さない）。
func TestMaintenanceStaysOnOnlyWhilePackagesAreHalfInstalled(t *testing.T) {
	const (
		upgrade = "upgrade"
		backup  = "backup"
		killed  = "backup killed" // 控えが途中で止められ、後始末をしない
		open    = "somebody opens"
		shut    = "somebody shuts"
		repair  = "somebody repairs dpkg"
	)
	type step struct {
		do      string
		failing string // この文字列を含むコマンドを失敗させる
		locked  bool   // -y upgrade は、何も入れ替えずに失敗する（ほかの更新が dpkg を使っているなど）
		wantOn  bool   // 終わったあと、実際にメンテナンス中か
	}
	half := step{do: upgrade, failing: "-y upgrade", wantOn: true}
	cases := map[string][]step{
		"update fails after a half upgrade":  {half, {do: upgrade, failing: "apt-get update", wantOn: true}, {do: upgrade}},
		"occ fails after a half upgrade":     {half, {do: upgrade, failing: "--on", wantOn: true}, {do: backup, wantOn: true}, {do: upgrade}},
		"backup after a half upgrade":        {half, {do: backup, wantOn: true}, {do: backup, wantOn: true}, {do: upgrade}, {do: backup}},
		"repaired by hand, then backup":      {half, {do: repair, wantOn: true}, {do: backup}},
		"repaired and opened, backup killed": {half, {do: repair, wantOn: true}, {do: open}, {do: backup}, {do: killed, wantOn: true}, {do: backup}},
		"upgrade fails without replacing":    {{do: upgrade, failing: "-y upgrade", locked: true, wantOn: true}, {do: backup}},
		"off fails, then backup":             {{do: upgrade, failing: "--off", wantOn: true}, {do: backup}},
		"off fails, then upgrade":            {{do: upgrade, failing: "--off", wantOn: true}, {do: upgrade}},
		"backup killed, then backup":         {{do: killed, wantOn: true}, {do: backup}},
		"backup killed, then upgrade":        {{do: killed, wantOn: true}, {do: upgrade, failing: "apt-get update", wantOn: true}, {do: upgrade}},
		"update fails, then backup":          {{do: upgrade, failing: "apt-get update"}, {do: backup}},
		"shut by hand":                       {{do: shut, wantOn: true}, {do: upgrade, failing: "apt-get update", wantOn: true}, {do: upgrade}},
	}
	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			host := newMaintenanceTestHost(t)
			for i, s := range steps {
				host.failing, host.locked = s.failing, s.locked
				switch s.do {
				case upgrade:
					err := RunAptUpgradeManaged(context.Background(), nil, "upgrade")
					if (err != nil) != (s.failing != "") {
						t.Errorf("step %d: err = %v", i+1, err)
					}
					if state := readState(defaultAptStatePath()); state.MaintenanceLeft != host.on {
						t.Errorf("step %d: maintenance_left_on = %v, but the mode is %v", i+1, state.MaintenanceLeft, host.on)
					}
				case backup:
					release := holdMaintenance(context.Background(), io.Discard, func(string, string) {})
					if !host.on {
						t.Errorf("step %d: the backup runs with maintenance mode off", i+1)
					}
					release()
				case killed:
					_ = holdMaintenance(context.Background(), io.Discard, func(string, string) {})
				case open, shut:
					host.on = s.do == shut
				case repair:
					host.half = false
				}
				if host.on != s.wantOn {
					t.Fatalf("step %d (%s, failing %q): maintenance mode = %v, want %v", i+1, s.do, s.failing, host.on, s.wantOn)
				}
			}
		})
	}
}

// 更新と関係のない壊れたパッケージがあるホストでも、控えは必ず開ける。前の控えが途中で止まって
// 閉じたままのときも、人が閉めたときも同じ。
func TestBackupOpensNextcloudDespiteAnUnrelatedBrokenPackage(t *testing.T) {
	host := newMaintenanceTestHost(t)
	host.half = true
	for _, closed := range []string{"open", "a killed backup", "somebody"} {
		switch closed {
		case "a killed backup":
			_ = holdMaintenance(context.Background(), io.Discard, func(string, string) {})
		case "somebody":
			host.on = true
		}
		holdMaintenance(context.Background(), io.Discard, func(string, string) {})()
		if host.on {
			t.Fatalf("before = %s: Nextcloud stays closed after a backup that succeeded", closed)
		}
	}
}

// 控えの間に更新が始まり、入れ替えの途中で失敗したら、控えの後始末は表示を戻さない。
func TestBackupKeepsMaintenanceWhenAnUpgradeFailsMeanwhile(t *testing.T) {
	host := newMaintenanceTestHost(t)
	release := holdMaintenance(context.Background(), io.Discard, func(string, string) {})
	host.failing = "-y upgrade"
	if err := RunAptUpgradeManaged(context.Background(), nil, "upgrade"); err == nil {
		t.Fatal("the synthetic upgrade did not fail")
	}
	release()
	if !host.on {
		t.Error("the backup opened a half-upgraded Nextcloud")
	}
}

func TestAnyHalfInstalled(t *testing.T) {
	for statuses, want := range map[string]bool{
		"":                      false,
		"ii \nrc \nhi \nun \n":  false,
		"ii \niW \nit \n":       false, // トリガーの待ちだけなら、入れ替えは済んでいる
		"ii \niF \nii \n":       true,
		"iU \n":                 true,
		"iHR\n":                 true,
		"iiR\n":                 true,
		"ii \npH \n":            true,
		"no packages found\n\n": false,
	} {
		if got := anyHalfInstalled(statuses); got != want {
			t.Errorf("anyHalfInstalled(%q) = %v, want %v", statuses, got, want)
		}
	}
}

// maintenanceTestHost は、occ・apt-get・dpkg の代わりをするホスト。
type maintenanceTestHost struct {
	on      bool   // Nextcloud がメンテナンス中
	half    bool   // 入れ替えが途中のパッケージがある
	failing string // この文字列を含むコマンドを失敗させる
	locked  bool   // -y upgrade は、何も入れ替えずに失敗する
}

func newMaintenanceTestHost(t *testing.T) *maintenanceTestHost {
	t.Helper()
	useMaintenanceTestHost(t)
	h := &maintenanceTestHost{}
	installFakeAptExec(t, func(c recordedCmd) (string, int) {
		failed := h.failing != "" && strings.Contains(c.line(), h.failing)
		if strings.Contains(c.line(), "-y upgrade") && !(failed && h.locked) {
			h.half = failed
		}
		if failed {
			return "synthetic failure\n", 100
		}
		return fakeMaintenanceMode(&h.on, c.line()), 0
	})
	origCmd, origHalf := runMaintenanceCmd, packagesHalfInstalled
	t.Cleanup(func() { runMaintenanceCmd, packagesHalfInstalled = origCmd, origHalf })
	runMaintenanceCmd = func(_ context.Context, w io.Writer, name string, args ...string) error {
		_, _ = io.WriteString(w, fakeMaintenanceMode(&h.on, name+" "+strings.Join(args, " ")))
		return nil
	}
	packagesHalfInstalled = func(context.Context) bool { return h.half }
	return h
}

// useMaintenanceTestHost は、occ があり、状態ファイルの置き場が空のホストを用意する。
func useMaintenanceTestHost(t *testing.T) {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HEARTDESK_BASE_DIR", base)
	if err := heartdesk.ConfigureOperationalIdentity(&heartdesk.OperationalIdentityConfig{AptUpdateLockPath: filepath.Join(base, "apt.lock")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = heartdesk.ConfigureOperationalIdentity(nil) })
	origOCC := occScriptPath
	occScriptPath = filepath.Join(base, "occ")
	t.Cleanup(func() { occScriptPath = origOCC })
	if err := os.WriteFile(occScriptPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeMaintenanceMode は occ maintenance:mode の代わりをする（文は Nextcloud の Mode.php と同じ）。
func fakeMaintenanceMode(on *bool, line string) string {
	was := *on
	switch {
	case strings.Contains(line, "maintenance:mode --on"):
		*on = true
		if was {
			return "Maintenance mode already enabled\n"
		}
		return "Maintenance mode enabled\n"
	case strings.Contains(line, "maintenance:mode --off"):
		*on = false
		if !was {
			return "Maintenance mode already disabled\n"
		}
		return "Maintenance mode disabled\n"
	}
	return ""
}
