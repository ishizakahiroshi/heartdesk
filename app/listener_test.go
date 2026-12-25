package app

import (
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

type fakeListenEnv struct {
	vars    map[string]string
	unset   []string
	files   map[uintptr]*os.File
	pid     int
	newFile int
}

func (f *fakeListenEnv) env() listenEnv {
	return listenEnv{
		getenv:   func(k string) string { return f.vars[k] },
		unsetenv: func(k string) error { f.unset = append(f.unset, k); delete(f.vars, k); return nil },
		pid:      f.pid,
		newFile: func(fd uintptr, _ string) *os.File {
			f.newFile++
			return f.files[fd]
		},
	}
}

func TestSystemdListenerNotActivated(t *testing.T) {
	f := &fakeListenEnv{vars: map[string]string{}, pid: 100}
	l, ok, err := systemdListener(f.env())
	if l != nil || ok || err != nil {
		t.Fatalf("no LISTEN_PID: got listener=%v ok=%v err=%v", l, ok, err)
	}
	if len(f.unset) != 0 || f.newFile != 0 {
		t.Fatalf("must not touch anything: unset=%v newFile=%d", f.unset, f.newFile)
	}
}

// LISTEN_PID が別のプロセスのときは、自分宛てではないので使わず、環境変数も消さない（sd_listen_fds(3)）。
func TestSystemdListenerOtherProcess(t *testing.T) {
	f := &fakeListenEnv{vars: map[string]string{"LISTEN_PID": "99", "LISTEN_FDS": "1"}, pid: 100}
	_, ok, err := systemdListener(f.env())
	if ok || err != nil {
		t.Fatalf("other pid: ok=%v err=%v", ok, err)
	}
	if len(f.unset) != 0 || f.newFile != 0 {
		t.Fatalf("must leave another process's sockets alone: unset=%v newFile=%d", f.unset, f.newFile)
	}
}

// heartdesk は 1 つの口で待つので、2 つ以上や読めない数は設定の誤りとして止める（どれかを当て推量で使わない）。
func TestSystemdListenerWrongCount(t *testing.T) {
	for _, fds := range []string{"0", "2", "x", ""} {
		f := &fakeListenEnv{vars: map[string]string{"LISTEN_PID": "100", "LISTEN_FDS": fds}, pid: 100}
		_, ok, err := systemdListener(f.env())
		if ok || err == nil {
			t.Fatalf("LISTEN_FDS=%q: ok=%v err=%v, want an error", fds, ok, err)
		}
		if f.newFile != 0 {
			t.Fatalf("LISTEN_FDS=%q: must not open a descriptor", fds)
		}
		if !slices.Contains(f.unset, "LISTEN_PID") || !slices.Contains(f.unset, "LISTEN_FDS") {
			t.Fatalf("LISTEN_FDS=%q: the variables must be removed, unset=%v", fds, f.unset)
		}
	}
}

func TestSystemdListenerDescriptorNotOpen(t *testing.T) {
	f := &fakeListenEnv{vars: map[string]string{"LISTEN_PID": "100", "LISTEN_FDS": "1"}, pid: 100, files: map[uintptr]*os.File{}}
	if _, ok, err := systemdListener(f.env()); ok || err == nil {
		t.Fatalf("closed descriptor: ok=%v err=%v, want an error", ok, err)
	}
}

// systemd が渡した口（ここではテストで開いた口）を、設定の住所の代わりに使い、つないで受け取れる。
func TestListenUsesSocketPassedBySystemd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("net.FileListener is not supported on Windows; systemd socket activation is Linux only")
	}
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	file, err := held.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeListenEnv{
		vars:  map[string]string{"LISTEN_PID": strconv.Itoa(4242), "LISTEN_FDS": "1", "LISTEN_FDNAMES": "sab.socket"},
		pid:   4242,
		files: map[uintptr]*os.File{systemdListenFDsStart: file},
	}

	l, err := listen("127.0.0.1:1", f.env())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.Addr().String() != held.Addr().String() {
		t.Fatalf("listener addr = %s, want the passed socket %s", l.Addr(), held.Addr())
	}
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, still := f.vars[k]; still {
			t.Fatalf("%s must be removed after use", k)
		}
	}

	// 受け取る前につないだ要求も、断られずに口で待ち、あとで受け取れる（入れ替えの間の要求と同じ）
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial before accept: %v", err)
	}
	defer conn.Close()
	accepted, err := l.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	accepted.Close()
}

func TestListenWithoutSystemd(t *testing.T) {
	f := &fakeListenEnv{vars: map[string]string{}, pid: 100}
	l, err := listen("127.0.0.1:0", f.env())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if f.newFile != 0 {
		t.Fatal("without systemd variables the server listens on its own address")
	}
}
