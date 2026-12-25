package app

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
)

// systemdListenFDsStart is the first file descriptor that systemd passes with
// socket activation (sd_listen_fds(3): SD_LISTEN_FDS_START).
const systemdListenFDsStart = 3

// listenEnv is what listen needs from the process, so that tests can replace it.
type listenEnv struct {
	getenv   func(string) string
	unsetenv func(string) error
	pid      int
	newFile  func(fd uintptr, name string) *os.File
}

func processListenEnv() listenEnv {
	return listenEnv{getenv: os.Getenv, unsetenv: os.Unsetenv, pid: os.Getpid(), newFile: os.NewFile}
}

// listen returns the listening socket for the server. When systemd started the
// process with socket activation, it uses the socket that systemd holds, so that
// requests that arrive while the service is being replaced wait in that socket
// instead of being refused. Otherwise it listens on addr itself.
func listen(addr string, env listenEnv) (net.Listener, error) {
	l, ok, err := systemdListener(env)
	if err != nil {
		return nil, err
	}
	if ok {
		if got := l.Addr().String(); got != addr {
			log.Printf("listening on the socket passed by systemd (%s); the configured address %s is not used", got, addr)
		} else {
			log.Printf("listening on the socket passed by systemd (%s)", got)
		}
		return l, nil
	}
	return net.Listen("tcp", addr)
}

// systemdListener follows sd_listen_fds(3): the sockets are for this process only
// when LISTEN_PID is its process ID. heartdesk serves one address, so it expects
// exactly one socket and treats any other count as a configuration error rather
// than guessing. The variables are removed after use so that child processes do
// not take them as their own.
func systemdListener(env listenEnv) (net.Listener, bool, error) {
	pidValue := env.getenv("LISTEN_PID")
	if pidValue == "" {
		return nil, false, nil
	}
	pid, err := strconv.Atoi(pidValue)
	if err != nil || pid != env.pid {
		return nil, false, nil
	}
	defer func() {
		for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			_ = env.unsetenv(name)
		}
	}()
	count, err := strconv.Atoi(env.getenv("LISTEN_FDS"))
	if err != nil || count != 1 {
		return nil, false, fmt.Errorf("systemd socket activation: expected 1 socket, LISTEN_FDS=%q", env.getenv("LISTEN_FDS"))
	}
	f := env.newFile(systemdListenFDsStart, "systemd-socket")
	if f == nil {
		return nil, false, fmt.Errorf("systemd socket activation: file descriptor %d is not open", systemdListenFDsStart)
	}
	defer f.Close() // net.FileListener keeps its own duplicate
	l, err := net.FileListener(f)
	if err != nil {
		return nil, false, fmt.Errorf("systemd socket activation: %w", err)
	}
	return l, true, nil
}
