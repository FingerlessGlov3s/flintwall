//go:build linux

package daemon

import (
	"io/fs"
	"net"
	"sync"
	"syscall"
)

var umaskMu sync.Mutex

// listenUnixMode binds a unix socket that is created with its final mode, so there is no moment when
// it is open to any local account (A-1496). The umask is the process's, so it is held only across the
// bind, which the daemon does at start before it serves anything.
func listenUnixMode(path string, mode fs.FileMode) (net.Listener, error) {
	umaskMu.Lock()
	old := syscall.Umask(int(0o777 &^ mode.Perm()))
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	umaskMu.Unlock()
	return l, err
}
