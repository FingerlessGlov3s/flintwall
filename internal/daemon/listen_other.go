//go:build !linux

package daemon

import (
	"io/fs"
	"net"
)

// listenUnixMode binds the socket; off Linux there is no umask to bind it under.
func listenUnixMode(path string, _ fs.FileMode) (net.Listener, error) {
	return net.Listen("unix", path)
}
