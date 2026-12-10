//go:build !linux

package listeners

import "errors"

// Read needs Linux's sock_diag.
func Read() ([]Socket, error) {
	return nil, errors.New("listening sockets are read from Linux's sock_diag")
}
