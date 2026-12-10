//go:build !linux

package mdns

import (
	"context"
	"errors"
	"time"
)

var errNotLinux = errors.New("mdns relay: needs Linux")

func openConn(int) (conn, error) { return nil, errNotLinux }

func oneShot(context.Context, int, int, []byte, time.Duration) ([]answer, error) {
	return nil, errNotLinux
}
