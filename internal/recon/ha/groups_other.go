//go:build !linux

package ha

import (
	"errors"
	"io"
)

// JoinVRRPGroup joins nothing off Linux.
func JoinVRRPGroup(string, int) (io.Closer, int, error) {
	return nil, 0, errors.New("multicast groups are joined on Linux only")
}
