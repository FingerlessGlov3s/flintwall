//go:build !linux

package bootsteps

import (
	"errors"
	"io"
)

// OpenDevice has no consoles to open off Linux.
func OpenDevice(dev string) (io.WriteCloser, error) {
	return nil, errors.New("no console devices here")
}
