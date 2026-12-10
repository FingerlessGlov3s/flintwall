//go:build linux

package bootsteps

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenDevice opens /dev/<dev> for a write that doesn't block, and doesn't make it the opener's
// controlling terminal.
func OpenDevice(dev string) (io.WriteCloser, error) {
	if dev == "" || strings.ContainsAny(dev, "/") {
		return nil, errors.New("not a device name: " + dev)
	}
	return os.OpenFile("/dev/"+dev, os.O_WRONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
}
