//go:build linux

package identity

import (
	"os"
	"syscall"
)

// OS is the real backend.
type OS struct{}

// Hostname reads the kernel's hostname.
func (OS) Hostname() (string, error) { return os.Hostname() }

// SetHostname sets the kernel's hostname.
func (OS) SetHostname(name string) error { return syscall.Sethostname([]byte(name)) }
