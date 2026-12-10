//go:build !linux

package identity

import (
	"errors"
	"os"
)

// OS is the backend for development builds on other systems. It can read the name
// but not set it, so a commit that changes it fails visibly.
type OS struct{}

// Hostname reads the system's hostname.
func (OS) Hostname() (string, error) { return os.Hostname() }

// SetHostname always fails: only Linux is a target.
func (OS) SetHostname(string) error {
	return errors.New("setting the hostname is only supported on Linux")
}
