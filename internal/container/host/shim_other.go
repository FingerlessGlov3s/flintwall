//go:build !linux

package host

import "errors"

// RunShim needs Linux.
func RunShim(ShimArgs) error { return errors.New("the shim needs Linux") }
