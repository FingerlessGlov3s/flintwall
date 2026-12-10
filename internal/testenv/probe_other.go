//go:build !linux

package testenv

import "errors"

func unshareNetProbe() error { return errors.New("network namespaces exist only on Linux") }
