//go:build !linux

package efi

import "errors"

func freeBytes(string) (int64, error) { return 0, errors.New("free space needs Linux") }

// syncPath does nothing here: an ESP is only written on Linux, and tests elsewhere fake a failing
// sync through ESP.Sync.
func syncPath(string) error { return nil }
