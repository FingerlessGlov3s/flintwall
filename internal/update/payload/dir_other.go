//go:build !linux

package payload

import "errors"

const oNoFollow = 0

var errLinux = errors.New("needs Linux")

func mknod(string, Entry) error  { return errLinux }
func finish(string, Entry) error { return nil }

func checkOne(string, Entry, bool) []string { return []string{"verifying a tree needs Linux"} }
