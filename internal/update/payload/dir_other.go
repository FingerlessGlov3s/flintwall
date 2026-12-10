//go:build !linux

package payload

import "errors"

const oNoFollow = 0

var errLinux = errors.New("needs Linux")

func mknod(string, Entry) error                                { return errLinux }
func finish(string, Entry, func(string, int, int) error) error { return nil }

func checkOne(string, Entry, bool) []string { return []string{"verifying a tree needs Linux"} }
