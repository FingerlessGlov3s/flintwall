//go:build !linux

package netattach

import (
	"errors"
	"time"
)

// Run needs Linux.
func Run([]Step) error { return errors.New("network attachment needs Linux") }

// WaitUsable needs Linux.
func WaitUsable(string, time.Duration) error { return errors.New("network attachment needs Linux") }

// Sweep needs Linux.
func Sweep(func(string) bool) (Swept, error) { return Swept{}, nil }
