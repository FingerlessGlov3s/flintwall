//go:build linux

package testenv

import (
	"runtime"
	"syscall"
)

func unshareNetProbe() error {
	done := make(chan error, 1)
	go func() {
		// The thread is left locked when the goroutine ends, so Go discards it with its new namespace
		// instead of running other goroutines in it.
		runtime.LockOSThread()
		done <- syscall.Unshare(syscall.CLONE_NEWNET)
	}()
	return <-done
}
