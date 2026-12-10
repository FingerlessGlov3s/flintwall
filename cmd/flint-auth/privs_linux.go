//go:build linux

package main

import (
	"os"
	"syscall"
)

// setuidRun reports whether this run was given root by the file's setuid bit.
func setuidRun() bool { return os.Geteuid() == 0 && os.Getuid() != 0 }

// dropPrivileges goes back to the real ids, for good: saved ids too, so nothing can regain root.
func dropPrivileges() error {
	gid, uid := os.Getgid(), os.Getuid()
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return err
	}
	return syscall.Setresuid(uid, uid, uid)
}
