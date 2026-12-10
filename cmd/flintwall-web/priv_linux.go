//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"
)

// prctl numbers, from <linux/prctl.h>.
const prSetNoNewPrivs = 38

// dropPrivileges sets no_new_privs on every thread of the process, and refuses to run as root: the
// core starts it as the web account, whose setuid from root leaves it no capability, and a process
// that finds itself root has been started wrongly.
//
// The flag belongs to a thread, and a thread made afterwards inherits it only from one that has it.
// The Go runtime has made threads before main runs, so a plain prctl would leave some without it.
// AllThreadsSyscall runs the call on all of them (it needs a build without cgo, and fails otherwise,
// which stops the process rather than leaving a gap).
func dropPrivileges() error {
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	if os.Getuid() == 0 {
		return errors.New("running as root: the core starts this as the web account")
	}
	return nil
}
