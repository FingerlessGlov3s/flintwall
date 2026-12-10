//go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// noNewPrivs stops this process and what it starts from gaining privileges through a setuid program: the web
// terminal's CLI runs as the user, and nothing it runs may become more (A-3489). If it can't be set the
// CLI does not run.
func noNewPrivs() {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, "error: the terminal can't be locked down:", err)
		os.Exit(1)
	}
}
