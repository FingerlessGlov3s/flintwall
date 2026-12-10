//go:build !linux

package main

import (
	"fmt"
	"io"
)

// The console login and the rescue shell need Linux's terminals and setuid.

func consoleLogin(_, _ string, stderr io.Writer, _ func(string) string) int {
	fmt.Fprintln(stderr, "flint-auth login needs Linux")
	return 1
}

func rescueShell(_ string, stderr io.Writer, _ func(string) string) int {
	fmt.Fprintln(stderr, "flint-auth rescue-shell needs Linux")
	return 1
}

func rescueLog(_ string, _ []string, _, stderr io.Writer, _ func(string) string) int {
	fmt.Fprintln(stderr, "flint-auth rescue-log needs Linux")
	return 1
}
