//go:build !linux

// Command flintwall-ctr is the containers component's manager, which runs on Linux only.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "flintwall-ctr runs on Linux only")
	os.Exit(1)
}
