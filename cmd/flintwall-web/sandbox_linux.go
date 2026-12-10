//go:build linux

package main

import (
	"os"

	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/web"
)

// holdDown puts the process under Landlock and seccomp before it reads a byte from the network (A-3500). The
// web directory (its settings, certificate and key) is read-only, and so is /etc/localtime if there is one,
// for the log's time zone; every other file, and all TCP, is out of reach. The listeners came as inherited
// files and the core is a Unix socket, so none of that is missed.
func holdDown(dir string) error {
	paths := []string{dir}
	// The docs site the image carries, read-only, when it does (A-4373).
	if fi, err := os.Stat(web.DocsRoot); err == nil && fi.IsDir() {
		paths = append(paths, web.DocsRoot)
	}
	if _, err := os.Stat("/etc/localtime"); err == nil {
		paths = append(paths, "/etc/localtime")
	}
	return sandbox.WebHarden(paths, uint32(os.Getpid()))
}
