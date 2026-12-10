//go:build !unix

package accounts

import "os"

// makeHome makes a home directory. Ownership is Linux's business, and only tests run here.
func makeHome(dir string, _, _ int, _ func(string, int, int) error) error {
	return os.MkdirAll(dir, 0o700)
}
