//go:build !linux

package ppp

import "os"

// trimLog cuts the log only if it holds nothing but what was read.
func trimLog(path string, off int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return trimWhole(f, off)
}
