//go:build !linux

package masterkey

import "io/fs"

// Off Linux the modes and owners mean nothing the box relies on, so nothing is reported.
func fileExposed(fs.FileInfo, int) bool { return false }

func rootUID() int { return 0 }
