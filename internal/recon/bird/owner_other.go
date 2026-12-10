//go:build !linux

package bird

import "io/fs"

func statOwner(fs.FileInfo) (string, bool) { return "", false }
