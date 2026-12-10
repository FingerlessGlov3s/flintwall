//go:build linux

package masterkey

import (
	"io/fs"
	"syscall"
)

func fileExposed(fi fs.FileInfo, uid int) bool {
	if fi.Mode().Perm()&0o077 != 0 {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) != uid
}

func rootUID() int { return 0 }
