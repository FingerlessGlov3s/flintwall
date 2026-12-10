//go:build linux

package bird

import (
	"fmt"
	"io/fs"
	"syscall"
)

// statOwner is a file's owner and group as numbers.
func statOwner(fi fs.FileInfo) (string, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%d:%d", st.Uid, st.Gid), true
}
