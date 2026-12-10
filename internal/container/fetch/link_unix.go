//go:build unix

package fetch

import (
	"os"
	"syscall"
)

// nonBlock keeps the open of a FIFO the child put in a file's place from waiting for a writer that
// will never come.
const (
	noFollow = syscall.O_NOFOLLOW
	nonBlock = syscall.O_NONBLOCK
)

// singleLink holds the child to a file of its own making: one with another link could be a file it
// doesn't own, hardlinked in.
func singleLink(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 1
}
