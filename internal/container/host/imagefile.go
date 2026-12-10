package host

import (
	"io"
	"os"
)

// maxImageFile is the most of an image's account file the manager will read. The file is the
// image's or the running container's to write, so it is judged by its descriptor and read through
// a limit, never sized from what it claims.
const maxImageFile = 1 << 20

// readImageFile reads an open file whole if it is a regular file of at most maxImageFile bytes.
// Anything else (a FIFO, a device, a directory, a larger file) reads as absent, and ok is false.
func readImageFile(f *os.File) (b []byte, ok bool) {
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxImageFile {
		return nil, false
	}
	b, err = io.ReadAll(io.LimitReader(f, maxImageFile+1))
	if err != nil || len(b) > maxImageFile {
		return nil, false
	}
	return b, true
}
