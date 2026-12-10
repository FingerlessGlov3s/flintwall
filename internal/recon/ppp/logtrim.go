package ppp

import "os"

// trimWhole empties the log if its size is what was read, and leaves it alone if it is more:
// the rest has not been read. The check and the cut are not one step, so a write in between is
// still lost on a file system with no hole punching, and the log is only cut when it is quiet.
func trimWhole(f *os.File, off int64) error {
	st, err := f.Stat()
	if err != nil || st.Size() != off {
		return err
	}
	return f.Truncate(0)
}
