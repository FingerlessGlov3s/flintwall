//go:build !linux

package box

import (
	"os"
	"path/filepath"
)

// openNoFollow, off Linux, is for the tests: a plain open, then openPrivate's own checks.
func openNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrInvalid}
	}
	return os.Open(path)
}

// privateFile, off Linux, is a file in a directory of its own, removed at Close. A box is Linux,
// where the copy has no name at all.
func privateFile(dir string) (*private, error) {
	d, err := os.MkdirTemp(dir, ".fw-update-")
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(d, "release"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		os.RemoveAll(d)
		return nil, err
	}
	return &private{File: f, cleanup: func() { os.RemoveAll(d) }}, nil
}
