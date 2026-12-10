package box

import (
	"fmt"
	"io"
	"os"

	"flintwall.org/flintwall/internal/update/release"
)

// MaxReleaseBytes bounds a release file: the staging dataset's quota (platform.md).
const MaxReleaseBytes = 1 << 30

// ReleaseFile is a release as fw-update reads it: its own copy, never the path it was given.
type ReleaseFile interface {
	io.ReaderAt
	io.Closer
}

// openPrivate reads a release file once, into a file of fw-update's own that has no name, so
// nobody else can open, change or replace it, and returns that copy.
// Everything after, the signature, the payload's hash, the extraction and the boot menu, reads the
// copy, so the bytes checked are the bytes installed, whatever happens to the path afterwards.
//
// The path itself is opened without following a link, and refused unless it's a regular file: a
// FIFO would hang fw-update as root, and a device or a directory isn't a release.
func openPrivate(path, dir string) (ReleaseFile, error) {
	src, err := openNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("%s: opening the release file: %w", release.ErrFormat, err)
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %s isn't a regular file (%s)", release.ErrFormat, path, st.Mode().Type())
	}
	if st.Size() > MaxReleaseBytes {
		return nil, fmt.Errorf("%s: %s is %d bytes, over the %d a release may be", release.ErrFormat, path, st.Size(), MaxReleaseBytes)
	}
	dst, err := privateFile(dir)
	if err != nil {
		return nil, fmt.Errorf("making fw-update's own copy of the release in %s: %w", dir, err)
	}
	n, err := io.Copy(dst.File, io.LimitReader(src, MaxReleaseBytes+1))
	if err == nil && n > MaxReleaseBytes {
		err = fmt.Errorf("%s: %s grew past %d bytes while it was read", release.ErrFormat, path, MaxReleaseBytes)
	}
	if err != nil {
		dst.Close()
		return nil, err
	}
	return dst, nil
}

// private is the copy: written once, then only read.
type private struct {
	*os.File
	cleanup func()
}

func (p *private) Close() error {
	err := p.File.Close()
	if p.cleanup != nil {
		p.cleanup()
	}
	return err
}
