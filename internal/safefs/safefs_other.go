//go:build !linux

package safefs

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Elsewhere (the development machine) nothing runs as another user: these keep the same refusals
// that can be had from the os package, and leave owners alone.

func lstatRegular(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrLink}
	}
	if !fi.Mode().IsRegular() {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegular}
	}
	return nil
}

// ReadFile reads a regular file of at most max bytes, refusing a link at its name.
func ReadFile(path string, max int64) ([]byte, error) {
	if err := lstatRegular(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, &os.PathError{Op: "read", Path: path, Err: ErrTooLarge}
	}
	return b, nil
}

// ReadTail reads at most the last max bytes of a regular file.
func ReadTail(path string, max int64) ([]byte, error) {
	if err := lstatRegular(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > max {
		f.Seek(fi.Size()-max, io.SeekStart)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// WriteFile writes data to path whole, by a fresh file renamed over it.
func WriteFile(path string, data []byte, perm os.FileMode, uid, gid int) error {
	return WriteFileAt(path, data, perm, uid, gid, time.Time{})
}

// WriteFileAt is WriteFile with the file's times set to at, unless at is zero.
func WriteFileAt(path string, data []byte, perm os.FileMode, uid, gid int, at time.Time) error {
	var b [8]byte
	rand.Read(b[:])
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(b[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if !at.IsZero() {
		if err := os.Chtimes(tmp, at, at); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	// Other systems can't rename over a read-only file; Linux can, and does it without this.
	os.Chmod(path, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Create makes a fresh file at path for writing.
func Create(path string, perm os.FileMode, uid, gid int) (*os.File, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
}

// SafeDir says whether dir can be changed only by its owner: elsewhere, always.
func SafeDir(dir string) error { return nil }

// MkdirOwned makes dir with its mode.
func MkdirOwned(dir string, perm os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	return os.Chmod(dir, perm)
}

// Remove removes the file at path.
func Remove(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ChownTree is Linux's: elsewhere nothing is owned by another user, and nothing is changed.
func ChownTree(dir string, remap func(uid, gid uint32) (uint32, uint32, bool)) error {
	return nil
}
