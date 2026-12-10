//go:build linux

package safefs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func pathErr(op, path string, err error) error { return &os.PathError{Op: op, Path: path, Err: err} }

// openNoFollow opens path with flags, refusing a link at its last component.
func openNoFollow(path string, flags int) (int, error) {
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ELOOP {
		return -1, pathErr("open", path, ErrLink)
	}
	if err != nil {
		return -1, pathErr("open", path, err)
	}
	return fd, nil
}

// regular opens path for reading as a regular file, not a link, FIFO or device. O_NONBLOCK, so a
// FIFO doesn't hold the open.
func regular(path string) (*os.File, int64, error) {
	fd, err := openNoFollow(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, 0, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, 0, pathErr("stat", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, 0, pathErr("open", path, ErrNotRegular)
	}
	return os.NewFile(uintptr(fd), path), st.Size, nil
}

// ReadFile reads a regular file of at most max bytes, refusing a link at its name.
func ReadFile(path string, max int64) ([]byte, error) {
	f, size, err := regular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > max {
		return nil, pathErr("read", path, ErrTooLarge)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, pathErr("read", path, ErrTooLarge)
	}
	return b, nil
}

// ReadTail reads at most the last max bytes of a regular file, refusing a link at its name: for a
// log, whose size nothing bounds.
func ReadTail(path string, max int64) ([]byte, error) {
	f, size, err := regular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > max {
		if _, err := f.Seek(size-max, io.SeekStart); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func randomName(base string) string {
	var b [8]byte
	rand.Read(b[:])
	return "." + base + ".tmp-" + hex.EncodeToString(b[:])
}

// openDir opens a directory, refusing a link at its last component.
func openDir(dir string) (int, error) {
	fd, err := openNoFollow(dir, unix.O_RDONLY|unix.O_DIRECTORY)
	// With O_DIRECTORY, the kernel says a link is not a directory rather than a loop.
	if errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if unix.Lstat(dir, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return -1, pathErr("open", dir, ErrLink)
		}
	}
	return fd, err
}

// own sets an open file's owner, then its mode, as chown clears the set-id bits. -1 leaves the uid or
// gid as it is.
func own(fd int, perm os.FileMode, uid, gid int) error {
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return err
		}
	}
	return unix.Fchmod(fd, uint32(perm.Perm()))
}

// WriteFile writes data to path whole: into a fresh file of a random name in the same directory,
// owner and mode set on its descriptor, synced, and renamed over path. A link at path is replaced,
// never followed. uid and gid -1 leave the file the caller's.
func WriteFile(path string, data []byte, perm os.FileMode, uid, gid int) error {
	return WriteFileAt(path, data, perm, uid, gid, time.Time{})
}

// WriteFileAt is WriteFile with the file's times set to at, on its descriptor, unless at is zero.
func WriteFileAt(path string, data []byte, perm os.FileMode, uid, gid int, at time.Time) error {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	dfd, err := openDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	tmp := randomName(name)
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return pathErr("create", filepath.Join(dir, tmp), err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, tmp))
	fail := func(err error) error {
		f.Close()
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := own(fd, perm, uid, gid); err != nil {
		return fail(pathErr("chown", path, err))
	}
	if !at.IsZero() {
		ts := unix.NsecToTimespec(at.UnixNano())
		if err := unix.UtimesNanoAt(fd, "", []unix.Timespec{ts, ts}, unix.AT_EMPTY_PATH); err != nil {
			return fail(pathErr("chtimes", path, err))
		}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return pathErr("rename", path, err)
	}
	unix.Fsync(dfd)
	return nil
}

// Create makes a fresh file at path for writing, what was there removed first and never followed,
// owner and mode set on its descriptor: a log a daemon is given as its output.
func Create(path string, perm os.FileMode, uid, gid int) (*os.File, error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	dfd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	if err := unix.Unlinkat(dfd, name, 0); err != nil && err != unix.ENOENT {
		return nil, pathErr("remove", path, err)
	}
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, pathErr("create", path, err)
	}
	if err := own(fd, perm, uid, gid); err != nil {
		unix.Close(fd)
		unix.Unlinkat(dfd, name, 0)
		return nil, pathErr("chown", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// safeParent says whether dir can be changed only by root or by this process: owned by one of them,
// and not writable by group or others unless sticky. A link above dir is the system's own business;
// the directory it ends at is what is checked.
func safeParent(dir string) error {
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return pathErr("stat", dir, err)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return pathErr("check", dir, fmt.Errorf("is owned by uid %d: %w", st.Uid, ErrUnsafeParent))
	}
	if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
		return pathErr("check", dir, fmt.Errorf("is mode %04o: %w", st.Mode&0o7777, ErrUnsafeParent))
	}
	return nil
}

// SafeDir says whether dir can be changed only by root or by this process, so what is made in it
// can't be swapped by anyone else.
func SafeDir(dir string) error { return safeParent(dir) }

// MkdirOwned makes dir if it isn't there, then sets its owner and mode on its descriptor. Its parent
// must be one only root or this process can change, so whoever is given dir can't swap it for
// something else. A link at dir is followed only when root made it (in that parent nobody else could)
// and its target passes the same checks; the image's /var/lib/<daemon> are such links.
func MkdirOwned(dir string, perm os.FileMode, uid, gid int) error {
	return mkdirOwned(filepath.Clean(dir), perm, uid, gid, 0)
}

func mkdirOwned(dir string, perm os.FileMode, uid, gid, depth int) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	if err := safeParent(parent); err != nil {
		return err
	}
	if err := unix.Mkdir(dir, uint32(perm.Perm())); err != nil && err != unix.EEXIST {
		return pathErr("mkdir", dir, err)
	}
	fd, err := openDir(dir)
	if errors.Is(err, ErrLink) && depth == 0 {
		var st unix.Stat_t
		if lerr := unix.Lstat(dir, &st); lerr != nil {
			return pathErr("lstat", dir, lerr)
		}
		if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return pathErr("open", dir, fmt.Errorf("is a link owned by uid %d: %w", st.Uid, ErrUnsafeParent))
		}
		target, rerr := filepath.EvalSymlinks(dir)
		if rerr != nil {
			// A dangling link: make what it names.
			to, lerr := os.Readlink(dir)
			if lerr != nil {
				return rerr
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(parent, to)
			}
			target = to
		}
		return mkdirOwned(target, perm, uid, gid, depth+1)
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := own(fd, perm, uid, gid); err != nil {
		return pathErr("chown", dir, err)
	}
	return nil
}

// Remove removes the file at path, a link itself rather than what it names.
func Remove(path string) error {
	err := unix.Unlink(path)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return pathErr("remove", path, err)
	}
	return nil
}

// ChownTree walks dir and gives each entry the owner remap chooses, by descriptor: a directory is
// opened without following a link and its entries are looked at and changed relative to it, so a name
// swapped for a link while the walk runs is never followed, and no path is resolved twice. dir itself
// must not be a link. remap gets an entry's owner and says what it becomes and whether to change it:
// an entry it leaves alone is not touched, which makes a walk that stopped half way safe to run again.
// A link is changed as itself. The mode is left as chown leaves it.
func ChownTree(dir string, remap func(uid, gid uint32) (newUID, newGID uint32, change bool)) error {
	fd, err := openNoFollow(dir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return pathErr("stat", dir, err)
	}
	if u, g, ok := remap(st.Uid, st.Gid); ok {
		if err := unix.Fchown(fd, int(u), int(g)); err != nil {
			unix.Close(fd)
			return pathErr("chown", dir, err)
		}
	}
	return chownDir(fd, dir, remap) // closes fd
}

func chownDir(fd int, path string, remap func(uid, gid uint32) (uint32, uint32, bool)) error {
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return pathErr("readdir", path, err)
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return pathErr("stat", filepath.Join(path, name), err)
		}
		if u, g, ok := remap(st.Uid, st.Gid); ok {
			if err := unix.Fchownat(fd, name, int(u), int(g), unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return pathErr("chown", filepath.Join(path, name), err)
			}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		child, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return pathErr("open", filepath.Join(path, name), err)
		}
		if err := chownDir(child, filepath.Join(path, name), remap); err != nil {
			return err
		}
	}
	return nil
}
