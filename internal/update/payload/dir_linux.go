//go:build linux

package payload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const oNoFollow = unix.O_NOFOLLOW

func mknod(full string, e Entry) error {
	mode := uint32(0o600)
	switch e.Type {
	case TypeChar:
		mode |= unix.S_IFCHR
	case TypeBlock:
		mode |= unix.S_IFBLK
	case TypeFifo:
		mode |= unix.S_IFIFO
	}
	return unix.Mknod(full, mode, int(unix.Mkdev(uint32(e.Major), uint32(e.Minor))))
}

// finish sets the owner first, as a change of owner clears setuid bits and capabilities, then the
// mode, then capabilities, then the time.
func finish(full string, e Entry, chown func(string, int, int) error) error {
	if chown == nil {
		chown = os.Lchown
	}
	if err := chown(full, e.UID, e.GID); err != nil {
		return err
	}
	if e.Type != TypeSymlink {
		if err := unix.Chmod(full, e.Mode); err != nil {
			return err
		}
	}
	if len(e.Caps) > 0 {
		if err := unix.Lsetxattr(full, "security.capability", e.Caps, 0); err != nil {
			return fmt.Errorf("capabilities: %w", err)
		}
	}
	t := unix.NsecToTimespec(time.Unix(e.MTime, 0).UnixNano())
	return unix.UtimesNanoAt(unix.AT_FDCWD, full, []unix.Timespec{t, t}, unix.AT_SYMLINK_NOFOLLOW)
}

func checkOne(full string, e Entry, deep bool) []string {
	var st unix.Stat_t
	if err := unix.Lstat(full, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return []string{"is missing"}
		}
		return []string{err.Error()}
	}
	var out []string
	typ := map[uint32]string{unix.S_IFDIR: TypeDir, unix.S_IFREG: TypeFile, unix.S_IFLNK: TypeSymlink, unix.S_IFCHR: TypeChar, unix.S_IFBLK: TypeBlock, unix.S_IFIFO: TypeFifo}[st.Mode&unix.S_IFMT]
	want := e.Type
	if want == TypeHardlink {
		want = TypeFile
	}
	if typ != want {
		return []string{fmt.Sprintf("is a %s, and the list has a %s", typ, e.Type)}
	}
	if int(st.Uid) != e.UID || int(st.Gid) != e.GID {
		out = append(out, fmt.Sprintf("owner %d:%d, and the list has %d:%d", st.Uid, st.Gid, e.UID, e.GID))
	}
	if e.Type != TypeSymlink && e.Type != TypeHardlink && st.Mode&0o7777 != e.Mode {
		out = append(out, fmt.Sprintf("mode %04o, and the list has %04o", st.Mode&0o7777, e.Mode))
	}
	switch e.Type {
	case TypeFile:
		if st.Size != e.Size {
			out = append(out, fmt.Sprintf("%d bytes, and the list has %d", st.Size, e.Size))
		}
		caps := make([]byte, 64)
		n, err := unix.Lgetxattr(full, "security.capability", caps)
		if err != nil {
			n = 0
		}
		if string(caps[:n]) != string(e.Caps) {
			out = append(out, "capabilities differ from the list's")
		}
		if deep && len(out) == 0 {
			if sum, err := hashFile(full); err != nil || sum != e.SHA256 {
				out = append(out, "its bytes don't match the list's SHA-256")
			}
		}
	case TypeSymlink:
		if t, err := os.Readlink(full); err != nil || t != e.Target {
			out = append(out, fmt.Sprintf("points at %q, and the list has %q", t, e.Target))
		}
	case TypeChar, TypeBlock:
		if int64(unix.Major(uint64(st.Rdev))) != e.Major || int64(unix.Minor(uint64(st.Rdev))) != e.Minor {
			out = append(out, "device numbers differ from the list's")
		}
	}
	return out
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
