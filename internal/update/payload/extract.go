package payload

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Target is where extraction writes. DirTarget is a real directory, and the tests have one in
// memory. Each call names a path the list has already checked, whose parent the list made earlier
// as a directory.
type Target interface {
	Mkdir(p string, e Entry) error
	Create(p string, e Entry) (io.WriteCloser, error)
	Symlink(p string, e Entry) error
	Hardlink(p string, e Entry) error
	Mknod(p string, e Entry) error
	// Finish sets owner, mode, capabilities and time, once a member is whole.
	Finish(p string, e Entry) error
	// Release takes one of the release's own files, such as the boot menu.
	Release(name string, e Entry) (io.WriteCloser, error)
}

// MaxListBytes bounds the list member.
const MaxListBytes = 64 << 20

// Extract unpacks a payload into t. Every member must be the list's next entry, exactly: path,
// type, mode, owner, time, size, target, device numbers and capabilities, and a file's bytes must
// hash to the list's SHA-256. A member the list doesn't have, an entry with no member, a parent that
// isn't a directory made earlier, and a hard link to anything but a file made earlier, each stop it.
// limit bounds the bytes written, from the manifest's extracted size. It returns the list.
func Extract(r io.Reader, t Target, limit int64) ([]Entry, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("the payload isn't gzip: %w", err)
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("the payload's first member: %w", err)
	}
	if h.Name != ListName || h.Typeflag != tar.TypeReg || h.Size > MaxListBytes {
		return nil, fmt.Errorf("the payload's first member is %q, and must be the file list", h.Name)
	}
	listBytes, err := io.ReadAll(io.LimitReader(tr, MaxListBytes))
	if err != nil {
		return nil, err
	}
	list, err := ParseList(bytes.NewReader(listBytes))
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("the file list is empty")
	}
	kinds := map[string]string{}
	var written int64
	i := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("after %d members: %w", i, err)
		}
		if i == len(list) {
			return nil, fmt.Errorf("member %q isn't in the file list", h.Name)
		}
		want := list[i]
		got, err := entryOf(h)
		if err != nil {
			return nil, err
		}
		if err := same(want, got); err != nil {
			return nil, err
		}
		i++
		if rel, ok := strings.CutPrefix(want.Path, ReleaseDir); ok {
			if want.Type != TypeFile || strings.Contains(rel, "/") {
				return nil, fmt.Errorf("%s: a release file is a plain file directly in %s", want.Path, ReleaseDir)
			}
			w, err := t.Release(rel, want)
			if err != nil {
				return nil, err
			}
			if err := copyChecked(w, tr, want); err != nil {
				return nil, err
			}
			continue
		}
		if parent := path.Dir(want.Path); parent != "." && kinds[parent] != TypeDir {
			return nil, fmt.Errorf("%s: its parent %s isn't a directory made earlier in the list", want.Path, parent)
		}
		if kinds[want.Path] != "" {
			return nil, fmt.Errorf("%s twice", want.Path)
		}
		switch want.Type {
		case TypeDir:
			err = t.Mkdir(want.Path, want)
		case TypeFile:
			if written += want.Size; written > limit {
				return nil, fmt.Errorf("the files are over %d bytes, the manifest's extracted size", limit)
			}
			var w io.WriteCloser
			if w, err = t.Create(want.Path, want); err == nil {
				err = copyChecked(w, tr, want)
			}
		case TypeSymlink:
			err = t.Symlink(want.Path, want)
		case TypeHardlink:
			if kinds[want.Target] != TypeFile {
				return nil, fmt.Errorf("%s: a hard link to %s, which isn't a file made earlier", want.Path, want.Target)
			}
			err = t.Hardlink(want.Path, want)
		case TypeChar, TypeBlock, TypeFifo:
			err = t.Mknod(want.Path, want)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", want.Path, err)
		}
		if want.Type != TypeHardlink {
			if err := t.Finish(want.Path, want); err != nil {
				return nil, fmt.Errorf("%s: %w", want.Path, err)
			}
		}
		kinds[want.Path] = want.Type
	}
	if i != len(list) {
		return nil, fmt.Errorf("the payload ends after %d members, and the file list has %d: %s is missing", i, len(list), list[i].Path)
	}
	// Nothing may follow the tar in the gzip stream.
	if n, _ := io.Copy(io.Discard, io.LimitReader(gz, 1<<20)); n > 1024 {
		return nil, errors.New("there's data after the payload's tar")
	}
	return list, nil
}

func copyChecked(w io.WriteCloser, r io.Reader, e Entry) error {
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, sum), io.LimitReader(r, e.Size+1))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", e.Path, err)
	}
	if n != e.Size {
		return fmt.Errorf("%s: %d bytes, and the list says %d", e.Path, n, e.Size)
	}
	if hex.EncodeToString(sum.Sum(nil)) != e.SHA256 {
		return fmt.Errorf("%s: its bytes don't match the list's SHA-256", e.Path)
	}
	return nil
}

// same compares a member's header with its list entry, all but the hash.
func same(want, got Entry) error {
	diff := func(field string, w, g any) error {
		return fmt.Errorf("member %s: %s is %v in the payload and %v in the file list", got.Path, field, g, w)
	}
	switch {
	case want.Path != got.Path:
		return fmt.Errorf("member %s is where the file list has %s", got.Path, want.Path)
	case want.Type != got.Type:
		return diff("type", want.Type, got.Type)
	case want.Mode != got.Mode:
		return diff("mode", fmt.Sprintf("%04o", want.Mode), fmt.Sprintf("%04o", got.Mode))
	case want.UID != got.UID || want.GID != got.GID:
		return diff("owner", fmt.Sprintf("%d:%d", want.UID, want.GID), fmt.Sprintf("%d:%d", got.UID, got.GID))
	case want.MTime != got.MTime:
		return diff("time", want.MTime, got.MTime)
	case want.Size != got.Size:
		return diff("size", want.Size, got.Size)
	case want.Target != got.Target:
		return diff("target", want.Target, got.Target)
	case want.Major != got.Major || want.Minor != got.Minor:
		return diff("device", fmt.Sprintf("%d,%d", want.Major, want.Minor), fmt.Sprintf("%d,%d", got.Major, got.Minor))
	case !bytes.Equal(want.Caps, got.Caps):
		return diff("capabilities", want.Caps, got.Caps)
	}
	return nil
}

// ReadListBytes returns the file list of a payload, its first member, and nothing else: what a box
// keeps beside a version it installs, so that version can be compared with its release later.
func ReadListBytes(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("the payload isn't gzip: %w", err)
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("the payload's first member: %w", err)
	}
	if h.Name != ListName || h.Typeflag != tar.TypeReg || h.Size > MaxListBytes {
		return nil, fmt.Errorf("the payload's first member is %q, and must be the file list", h.Name)
	}
	return io.ReadAll(io.LimitReader(tr, MaxListBytes))
}
