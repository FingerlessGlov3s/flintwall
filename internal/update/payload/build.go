package payload

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// capsKey is where tar keeps a file's capabilities.
const capsKey = "SCHILY.xattr.security.capability"

// Extra is a release file the payload carries beside the boot environment, under ReleaseDir.
type Extra struct {
	Name string // a bare name, such as zfsbootmenu.efi or notes
	Data []byte
}

// Build writes a payload from a boot environment's tar: the list first, then every member in the
// tar's order with its owner by number and nothing else in its header, then the extras. The tar is
// read twice, once to make the list and once to copy, so it has to seek. mtime gives the extras'
// time, from SOURCE_DATE_EPOCH. It returns the list, and the bytes the boot environment's files
// will take.
func Build(w io.Writer, rootfs io.ReadSeeker, extras []Extra, mtime int64) ([]Entry, int64, error) {
	entries, size, err := listTar(rootfs)
	if err != nil {
		return nil, 0, err
	}
	for _, x := range extras {
		if x.Name == "" || strings.ContainsAny(x.Name, "/\x00 ") || x.Name == "files" {
			return nil, 0, fmt.Errorf("release file %q: a bare name, not files", x.Name)
		}
		sum := sha256.Sum256(x.Data)
		entries = append(entries, Entry{Path: ReleaseDir + x.Name, Type: TypeFile, Mode: 0o644, Size: int64(len(x.Data)), SHA256: hex.EncodeToString(sum[:]), MTime: mtime})
	}
	if _, err := rootfs.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	var list strings.Builder
	for _, e := range entries {
		list.WriteString(e.String() + "\n")
	}
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return nil, 0, err
	}
	// No name and no time in the gzip header, so two builds match byte for byte.
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: ListName, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(list.Len()), ModTime: time.Unix(mtime, 0), Format: tar.FormatPAX}); err != nil {
		return nil, 0, err
	}
	if _, err := io.WriteString(tw, list.String()); err != nil {
		return nil, 0, err
	}
	tr := tar.NewReader(rootfs)
	i := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if skipMember(h) {
			continue
		}
		e := entries[i]
		i++
		if err := tw.WriteHeader(header(e)); err != nil {
			return nil, 0, err
		}
		if e.Type == TypeFile {
			if _, err := io.Copy(tw, tr); err != nil {
				return nil, 0, err
			}
		}
	}
	for _, x := range extras {
		e := entries[i]
		i++
		if err := tw.WriteHeader(header(e)); err != nil {
			return nil, 0, err
		}
		if _, err := tw.Write(x.Data); err != nil {
			return nil, 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	return entries, size, gz.Close()
}

// skipMember is what a boot environment's tar may hold that isn't a file: the root itself, and a
// global header.
func skipMember(h *tar.Header) bool {
	n := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
	return h.Typeflag == tar.TypeXGlobalHeader || n == "" || n == "."
}

func header(e Entry) *tar.Header {
	h := &tar.Header{Name: e.Path, Mode: int64(e.Mode), Uid: e.UID, Gid: e.GID, ModTime: time.Unix(e.MTime, 0), Format: tar.FormatPAX}
	switch e.Type {
	case TypeDir:
		h.Typeflag, h.Name = tar.TypeDir, e.Path+"/"
	case TypeFile:
		h.Typeflag, h.Size = tar.TypeReg, e.Size
	case TypeSymlink:
		h.Typeflag, h.Linkname = tar.TypeSymlink, e.Target
	case TypeHardlink:
		h.Typeflag, h.Linkname = tar.TypeLink, e.Target
	case TypeChar:
		h.Typeflag, h.Devmajor, h.Devminor = tar.TypeChar, e.Major, e.Minor
	case TypeBlock:
		h.Typeflag, h.Devmajor, h.Devminor = tar.TypeBlock, e.Major, e.Minor
	case TypeFifo:
		h.Typeflag = tar.TypeFifo
	}
	if len(e.Caps) > 0 {
		h.PAXRecords = map[string]string{capsKey: string(e.Caps)}
	}
	return h
}

// entryOf reads a tar header as a list entry, without the file's hash. Anything a boot environment
// shouldn't hold, or that the list can't describe, is refused.
func entryOf(h *tar.Header) (Entry, error) {
	p, err := CleanPath(h.Name)
	if err != nil {
		return Entry{}, err
	}
	if h.Mode&^0o7777 != 0 {
		return Entry{}, fmt.Errorf("%s: mode %o has bits beyond permissions", p, h.Mode)
	}
	e := Entry{Path: p, Mode: uint32(h.Mode), UID: h.Uid, GID: h.Gid, MTime: h.ModTime.Unix()}
	switch h.Typeflag {
	case tar.TypeDir:
		e.Type = TypeDir
	case tar.TypeReg:
		e.Type, e.Size = TypeFile, h.Size
	case tar.TypeSymlink:
		e.Type, e.Target = TypeSymlink, h.Linkname
	case tar.TypeLink:
		e.Type = TypeHardlink
		if e.Target, err = CleanPath(h.Linkname); err != nil {
			return Entry{}, fmt.Errorf("%s: hard link to %w", p, err)
		}
	case tar.TypeChar:
		e.Type, e.Major, e.Minor = TypeChar, h.Devmajor, h.Devminor
	case tar.TypeBlock:
		e.Type, e.Major, e.Minor = TypeBlock, h.Devmajor, h.Devminor
	case tar.TypeFifo:
		e.Type = TypeFifo
	default:
		return Entry{}, fmt.Errorf("%s: tar type %q isn't one a boot environment holds", p, h.Typeflag)
	}
	if (e.Type == TypeSymlink || e.Type == TypeHardlink) && h.Linkname == "" {
		return Entry{}, fmt.Errorf("%s: a link with no target", p)
	}
	for k, v := range h.PAXRecords {
		switch {
		case k == capsKey:
			if e.Type != TypeFile {
				return Entry{}, fmt.Errorf("%s: capabilities on a %s", p, e.Type)
			}
			e.Caps = []byte(v)
		case strings.HasPrefix(k, "SCHILY.xattr."):
			return Entry{}, fmt.Errorf("%s: extended attribute %s, and only security.capability is carried", p, strings.TrimPrefix(k, "SCHILY.xattr."))
		}
	}
	return e, nil
}

func listTar(r io.Reader) ([]Entry, int64, error) {
	tr := tar.NewReader(r)
	var out []Entry
	var size int64
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, size, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if skipMember(h) {
			continue
		}
		e, err := entryOf(h)
		if err != nil {
			return nil, 0, err
		}
		if strings.HasPrefix(e.Path+"/", ReleaseDir) {
			return nil, 0, fmt.Errorf("%s: the boot environment can't hold %s", e.Path, ReleaseDir)
		}
		if seen[e.Path] {
			return nil, 0, fmt.Errorf("%s is in the tar twice", e.Path)
		}
		seen[e.Path] = true
		if e.Type == TypeFile {
			sum := sha256.New()
			if _, err := io.Copy(sum, tr); err != nil {
				return nil, 0, err
			}
			e.SHA256 = hex.EncodeToString(sum.Sum(nil))
			size += e.Size
		}
		out = append(out, e)
	}
}
