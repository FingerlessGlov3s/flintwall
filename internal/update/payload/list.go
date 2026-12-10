// Package payload makes and unpacks a release's payload: a gzip of a tar (A-600) whose first member
// is the file list, and whose other members are the boot environment's files and the release's own,
// under .flintwall-release/.
//
// The list is mtree-like: one line per member, in the tar's order, with its path, type, mode, owner,
// size, SHA-256, link target, device numbers and file capabilities. The manifest's payload hash
// covers it, so once the payload's hash has passed, the list is the signer's. Extraction is this
// package's own, never tar(1): every member has to be exactly what the list says, or the whole
// update fails (M10's audit, "Extraction").
package payload

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// ListName is the list's own name, the payload's first member.
const ListName = ".flintwall-release/files"

// ReleaseDir holds the release's own files: the list, the boot menu if the release carries one,
// and the release notes. Nothing under it goes into the boot environment.
const ReleaseDir = ".flintwall-release/"

// Types an entry can have.
const (
	TypeDir      = "dir"
	TypeFile     = "file"
	TypeSymlink  = "link"
	TypeHardlink = "hardlink"
	TypeChar     = "char"
	TypeBlock    = "block"
	TypeFifo     = "fifo"
)

// Entry is one line of the list.
type Entry struct {
	Path   string // relative, cleaned, no leading ./ or /
	Type   string
	Mode   uint32 // permission bits with setuid, setgid and sticky
	UID    int
	GID    int
	Size   int64
	SHA256 string
	Target string // a symlink's target, or a hard link's first name
	Major  int64
	Minor  int64
	// Caps is security.capability, raw, for a file the list gives capabilities.
	Caps []byte
	// MTime is seconds since 1970, as the build set it from SOURCE_DATE_EPOCH.
	MTime int64
}

// Special bits, as tar and the list write them.
const (
	ModeSetuid = 0o4000
	ModeSetgid = 0o2000
	ModeSticky = 0o1000
)

func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '%' || c == '=' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("%q: a %% with no two hex digits", s)
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", fmt.Errorf("%q: %w", s, err)
		}
		b.WriteByte(byte(v))
		i += 2
	}
	return b.String(), nil
}

// String writes the entry as one line.
func (e Entry) String() string {
	var b strings.Builder
	b.WriteString(escape(e.Path))
	fmt.Fprintf(&b, " type=%s mode=%04o uid=%d gid=%d mtime=%d", e.Type, e.Mode, e.UID, e.GID, e.MTime)
	switch e.Type {
	case TypeFile:
		fmt.Fprintf(&b, " size=%d sha256=%s", e.Size, e.SHA256)
	case TypeSymlink, TypeHardlink:
		fmt.Fprintf(&b, " target=%s", escape(e.Target))
	case TypeChar, TypeBlock:
		fmt.Fprintf(&b, " major=%d minor=%d", e.Major, e.Minor)
	}
	if len(e.Caps) > 0 {
		fmt.Fprintf(&b, " caps=%s", base64.StdEncoding.EncodeToString(e.Caps))
	}
	return b.String()
}

// CleanPath checks a member's name, and returns it without ./ or a trailing /. An absolute path,
// .., an empty name or a NUL is refused: they're how archives reach outside where they're put.
func CleanPath(name string) (string, error) {
	n := strings.TrimPrefix(name, "./")
	n = strings.TrimSuffix(n, "/")
	switch {
	case name == "" || n == "" || n == ".":
		return "", fmt.Errorf("%q: an empty name", name)
	case strings.HasPrefix(n, "/"):
		return "", fmt.Errorf("%q: an absolute path", name)
	case strings.ContainsRune(n, 0):
		return "", fmt.Errorf("%q: a NUL in the name", name)
	case path.Clean(n) != n:
		return "", fmt.Errorf("%q: not in its clean form", name)
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." || part == "." {
			return "", fmt.Errorf("%q: has %s in it", name, part)
		}
	}
	return n, nil
}

// MaxEntries bounds a list, so a damaged one can't make a box do unbounded work.
const MaxEntries = 200000

// ParseList reads a list as String writes it, one entry per line.
func ParseList(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	seen := map[string]bool{}
	for n := 1; sc.Scan(); n++ {
		if len(out) == MaxEntries {
			return nil, fmt.Errorf("the file list has more than %d entries", MaxEntries)
		}
		e, err := parseEntry(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("file list line %d: %w", n, err)
		}
		if seen[e.Path] {
			return nil, fmt.Errorf("file list line %d: %s twice", n, e.Path)
		}
		seen[e.Path] = true
		out = append(out, e)
	}
	return out, sc.Err()
}

func parseEntry(line string) (Entry, error) {
	fields := strings.Split(line, " ")
	p, err := unescape(fields[0])
	if err != nil {
		return Entry{}, err
	}
	var e Entry
	if e.Path, err = CleanPath(p); err != nil {
		return Entry{}, err
	}
	f := map[string]string{}
	for _, w := range fields[1:] {
		k, v, ok := strings.Cut(w, "=")
		if !ok {
			return Entry{}, fmt.Errorf("%q isn't key=value", w)
		}
		if _, dup := f[k]; dup {
			return Entry{}, fmt.Errorf("%s twice", k)
		}
		f[k] = v
	}
	num := func(k string, bits int) (int64, error) {
		v, err := strconv.ParseInt(f[k], 10, bits)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("%s=%q", k, f[k])
		}
		return v, nil
	}
	e.Type = f["type"]
	m, err := strconv.ParseUint(f["mode"], 8, 32)
	if err != nil || m > 0o7777 {
		return Entry{}, fmt.Errorf("mode=%q", f["mode"])
	}
	e.Mode = uint32(m)
	uid, err := num("uid", 32)
	if err != nil {
		return Entry{}, err
	}
	gid, err := num("gid", 32)
	if err != nil {
		return Entry{}, err
	}
	e.UID, e.GID = int(uid), int(gid)
	if e.MTime, err = num("mtime", 64); err != nil {
		return Entry{}, err
	}
	allowed := []string{"type", "mode", "uid", "gid", "mtime", "caps"}
	switch e.Type {
	case TypeDir, TypeFifo:
	case TypeFile:
		allowed = append(allowed, "size", "sha256")
		if e.Size, err = num("size", 64); err != nil {
			return Entry{}, err
		}
		e.SHA256 = f["sha256"]
		if len(e.SHA256) != 64 || strings.Trim(e.SHA256, "0123456789abcdef") != "" {
			return Entry{}, fmt.Errorf("sha256=%q", e.SHA256)
		}
	case TypeSymlink, TypeHardlink:
		allowed = append(allowed, "target")
		if e.Target, err = unescape(f["target"]); err != nil || e.Target == "" {
			return Entry{}, fmt.Errorf("target=%q", f["target"])
		}
	case TypeChar, TypeBlock:
		allowed = append(allowed, "major", "minor")
		if e.Major, err = num("major", 32); err != nil {
			return Entry{}, err
		}
		if e.Minor, err = num("minor", 32); err != nil {
			return Entry{}, err
		}
	default:
		return Entry{}, fmt.Errorf("type=%q", e.Type)
	}
	for k := range f {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			return Entry{}, fmt.Errorf("%s isn't a field of a %s", k, e.Type)
		}
	}
	if c := f["caps"]; c != "" {
		if e.Type != TypeFile {
			return Entry{}, fmt.Errorf("capabilities on a %s", e.Type)
		}
		if e.Caps, err = base64.StdEncoding.DecodeString(c); err != nil || len(e.Caps) == 0 || len(e.Caps) > 64 {
			return Entry{}, fmt.Errorf("caps=%q", c)
		}
	}
	return e, nil
}
