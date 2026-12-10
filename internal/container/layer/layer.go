// Package layer applies OCI image layers to one directory, the image's flattened root. Layers are
// untrusted input: every path is checked, and every write goes through an os.Root, so neither a
// name nor a symlink planted by an earlier entry can reach outside the tree. What could escape is
// refused, failing the whole image. What's merely unwanted on a firewall (device nodes, setuid and
// setgid bits, extended attributes other than user.*, ids past the container's range) is dropped
// and counted, so status says what an image lost (A-682).
//
// The caller has checked each layer's digest before calling Apply, so nothing here parses bytes
// that weren't the ones signed.
package layer

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// Media types of layers.
const (
	TarType      = "application/vnd.oci.image.layer.v1.tar"
	GzipType     = "application/vnd.oci.image.layer.v1.tar+gzip"
	ZstdType     = "application/vnd.oci.image.layer.v1.tar+zstd"
	DockerGzip   = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	whiteout     = ".wh."
	opaque       = ".wh..wh..opq"
	maxEntries   = 1 << 20
	maxNameBytes = 4096
)

// maxMarkBytes bounds the names one layer's unpack keeps in memory (made and under): their total length. The
// entry count alone allowed a million names of 4,096 bytes, a gigabyte, in the manager's small cgroup.
var maxMarkBytes int64 = 24 << 20

// Refused is an image that can't be unpacked safely, with what was wrong.
type Refused struct {
	Entry  string
	Reason string
}

func (r *Refused) Error() string { return fmt.Sprintf("layer refused at %q: %s", r.Entry, r.Reason) }

// ErrTooBig is an unpack crossing max-unpacked-size, or a layer's decompressed stream crossing its
// budget.
var ErrTooBig = errors.New("the image unpacks past max-unpacked-size")

// perEntry is what each tar entry may add to the decompressed stream beyond its files' content: a
// header, a PAX or long-name header and padding. The stream's budget is twice max-unpacked-size plus
// this for each entry seen, so data the unpack reads and throws away, such as a whiteout's body, is
// bounded too (A-813).
const perEntry = 4 << 10

// Limits bound an unpack.
type Limits struct {
	// MaxBytes is max-unpacked-size, counted over every layer of an image.
	MaxBytes int64
	// MaxID is the highest uid or gid kept: 65535 for a container's range. Past it is 65534.
	MaxID int
}

// Stats are what an unpack did, kept across the layers of one image.
type Stats struct {
	Bytes   int64          `json:"bytes"`
	Read    int64          `json:"-"` // the decompressed streams, every byte, kept or not
	Entries int            `json:"entries"`
	Dropped map[string]int `json:"dropped,omitempty"` // by kind
}

func (s *Stats) drop(kind string) {
	if s.Dropped == nil {
		s.Dropped = map[string]int{}
	}
	s.Dropped[kind]++
}

// Options change how files are written.
type Options struct {
	// NoOwnership skips chown, for unit tests on a system that can't.
	NoOwnership bool
	// SetXattr keeps one user.* extended attribute on an open file. Nil drops them all, counted.
	SetXattr func(f *os.File, name string, value []byte) error
}

// Decompress gives a layer's tar stream by its media type.
func Decompress(mediaType string, r io.Reader) (io.ReadCloser, error) {
	switch mediaType {
	case TarType, "application/vnd.oci.image.layer.v1.tar+gzip+none":
		return io.NopCloser(r), nil
	case GzipType, DockerGzip:
		z, err := gzip.NewReader(bufio.NewReader(r))
		if err != nil {
			return nil, err
		}
		z.Multistream(true)
		return z, nil
	case ZstdType:
		z, err := zstd.NewReader(r, zstd.WithDecoderMaxMemory(MaxZstdMemory), zstd.WithDecoderMaxWindow(MaxZstdWindow), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		return windowReader{z.IOReadCloser()}, nil
	}
	return nil, fmt.Errorf("layer media type %q isn't one Flintwall unpacks", mediaType)
}

// Apply unpacks one layer's tar stream onto root, after the layers before it. It stops when ctx
// ends, inside a file's content too, so a pull's timeout bounds its unpack (A-813).
func Apply(ctx context.Context, root *os.Root, tr io.Reader, lim Limits, st *Stats, opt Options) error {
	a := &applier{ctx: ctx, root: root, lim: lim, st: st, opt: opt, made: map[string]bool{}, under: map[string]bool{}}
	in := &stream{ctx: ctx, r: tr, lim: lim, st: st}
	err := a.apply(tar.NewReader(in))
	if in.err != nil {
		// What the stream refused comes first, whatever the tar reader or a copy made of it.
		return in.err
	}
	return err
}

func (a *applier) apply(r *tar.Reader) error {
	st := a.st
	var opaques []string
	for {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return &Refused{Entry: "", Reason: "not a valid tar: " + err.Error()}
		}
		st.Entries++
		if st.Entries > maxEntries {
			return &Refused{Entry: h.Name, Reason: "more than a million entries"}
		}
		if a.markBytes > maxMarkBytes {
			return &Refused{Entry: h.Name, Reason: "the names in this layer add up to more than the unpacker keeps track of"}
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return &Refused{Entry: h.Name, Reason: err.Error()}
		}
		dir, base := path.Split(name)
		dir = strings.TrimSuffix(dir, "/")
		switch {
		case base == opaque:
			// Hides the directory's lower layers' children, never this layer's own entries, which
			// may come before or after it in the tar.
			opaques = append(opaques, dir)
			continue
		case strings.HasPrefix(base, whiteout):
			target := strings.TrimPrefix(base, whiteout)
			if target == "" || target == "." || target == ".." {
				return &Refused{Entry: h.Name, Reason: "a whiteout must name a path"}
			}
			if err := a.removeLower(path.Join(dir, target)); err != nil {
				return &Refused{Entry: h.Name, Reason: err.Error()}
			}
			continue
		}
		if err := a.entry(name, h, r); err != nil {
			return err
		}
	}
	for _, d := range opaques {
		if err := a.clearLower(d); err != nil {
			return &Refused{Entry: d + "/" + opaque, Reason: err.Error()}
		}
	}
	return nil
}

// cleanName is a member's path relative to the root, or why it's refused.
func cleanName(n string) (string, error) {
	if len(n) > maxNameBytes || strings.ContainsRune(n, 0) {
		return "", errors.New("the name is too long or has a NUL")
	}
	if strings.HasPrefix(n, "/") {
		return "", errors.New("an absolute path")
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return "", errors.New("a path that climbs out with ..")
		}
	}
	c := path.Clean("./" + n)
	if c == "." {
		return ".", nil
	}
	return strings.TrimPrefix(c, "./"), nil
}

// stream counts a layer's decompressed bytes, every one read, kept or thrown away, against the
// budget, and stops at the context's end. The first error it gives is kept.
type stream struct {
	ctx context.Context
	r   io.Reader
	lim Limits
	st  *Stats
	err error
}

func (s *stream) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if err := s.ctx.Err(); err != nil {
		s.err = err
		return 0, err
	}
	n, err := s.r.Read(p)
	s.st.Read += int64(n)
	if s.st.Read > s.budget() {
		s.err = fmt.Errorf("%w: the layers decompress to more than %d bytes", ErrTooBig, s.budget())
		return n, s.err
	}
	return n, err
}

// budget is twice max-unpacked-size plus perEntry for each entry, saturating rather than wrapping.
func (s *stream) budget() int64 {
	const most = math.MaxInt64 / 4
	b := min(max(s.lim.MaxBytes, 0), most) * 2
	return b + min(int64(s.st.Entries), most/perEntry)*perEntry
}

type applier struct {
	ctx  context.Context
	root *os.Root
	lim  Limits
	st   *Stats
	opt  Options
	made map[string]bool // paths this layer has written, which its own whiteouts don't touch
	// under holds every directory with something this layer wrote beneath it, so madeUnder is one
	// lookup: a scan of made for each of an opaque directory's children cost time squared (A-813).
	under map[string]bool
	// markBytes is the total length of the names in made and under.
	markBytes int64
}

// mark records that this layer wrote p, and that each directory above it has something written in it.
func (a *applier) mark(p string) {
	if !a.made[p] {
		a.markBytes += int64(len(p))
	}
	a.made[p] = true
	for d := path.Dir(p); d != "." && d != "/" && !a.under[d]; d = path.Dir(d) {
		a.under[d] = true
		a.markBytes += int64(len(d))
	}
}

func (a *applier) removeLower(p string) error {
	if a.made[p] {
		return nil
	}
	if err := a.root.RemoveAll(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (a *applier) clearLower(dir string) error {
	d := dir
	if d == "" {
		d = "."
	}
	f, err := a.root.Open(d)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		p := path.Join(dir, n)
		if !a.madeUnder(p) {
			if err := a.root.RemoveAll(p); err != nil {
				return err
			}
			continue
		}
		// This layer wrote it or something in it: keep what this layer wrote, and hide the rest,
		// as an opaque whiteout hides the lower layers' whole subtree.
		if fi, err := a.root.Lstat(p); err == nil && fi.IsDir() {
			if err := a.clearLower(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// madeUnder says whether this layer wrote p or anything inside it. A directory it wrote inside an
// opaque one keeps what's under it from this layer, and loses the rest.
func (a *applier) madeUnder(p string) bool {
	return a.made[p] || a.under[p]
}

func (a *applier) id(n int, kind string) int {
	if n < 0 || n > a.lim.MaxID {
		a.st.drop(kind + "-out-of-range")
		return 65534
	}
	return n
}

func (a *applier) entry(name string, h *tar.Header, r io.Reader) error {
	refuse := func(why string) error { return &Refused{Entry: h.Name, Reason: why} }
	mode := fs.FileMode(h.Mode) & fs.ModePerm
	if h.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	if h.Mode&0o6000 != 0 {
		a.st.drop("setuid-setgid")
	}
	if name == "." {
		if h.Typeflag == tar.TypeDir {
			return a.finish(".", h, mode, nil)
		}
		return refuse("the root itself as a file")
	}
	if dir := path.Dir(name); dir != "." {
		if err := a.root.MkdirAll(dir, 0o755); err != nil {
			return refuse("its directory: " + err.Error())
		}
	}
	switch h.Typeflag {
	case tar.TypeDir:
		if fi, err := a.root.Lstat(name); err == nil && !fi.IsDir() {
			if err := a.root.Remove(name); err != nil {
				return refuse(err.Error())
			}
		}
		if err := a.root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return refuse(err.Error())
		}
		a.mark(name)
		return a.finish(name, h, mode, nil)
	case tar.TypeReg, tar.TypeRegA:
		// Compared without a sum, which a header's size up to 2^63-1 could wrap past the limit (A-813).
		if h.Size < 0 || h.Size > a.lim.MaxBytes-a.st.Bytes {
			return ErrTooBig
		}
		if err := a.replace(name); err != nil {
			return refuse(err.Error())
		}
		f, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return refuse(err.Error())
		}
		n, err := io.Copy(f, io.LimitReader(r, h.Size))
		a.st.Bytes += n
		if err == nil && n != h.Size {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			f.Close()
			return refuse("its content: " + err.Error())
		}
		a.mark(name)
		ferr := a.finish(name, h, mode, f)
		if cerr := f.Close(); ferr == nil {
			ferr = cerr
		}
		return ferr
	case tar.TypeSymlink:
		if h.Linkname == "" || strings.ContainsRune(h.Linkname, 0) || len(h.Linkname) > maxNameBytes {
			return refuse("an empty or bad symlink target")
		}
		if err := a.replace(name); err != nil {
			return refuse(err.Error())
		}
		// The target is the container's to follow, inside its own root. os.Root never follows one
		// that would take a later entry outside this tree.
		if err := a.root.Symlink(h.Linkname, name); err != nil {
			return refuse(err.Error())
		}
		a.mark(name)
		uid, gid := a.id(h.Uid, "uid"), a.id(h.Gid, "gid")
		if !a.opt.NoOwnership {
			if err := a.root.Lchown(name, uid, gid); err != nil {
				return refuse(err.Error())
			}
		}
		return nil
	case tar.TypeLink:
		target, err := cleanName(h.Linkname)
		if err != nil || target == "." {
			return refuse("a hardlink out of the tree")
		}
		fi, err := a.root.Lstat(target)
		if err != nil {
			return refuse("a hardlink to nothing in the tree: " + h.Linkname)
		}
		if !fi.Mode().IsRegular() {
			return refuse("a hardlink to something that isn't a regular file")
		}
		if err := a.replace(name); err != nil {
			return refuse(err.Error())
		}
		if err := a.root.Link(target, name); err != nil {
			return refuse(err.Error())
		}
		a.mark(name)
		return nil
	case tar.TypeChar, tar.TypeBlock:
		a.st.drop("device")
		return nil
	case tar.TypeFifo:
		a.st.drop("fifo")
		return nil
	case tar.TypeXGlobalHeader:
		return nil
	}
	return refuse(fmt.Sprintf("tar type %q", h.Typeflag))
}

// replace makes room for a new entry: an entry of the same name from a lower layer goes, but never a
// directory with something in it, which a file can't replace.
func (a *applier) replace(name string) error {
	fi, err := a.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return a.root.RemoveAll(name)
	}
	return a.root.Remove(name)
}

// finish sets a file's or directory's ids, mode, extended attributes and time. Mode comes last, so
// the setuid bits chown would clear can't come back, and they've been taken off already.
func (a *applier) finish(name string, h *tar.Header, mode fs.FileMode, f *os.File) error {
	refuse := func(why string) error { return &Refused{Entry: h.Name, Reason: why} }
	for k, v := range h.PAXRecords {
		x, ok := strings.CutPrefix(k, "SCHILY.xattr.")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(x, "user.") && f != nil && a.opt.SetXattr != nil:
			if err := a.opt.SetXattr(f, x, []byte(v)); err != nil {
				return refuse("xattr " + x + ": " + err.Error())
			}
		case x == "security.capability":
			a.st.drop("file-capability")
		case strings.HasPrefix(x, "system.posix_acl"):
			a.st.drop("acl")
		default:
			a.st.drop("xattr")
		}
	}
	uid, gid := a.id(h.Uid, "uid"), a.id(h.Gid, "gid")
	if !a.opt.NoOwnership {
		if err := a.root.Lchown(name, uid, gid); err != nil {
			return refuse(err.Error())
		}
	}
	if err := a.root.Chmod(name, mode); err != nil {
		return refuse(err.Error())
	}
	mt := h.ModTime
	if mt.IsZero() {
		mt = time.Unix(0, 0)
	}
	if err := a.root.Chtimes(name, mt, mt); err != nil {
		return refuse(err.Error())
	}
	return nil
}

// MaxZstdWindow is the largest history window a zstd layer may ask the decoder to hold, 8 MiB, the
// format's recommended ceiling for interoperable decoders. The decoder's memory is the manager's
// own, whose cgroup limit starts at 64 MiB, so a hostile frame's window must not be the 256 MiB the
// library allows. MaxZstdMemory bounds the rest of what one decoder may hold.
const (
	MaxZstdWindow = 8 << 20
	MaxZstdMemory = 32 << 20
)

// windowReader says what a refused window is, rather than the library's bare "window size exceeded".
type windowReader struct{ io.ReadCloser }

func (w windowReader) Read(p []byte) (int, error) {
	n, err := w.ReadCloser.Read(p)
	if errors.Is(err, zstd.ErrWindowSizeExceeded) {
		err = fmt.Errorf("zstd layer asks for a history window over %d MiB: %w", MaxZstdWindow>>20, err)
	}
	return n, err
}
