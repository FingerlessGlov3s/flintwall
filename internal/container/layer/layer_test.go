package layer

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/klauspost/compress/zstd"
)

// member is one tar entry.
type member struct {
	name, link, body string
	typ              byte
	mode             int64
	uid              int
	pax              map[string]string
}

func file(name, body string) member {
	return member{name: name, body: body, typ: tar.TypeReg, mode: 0o644}
}
func dir(name string) member { return member{name: name, typ: tar.TypeDir, mode: 0o755} }

func mktar(t testing.TB, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range ms {
		h := &tar.Header{Name: m.name, Linkname: m.link, Typeflag: m.typ, Mode: m.mode, Uid: m.uid, Size: int64(len(m.body)), PAXRecords: m.pax}
		if m.typ != tar.TypeReg {
			h.Size = 0
		}
		if m.pax != nil {
			h.Format = tar.FormatPAX
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			w.Write([]byte(m.body))
		}
	}
	w.Close()
	return b.Bytes()
}

// tree makes an image root, with a sibling directory outside it whose content must never change.
func tree(t *testing.T) (*os.Root, string, string) {
	t.Helper()
	top := t.TempDir()
	in, out := filepath.Join(top, "root"), filepath.Join(top, "outside")
	os.Mkdir(in, 0o755)
	os.Mkdir(out, 0o755)
	os.WriteFile(filepath.Join(out, "victim"), []byte("untouched"), 0o644)
	r, err := os.OpenRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, in, out
}

var opts = Options{NoOwnership: runtime.GOOS != "linux" || os.Geteuid() != 0}

func apply(t *testing.T, r *os.Root, st *Stats, layers ...[]byte) error {
	t.Helper()
	for _, l := range layers {
		if err := Apply(context.Background(), r, bytes.NewReader(l), Limits{MaxBytes: 1 << 20, MaxID: 65535}, st, opts); err != nil {
			return err
		}
	}
	return nil
}

func untouched(t *testing.T, out string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "victim"))
	if err != nil || string(b) != "untouched" {
		t.Errorf("outside the root changed: %q %v", b, err)
	}
	ents, _ := os.ReadDir(out)
	if len(ents) != 1 {
		t.Errorf("outside the root has %d entries", len(ents))
	}
}

func canSymlink(t *testing.T) {
	d := t.TempDir()
	if err := os.Symlink("x", filepath.Join(d, "l")); err != nil {
		t.Skip("this system can't make symlinks:", err)
	}
}

func read(t *testing.T, in, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(in, filepath.FromSlash(p)))
	if err != nil {
		return "<none>"
	}
	return string(b)
}

// The control for every refusal: a clean layer unpacks.
func TestCleanLayerUnpacks(t *testing.T) {
	r, in, out := tree(t)
	st := &Stats{}
	err := apply(t, r, st, mktar(t, dir("./etc"), file("./etc/os-release", "ID=example"), file("bin/tool", "#!x"),
		member{name: "bin/tool2", link: "bin/tool", typ: tar.TypeLink}))
	if err != nil {
		t.Fatal(err)
	}
	if read(t, in, "etc/os-release") != "ID=example" || read(t, in, "bin/tool2") != "#!x" {
		t.Error("content isn't there")
	}
	if st.Bytes != 13 || st.Entries != 4 {
		t.Errorf("stats %+v", st)
	}
	untouched(t, out)
}

// T-CT-6: each hostile layer is refused, and nothing outside the root changes.
func TestHostileLayersAreRefused(t *testing.T) {
	cases := map[string][][]byte{
		"traversal":          {mktar(t, file("../outside/victim", "pwned"))},
		"deep traversal":     {mktar(t, file("a/../../outside/victim", "pwned"))},
		"absolute path":      {mktar(t, file("/etc/passwd", "pwned"))},
		"hardlink out":       {mktar(t, member{name: "h", link: "../outside/victim", typ: tar.TypeLink})},
		"hardlink absolute":  {mktar(t, member{name: "h", link: "/etc/shadow", typ: tar.TypeLink})},
		"hardlink to none":   {mktar(t, member{name: "h", link: "missing", typ: tar.TypeLink})},
		"whiteout of ..":     {mktar(t, file("a/x", "1")), mktar(t, member{name: "a/.wh..", typ: tar.TypeReg})},
		"whiteout no name":   {mktar(t, member{name: "a/.wh.", typ: tar.TypeReg})},
		"whiteout outside":   {mktar(t, member{name: "../.wh.outside", typ: tar.TypeReg})},
		"not a tar":          {[]byte("this is not a tar archive, and it's long enough to be read as a header block............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................")},
		"the root as a file": {mktar(t, file(".", "x"))},
	}
	for name, layers := range cases {
		r, _, out := tree(t)
		err := apply(t, r, &Stats{}, layers...)
		var ref *Refused
		if !errors.As(err, &ref) {
			t.Errorf("%s: %v, not refused", name, err)
		}
		untouched(t, out)
	}
}

func TestSymlinkEscapesAreRefused(t *testing.T) {
	canSymlink(t)
	for name, layers := range map[string][][]byte{
		"relative":             {mktar(t, member{name: "x", link: "../outside", typ: tar.TypeSymlink}, file("x/victim", "pwned"))},
		"absolute":             {mktar(t, member{name: "x", link: "/", typ: tar.TypeSymlink}, file("x/etc/passwd", "pwned"))},
		"across layers":        {mktar(t, member{name: "x", link: "../outside", typ: tar.TypeSymlink}), mktar(t, file("x/new", "pwned"))},
		"hardlink via symlink": {mktar(t, member{name: "x", link: "../outside", typ: tar.TypeSymlink}), mktar(t, member{name: "h", link: "x/victim", typ: tar.TypeLink})},
	} {
		r, _, out := tree(t)
		err := apply(t, r, &Stats{}, layers...)
		var ref *Refused
		if !errors.As(err, &ref) {
			t.Errorf("%s: %v, not refused", name, err)
		}
		untouched(t, out)
	}
	// The control: a symlink inside the tree, followed by a later entry, is fine.
	r, in, out := tree(t)
	if err := apply(t, r, &Stats{}, mktar(t, dir("real"), member{name: "alias", link: "real", typ: tar.TypeSymlink}), mktar(t, file("alias/f", "ok"))); err != nil {
		t.Fatal(err)
	}
	if read(t, in, "real/f") != "ok" {
		t.Error("the file didn't land through the symlink")
	}
	untouched(t, out)
}

func TestDecompressionBomb(t *testing.T) {
	var z bytes.Buffer
	g := gzip.NewWriter(&z)
	g.Write(mktar(t, file("big", strings.Repeat("\x00", 8<<20))))
	g.Close()
	if z.Len() > 64<<10 {
		t.Fatalf("the bomb isn't small: %d", z.Len())
	}
	r, _, out := tree(t)
	rc, err := Decompress(GzipType, &z)
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(context.Background(), r, rc, Limits{MaxBytes: 1 << 20, MaxID: 65535}, &Stats{}, opts)
	if !errors.Is(err, ErrTooBig) {
		t.Errorf("got %v", err)
	}
	untouched(t, out)
	// Across layers, the count carries on.
	r2, _, _ := tree(t)
	st := &Stats{}
	small := mktar(t, file("a", strings.Repeat("x", 600<<10)))
	small2 := mktar(t, file("b", strings.Repeat("x", 600<<10)))
	if err := apply(t, r2, st, small); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, r2, st, small2); !errors.Is(err, ErrTooBig) {
		t.Errorf("the second layer: %v", err)
	}
}

func TestWhiteouts(t *testing.T) {
	r, in, _ := tree(t)
	err := apply(t, r, &Stats{},
		mktar(t, file("a/one", "1"), file("a/two", "2"), file("b/x", "x"), file("d/old", "o"), file("d/sub/old2", "o")),
		mktar(t, member{name: "a/.wh.one", typ: tar.TypeReg}, member{name: ".wh.b", typ: tar.TypeReg},
			file("d/new", "n"), member{name: "d/.wh..wh..opq", typ: tar.TypeReg}, file("d/sub/new2", "n")))
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"a/one": "<none>", "a/two": "2", "b/x": "<none>", "d/old": "<none>", "d/sub/old2": "<none>", "d/new": "n", "d/sub/new2": "n"} {
		if got := read(t, in, p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(in, ".wh.b")); err == nil {
		t.Error("a whiteout marker was written as a file")
	}
}

func TestDroppedAndCounted(t *testing.T) {
	r, in, _ := tree(t)
	st := &Stats{}
	err := apply(t, r, st, mktar(t,
		member{name: "dev/sda", typ: tar.TypeBlock}, member{name: "dev/null", typ: tar.TypeChar}, member{name: "p", typ: tar.TypeFifo},
		member{name: "bin/su", body: "x", typ: tar.TypeReg, mode: 0o4755},
		member{name: "bin/ping", body: "x", typ: tar.TypeReg, mode: 0o755, pax: map[string]string{"SCHILY.xattr.security.capability": "\x01", "SCHILY.xattr.trusted.x": "y"}},
		member{name: "big-uid", body: "x", typ: tar.TypeReg, mode: 0o644, uid: 70000},
	))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"device": 2, "fifo": 1, "setuid-setgid": 1, "file-capability": 1, "xattr": 1, "uid-out-of-range": 1}
	for k, n := range want {
		if st.Dropped[k] != n {
			t.Errorf("%s dropped %d, want %d (%v)", k, st.Dropped[k], n, st.Dropped)
		}
	}
	if _, err := os.Lstat(filepath.Join(in, "dev", "sda")); err == nil {
		t.Error("a device node was made")
	}
	if runtime.GOOS == "linux" {
		fi, _ := os.Stat(filepath.Join(in, "bin", "su"))
		if fi.Mode()&os.ModeSetuid != 0 {
			t.Error("setuid survived")
		}
	}
}

func TestZstdAndPlain(t *testing.T) {
	var z bytes.Buffer
	w, _ := zstd.NewWriter(&z)
	w.Write(mktar(t, file("z", "zstd")))
	w.Close()
	for mt, data := range map[string][]byte{ZstdType: z.Bytes(), TarType: mktar(t, file("z", "zstd"))} {
		r, in, _ := tree(t)
		rc, err := Decompress(mt, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := Apply(context.Background(), r, rc, Limits{MaxBytes: 1 << 20, MaxID: 65535}, &Stats{}, opts); err != nil {
			t.Fatal(err)
		}
		if read(t, in, "z") != "zstd" {
			t.Errorf("%s: no content", mt)
		}
	}
	if _, err := Decompress("application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", nil); err == nil {
		t.Error("a non-distributable layer's type was taken")
	}
}

func TestLaterLayersReplace(t *testing.T) {
	r, in, _ := tree(t)
	err := apply(t, r, &Stats{}, mktar(t, file("f", "old"), dir("d"), file("d/x", "x")), mktar(t, file("f", "new"), file("d", "now a file")))
	if err != nil {
		t.Fatal(err)
	}
	if read(t, in, "f") != "new" || read(t, in, "d") != "now a file" {
		t.Error("a later layer didn't replace")
	}
}

// FuzzApply: whatever the tar holds, nothing outside the root changes, and nothing panics.
func FuzzApply(f *testing.F) {
	f.Add(mktar(f, file("a", "b")))
	f.Add(mktar(f, file("../x", "b")))
	f.Add(mktar(f, member{name: "l", link: "../outside", typ: tar.TypeSymlink}, file("l/victim", "x")))
	f.Add(mktar(f, member{name: "h", link: "../outside/victim", typ: tar.TypeLink}))
	f.Add(mktar(f, member{name: "d/.wh..wh..opq", typ: tar.TypeReg}, member{name: ".wh.d", typ: tar.TypeReg}))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, _, out := tree(t)
		_ = Apply(context.Background(), r, io.LimitReader(bytes.NewReader(data), 1<<20), Limits{MaxBytes: 1 << 20, MaxID: 65535}, &Stats{}, opts)
		untouched(t, out)
	})
}

// hugeTar is a file of n bytes, then a file whose header declares size bytes followed by body of
// zeros and no end: a header may give any size up to 2^63-1.
func hugeTar(t *testing.T, n int, size int64, body int) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "small", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(n)}); err != nil {
		t.Fatal(err)
	}
	w.Write(bytes.Repeat([]byte("s"), n))
	if err := w.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644, Size: size, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	w.Write(make([]byte, body))
	w.Flush()
	return b.Bytes()
}

// A-813: a declared size near 2^63 wrapped the limit's sum negative, and
// the content was written until the stream ran out. It's refused before a byte of it is written.
// The control: the same file declaring 1 GiB was always refused; and the small file alone unpacks.
func TestUnpackedSizeCantWrap(t *testing.T) {
	for name, size := range map[string]int64{"near 2^63": math.MaxInt64 - 500, "1 GiB (the control)": 1 << 30} {
		r, in, out := tree(t)
		st := &Stats{}
		err := Apply(context.Background(), r, bytes.NewReader(hugeTar(t, 1000, size, 8<<20)), Limits{MaxBytes: 1 << 20, MaxID: 65535}, st, opts)
		if !errors.Is(err, ErrTooBig) {
			t.Errorf("%s: %v, not ErrTooBig", name, err)
		}
		if _, err := os.Lstat(filepath.Join(in, "big")); err == nil {
			t.Errorf("%s: the file was written", name)
		}
		if st.Bytes != 1000 {
			t.Errorf("%s: %d bytes unpacked, want 1000", name, st.Bytes)
		}
		untouched(t, out)
	}
	r, in, _ := tree(t)
	if err := apply(t, r, &Stats{}, mktar(t, file("small", strings.Repeat("s", 1000)))); err != nil || read(t, in, "small") != strings.Repeat("s", 1000) {
		t.Errorf("control: %v", err)
	}
}

// A-813: data read and thrown away wasn't counted, so a whiteout typed as a
// regular file with a huge body was decompressed whole to skip it. The decompressed stream has a
// budget, twice max-unpacked-size plus perEntry an entry. The control: a body inside the budget.
func TestSkippedDataIsCounted(t *testing.T) {
	wh := func(n int) []byte {
		var z bytes.Buffer
		g := gzip.NewWriter(&z)
		g.Write(mktar(t, file("keep", "k"), member{name: ".wh.gone", body: strings.Repeat("\x00", n), typ: tar.TypeReg}, file("after", "a")))
		g.Close()
		return z.Bytes()
	}
	run := func(n int) (error, string) {
		r, in, _ := tree(t)
		rc, err := Decompress(GzipType, bytes.NewReader(wh(n)))
		if err != nil {
			t.Fatal(err)
		}
		return Apply(context.Background(), r, rc, Limits{MaxBytes: 1 << 20, MaxID: 65535}, &Stats{}, opts), read(t, in, "after")
	}
	if err, _ := run(4 << 20); !errors.Is(err, ErrTooBig) {
		t.Errorf("a 4 MiB whiteout under a 1 MiB limit: %v", err)
	}
	if err, after := run(512 << 10); err != nil || after != "a" {
		t.Errorf("control, a 512 KiB whiteout: %v, after %q", err, after)
	}
}

// cancelAfter cancels its context once n bytes have been read through it.
type cancelAfter struct {
	r      io.Reader
	n      int
	cancel func()
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	if c.n -= k; c.n <= 0 {
		c.cancel()
	}
	return k, err
}

// A-813: an unpack took no context, so a pull's timeout didn't stop it. It
// stops inside a file's content once its context ends. The control: the same layer, not cancelled.
func TestUnpackStopsWithItsContext(t *testing.T) {
	data := mktar(t, file("a", "1"), file("big", strings.Repeat("x", 900<<10)), file("z", "2"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, in, _ := tree(t)
	// Small reads, so the cancel lands while big's content is being copied.
	src := &cancelAfter{r: iotest.OneByteReader(bytes.NewReader(data)), n: 100 << 10, cancel: cancel}
	st := &Stats{}
	err := Apply(ctx, r, bufio.NewReaderSize(src, 16), Limits{MaxBytes: 1 << 20, MaxID: 65535}, st, opts)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled mid-file: %v", err)
	}
	if st.Bytes >= 900<<10 {
		t.Errorf("the copy ran on to big's end after its cancel: %d bytes", st.Bytes)
	}
	if read(t, in, "z") != "<none>" {
		t.Error("the unpack carried on past its cancel")
	}
	r2, in2, _ := tree(t)
	if err := apply(t, r2, &Stats{}, data); err != nil || read(t, in2, "z") != "2" {
		t.Errorf("control: %v", err)
	}
}

// A-813: madeUnder scanned every path the layer wrote for each of an opaque
// directory's lower children, time squared: 5,000 lookups against 200,000 written paths took
// seconds. It's one lookup each. The answers are checked too, the control.
func TestOpaqueLookupIsNotQuadratic(t *testing.T) {
	a := &applier{made: map[string]bool{}, under: map[string]bool{}}
	for i := range 200000 {
		a.mark(fmt.Sprintf("w/%d/f", i))
	}
	start := time.Now()
	for i := range 5000 {
		if a.madeUnder(fmt.Sprintf("a/%d", i)) {
			t.Fatalf("a/%d was never written", i)
		}
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("5,000 lookups against 200,000 written paths took %v", el)
	}
	for p, want := range map[string]bool{"w": true, "w/7": true, "w/7/f": true, "w/7/f/x": false, "w/7f": false, "x": false, "w/199999": true, "w/200000": false} {
		if got := a.madeUnder(p); got != want {
			t.Errorf("madeUnder(%q) = %v, want %v", p, got, want)
		}
	}
}

// An opaque whiteout over a deep tree: what this layer wrote at any depth stays, every lower file
// beside it goes, at each level.
func TestOpaqueWhiteoutKeepsDeepWrites(t *testing.T) {
	r, in, _ := tree(t)
	err := apply(t, r, &Stats{},
		mktar(t, file("o/a/b/c/old", "o"), file("o/a/b/old", "o"), file("o/a/old", "o"), file("o/x/old", "o")),
		mktar(t, member{name: "o/.wh..wh..opq", typ: tar.TypeReg}, file("o/a/b/c/new", "n")))
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"o/a/b/c/new": "n", "o/a/b/c/old": "<none>", "o/a/b/old": "<none>", "o/a/old": "<none>", "o/x/old": "<none>"} {
		if got := read(t, in, p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// The layer unpack at scale, on the lab: FW_LAYER_SCALE=n unpacks a layer of n files
// under a/, then one with a/.wh..wh..opq and n files under b/, and says how long the second took.
// The figure: minutes at 50,000 before the fix.
func TestOpaqueWhiteoutAtScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FW_LAYER_SCALE"))
	if n <= 0 {
		t.Skip("set FW_LAYER_SCALE")
	}
	var one, two []member
	for i := range n {
		one = append(one, file(fmt.Sprintf("a/%d", i), "x"))
		two = append(two, file(fmt.Sprintf("b/%d", i), "y"))
	}
	two = append(two, member{name: "a/.wh..wh..opq", typ: tar.TypeReg})
	r, in, _ := tree(t)
	lim := Limits{MaxBytes: 1 << 30, MaxID: 65535}
	if err := Apply(context.Background(), r, bytes.NewReader(mktar(t, one...)), lim, &Stats{}, opts); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := Apply(context.Background(), r, bytes.NewReader(mktar(t, two...)), lim, &Stats{}, opts); err != nil {
		t.Fatal(err)
	}
	el := time.Since(start)
	t.Logf("the opaque layer of %d files over %d took %v", n, n, el)
	if ents, _ := os.ReadDir(filepath.Join(in, "a")); len(ents) != 0 {
		t.Errorf("a/ still has %d entries", len(ents))
	}
	if read(t, in, fmt.Sprintf("b/%d", n-1)) != "y" {
		t.Error("the opaque layer's own files aren't there")
	}
	if el > time.Minute {
		t.Errorf("took %v", el)
	}
}

// A zstd frame that declares a window over the cap is refused with a message that names it; the
// control is a frame at the cap, unpacked normally.
func TestZstdWindowCap(t *testing.T) {
	tarData := mktar(t, file("z", "zstd"))
	frame := func(window int) []byte {
		var z bytes.Buffer
		w, err := zstd.NewWriter(&z, zstd.WithWindowSize(window), zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatal(err)
		}
		w.Write(tarData)
		w.Close()
		return z.Bytes()
	}
	rc, err := Decompress(ZstdType, bytes.NewReader(frame(MaxZstdWindow)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatalf("a frame at the cap was refused: %v", err)
	}
	// Hand-made header: the encoder shrinks the window to a small input. Descriptor 0x78 is a 2^25 window,
	// followed by one empty last raw block.
	hostile := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x78, 0x01, 0x00, 0x00}
	rc, err = Decompress(ZstdType, bytes.NewReader(hostile))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(rc)
	if err == nil || !strings.Contains(err.Error(), "history window") {
		t.Fatalf("a 32 MiB window gave %v", err)
	}
}

// The names a layer's unpack keeps are counted by length, so a layer of few entries with very long
// names is refused at the bound, where the entry count alone let it hold a gigabyte. A name is counted once, and
// a directory above it once however many entries are under it (the controls).
func TestMarkedNamesAreCounted(t *testing.T) {
	a := &applier{made: map[string]bool{}, under: map[string]bool{}}
	a.mark("a/b/c")
	if want := int64(len("a/b/c") + len("a/b") + len("a")); a.markBytes != want {
		t.Errorf("counted %d, want %d", a.markBytes, want)
	}
	a.mark("a/b/c")
	a.mark("a/b/d")
	if want := int64(len("a/b/c") + len("a/b") + len("a") + len("a/b/d")); a.markBytes != want {
		t.Errorf("after two more: %d, want %d", a.markBytes, want)
	}
	// The bound is checked as the entries are read: a layer with names past it is refused, and the same layer
	// under a bound it fits is unpacked.
	layer := mktar(t, dir("d1"), file("d1/a-long-name-one", "x"), file("d1/a-long-name-two", "y"), file("d1/a-long-name-three", "z"))
	for _, tc := range []struct {
		bound   int64
		refused bool
	}{{20, true}, {1 << 20, false}} {
		old := maxMarkBytes
		maxMarkBytes = tc.bound
		r, _, _ := tree(t)
		err := apply(t, r, &Stats{}, layer)
		maxMarkBytes = old
		var ref *Refused
		if got := errors.As(err, &ref); got != tc.refused || (!tc.refused && err != nil) {
			t.Errorf("bound %d: %v", tc.bound, err)
		}
	}
}
