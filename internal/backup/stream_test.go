package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const streamPass = "correct horse battery"

func vols(n int) []DatasetImage {
	var out []DatasetImage
	for i := range n {
		out = append(out, DatasetImage{Mount: "m" + string(rune('1'+i)), MountName: "data", Container: "c1", ContainerName: "web",
			Dataset: "zroot/x", Snapshot: "zroot/x@s"})
	}
	return out
}

// noise is n bytes that are the same for the same seed.
func noise(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// makeStream is a streamed file of the sample payload and these streams.
func makeStream(t *testing.T, streams ...[]byte) []byte {
	t.Helper()
	h, p := sample()
	p.Datasets = vols(len(streams))
	var buf bytes.Buffer
	w, hdr, err := NewWriter(&buf, h, p, streamPass)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Version != StreamVersion || hdr.Datasets != len(streams) {
		t.Fatalf("header %+v", hdr)
	}
	for _, s := range streams {
		if _, err := w.Volume(func(out io.Writer) error { _, err := out.Write(s); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Written() != int64(buf.Len()) {
		t.Fatalf("written %d, file %d", w.Written(), buf.Len())
	}
	return buf.Bytes()
}

// splitFrames cuts a streamed file into its header part and its frames, each with its length.
func splitFrames(t *testing.T, data []byte) ([]byte, [][]byte) {
	t.Helper()
	n := int(binary.BigEndian.Uint32(data[len(Magic):]))
	head := data[:len(Magic)+4+n]
	rest := data[len(head):]
	var frames [][]byte
	for len(rest) > 0 {
		l := int(binary.BigEndian.Uint32(rest)) + 4
		frames = append(frames, rest[:l])
		rest = rest[l:]
	}
	return head, frames
}

func join(head []byte, frames [][]byte) []byte {
	out := append([]byte{}, head...)
	for _, f := range frames {
		out = append(out, f...)
	}
	return out
}

// readAll reads a file as a restore does, and gives every byte it was handed for each volume, and
// the first error. Bytes handed out are what a restore would have fed to zfs receive.
func readAll(data []byte, pass string) (got [][]byte, p Payload, err error) {
	f, err := ReadFrom(bytes.NewReader(data))
	if err != nil {
		return nil, p, err
	}
	if p, err = f.Unlock(pass); err != nil {
		return nil, p, err
	}
	got = make([][]byte, len(p.Datasets))
	for {
		i, r, err := f.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return got, p, err
		}
		var b bytes.Buffer
		_, err = io.Copy(&b, r)
		got[i] = b.Bytes()
		if err != nil {
			return got, p, err
		}
	}
	return got, p, f.Finish()
}

func TestStreamRoundTrip(t *testing.T) {
	big := noise(1, 3*FrameSize+12345) // several frames
	small := []byte("SECRET-CONTAINER-DATA")
	data := makeStream(t, big, small)
	if bytes.Contains(data, small) {
		t.Fatal("a volume's data is in the file in clear")
	}
	hdr, err := ReadHeader(data)
	if err != nil || hdr.Version != 3 || hdr.Datasets != 2 || hdr.Framing != "frames-1" || hdr.FrameSize != FrameSize {
		t.Fatalf("%+v %v", hdr, err)
	}
	got, p, err := readAll(data, streamPass)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[0], big) || !bytes.Equal(got[1], small) || len(p.Datasets) != 2 || string(p.Config) != `{"format":"flintwall-config","objects":{}}` {
		t.Fatalf("read back %d and %q bytes, payload %+v", len(got[0]), got[1], p)
	}
	// Open reads the same file whole, streams included.
	_, p2, err := Open(data, streamPass)
	if err != nil || !bytes.Equal(p2.Datasets[0].Stream, big) || p2.Datasets[1].Bytes != int64(len(small)) {
		t.Fatalf("open: %v", err)
	}
	// A volume not read by the caller is still read, and checked, by Finish.
	f, _ := ReadFrom(bytes.NewReader(data))
	if _, err := f.Unlock(streamPass); err != nil {
		t.Fatal(err)
	}
	if err := f.Finish(); err != nil {
		t.Fatal(err)
	}
	if vb := f.VolumeBytes(); len(vb) != 2 || vb[0] != int64(len(big)) || vb[1] != int64(len(small)) {
		t.Fatalf("sizes %v", vb)
	}
}

// Every way of changing a streamed file is refused, and no byte that is not the volume's own is
// ever handed to the restore: what is handed out before the fault is found is a prefix of the true
// stream, and the restore applies nothing until Finish succeeds. The control is the file unchanged.
func TestStreamHostileFiles(t *testing.T) {
	v1, v2 := noise(2, 2*FrameSize+100), noise(3, FrameSize/2)
	good := makeStream(t, v1, v2)
	head, frames := splitFrames(t, good)
	// frames: 0 payload, 1-3 volume 1, 4 volume 2, 5 end.
	if len(frames) != 6 {
		t.Fatalf("%d frames", len(frames))
	}
	other := makeStream(t, v1, v2) // the same content, under the same passphrase: another file
	_, oframes := splitFrames(t, other)
	ohead, _ := splitFrames(t, other)
	clone := func() [][]byte {
		out := make([][]byte, len(frames))
		for i, f := range frames {
			out[i] = append([]byte{}, f...)
		}
		return out
	}
	cases := map[string]func() []byte{
		"cut in the header":       func() []byte { return good[:len(head)-3] },
		"cut after the header":    func() []byte { return head },
		"cut inside a frame":      func() []byte { return good[:len(head)+len(frames[0])+len(frames[1])+100] },
		"cut at a frame boundary": func() []byte { return join(head, frames[:3]) },
		"cut before the end":      func() []byte { return join(head, frames[:5]) },
		"cut inside the end":      func() []byte { return good[:len(good)-5] },
		"two frames swapped": func() []byte {
			f := clone()
			f[1], f[2] = f[2], f[1]
			return join(head, f)
		},
		"volumes swapped": func() []byte {
			f := clone()
			return join(head, [][]byte{f[0], f[4], f[1], f[2], f[3], f[5]})
		},
		"a frame repeated": func() []byte {
			f := clone()
			return join(head, [][]byte{f[0], f[1], f[1], f[2], f[3], f[4], f[5]})
		},
		"a frame dropped": func() []byte {
			f := clone()
			return join(head, [][]byte{f[0], f[1], f[3], f[4], f[5]})
		},
		"a volume dropped": func() []byte {
			f := clone()
			return join(head, [][]byte{f[0], f[1], f[2], f[3], f[5]})
		},
		"a frame from another file": func() []byte {
			f := clone()
			f[2] = oframes[2]
			return join(head, f)
		},
		"another file's end": func() []byte {
			f := clone()
			f[5] = oframes[5]
			return join(head, f)
		},
		"another file's header": func() []byte { return join(ohead, clone()) },
		"a bit flipped in a volume frame": func() []byte {
			f := clone()
			f[2][4+1000] ^= 1
			return join(head, f)
		},
		"a bit flipped in the header": func() []byte {
			b := append([]byte{}, good...)
			i := bytes.Index(b, []byte(`"revision":12`))
			b[i+len(`"revision":1`)] = '3'
			return b
		},
		"a length beyond a frame": func() []byte {
			f := clone()
			binary.BigEndian.PutUint32(f[2], 0x7fffffff)
			return join(head, f)
		},
		"something after the end": func() []byte { return append(append([]byte{}, good...), 0) },
		"a second end":            func() []byte { return join(head, append(clone(), frames[5])) },
	}
	for name, mk := range cases {
		got, _, err := readAll(mk(), streamPass)
		if err == nil {
			t.Errorf("%s: read as a good file", name)
			continue
		}
		for i, want := range [][]byte{v1, v2} {
			if i < len(got) && !bytes.HasPrefix(want, got[i]) {
				t.Errorf("%s: volume %d was handed %d bytes that are not its own", name, i+1, len(got[i]))
			}
		}
	}
	// Control: the file as made.
	if got, _, err := readAll(good, streamPass); err != nil || !bytes.Equal(got[0], v1) || !bytes.Equal(got[1], v2) {
		t.Fatalf("control: %v", err)
	}
	// A file with no volumes cut before its end: with no volume to read ahead from, only the end's
	// absence says so. Its control is the same file whole.
	none := makeStream(t)
	nhead, nframes := splitFrames(t, none)
	if _, _, err := readAll(join(nhead, nframes[:len(nframes)-1]), streamPass); err == nil {
		t.Error("a file with no volumes and no end was read as a good file")
	}
	if _, _, err := readAll(none, streamPass); err != nil {
		t.Errorf("control, no volumes: %v", err)
	}
}

func TestStreamWrongPassphrase(t *testing.T) {
	data := makeStream(t, []byte("volume"))
	if _, _, err := readAll(data, "not the passphrase at all"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	if _, _, err := Open(data, "not the passphrase at all"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("open with a wrong passphrase: %v", err)
	}
	if _, _, err := readAll(data, streamPass); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The writer refuses a file whose volumes do not match its list: an empty stream, one too few or one
// too many. Each would make a file that says it holds what it does not.
func TestStreamWriterRefusesAMismatch(t *testing.T) {
	h, p := sample()
	p.Datasets = vols(2)
	open := func() *Writer {
		w, _, err := NewWriter(io.Discard, h, p, streamPass)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	put := func(w *Writer, s string) error {
		_, err := w.Volume(func(o io.Writer) error { _, err := io.WriteString(o, s); return err })
		return err
	}
	if w := open(); put(w, "") == nil {
		t.Error("an empty stream was taken")
	}
	if w := open(); put(w, "a") != nil || w.Close() == nil {
		t.Error("a file with one stream of two was closed")
	}
	if w := open(); put(w, "a") != nil || put(w, "b") != nil || put(w, "c") == nil {
		t.Error("a third stream of two was taken")
	}
	if w := open(); put(w, "a") != nil || put(w, "b") != nil || w.Close() != nil {
		t.Error("control: two streams of two")
	}
	failing := errors.New("zfs send: boom")
	if w := open(); func() error { _, err := w.Volume(func(io.Writer) error { return failing }); return err }() == nil || w.Close() == nil {
		t.Error("a failed send left a file that closes")
	}
	p.Datasets[0].Stream = []byte("x")
	if _, _, err := NewWriter(io.Discard, h, p, streamPass); err == nil {
		t.Error("a stream inside the payload was taken")
	}
	if _, _, err := NewWriter(io.Discard, h, Payload{Config: p.Config}, "short"); err == nil {
		t.Error("a short passphrase was taken")
	}
}

// Files of the versions before the streamed one, made by the code of that time (testdata), still
// open: version 1 with no volumes, and version 2 with one volume inside its sealed body, whose stream
// comes out of Next as a version 3 file's does.
func TestOlderFilesStillRead(t *testing.T) {
	for _, c := range []struct {
		file    string
		version int
		vols    int
	}{{"testdata/v1.fwbak", 1, 0}, {"testdata/v2.fwbak", 2, 1}} {
		data, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		f, err := ReadFrom(bytes.NewReader(data))
		if err != nil || f.Header.Version != c.version || f.Header.Box != "fixture-box" {
			t.Fatalf("%s: %+v %v", c.file, f, err)
		}
		if _, err := f.Unlock("not the fixture passphrase"); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%s: a wrong passphrase: %v", c.file, err)
		}
		f, _ = ReadFrom(bytes.NewReader(data))
		p, err := f.Unlock("fixture-passphrase-1")
		if err != nil || len(p.Datasets) != c.vols || !strings.Contains(string(p.Config), "fixture-box") {
			t.Fatalf("%s: %+v %v", c.file, p, err)
		}
		for i := range c.vols {
			j, r, err := f.Next()
			if err != nil || j != i {
				t.Fatalf("%s: next %d %v", c.file, j, err)
			}
			b, _ := io.ReadAll(r)
			if !bytes.HasSuffix(b, []byte("hourly-2|fixture-data")) || p.Datasets[i].Bytes != int64(len(b)) {
				t.Fatalf("%s: volume %d is %q", c.file, i, b)
			}
		}
		if _, _, err := f.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("%s: more volumes than listed: %v", c.file, err)
		}
		if err := f.Finish(); err != nil {
			t.Fatal(err)
		}
		// A changed byte of an old file opens nothing either.
		bad := append([]byte{}, data...)
		bad[len(bad)-10] ^= 1
		if _, _, err := Open(bad, "fixture-passphrase-1"); err == nil {
			t.Errorf("%s: a changed file opened", c.file)
		}
	}
}

func TestANewerVersionIsRefused(t *testing.T) {
	data := makeStream(t, []byte("v"))
	b := bytes.Replace(data, []byte(`"version":3`), []byte(`"version":4`), 1)
	if _, err := ReadFrom(bytes.NewReader(b)); err == nil || !strings.Contains(err.Error(), "update the box") {
		t.Fatalf("a newer file: %v", err)
	}
	for _, bad := range [][2]string{{`"frame-size":1048576`, `"frame-size":9999999`}, {`"framing":"frames-1"`, `"framing":"frames-9"`}} {
		b := bytes.Replace(data, []byte(bad[0]), []byte(bad[1]), 1)
		if _, err := ReadFrom(bytes.NewReader(b)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", bad[1], err)
		}
	}
	if _, err := ReadFrom(bytes.NewReader(data)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// genReader is n bytes of a pattern, made as they are read, so a test can stream more than it holds.
type genReader struct {
	n, off int64
	h      [32]byte
}

func (g *genReader) Read(p []byte) (int, error) {
	if g.off >= g.n {
		return 0, io.EOF
	}
	p = p[:min(int64(len(p)), g.n-g.off)]
	for i := range p {
		p[i] = byte((g.off+int64(i))*7 + (g.off+int64(i))>>13)
	}
	g.off += int64(len(p))
	return len(p), nil
}

// Memory stays bounded whatever the volume's size: 256 MiB is written into a pipe and read back from
// it, and the heap the two hold together is sampled all the while after the keys are derived. In
// memory whole, the file alone would be 256 MiB.
func TestStreamMemoryIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 256 MiB")
	}
	const size = 256 << 20
	pr, pw := io.Pipe()
	h, p := sample()
	p.Datasets = vols(1)
	go func() {
		w, _, err := NewWriter(pw, h, p, streamPass)
		if err == nil {
			_, err = w.Volume(func(o io.Writer) error { _, err := io.Copy(o, &genReader{n: size}); return err })
		}
		if err == nil {
			err = w.Close()
		}
		pw.CloseWithError(err)
	}()
	f, err := ReadFrom(pr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Unlock(streamPass); err != nil {
		t.Fatal(err)
	}
	// Both keys are derived by now (argon2id holds 64 MiB while it runs, once per file, whatever its
	// size): from here on, what the heap holds is the streaming's.
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()
	_, r, err := f.Next()
	if err != nil {
		t.Fatal(err)
	}
	sum, want := sha256.New(), sha256.New()
	n, err := io.Copy(sum, r)
	if err != nil || n != size {
		t.Fatalf("read %d: %v", n, err)
	}
	io.Copy(want, &genReader{n: size})
	if err := f.Finish(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	if !bytes.Equal(sum.Sum(nil), want.Sum(nil)) {
		t.Fatal("the stream read back is not the one written")
	}
	grew := int64(peak.Load()) - int64(base.HeapAlloc)
	t.Logf("256 MiB through the writer and the reader: the heap grew by at most %.1f MiB", float64(grew)/(1<<20))
	if grew > 16<<20 {
		t.Fatalf("the heap grew by %d bytes streaming 256 MiB: not bounded", grew)
	}
}
