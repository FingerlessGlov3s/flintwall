package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pattern is n bytes made as they are read, so a test streams more than it holds.
type pattern struct{ n, off int64 }

func (p *pattern) Read(b []byte) (int, error) {
	if p.off >= p.n {
		return 0, io.EOF
	}
	b = b[:min(int64(len(b)), p.n-p.off)]
	for i := range b {
		b[i] = byte((p.off + int64(i)) * 31 >> 3)
	}
	p.off += int64(len(b))
	return len(b), nil
}

func sumOf(t *testing.T, r io.Reader) ([32]byte, int64) {
	t.Helper()
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, n
}

// A file over 16 MiB goes to S3 as a multipart upload of 16 MiB parts, each request holding one part
// and no more, completed only if the name is free. It reads back whole, streamed, on IPv4 and IPv6.
// The control is a small file, which is one put.
func TestS3MultipartUpload(t *testing.T) {
	const size = 40<<20 + 123
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			f := newFakeS3(t)
			srv := f.listen(t, lb.listen)
			ctx := context.Background()
			tg, err := NewS3(s3Config(srv, lb.local))
			if err != nil {
				t.Fatal(err)
			}
			defer tg.Close()
			if err := tg.Put(ctx, "big.fwbak", &pattern{n: size}, size); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			got, started, completed, maxBody, left, cond := f.objects["box1/big.fwbak"], f.started, f.completed, f.maxBody, len(f.uploads), f.conditional
			f.mu.Unlock()
			want, _ := sumOf(t, &pattern{n: size})
			if sha256.Sum256(got) != want || len(got) != size {
				t.Fatalf("the object is %d bytes, not the file's %d", len(got), size)
			}
			if started != 1 || completed != 1 || left != 0 || cond != 1 {
				t.Fatalf("uploads started %d, completed %d, left %d, conditional %d", started, completed, left, cond)
			}
			if maxBody > 16<<20 {
				t.Fatalf("a request carried %d bytes: more than one part in memory", maxBody)
			}
			rc, err := tg.Get(ctx, "big.fwbak")
			if err != nil {
				t.Fatal(err)
			}
			back, n := sumOf(t, rc)
			rc.Close()
			if back != want || n != size {
				t.Fatalf("read back %d bytes that differ", n)
			}
			// Control: a small file is one put, with no upload.
			if err := tg.Put(ctx, "small.fwbak", strings.NewReader("small"), 5); err != nil {
				t.Fatal(err)
			}
			if f.started != 1 {
				t.Fatalf("a small file started an upload")
			}
		})
	}
}

// A multipart upload never replaces an object: one there before is found by the check and no upload
// begins; one that turns up while the parts go is refused at completion and the upload is aborted,
// leaving the object that was there as it was. A store that can't make the completion conditional
// has had the name checked first. A failed part, or a file that is shorter or longer than it said,
// aborts the upload and stores nothing.
func TestS3MultipartFailuresLeaveNothing(t *testing.T) {
	const size = 20 << 20
	setup := func(t *testing.T) (*fakeS3, Target) {
		f := newFakeS3(t)
		srv := f.listen(t, "127.0.0.1:0")
		tg, err := NewS3(s3Config(srv, "127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tg.Close() })
		return f, tg
	}
	ctx := context.Background()
	t.Run("there before", func(t *testing.T) {
		f, tg := setup(t)
		f.objects["box1/a.fwbak"] = []byte("first")
		if err := tg.Put(ctx, "a.fwbak", &pattern{n: size}, size); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("%v", err)
		}
		if f.started != 0 || string(f.objects["box1/a.fwbak"]) != "first" {
			t.Fatalf("started %d, object %q", f.started, f.objects["box1/a.fwbak"])
		}
	})
	t.Run("turned up during", func(t *testing.T) {
		f, tg := setup(t)
		f.beforeEnd = func() { f.objects["box1/a.fwbak"] = []byte("someone else's") }
		if err := tg.Put(ctx, "a.fwbak", &pattern{n: size}, size); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("%v", err)
		}
		if f.aborted != 1 || len(f.uploads) != 0 || string(f.objects["box1/a.fwbak"]) != "someone else's" {
			t.Fatalf("aborted %d, left %d, object %q", f.aborted, len(f.uploads), f.objects["box1/a.fwbak"])
		}
	})
	t.Run("no conditional completion", func(t *testing.T) {
		f, tg := setup(t)
		f.noConditional = true
		if err := tg.Put(ctx, "a.fwbak", &pattern{n: size}, size); err != nil {
			t.Fatal(err)
		}
		if f.heads != 1 || len(f.objects["box1/a.fwbak"]) != size {
			t.Fatalf("heads %d, object %d bytes", f.heads, len(f.objects["box1/a.fwbak"]))
		}
	})
	for name, c := range map[string]struct {
		r    func() io.Reader
		prep func(f *fakeS3)
	}{
		"a part fails": {func() io.Reader { return &pattern{n: size} }, func(f *fakeS3) { f.failPart = 2 }},
		"shorter":      {func() io.Reader { return &pattern{n: size - 1} }, func(*fakeS3) {}},
		"longer":       {func() io.Reader { return &pattern{n: size + 1} }, func(*fakeS3) {}},
	} {
		t.Run(name, func(t *testing.T) {
			f, tg := setup(t)
			c.prep(f)
			if err := tg.Put(ctx, "a.fwbak", c.r(), size); err == nil {
				t.Fatal("the put passed")
			}
			if f.started != 1 || f.aborted != 1 || len(f.uploads) != 0 || f.objects["box1/a.fwbak"] != nil {
				t.Fatalf("started %d, aborted %d, left %d, object %v", f.started, f.aborted, len(f.uploads), f.objects["box1/a.fwbak"] != nil)
			}
		})
	}
}

// A transfer that stops moving is ended after the timeout, however long it has been going; one that
// keeps moving is not. A server that stops answering a part ends the put and the upload is aborted; a
// GET that stops half way ends with an error, not a short file taken as whole.
func TestS3StalledTransferEnds(t *testing.T) {
	f := newFakeS3(t)
	srv := f.listen(t, "127.0.0.1:0")
	cfg := s3Config(srv, "127.0.0.1")
	cfg.Timeout = 300 * time.Millisecond
	tg, err := NewS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	ctx := context.Background()
	f.stallPart = 2
	start := time.Now()
	err = tg.Put(ctx, "a.fwbak", &pattern{n: 40 << 20}, 40<<20)
	if err == nil || time.Since(start) > 20*time.Second {
		t.Fatalf("a stalled put: %v after %s", err, time.Since(start))
	}
	f.mu.Lock()
	aborted, left := f.aborted, len(f.uploads)
	f.stallPart = 0
	f.mu.Unlock()
	if aborted != 1 || left != 0 {
		t.Fatalf("aborted %d, left %d", aborted, left)
	}
	f.mu.Lock()
	f.objects["box1/b.fwbak"] = bytes.Repeat([]byte{7}, 1<<20)
	f.stallGet = true
	f.mu.Unlock()
	rc, err := tg.Get(ctx, "b.fwbak")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(rc)
	rc.Close()
	if err == nil || !strings.Contains(err.Error(), "no progress") {
		t.Fatalf("a GET that stopped half way: %v", err)
	}
	// Control: the same timeout, a slow file that keeps moving, longer in all than the timeout, both
	// ways: a GET whose body comes in pieces, and a put whose file does.
	f.mu.Lock()
	f.stallGet, f.slowGet = false, true
	f.mu.Unlock()
	rc, err = tg.Get(ctx, "b.fwbak")
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	n, err := io.Copy(io.Discard, rc)
	rc.Close()
	if err != nil || n != 1<<20 || time.Since(start) < cfg.Timeout {
		t.Fatalf("a slow GET that moves: %d bytes in %s: %v", n, time.Since(start), err)
	}
	slow := &slowReader{r: &pattern{n: 2 << 20}, every: 50 * time.Millisecond, chunk: 128 << 10}
	if err := tg.Put(ctx, "c.fwbak", slow, 2<<20); err != nil {
		t.Fatalf("a slow file that moves: %v", err)
	}
}

// slowReader gives chunk bytes every interval.
type slowReader struct {
	r     io.Reader
	every time.Duration
	chunk int
}

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.every)
	return s.r.Read(p[:min(len(p), s.chunk)])
}

// SFTP takes a file as a stream into its .part file, and a reader that gives more or fewer bytes
// than the size fails the put with no file left under either name. The control is the right size,
// read back as a stream on IPv4 and IPv6.
func TestSFTPStreams(t *testing.T) {
	const size = 20<<20 + 7
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			srv := startSFTP(t, lb.listen)
			local := srv.fs.root
			ctx := context.Background()
			tg, err := DialSFTP(ctx, srv.config(lb.local))
			if err != nil {
				t.Fatal(err)
			}
			defer tg.Close()
			if err := tg.Put(ctx, "big.fwbak", &pattern{n: size}, size); err != nil {
				t.Fatal(err)
			}
			fh, err := os.Open(filepath.Join(local, "big.fwbak"))
			if err != nil {
				t.Fatal(err)
			}
			on, n := sumOf(t, fh)
			fh.Close()
			want, _ := sumOf(t, &pattern{n: size})
			if on != want || n != size {
				t.Fatalf("on disk: %d bytes that differ", n)
			}
			rc, err := tg.Get(ctx, "big.fwbak")
			if err != nil {
				t.Fatal(err)
			}
			back, n := sumOf(t, rc)
			rc.Close()
			if back != want || n != size {
				t.Fatalf("read back %d bytes that differ", n)
			}
			for name, r := range map[string]io.Reader{"short.fwbak": &pattern{n: size - 1}, "long.fwbak": &pattern{n: size + 1}} {
				if err := tg.Put(ctx, name, r, size); err == nil {
					t.Errorf("%s: put passed", name)
				}
				for _, p := range []string{name, name + partSuffix} {
					if _, err := os.Stat(filepath.Join(local, p)); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("%s is left: %v", p, err)
					}
				}
			}
		})
	}
}

// A put to an SFTP server that stops taking data ends after the timeout, with nothing under the final
// name. The control is a slow file that keeps moving, longer in all than the timeout.
func TestSFTPStalledPutEnds(t *testing.T) {
	srv := startSFTP(t, "127.0.0.1:0")
	local := srv.fs.root
	cfg := srv.config("127.0.0.1")
	cfg.Timeout = 300 * time.Millisecond
	tg, err := DialSFTP(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	slow := &slowReader{r: &pattern{n: 1 << 20}, every: 50 * time.Millisecond, chunk: 64 << 10}
	if err := tg.Put(context.Background(), "slow.fwbak", slow, 1<<20); err != nil {
		t.Fatalf("control, a slow file that moves: %v", err)
	}
	rel := make(chan struct{})
	defer close(rel)
	writes := 0
	srv.fs.mu.Lock()
	srv.fs.onWrite = func(string) {
		writes++
		if writes > 4 {
			<-rel // the server stops taking data
		}
	}
	srv.fs.mu.Unlock()
	start := time.Now()
	err = tg.Put(context.Background(), "a.fwbak", &pattern{n: 32 << 20}, 32<<20)
	if err == nil || !strings.Contains(err.Error(), "no progress") || time.Since(start) > 20*time.Second {
		t.Fatalf("a stalled put: %v after %s", err, time.Since(start))
	}
	if _, err := os.Stat(filepath.Join(local, "a.fwbak")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a stalled put left the final name: %v", err)
	}
}
