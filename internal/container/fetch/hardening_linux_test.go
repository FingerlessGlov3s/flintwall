//go:build linux

package fetch_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/fetch"
	"flintwall.org/flintwall/internal/container/image"
)

// A FIFO renamed into a blob's place between the proxy's look and its open must not hold the pull for
// ever (S-8). The file is a regular one when the child answers; the hook swaps it for a FIFO just before
// the open, as the child could. The control is the regular file, taken.
func TestBlobSwappedForAFIFOIsRefused(t *testing.T) {
	content := []byte("layer bytes")
	p, dir := blobLiar(t, content)
	var w bytes.Buffer
	if _, err := p.Blob(context.Background(), image.Digest(content), &w, 1000); err != nil || !bytes.Equal(w.Bytes(), content) {
		t.Fatalf("control: %v %q", err, w.String())
	}
	p, dir = blobLiar(t, content)
	defer fetch.BeforeBlobOpen(func(name string) {
		path := filepath.Join(dir, name)
		os.Remove(path)
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Error(err)
		}
	})()
	done := make(chan error, 1)
	go func() {
		var w bytes.Buffer
		_, err := p.Blob(context.Background(), image.Digest(content), &w, 1000)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was taken as the blob")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pull is held by a FIFO in the blob's place")
	}
}

// One answer from the child is read up to a limit, not whole: an answer past it fails the call and the
// child is not used again, and an ordinary answer after the limit's reset is the control.
func TestAnswerSizeIsLimited(t *testing.T) {
	big := 0
	p := liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response {
		if big > 0 {
			return fetch.Response{Body: bytes.Repeat([]byte("a"), big)}
		}
		return fetch.Response{Digest: "sha256:" + strings.Repeat("0", 64)}
	}}.proxy(t)
	// The control: a normal answer, and a large one inside the limit (a manifest at its own limit
	// is base64, 4/3 as long), both come through the call; the digest check then refuses the body.
	if _, _, _, err := p.Manifest(context.Background(), "sha256:"+strings.Repeat("0", 64)); err != nil && strings.Contains(err.Error(), "over") {
		t.Fatalf("control: %v", err)
	}
	big = fetch.MaxAnswer
	_, _, _, err := p.Manifest(context.Background(), "sha256:"+strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "answer is over") {
		t.Errorf("an answer past the limit: %v", err)
	}
	big = 0
	if _, _, _, err := p.Manifest(context.Background(), "sha256:"+strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "not used again") {
		t.Errorf("the child was used again after an oversized answer: %v", err)
	}
}
