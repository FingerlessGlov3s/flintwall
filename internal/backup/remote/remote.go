// Package remote pushes backup files off the box, to SFTP servers and S3-compatible storage. Each
// target is one directory or prefix; the backup package decides what goes there and what to prune.
package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Object is one file at a target.
type Object struct {
	Name     string // the base name, no directory or prefix
	Size     int64
	Modified time.Time
}

// Target is somewhere backups are pushed to.
type Target interface {
	// Put writes a new file of size bytes read from r, as they come. It never leaves a partial
	// file under the final name, and never replaces a file that is there: a name that is taken is an
	// error matching fs.ErrExist. A reader that gives more or fewer than size bytes fails the put.
	// SFTP checks the name is free, writes name+".part" and renames it with the plain rename, which
	// refuses to replace a file; S3 stores an object whole or not at all, and asks for it only if
	// there is none (If-None-Match): a big file as a multipart upload, completed the same way and
	// aborted on any failure (A-2713).
	Put(ctx context.Context, name string, r io.Reader, size int64) error
	// List returns the files directly in the target's directory or prefix, not in deeper ones.
	// Names this package would refuse, such as ".part" files, are left out, as nothing here could
	// read or delete them.
	List(ctx context.Context) ([]Object, error)
	// Get opens a file to read as it comes. A missing file is an error that matches
	// fs.ErrNotExist. The reader is closed by the caller, before the target.
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	// Delete removes a file. Deleting one that's already gone isn't an error, as S3 can't tell
	// the two apart.
	Delete(ctx context.Context, name string) error
	Close() error
}

// MaxSize is the most PutBytes and GetBytes carry in memory, and the most of a server's reply other than a
// file is read: the cap stops a broken or hostile server from filling memory. A file itself is streamed and
// has no cap.
const MaxSize = 384 << 20

// PutBytes puts a file held in memory.
func PutBytes(ctx context.Context, t Target, name string, data []byte) error {
	return t.Put(ctx, name, bytes.NewReader(data), int64(len(data)))
}

// GetBytes reads a whole file into memory, refusing one over max bytes.
func GetBytes(ctx context.Context, t Target, name string, max int64) ([]byte, error) {
	rc, err := t.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than the %d bytes allowed", name, max)
	}
	return data, nil
}

// errStalled ends a transfer that made no progress for its timeout.
var errStalled = errors.New("no progress")

// stall watches a transfer: the context it gives is cancelled, with errStalled as its cause, when
// touch has not been called for limit. stop ends the watch. A transfer of any size takes as long as it
// needs, as long as it keeps moving (A-2713).
func stall(ctx context.Context, limit time.Duration) (_ context.Context, touch, stop func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(max(limit/8, 10*time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case now := <-tick.C:
				if now.UnixNano()-last.Load() > int64(limit) {
					cancel(fmt.Errorf("%w for %s", errStalled, limit))
					return
				}
			}
		}
	}()
	var once sync.Once
	return ctx, func() { last.Store(time.Now().UnixNano()) }, func() { once.Do(func() { close(done); cancel(nil) }) }
}

// progress calls touch for every read that moves.
type progress struct {
	r     io.Reader
	touch func()
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.touch()
	}
	return n, err
}

// stalledErr is err, or why ctx ended when that was a stall.
func stalledErr(ctx context.Context, err error) error {
	if c := context.Cause(ctx); c != nil && errors.Is(c, errStalled) {
		return c
	}
	return err
}

// partSuffix marks an SFTP upload that hasn't been renamed into place yet.
const partSuffix = ".part"

// checkName refuses anything but a plain base name, so a name can't reach outside the target's
// directory or prefix, and every target takes the same names.
func checkName(name string) error {
	why := ""
	switch {
	case name == "":
		why = "is empty"
	case name == "." || name == "..":
		why = "is not a file name"
	case strings.ContainsAny(name, `/\`):
		why = "contains a path separator"
	case !utf8.ValidString(name):
		why = "is not valid UTF-8"
	case strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		why = "contains a control character"
	case len(name) > 255:
		why = "is longer than 255 bytes"
	case strings.HasSuffix(name, partSuffix):
		why = "ends in " + partSuffix + ", which marks an unfinished upload"
	}
	if why != "" {
		return fmt.Errorf("file name %q %s", name, why)
	}
	return nil
}
