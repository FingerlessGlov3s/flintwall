package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrDownload is a release file that could not be fetched from any source, or came wrong (A-1394,
// A-1395).
const ErrDownload = "E-UPDATE-DOWNLOAD"

// Entry is the index entry a download is for. Everything about the file comes from it: how many
// bytes to take, and what they must hash to.
type Entry struct {
	Version string `json:"version"`
	Channel string `json:"channel"`
	File    string `json:"file"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

var (
	fileRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.fwi$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate refuses an entry that could write outside the download directory or ask for no bound.
func (e Entry) Validate() error {
	switch {
	case !fileRe.MatchString(e.File):
		return &Error{ErrDownload, fmt.Sprintf("the index names the file %q, which isn't a release file's name", e.File)}
	case !sha256Re.MatchString(strings.ToLower(e.SHA256)):
		return &Error{ErrDownload, "the index entry has no SHA-256 to check the file against"}
	case e.Size <= 0 || e.Size > 1<<30:
		return &Error{ErrDownload, fmt.Sprintf("the index entry's size, %d, isn't between 1 byte and 1 GiB", e.Size)}
	}
	return nil
}

// Progress is how far a download is. It is written while the download runs, for status.
type Progress struct {
	File    string    `json:"file"`
	Version string    `json:"version,omitempty"`
	Source  string    `json:"source"`
	Done    int64     `json:"done"`
	Total   int64     `json:"total"`
	Rate    int64     `json:"rate"` // bytes a second, over the last second or so
	Time    time.Time `json:"time"`
}

// DownloadConfig is one download.
type DownloadConfig struct {
	Config                    // the sources, CA, proxy and the dial control
	Entry    Entry            // what to fetch
	Dir      string           // where the partial file is kept, 0700, owned by the downloader
	RateBps  int64            // download-rate in bits a second; 0 is unlimited
	Progress func(Progress)   // called about once a second and at the end; may be nil
	Now      func() time.Time // the clock; nil is time.Now
	// Sleep waits for the rate limiter; nil is a timer. Tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
	// Stall is how long a source may send nothing before it is given up on; 0 is a minute.
	Stall time.Duration
}

// DownloadResult is what a finished download says.
type DownloadResult struct {
	Path    string `json:"path"` // the finished file, in Dir
	Source  string `json:"source"`
	Resumed int64  `json:"resumed"` // bytes that were already there
	Ranged  bool   `json:"ranged"`  // the source honoured the range
	Bytes   int64  `json:"bytes"`   // bytes fetched by this run
}

// PartPath is the partial file for an entry.
func PartPath(dir string, e Entry) string {
	return filepath.Join(dir, strings.ToLower(e.SHA256)+".part")
}

// Download fetches the entry's file from the first source that can give it, resuming a partial
// file by range, never taking more than the entry's size, and checking the SHA-256 at the end. A
// source that sends more than promised, a bad range or wrong bytes is passed over; the file is
// deleted when its bytes are known wrong, and kept for resume when they may still be right.
func Download(ctx context.Context, cfg DownloadConfig) (*DownloadResult, error) {
	if err := cfg.Entry.Validate(); err != nil {
		return nil, err
	}
	srcs, _, err := cfg.Config.sources()
	if err != nil {
		return nil, err
	}
	cl, err := cfg.Config.Client()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, &Error{ErrDownload, "the download directory can't be made: " + err.Error()}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepCtx
	}
	if cfg.Stall <= 0 {
		cfg.Stall = time.Minute
	}
	final := filepath.Join(cfg.Dir, cfg.Entry.File)
	if res, ok := finished(final, cfg.Entry); ok {
		return res, nil
	}
	var why []string
	for _, base := range srcs {
		if ctx.Err() != nil {
			return nil, &Error{ErrDownload, "cancelled"}
		}
		res, err := downloadFrom(ctx, cl, base, cfg, final)
		if err == nil {
			return res, nil
		}
		why = append(why, base.Redacted()+": "+err.Error())
	}
	return nil, &Error{ErrDownload, strings.Join(why, "; ")}
}

// finished reports a file already complete and right, from an earlier run.
func finished(final string, e Entry) (*DownloadResult, bool) {
	fi, err := os.Lstat(final)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != e.Size {
		return nil, false
	}
	h := sha256.New()
	f, err := os.Open(final)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), e.SHA256) {
		return nil, false
	}
	return &DownloadResult{Path: final, Source: "already downloaded", Resumed: e.Size}, true
}

func downloadFrom(ctx context.Context, cl *http.Client, base *url.URL, cfg DownloadConfig, final string) (*DownloadResult, error) {
	e := cfg.Entry
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + "/" + e.File
	u.RawPath = ""
	part := PartPath(cfg.Dir, e)

	// What is already there: hashed again, so the hash covers every byte whoever sent it.
	h := sha256.New()
	have, err := rehash(part, h, e.Size)
	if err != nil {
		return nil, fmt.Errorf("the partial file: %w", err)
	}
	// A file that began with bytes from an earlier run or another source and fails its hash is asked for
	// again from the start, once, before this source is blamed: the bytes were not its own.
	inherited := have > 0
	for attempt := 0; attempt < 3; attempt++ {
		res, again, err := fetchRange(ctx, cl, &u, cfg, part, h, have)
		if err != nil {
			return nil, err
		}
		if again {
			// The source cannot serve the range asked: start again from nothing, once.
			if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			h.Reset()
			have = 0
			continue
		}
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, e.SHA256) {
			_ = os.Remove(part)
			if inherited {
				inherited = false
				h.Reset()
				have = 0
				continue
			}
			return nil, fmt.Errorf("the %d bytes it sent hash to %s, and the index offered %s: deleted", e.Size, got, strings.ToLower(e.SHA256))
		}
		if err := os.Rename(part, final); err != nil {
			return nil, err
		}
		res.Path, res.Source = final, base.Redacted()
		return res, nil
	}
	return nil, errors.New("it would not serve the file from the start either")
}

// rehash reads the partial file into h. A partial longer than the entry is deleted: no honest
// source made it.
func rehash(part string, h hash.Hash, size int64) (int64, error) {
	f, err := os.Open(part)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil {
		return 0, err
	}
	if n > size {
		f.Close()
		h.Reset()
		return 0, os.Remove(part)
	}
	return n, nil
}

// fetchRange asks for the file from byte `have` and appends what comes, up to the entry's size. It
// returns again=true when the source answered that the range cannot be had and the file should be
// asked for from the start.
func fetchRange(ctx context.Context, cl *http.Client, u *url.URL, cfg DownloadConfig, part string, h hash.Hash, have int64) (*DownloadResult, bool, error) {
	e := cfg.Entry
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept-Encoding", "identity")
	if have > 0 && have < e.Size {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	if have == e.Size {
		// Every byte is there already; the hash decides. No request.
		return &DownloadResult{Resumed: have}, false, nil
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	ranged := false
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if have == 0 {
			return nil, false, errors.New("answered 206 to a request with no range")
		}
		start, end, total, err := parseContentRange(resp.Header.Get("Content-Range"))
		if err != nil {
			return nil, false, err
		}
		if start != have || end != e.Size-1 || total != e.Size {
			return nil, false, fmt.Errorf("sent bytes %d-%d of %d when bytes %d-%d of %d were asked for", start, end, total, have, e.Size-1, e.Size)
		}
		ranged = true
	case http.StatusOK:
		if resp.ContentLength > e.Size {
			return nil, false, fmt.Errorf("says it is %d bytes, and the index offered %d", resp.ContentLength, e.Size)
		}
		if have > 0 {
			// It ignored the range and is sending the whole file: take it from the start.
			if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
				return nil, false, err
			}
			h.Reset()
			have = 0
		}
	case http.StatusRequestedRangeNotSatisfiable:
		return nil, true, nil
	default:
		return nil, false, fmt.Errorf("answered %s", resp.Status)
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() != have {
		return nil, false, errors.New("the partial file changed under the download")
	}

	// The body is read under a stall timer, a rate limit and a hard cap at the entry's size.
	stall := time.AfterFunc(cfg.Stall, cancel)
	defer stall.Stop()
	lim := newLimiter(cfg.RateBps, cfg.Now, cfg.Sleep)
	var prog progressTicker
	prog.init(cfg, u, have)
	left := e.Size - have
	buf := make([]byte, 32<<10)
	var got int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(cfg.Stall)
			if int64(n) > left {
				// More than the index promised: the source is wrong, and what it sent is not trusted.
				f.Close()
				_ = os.Remove(part)
				return nil, false, fmt.Errorf("sent more than the %d bytes the index offered", e.Size)
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return nil, false, err
			}
			h.Write(buf[:n])
			left -= int64(n)
			got += int64(n)
			prog.add(int64(n))
			// The limiter's own sleep is not the source's silence: the stall timer stops for it and
			// starts again with the next read.
			stall.Stop()
			if err := lim.wait(ctx, int64(n)); err != nil {
				return nil, false, err
			}
			stall.Reset(cfg.Stall)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if ctx.Err() != nil {
				return nil, false, errors.New("cancelled")
			}
			return nil, false, fmt.Errorf("the connection ended at %d of %d bytes (kept for resume): %v", have+got, e.Size, rerr)
		}
	}
	prog.finish()
	if left != 0 {
		return nil, false, fmt.Errorf("ended at %d of %d bytes (kept for resume)", have+got, e.Size)
	}
	// A body longer than promised that still fits the cap is caught above; one that has more to say
	// after exactly `left` bytes was cut by the cap on the next read.
	return &DownloadResult{Ranged: ranged, Bytes: got, Resumed: have}, false, nil
}

func parseContentRange(v string) (start, end, total int64, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(v), "bytes ")
	if !ok {
		return 0, 0, 0, fmt.Errorf("a Content-Range of %q isn't a byte range", v)
	}
	span, tot, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, 0, 0, fmt.Errorf("a Content-Range of %q has no total", v)
	}
	a, b, ok := strings.Cut(span, "-")
	if !ok {
		return 0, 0, 0, fmt.Errorf("a Content-Range of %q has no span", v)
	}
	var e1, e2, e3 error
	start, e1 = strconv.ParseInt(a, 10, 64)
	end, e2 = strconv.ParseInt(b, 10, 64)
	total, e3 = strconv.ParseInt(tot, 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || start < 0 || end < start || total <= end {
		return 0, 0, 0, fmt.Errorf("a Content-Range of %q is not a valid byte range", v)
	}
	return start, end, total, nil
}

// limiter holds reads to a rate: a token bucket with a burst of one read's worth, which TCP's window
// then turns into a slower sender.
type limiter struct {
	bps   int64 // bytes a second; 0 is none
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	next  time.Time // when the bytes so far will have been paid for
}

func newLimiter(bitsPerSecond int64, now func() time.Time, sleep func(context.Context, time.Duration) error) *limiter {
	return &limiter{bps: bitsPerSecond / 8, now: now, sleep: sleep}
}

func (l *limiter) wait(ctx context.Context, n int64) error {
	if l.bps <= 0 {
		return nil
	}
	now := l.now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(float64(n) / float64(l.bps) * float64(time.Second)))
	if d := l.next.Sub(now); d > 50*time.Millisecond {
		return l.sleep(ctx, d)
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// progressTicker reports about once a second.
type progressTicker struct {
	mu      sync.Mutex
	cfg     DownloadConfig
	src     string
	done    int64
	last    time.Time
	lastN   int64
	rate    int64
	started time.Time
}

func (p *progressTicker) init(cfg DownloadConfig, u *url.URL, have int64) {
	p.cfg, p.src, p.done = cfg, u.Redacted(), have
	p.last, p.lastN, p.started = cfg.Now(), have, cfg.Now()
	p.emit()
}

func (p *progressTicker) add(n int64) {
	p.done += n
	now := p.cfg.Now()
	if d := now.Sub(p.last); d >= time.Second {
		p.rate = int64(float64(p.done-p.lastN) / d.Seconds())
		p.last, p.lastN = now, p.done
		p.emit()
	}
}

func (p *progressTicker) finish() { p.emit() }

func (p *progressTicker) emit() {
	if p.cfg.Progress == nil {
		return
	}
	p.cfg.Progress(Progress{File: p.cfg.Entry.File, Version: p.cfg.Entry.Version, Source: p.src, Done: p.done, Total: p.cfg.Entry.Size, Rate: p.rate, Time: p.cfg.Now().UTC()})
}
