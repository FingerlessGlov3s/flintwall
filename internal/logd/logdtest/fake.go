// Package logdtest is a stand-in for flintwall-logd in the core's tests, which run anywhere: it
// speaks the protocol on a Unix socket and keeps what's submitted in memory, under one action,
// "memory". It isn't logd: logd is rust/logd, tested by cargo test, and against this package's
// client by internal/logd's Linux tests with the built binary (LOGD_BINARY).
package logdtest

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
)

// Fake is the stand-in.
type Fake struct {
	Path string

	mu      sync.Mutex
	cfg     logd.Config
	kept    bool
	entries []logd.Entry
	next    uint64

	forwards    []Forwarded
	forwardDown bool
	reads       int
}

// Reads is how many read requests the fake has answered: a poller makes them, a follower makes
// none.
func (f *Fake) Reads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// Forwarded is one forward request the fake took.
type Forwarded struct {
	Action  string
	Entries []logd.Entry
}

// Forwards lists every forward request so far, the ones it took, oldest first.
func (f *Fake) Forwards() []Forwarded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Forwarded(nil), f.forwards...)
}

// RefuseForwards makes forward requests fail while down is true, as a logd that can't reach its
// collector does.
func (f *Fake) RefuseForwards(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forwardDown = down
}

// Start serves a fake on a socket in a temporary directory, until the test ends. It skips the test
// where there are no Unix sockets.
func Start(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{Path: filepath.Join(t.TempDir(), "logd.sock"), cfg: logd.Defaults()}
	ln, err := net.Listen("unix", f.Path)
	if err != nil {
		t.Skip("no Unix sockets here:", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.conn(c)
		}
	}()
	return f
}

// Submit takes entries as a submit would.
func (f *Fake) Submit(es []logd.Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range es {
		f.next++
		if e.ID == 0 {
			e.ID = f.next
		}
		if e.Time.IsZero() {
			e.Time = time.Now()
		}
		if e.Topic == "" {
			e.Topic = "system"
		}
		if e.Source == "" {
			e.Source = "core"
		}
		f.entries = append(f.entries, e)
	}
}

// Read reads as logd's read does, from the one action, oldest first.
func (f *Fake) Read(flt logd.Filter) []logd.Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []logd.Entry
	for i := range f.entries {
		if flt.Match(&f.entries[i]) {
			out = append(out, f.entries[i])
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	n := flt.Limit
	if n <= 0 {
		n = 1000
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

func (f *Fake) conn(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
	enc := json.NewEncoder(c)
	for sc.Scan() {
		var req logd.Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			enc.Encode(logd.Reply{Error: "a request must be one JSON object: " + err.Error()})
			return
		}
		if req.Op == "follow" {
			f.follow(c, enc, req)
			return
		}
		r := logd.Reply{ID: req.ID}
		fail := func(err error) { r.Error = err.Error() }
		switch req.Op {
		case "hello", "get-config":
			f.mu.Lock()
			cfg := f.cfg
			r.Version, r.Hash, r.Revision, r.FromCore = logd.ProtocolVersion, cfg.Hash(), cfg.Revision, f.kept
			f.mu.Unlock()
			if req.Op == "get-config" {
				r.Config = &cfg
			}
		case "set-config":
			if req.Config == nil {
				fail(errors.New("set-config needs a config"))
				break
			}
			c := *req.Config
			c.Normalize()
			if err := c.Validate(); err != nil {
				fail(err)
				break
			}
			f.mu.Lock()
			f.cfg, f.kept = c, true
			f.mu.Unlock()
			r.Hash, r.Revision = c.Hash(), c.Revision
		case "submit":
			f.Submit(req.Entries)
			r.Accepted = len(req.Entries)
		case "forward":
			f.mu.Lock()
			down, missing := f.forwardDown, req.Action == "" || req.Action == "nope"
			if !down && !missing {
				f.forwards = append(f.forwards, Forwarded{Action: req.Action, Entries: append([]logd.Entry(nil), req.Entries...)})
			}
			f.mu.Unlock()
			switch {
			case down:
				fail(errors.New("the fake is told to refuse forwards"))
			case missing:
				fail(errors.New("no action " + req.Action))
			default:
				r.Accepted = len(req.Entries)
			}
		case "read":
			f.mu.Lock()
			f.reads++
			f.mu.Unlock()
			flt := logd.Filter{}
			if req.Filter != nil {
				flt = *req.Filter
			}
			flt.Actions = nil
			r.Entries = f.Read(flt)
		case "status":
			f.mu.Lock()
			r.Status = &logd.Status{Revision: f.cfg.Revision, ConfigHash: f.cfg.Hash(), FromCore: f.kept, Received: map[string]uint64{"core": uint64(len(f.entries))},
				Dropped: map[string]uint64{}, Actions: map[string]map[string]any{}, Rules: map[string]uint64{}}
			f.mu.Unlock()
		default:
			fail(errors.New("the fake doesn't do " + req.Op))
		}
		if enc.Encode(r) != nil {
			return
		}
	}
}

// follow answers a follow as logd does: what is there already, then each entry that comes, until
// the client goes. It makes no read request.
func (f *Fake) follow(c net.Conn, enc *json.Encoder, req logd.Request) {
	flt := logd.Filter{}
	if req.Filter != nil {
		flt = *req.Filter
	}
	f.mu.Lock()
	n := len(f.entries)
	f.mu.Unlock()
	for _, e := range f.Read(flt) {
		if enc.Encode(logd.Reply{ID: req.ID, Entry: &e}) != nil {
			return
		}
	}
	gone := make(chan struct{})
	go func() {
		io.Copy(io.Discard, c)
		close(gone)
	}()
	for {
		select {
		case <-gone:
			return
		case <-time.After(20 * time.Millisecond):
		}
		f.mu.Lock()
		fresh := append([]logd.Entry(nil), f.entries[n:]...)
		n = len(f.entries)
		f.mu.Unlock()
		for i := range fresh {
			if flt.Match(&fresh[i]) && enc.Encode(logd.Reply{ID: req.ID, Entry: &fresh[i]}) != nil {
				return
			}
		}
	}
}
