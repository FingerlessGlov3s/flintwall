package logd_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/logd/logdtest"
)

// What the shipper can't deliver while logd isn't answering is counted, and said by the first line
// of the next batch that gets through.
func TestShipperCountsWhatItCantDeliver(t *testing.T) {
	f := logdtest.Start(t)
	cl := logd.NewClient(f.Path + ".not-yet")
	cl.Timeout = 500 * time.Millisecond
	s := logd.NewShipper(cl, 5)
	for i := 0; i < 8; i++ {
		s.Send(logd.Entry{Topic: "commit", Severity: logd.Info, Message: fmt.Sprintf("held %d", i)})
	}
	s.Flush(context.Background())
	if s.Dropped() != 3 || s.Connected() {
		t.Fatalf("dropped %d", s.Dropped())
	}
	// logd comes up: what's held arrives, after a line saying what didn't.
	cl.Path = f.Path
	s.Flush(context.Background())
	es := f.Read(logd.Filter{})
	if len(es) != 6 || es[0].Fields.Get("dropped") != "3" || es[1].Message != "held 3" || es[5].Message != "held 7" {
		var lines []string
		for _, e := range es {
			lines = append(lines, e.Text())
		}
		t.Fatalf("%q", lines)
	}
}

// The shipper sends its queue in batches of 500 from the queue's own space, and uses that space again
// once it's all sent: every entry arrives once, in order, across several batches and after the queue
// has emptied. The control is the count: 700 (two batches) then 10 more.
func TestShipperSendsEveryEntryInOrder(t *testing.T) {
	f := logdtest.Start(t)
	s := logd.NewShipper(logd.NewClient(f.Path), 5000)
	n := 0
	send := func(k int) {
		for i := 0; i < k; i++ {
			s.Send(logd.Entry{Topic: "commit", Severity: logd.Info, Message: fmt.Sprintf("entry %d", n)})
			n++
		}
	}
	send(700)
	s.Flush(context.Background())
	send(10)
	s.Flush(context.Background())
	es := f.Read(logd.Filter{Limit: 5000})
	if len(es) != n {
		t.Fatalf("%d of %d arrived", len(es), n)
	}
	for i, e := range es {
		if e.Message != fmt.Sprintf("entry %d", i) {
			t.Fatalf("entry %d is %q", i, e.Message)
		}
	}
	if s.Dropped() != 0 || s.Held() != 0 {
		t.Errorf("dropped %d, %d left", s.Dropped(), s.Held())
	}
}

// refusingLogd is a logd that refuses any submit holding an entry whose message is "poison", as
// logd refuses a request it can't take for what's in it, and keeps the rest in order. With raw
// set it answers every submit the way logd answers a request it can't read: no id, and it hangs up.
type refusingLogd struct {
	path string
	mu   sync.Mutex
	got  []logd.Entry
	// calls is how many requests came, and refuseAll makes every submit refused.
	calls     int
	refuseAll bool
}

func startRefusing(t *testing.T, raw string) *refusingLogd {
	t.Helper()
	r := &refusingLogd{path: filepath.Join(t.TempDir(), "logd.sock")}
	ln, err := net.Listen("unix", r.path)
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
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
				for sc.Scan() {
					var req logd.Request
					if json.Unmarshal(sc.Bytes(), &req) != nil {
						return
					}
					if raw != "" {
						fmt.Fprintf(c, "{\"id\":0,\"error\":%q}\n", raw)
						return
					}
					rep := logd.Reply{ID: req.ID, Accepted: len(req.Entries)}
					r.mu.Lock()
					r.calls++
					all := r.refuseAll
					r.mu.Unlock()
					if all {
						rep = logd.Reply{ID: req.ID, Error: "refused: uid 1 may not submit"}
					}
					for _, e := range req.Entries {
						if e.Message == "poison" {
							rep = logd.Reply{ID: req.ID, Error: "refused: an entry logd will not take"}
						}
					}
					if rep.Error == "" {
						r.mu.Lock()
						r.got = append(r.got, req.Entries...)
						r.mu.Unlock()
					}
					json.NewEncoder(c).Encode(rep)
				}
			}()
		}
	}()
	return r
}

func (r *refusingLogd) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.got {
		out = append(out, e.Message)
	}
	return out
}

// An entry logd refuses for what it holds is dropped, counted and said, and the entries
// around it arrive in order once: before, the batch was sent again for ever and nothing behind it
// got through. The control has no bad entry: nothing is dropped and no notice sent. The second case
// is an entry the client can't write as JSON (a year past 9999).
func TestShipperDropsWhatLogdRefusesAndKeepsTheRest(t *testing.T) {
	for _, tc := range []struct {
		name string
		bad  *logd.Entry
		want int // dropped
	}{
		{"control", nil, 0},
		{"refused by logd", &logd.Entry{Topic: "commit", Message: "poison"}, 1},
		{"unwritable", &logd.Entry{Topic: "commit", Message: "far future", Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startRefusing(t, "")
			s := logd.NewShipper(logd.NewClient(f.path), 5000)
			var want []string
			for i := 0; i < 30; i++ {
				if i == 17 && tc.bad != nil {
					s.Send(*tc.bad)
				}
				m := fmt.Sprintf("entry %d", i)
				want = append(want, m)
				s.Send(logd.Entry{Topic: "commit", Severity: logd.Info, Message: m})
			}
			s.Flush(context.Background())
			// the notice rides with the next batch
			s.Send(logd.Entry{Topic: "commit", Severity: logd.Info, Message: "after"})
			want = append(want, "after")
			s.Flush(context.Background())
			if s.Held() != 0 || !s.Connected() || int(s.Dropped()) != tc.want {
				t.Fatalf("held %d, connected %v, dropped %d", s.Held(), s.Connected(), s.Dropped())
			}
			var got, notices []string
			for _, e := range f.got {
				if e.Event == "dropped" {
					notices = append(notices, e.Fields.Get("reason")+" "+e.Fields.Get("dropped"))
				} else {
					got = append(got, e.Message)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("arrived %q, want %q", got, want)
			}
			wantNotices := ""
			if tc.want > 0 {
				wantNotices = "[logd-refused 1]"
			}
			if fmt.Sprint(notices) != fmt.Sprint(wantNotices) && !(tc.want == 0 && len(notices) == 0) {
				t.Fatalf("notices %q, want %s", notices, wantNotices)
			}
		})
	}
}

// When logd can't read a request it answers with no id and hangs up; the client gives its
// reason, not only that the connection ended.
func TestClientGivesLogdsReasonForARequestItCantRead(t *testing.T) {
	f := startRefusing(t, "refused: over logd's limit: a request over 16777216 bytes")
	err := logd.NewClient(f.path).Submit(context.Background(), []logd.Entry{{Message: "x"}}, false)
	var re *logd.ReplyError
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "a request over 16777216 bytes") {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, logd.ErrUnreachable) {
		t.Fatalf("logd answered, so it's reachable: %v", err)
	}
	// The control: nothing listening is still unreachable.
	err = logd.NewClient(f.path+".none").Submit(context.Background(), nil, false)
	if !errors.Is(err, logd.ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
}

// A logd that refuses everything the core sends (a sender it won't serve) costs a bounded
// number of requests a batch, not one per entry: what's left past the bound is dropped with the
// reason. The control is the same shipper against a logd that takes everything.
func TestShipperFindsBadEntriesInBoundedRequests(t *testing.T) {
	f := startRefusing(t, "")
	f.refuseAll = true
	s := logd.NewShipper(logd.NewClient(f.path), 5000)
	for i := 0; i < 300; i++ {
		s.Send(logd.Entry{Topic: "commit", Message: fmt.Sprintf("entry %d", i)})
	}
	s.Flush(context.Background())
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls > 70 || s.Held() != 0 || s.Dropped() != 300 {
		t.Fatalf("%d requests, %d held, %d dropped", calls, s.Held(), s.Dropped())
	}
	g := startRefusing(t, "")
	c := logd.NewShipper(logd.NewClient(g.path), 5000)
	for i := 0; i < 300; i++ {
		c.Send(logd.Entry{Topic: "commit", Message: fmt.Sprintf("entry %d", i)})
	}
	c.Flush(context.Background())
	if g.calls != 1 || len(g.got) != 300 || c.Dropped() != 0 {
		t.Fatalf("control: %d requests, %d arrived, %d dropped", g.calls, len(g.got), c.Dropped())
	}
}
