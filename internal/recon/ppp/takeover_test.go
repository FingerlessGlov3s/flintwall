package ppp

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// takeOS is an OS with one running pppd, that nothing in a test starts or stops.
type takeOS struct {
	OS
	mu    sync.Mutex
	dead  bool
	links int
}

func (o *takeOS) Alive(int, string, string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.dead
}
func (o *takeOS) Signal(int, string) { o.mu.Lock(); o.dead = true; o.mu.Unlock() }
func (o *takeOS) Link(string) LinkState {
	o.mu.Lock()
	o.links++
	o.mu.Unlock()
	return LinkState{Exists: true, Carrier: true, MTU: 1492}
}
func (o *takeOS) Sysctl(string, string) error     { return nil }
func (o *takeOS) WatchLink(string, func()) func() { return func() {} }
func (o *takeOS) ReadFile(string) ([]byte, error) { return nil, os.ErrNotExist }

const echoPair = "sent [LCP EchoReq id=0x0 magic=0xc1b9ba2 19 45 04 25 00 00 9c 85 37 0e 8f 6f]\n" +
	"rcvd [LCP EchoRep id=0x0 magic=0x21f2ee8b 19 45 04 25 00 00 9c 85 37 0e 8f 6f]\n"

var takeSpec = Spec{ID: "c1", Name: "wan0", Kind: KindPPPoE, Parent: "eth1", Restart: "r1"}

// takeCore is a core, as a restart makes it: a record loaded from the state dataset, and the
// run directory pppd's log is in.
func takeCore(t *testing.T, stateDir, runDir string) (*Subsystem, *takeOS) {
	t.Helper()
	dir, err := store.OpenDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	o := &takeOS{}
	s := &Subsystem{
		o:       Options{RunDir: runDir, Pppd: "pppd", Log: slog.New(slog.DiscardHandler)},
		os:      o,
		rt:      wan.New(nil, nil, nil),
		dir:     dir,
		topic:   "ppp-client",
		clients: map[string]*client{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	if _, err := dir.Load(recordFile, &s.rec); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		o.Signal(0, "term")
		cancel()
		s.stop(takeSpec.ID, "test")
	})
	return s, o
}

// negotiated reports what the supervisor's attempt holds, as the status and the routes read it.
func negotiated(s *Subsystem) (lcp, ipcp, ipv6cp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[takeSpec.ID]
	if c == nil || c.att == nil {
		return "", "", ""
	}
	return c.att.LCP, c.att.IPCP, c.att.IPv6CP
}

func waitFor(t *testing.T, what string, within time.Duration, f func() bool) bool {
	t.Helper()
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if f() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// upSession is the record of a session that has been up for a long time: the session row is open,
// and with hooks, what they said is there. Without, only what the log says can tell the protocols.
func upSession(s *Subsystem, hooks bool) {
	rec := s.rec.client(takeSpec.ID, takeSpec.Name)
	rec.Pid, rec.Restart = 4242, takeSpec.Restart
	rec.Current = &Session{Client: takeSpec.Name, Started: time.Now().Add(-10 * time.Hour)}
	if !hooks {
		return
	}
	rec.Env = map[string]string{"IPLOCAL": "198.51.100.10", "IPREMOTE": "198.51.100.1", "LLREMOTE": "fe80::1", "DNS1": "198.51.100.53"}
}

// A core that takes over a pppd restarts from the record, not from the top of the
// log: by then the top of the log has been given back as a hole, and what is read of it is
// zeroes. Both families' protocols stay open.
func TestTakeoverKeepsWhatWasNegotiatedAfterTheLogIsTrimmed(t *testing.T) {
	capture, err := os.ReadFile("testdata/pppoe-pap.log")
	if err != nil {
		t.Fatal(err)
	}
	stateDir, runDir := filepath.Join(t.TempDir(), "ppp"), t.TempDir()
	logPath := LogFile(runDir, takeSpec.Name)
	if err := os.WriteFile(logPath, append(append([]byte{}, capture...), []byte(strings.Repeat(echoPair, 5))...), 0o600); err != nil {
		t.Fatal(err)
	}

	// The first core reads the whole log from the top, with the record of a session that is up.
	first, _ := takeCore(t, stateDir, runDir)
	upSession(first, false)
	first.start(takeSpec)
	if !waitFor(t, "first core's attempt", 3*time.Second, func() bool { _, v4, v6 := negotiated(first); return v4 == "opened" && v6 == "opened" }) {
		l, v4, v6 := negotiated(first)
		t.Fatalf("control: the first core reads LCP %q IPCP %q IPv6CP %q from a whole log", l, v4, v6)
	}
	// It has the time to keep what it knows, and the log goes on: more echoes, then the trim,
	// which gives the read part back as zeroes and keeps the size.
	waitFor(t, "record on disk", 2*time.Second, func() bool {
		b, _ := os.ReadFile(filepath.Join(stateDir, recordFile))
		return bytes.Contains(b, []byte(`"ipcp":"opened"`))
	})
	record, err := os.ReadFile(filepath.Join(stateDir, recordFile))
	if err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(logPath)
	copy(log, make([]byte, len(capture)+len(echoPair)*5)) // the hole
	log = append(log, []byte(strings.Repeat(echoPair, 10))...)

	// The second core is the restart: a new process, the saved record, the trimmed log.
	for _, c := range []struct {
		name   string
		record []byte
	}{
		{"the saved record", record},
	} {
		t.Run(c.name, func(t *testing.T) {
			sd, rd := filepath.Join(t.TempDir(), "ppp"), t.TempDir()
			if err := os.MkdirAll(sd, 0o700); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(sd, recordFile), c.record, 0o600)
			os.WriteFile(LogFile(rd, takeSpec.Name), log, 0o600)
			second, _ := takeCore(t, sd, rd)
			second.start(takeSpec)
			waitFor(t, "second core's attempt", 3*time.Second, func() bool { _, v4, v6 := negotiated(second); return v4 == "opened" && v6 == "opened" })
			time.Sleep(200 * time.Millisecond) // and the rest of the log, which is only echoes
			l, v4, v6 := negotiated(second)
			if l != "opened" || v4 != "opened" || v6 != "opened" {
				t.Errorf("after a restart over a trimmed log: LCP %q IPCP %q IPv6CP %q, want all opened", l, v4, v6)
			}
		})
	}
}

// A record written by a core before it kept the attempt: no saved attempt, and a log
// that has been trimmed. What the hooks said is in the record (an address, a link-local peer),
// so the protocols they brought up read as open, and the session's routes stay.
func TestTakeoverWithoutASavedAttemptReadsTheHooks(t *testing.T) {
	stateDir, runDir := filepath.Join(t.TempDir(), "ppp"), t.TempDir()
	trimmed := make([]byte, 1<<20)
	log := append(trimmed, []byte(strings.Repeat(echoPair, 10))...)
	os.WriteFile(LogFile(runDir, takeSpec.Name), log, 0o600)
	s, _ := takeCore(t, stateDir, runDir)
	upSession(s, true)
	s.start(takeSpec)
	waitFor(t, "attempt", 3*time.Second, func() bool { l, _, _ := negotiated(s); return l != "" })
	time.Sleep(200 * time.Millisecond)
	l, v4, v6 := negotiated(s)
	if l != "opened" || v4 != "opened" || v6 != "opened" {
		t.Errorf("an old record over a trimmed log: LCP %q IPCP %q IPv6CP %q, want all opened", l, v4, v6)
	}
	// Control: a session whose record has no IPv6 hook leaves IPv6CP closed.
	s2, _ := takeCore(t, filepath.Join(t.TempDir(), "ppp"), runDir)
	upSession(s2, true)
	delete(s2.rec.Clients[takeSpec.ID].Env, "LLREMOTE")
	s2.start(takeSpec)
	waitFor(t, "attempt", 3*time.Second, func() bool { l, _, _ := negotiated(s2); return l != "" })
	time.Sleep(200 * time.Millisecond)
	if _, _, v6 := negotiated(s2); v6 == "opened" {
		t.Errorf("control: IPv6CP is opened with no IPv6 hook in the record")
	}
}

// A hole is one line with no end. It is read in bounded pieces, not held whole.
func TestReadLineIsBounded(t *testing.T) {
	zeros := bytes.NewReader(make([]byte, 8<<20))
	rd := newLineReader(zeros)
	line, n, complete, err := rd.next()
	if err != nil && n == 0 {
		t.Fatal(err)
	}
	if len(line) > maxLogLine {
		t.Errorf("a line of %d bytes was held", len(line))
	}
	if n < 8<<20-1 || complete {
		t.Errorf("read %d bytes of 8 MiB, complete=%v", n, complete)
	}
	// Control: ordinary lines come back whole, with their lengths.
	rd = newLineReader(strings.NewReader("one\ntwo\npartial"))
	for _, want := range []struct {
		l string
		n int
	}{{"one\n", 4}, {"two\n", 4}} {
		l, n, ok, err := rd.next()
		if err != nil || !ok || l != want.l || n != want.n {
			t.Fatalf("got %q %d %v %v", l, n, ok, err)
		}
	}
	if _, _, ok, _ := rd.next(); ok {
		t.Errorf("a partial line was complete")
	}
}

// What is half seen survives the record: a core that takes over in the middle of a renegotiation
// finishes it, as one that had been reading all along would. Through the record's own encoding,
// so a field the record drops fails here. IPv4 and IPv6 CP both.
func TestAttemptSnapshotKeepsHalfSeenState(t *testing.T) {
	for _, proto := range []string{"IPCP", "IPV6CP"} {
		t.Run(proto, func(t *testing.T) {
			a := NewAttempt(KindPPPoE)
			for _, l := range []string{
				"sent [" + proto + " ConfReq id=0x1 <addr 192.0.2.7>]",
				"rcvd [" + proto + " ConfAck id=0x1 <addr 192.0.2.7>]", // ours is acked
			} {
				a.Line(l)
			}
			dir, err := store.OpenDir(filepath.Join(t.TempDir(), "ppp"))
			if err != nil {
				t.Fatal(err)
			}
			var rec Record
			rec.client("c1", "wan0").Att = a.Snapshot()
			if err := dir.Save(recordFile, rec); err != nil {
				t.Fatal(err)
			}
			var back Record
			if _, err := dir.Load(recordFile, &back); err != nil {
				t.Fatal(err)
			}
			b := back.Clients["c1"].Att.Restore()
			b.Line("sent [" + proto + " ConfAck id=0x2 <addr 192.0.2.1>]") // the peer's request, acked: both ways now
			st := b.IPCP
			if proto == "IPV6CP" {
				st = b.IPv6CP
			}
			if st != "opened" {
				t.Errorf("%s reads %q after the ack that finishes it, want opened", proto, st)
			}
			// Control: with the half that was seen lost, the same line leaves it half open.
			c := NewAttempt(KindPPPoE)
			c.Line("sent [" + proto + " ConfAck id=0x2 <addr 192.0.2.1>]")
			if cs := map[string]string{"IPCP": c.IPCP, "IPV6CP": c.IPv6CP}[proto]; cs == "opened" {
				t.Errorf("control: %s opened with only the peer's side seen", proto)
			}
		})
	}
}

// The supervisor follows a session closely while it negotiates and once a second when it
// has stayed as it is, in either family; a change, or a stop, brings the close pace back.
func TestFollowPace(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := &Subsystem{rt: wan.New(nil, nil, func() time.Time { return now })}
	c := &client{att: &Attempt{Status: "dialing", LCP: "opened", IPCP: "opened", IPv6CP: "opened"}}
	key, since := "", now
	pace := func(stopping bool) time.Duration { return s.followPace(c, &key, &since, stopping) }
	check := func(what string, got, want time.Duration) {
		t.Helper()
		if got != want {
			t.Errorf("%s: polled every %v, want %v", what, got, want)
		}
	}
	check("just up", pace(false), followFast)
	now = now.Add(followSettle - time.Second)
	check("not yet settled", pace(false), followFast)
	now = now.Add(2 * time.Second)
	check("settled, both families open", pace(false), followSlow)
	check("settled but being stopped", pace(true), followFast)
	// Either family part way through negotiating brings the close pace back, and it stays until settled again.
	for _, fam := range []string{"IPCP", "IPv6CP"} {
		if fam == "IPCP" {
			c.att.IPCP = "req-sent"
		} else {
			c.att.IPv6CP = "ack-sent"
		}
		pace(false)
		now = now.Add(time.Minute) // stuck part way: still the close pace
		check(fam+" negotiating", pace(false), followFast)
		c.att.IPCP, c.att.IPv6CP = "opened", "opened"
		check(fam+" just opened", pace(false), followFast)
		now = now.Add(followSettle + time.Second)
		check(fam+" settled again", pace(false), followSlow)
	}
	// A protocol that is off (initial) doesn't hold the close pace.
	c.att.IPv6CP = "initial"
	pace(false)
	now = now.Add(followSettle + time.Second)
	check("IPv6 off, settled", pace(false), followSlow)
	c.att.LCP = "terminating"
	check("LCP closing", pace(false), followFast)
}

// stopOS is takeOS whose pppd takes a while to go after it is told to: the term signal starts a
// countdown and Wait returns when it ends.
type stopOS struct {
	takeOS
	exit chan int
}

func (o *stopOS) Signal(_ int, sig string) {
	if sig == "term" {
		time.AfterFunc(2*time.Second, func() { o.exit <- 0 })
	}
}

// A client being stopped is followed every 50 ms until pppd goes, not as fast as the loop
// can turn. The pppd here takes 2 s to exit, so the link is read about 40 times, not thousands. The
// control is the same client left running for as long: it is read at the close pace too.
func TestAStoppingClientIsFollowedAtThePace(t *testing.T) {
	for _, stop := range []bool{true, false} {
		o := &stopOS{exit: make(chan int, 1)}
		dir, err := store.OpenDir(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s := &Subsystem{
			o:       Options{RunDir: t.TempDir(), Pppd: "pppd", Log: slog.New(slog.DiscardHandler)},
			os:      o,
			rt:      wan.New(nil, nil, nil),
			dir:     dir,
			topic:   "ppp-client",
			clients: map[string]*client{},
		}
		if _, err := dir.Load(recordFile, &s.rec); err != nil {
			t.Fatal(err)
		}
		c := &client{spec: takeSpec, pid: 4242, waitFn: func() int { return <-o.exit }}
		ctx, cancel := context.WithCancel(context.Background())
		if stop {
			cancel()
		} else {
			time.AfterFunc(2*time.Second, func() { o.exit <- 0 })
		}
		t0 := time.Now()
		s.follow(ctx, c)
		cancel()
		took := time.Since(t0)
		o.mu.Lock()
		n := o.links
		o.mu.Unlock()
		t.Logf("stop=%v: %d link reads in %v", stop, n, took.Round(time.Millisecond))
		if took < time.Second {
			t.Fatalf("stop=%v: follow returned after %v, before pppd went", stop, took)
		}
		// 50 ms for 2 s is 40; a wide bound for a slow box, far under what a spin does.
		if n > 120 {
			t.Errorf("stop=%v: the link was read %d times in %v", stop, n, took)
		}
	}
}
