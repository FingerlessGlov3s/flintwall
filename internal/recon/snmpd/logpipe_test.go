package snmpd

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type sent struct {
	pri int
	msg string
}

type sink struct {
	mu  sync.Mutex
	got []sent
}

func (k *sink) add(pri int, msg string) {
	k.mu.Lock()
	k.got = append(k.got, sent{pri, msg})
	k.mu.Unlock()
}
func (k *sink) all() []sent {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]sent(nil), k.got...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// snmpd's log reaches the log daemon a line at a time, and the requests it refuses are counted and
// sent on as one event, not one line each. Ordinary lines are the control: each is sent, and none is
// counted as a refusal. IPv4 and IPv6 sources both count.
func TestSNMPLogGoesToSyslogAndRefusalsAreOneEvent(t *testing.T) {
	var k sink
	s := New(Options{Dir: t.TempDir(), Syslog: k.add})
	pr, pw := io.Pipe()
	go s.consume(pr)
	fail := func(src string) string { return "Authentication failed for " + src + "\n" }
	io.WriteString(pw, "NET-SNMP version 5.9\n")
	for _, src := range []string{"alice", "2001:db8::1", "192.0.2.7"} {
		io.WriteString(pw, fail(src))
	}
	for i := 0; i < 1000; i++ {
		io.WriteString(pw, fail("bob"))
	}
	io.WriteString(pw, "a line that is not a failure\n")
	waitFor(t, "the lines to be read", func() bool { n, _ := s.scanLog(); return n == 1003 && s.lastLine() == "a line that is not a failure" })
	if n, last := s.scanLog(); n != 1003 || last != "bob" {
		t.Errorf("counted %d, last %q", n, last)
	}
	got := k.all()
	if len(got) != 2 || got[0].msg != "NET-SNMP version 5.9" || got[1].msg != "a line that is not a failure" || got[0].pri != sevInfo {
		t.Fatalf("sent %v before the refusals were flushed: 1003 refusals must not be 1003 lines", got)
	}
	s.flushRefused()
	got = k.all()
	if len(got) != 3 || got[2].pri != sevWarning || got[2].msg != "1003 requests refused authentication, the last for bob" {
		t.Fatalf("after the flush: %v", got)
	}
	s.flushRefused() // nothing new: no second event
	if len(k.all()) != 3 {
		t.Errorf("an empty flush sent an event: %v", k.all())
	}
	io.WriteString(pw, fail("2001:db8::2"))
	waitFor(t, "a refusal", func() bool { n, _ := s.scanLog(); return n == 1004 })
	s.flushRefused()
	if g := k.all(); len(g) != 4 || g[3].msg != "1 requests refused authentication, the last for 2001:db8::2" {
		t.Errorf("second event: %v", g)
	}
	// A new run starts the count again.
	s.resetLog()
	if n, last := s.scanLog(); n != 0 || last != "" {
		t.Errorf("after a reset: %d %q", n, last)
	}
}

// What snmpd says about config it can't use is held for the apply to read, whatever else it logs, and
// memory holds a bounded tail: a long line is cut, many lines keep the last ones.
func TestSNMPLogKeepsABoundedTailAndFindsStartProblems(t *testing.T) {
	var k sink
	s := New(Options{Dir: t.TempDir(), Syslog: k.add})
	pr, pw := io.Pipe()
	go s.consume(pr)
	io.WriteString(pw, "/etc/snmp/snmpd.conf: line 3: Warning: unknown token 'bogus'\n")
	io.WriteString(pw, "mteTrigger: error while starting, harmless\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(pw, "ordinary line %d\n", i)
	}
	io.WriteString(pw, strings.Repeat("z", 100000)+"\n")
	io.WriteString(pw, "after the long line\n")
	waitFor(t, "the tail", func() bool { return s.lastLine() == "after the long line" })
	s.track.mu.Lock()
	n, long := len(s.track.ring), 0
	for _, l := range s.track.ring {
		long = max(long, len(l))
	}
	s.track.mu.Unlock()
	if n != logKept || long > logLine {
		t.Errorf("kept %d lines, the longest %d bytes", n, long)
	}
	// 200 ordinary lines pushed the first out of the tail, so no problem is found: the control.
	if bad := s.startProblems(); bad != "" {
		t.Errorf("a problem from outside the tail: %q", bad)
	}
	s.resetLog()
	io.WriteString(pw, "mteTrigger: error while starting, harmless\n")
	io.WriteString(pw, "snmpd.conf: line 3: Warning: unknown token 'bogus'\n")
	waitFor(t, "the lines", func() bool { return s.lastLine() != "" && strings.Contains(s.lastLine(), "bogus") })
	if bad := s.startProblems(); !strings.Contains(bad, "unknown token") {
		t.Errorf("problem %q", bad)
	}
	if g := k.all(); len(g) < 200 {
		t.Errorf("only %d lines were sent on", len(g))
	}
}
