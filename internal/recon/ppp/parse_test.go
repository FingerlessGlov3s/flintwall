package ppp

import (
	"bufio"
	"encoding/binary"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A real log, from pppd 2.5.3 against a test concentrator, read the way the supervisor reads it.
func TestParseRealLog(t *testing.T) {
	f, err := os.Open("testdata/pppoe-pap.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := NewAttempt(KindPPPoE)
	var events []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if e := a.Line(sc.Text()); e != "" {
			events = append(events, e)
		}
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	check("ac-name", a.ACName, "test-ac")
	check("offered service", a.OfferedSvc, "test-svc")
	check("accepted service", a.ServiceName, "")
	check("max payload", a.MaxPayload, "1500")
	check("auth", a.Auth, "pap")
	check("lcp", a.LCP, "opened")
	check("ipcp", a.IPCP, "opened")
	check("ipv6cp", a.IPv6CP, "opened")
	check("multilink", a.Multilink, "off")
	check("iface", a.Iface, "") // the peer's word is not kept
	check("reason", a.Reason, "")
	if a.SessionID != 1 {
		t.Errorf("session id %d, want 1", a.SessionID)
	}
	if a.PeerMRU != 1500 {
		t.Errorf("peer mru %d", a.PeerMRU)
	}
	if !a.AuthOK {
		t.Error("authentication succeeded, and the attempt doesn't say so")
	}
	if strings.Join(events, ",") != "interface,lcp-opened" {
		t.Errorf("events %v", events)
	}
}

func TestParseFailures(t *testing.T) {
	for _, c := range []struct {
		lines  []string
		reason string
		event  string
	}{
		{[]string{"rcvd [PAP AuthNak id=0x1 \"Authentication failed\"]", "Remote message: Authentication failed", "PAP authentication failed"}, "authentication failed: Authentication failed", "auth-failed"},
		{[]string{"No response to 3 echo-requests", "Serial link appears to be disconnected."}, "LCP echo timeout: no response to 3 echo-requests", ""},
		{[]string{"LCP terminated by peer (going away)"}, "peer-terminated: going away", ""},
		{[]string{"LCP terminated by peer"}, "peer-terminated", ""},
		{[]string{"Unable to complete PPPoE Discovery phase 1"}, "discovery: no PADO from any concentrator", ""},
		{[]string{"Modem hangup"}, "hangup", ""},
		// The first reason stands: what follows a timeout is its consequence.
		{[]string{"No response to 3 echo-requests", "Modem hangup"}, "LCP echo timeout: no response to 3 echo-requests", ""},
	} {
		a := NewAttempt(KindPPPoE)
		ev := ""
		for _, l := range c.lines {
			if e := a.Line(l); e != "" {
				ev = e
			}
		}
		if a.Reason != c.reason || ev != c.event {
			t.Errorf("%v: reason %q event %q, want %q %q", c.lines, a.Reason, ev, c.reason, c.event)
		}
	}
	// A near miss: a success isn't a failure.
	a := NewAttempt(KindPPPoE)
	a.Line("PAP authentication succeeded")
	if a.Reason != "" {
		t.Errorf("success read as %q", a.Reason)
	}
}

func TestParseMultilink(t *testing.T) {
	a := NewAttempt(KindL2TP)
	for _, l := range []string{
		"sent [LCP ConfReq id=0x1 <mrru 1600> <magic 0x1>]",
		"rcvd [LCP ConfRej id=0x1 <mrru 1600>]",
		"sent [LCP ConfReq id=0x2 <magic 0x1>]",
		"rcvd [LCP ConfAck id=0x2 <magic 0x1>]",
		"rcvd [LCP ConfReq id=0x5 <mru 1450> <auth chap MS-v2> <magic 0x2>]",
		"sent [LCP ConfAck id=0x5 <mru 1450> <auth chap MS-v2> <magic 0x2>]",
	} {
		a.Line(l)
	}
	if a.Multilink != "refused by peer" || a.Auth != "mschap2" || a.PeerMRU != 1450 || a.LCP != "opened" || a.Status != "verifying password" {
		t.Errorf("%+v", a)
	}
	b := NewAttempt(KindL2TP)
	for _, l := range []string{
		"sent [LCP ConfReq id=0x1 <mrru 1600> <magic 0x1>]",
		"rcvd [LCP ConfAck id=0x1 <mrru 1600> <magic 0x1>]",
		"rcvd [LCP ConfReq id=0x5 <mrru 1600> <magic 0x2>]",
		"sent [LCP ConfAck id=0x5 <mrru 1600> <magic 0x2>]",
	} {
		b.Line(l)
	}
	if b.Multilink != "negotiated 1600" || b.Auth != "none" {
		t.Errorf("%+v", b)
	}
}

func TestParseRTT(t *testing.T) {
	// The first 128 bytes of a file pppd 2.5.3 wrote with lcp-echo-interval 1, as od printed them;
	// the rest of its 8192 were zero.
	dump := "19450425 00000001 0000001a 00000001 00000000 00000000 6aed86e8 00000089 6aed86e9 000000f3 6aed86ea 000000ea " +
		"6aed86eb 000000ab 6aed86ec 000000c4 6aed86ed 000000d3 6aed86ee 0000009e 6aed86ef 000000d7 6aed86f0 000000f6 " +
		"6aed86f1 000000c4 6aed86f2 000000c6 6aed86f3 000000c6 6aed86f4 000000a1"
	b := make([]byte, 8192)
	for i, w := range strings.Fields(dump) {
		n, err := strconv.ParseUint(w, 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint32(b[i*4:], uint32(n))
	}
	r, err := ParseRTT(b)
	if err != nil {
		t.Fatal(err)
	}
	// Read by hand from the file: 13 replies, the newest 161 us, the worst 246, the least 137.
	if r.Samples != 13 || r.Last != 161*time.Microsecond || r.Worst != 246*time.Microsecond || r.Lost != 0 {
		t.Errorf("%+v", r)
	}
	if r.Avg < 137*time.Microsecond || r.Avg > 246*time.Microsecond {
		t.Errorf("average %v outside what's there", r.Avg)
	}
	// Losses count, and an element older than 5 minutes doesn't.
	ring := make([]byte, 16+8*8)
	binary.BigEndian.PutUint32(ring, RTTMagic)
	binary.BigEndian.PutUint32(ring[8:], 4) // newest is element 2
	put := func(i int, ts uint32, lost byte, us uint32) {
		binary.BigEndian.PutUint32(ring[16+i*8:], ts)
		binary.BigEndian.PutUint32(ring[16+i*8+4:], uint32(lost)<<24|us)
	}
	put(0, 1000, 0, 900000)
	put(1, 1400, 2, 100)
	put(2, 1401, 0, 300)
	r, err = ParseRTT(ring)
	if err != nil {
		t.Fatal(err)
	}
	if r.Samples != 2 || r.Lost != 2 || r.Worst != 300*time.Microsecond || r.Last != 300*time.Microsecond {
		t.Errorf("%+v", r)
	}
	if _, err := ParseRTT(append([]byte{1, 2, 3, 4}, ring[4:]...)); err == nil {
		t.Error("a file without the magic was read")
	}
}
