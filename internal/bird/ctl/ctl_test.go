package ctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fixture reads a reply from testdata, past a greeting if the file has one. The fixtures are
// written from 3.4.0's source labels until the first lab round replaces them (A-623).
func fixture(t *testing.T, name string) Reply {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := bufio.NewReader(f)
	rep, err := Read(r)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if rep.Code() == 1 {
		if rep, err = Read(r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return rep
}

func TestReadContinuationsAndErrors(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("1002-a\n b\n1006-  c\n0000 \n"))
	rep, err := Read(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []Line{{1002, "a"}, {1002, "b"}, {1006, "  c"}, {0, ""}}
	if len(rep) != len(want) {
		t.Fatalf("%v", rep)
	}
	for i := range want {
		if rep[i] != want[i] {
			t.Errorf("line %d: %+v, want %+v", i, rep[i], want[i])
		}
	}
	_, err = Read(bufio.NewReader(strings.NewReader("9001 syntax error, unexpected END\n")))
	if e, ok := err.(*Err); !ok || e.Code != 9001 {
		t.Errorf("a parse error isn't an error: %v", err)
	}
	if _, err := Read(bufio.NewReader(strings.NewReader("1002-a\n"))); err == nil {
		t.Error("a reply cut short isn't an error")
	}
}

func TestStatus(t *testing.T) {
	s := ParseStatus(fixture(t, "show-status.txt"))
	if s.Version != "3.4.0" || s.RouterID != "192.0.2.1" || s.Hostname != "flintwall" || !s.Up || s.LastReconfig != "2026-11-07 11:30:00.000" {
		t.Errorf("%+v", s)
	}
	if u := ParseStatus(Reply{{13, "Daemon is up and running"}}); u.Version != Unknown || u.RouterID != Unknown {
		t.Errorf("a field that isn't there isn't unknown: %+v", u)
	}
}

func TestProtocols(t *testing.T) {
	ps := ParseProtocols(fixture(t, "show-protocols-all.txt"))
	if len(ps) != 2 {
		t.Fatalf("%d protocols", len(ps))
	}
	p := ps[0]
	if p.Name != "bgp_01j00000000000000000000008" || p.Proto != "BGP" || p.State != "up" || p.Since != "2026-11-07 11:30:01.250" || p.Info != "Established" {
		t.Errorf("%+v", p)
	}
	d := p.Detail
	for k, want := range map[string]string{"BGP state": "Established", "Neighbor AS": "64500", "Session": "external AS4", "TX pending": "0 bytes"} {
		if got := d.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if rem, lim := Timer(d.Get("Hold timer")); rem != "7.123" || lim != "9" {
		t.Errorf("hold timer %s %s", rem, lim)
	}
	caps := d.Find("Local capabilities")
	if caps == nil || len(caps.Children) != 4 || caps.Children[0].Key != "Multiprotocol" || caps.Children[0].Get("AF announced") != "ipv4 ipv6" {
		t.Errorf("local capabilities: %+v", caps)
	}
	ch := p.Channels()
	if len(ch) != 2 {
		t.Fatalf("%d channels", len(ch))
	}
	c := ch[0]
	if c.Name != "ipv4" || c.Imported != "1" || c.Filtered != "3" || c.Exported != "1" || c.Preferred != "1" || c.Table != "master4" {
		t.Errorf("%+v", c)
	}
	if c.Stats["Import updates"]["received"] != "4" || c.Stats["Import updates"]["accepted"] != "1" || c.Stats["Import updates"]["RX limit"] != "0" {
		t.Errorf("stats %+v", c.Stats["Import updates"])
	}
	if c.Limits["Receive limit"] != "1000, action disable" {
		t.Errorf("limits %+v", c.Limits)
	}
	// keep-filtered off: the word is missing, so filtered is unknown, never 0.
	if ch[1].Filtered != Unknown {
		t.Errorf("filtered with no figure: %q", ch[1].Filtered)
	}
	b := ps[1]
	if b.State != "start" || ErrorClass(b.Detail.Get("Last error")) != "Socket:" || b.Info != "Active        Socket: Connection refused" {
		t.Errorf("%+v %q", b, b.Detail.Get("Last error"))
	}
}

func TestCountsMemoryNeighborsBFDRoutes(t *testing.T) {
	if n, ok := RouteCount(fixture(t, "show-route-count.txt")); !ok || n != 1 {
		t.Errorf("count %d %v", n, ok)
	}
	m := ParseMemory(fixture(t, "show-memory.txt"))
	if !m.OK || m.Tables != int64(12.5*(1<<20)) || m.Attributes != 20<<20 || m.Protocols != 400<<10 || m.Total != 45<<20 {
		t.Errorf("%+v", m)
	}
	ns := ParseOSPFNeighbors(fixture(t, "show-ospf-neighbors.txt"))
	if len(ns) != 2 || ns[0].State != "full" || ns[0].Position != "ptp" || ns[1].State != "exstart" || ns[1].Interface != "eth2" || ns[0].Protocol != "ospf_01j00000000000000000000000" {
		t.Errorf("%+v", ns)
	}
	bs := ParseBFDSessions(fixture(t, "show-bfd-sessions-all.txt"))
	if len(bs) != 2 || bs[0].Detail.Get("Session state") != "Up" || bs[1].Detail.Get("Local diagnostic") != "Control detection time expired" || bs[1].Protocol != "bfd_main" {
		t.Errorf("%d sessions", len(bs))
	}
	rs := ParseRoutes(fixture(t, "show-route-all.txt"))
	if len(rs) != 2 || !rs[0].Best || rs[1].Best || rs[1].Prefix != "0.0.0.0/0" || rs[0].Attrs["BGP.local_pref"] != "200" || rs[0].Attrs["next-hop"] != "via 203.0.113.1 on ppp0" {
		t.Errorf("%+v", rs)
	}
}

func TestNotificationNames(t *testing.T) {
	for _, c := range []struct {
		code, sub int
		a, b      string
	}{{6, 2, "Cease", "Administrative Shutdown"}, {2, 11, "OPEN Message Error", "Role Mismatch"}, {4, 0, "Hold Timer Expired", ""}, {6, 99, "Cease", "subcode 99"}, {42, 1, "code 42", "subcode 1"}} {
		if a, b := Notification(c.code, c.sub); a != c.a || b != c.b {
			t.Errorf("%d/%d: %q %q", c.code, c.sub, a, b)
		}
	}
}

// The socket: a greeting, one command, one reply.
func TestSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets in a temp dir")
	}
	path := filepath.Join(t.TempDir(), "bird.ctl")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("0001 BIRD 3.4.0 ready.\n"))
		line, _ := bufio.NewReader(c).ReadString('\n')
		if line == "show status\n" {
			c.Write([]byte("1000-BIRD 3.4.0\n0013 Daemon is up and running\n"))
		} else {
			c.Write([]byte("9001 unexpected\n"))
		}
	}()
	rep, err := Socket{Path: path}.Do(context.Background(), "show status")
	if err != nil || !ParseStatus(rep).Up {
		t.Fatalf("%v %v", rep, err)
	}
	if _, err := (Socket{Path: path}).Do(context.Background(), "a\nb"); err == nil {
		t.Error("two lines sent as one command")
	}
}

// loop is a reader that never ends: it repeats its text for ever.
type loop struct {
	s string
	i int
}

func (l *loop) Read(p []byte) (int, error) {
	for n := range p {
		p[n] = l.s[l.i%len(l.s)]
		l.i++
	}
	return len(p), nil
}

// A reply with a line that never ends, or that never ends at all, is refused at a limit
// instead of growing without end. Controls: a long line under the limit, and a long reply of short
// lines, are read whole.
func TestReadIsBounded(t *testing.T) {
	if _, err := Read(bufio.NewReader(&loop{s: "x"})); !errors.Is(err, ErrTooLong) {
		t.Errorf("an endless line: %v", err)
	}
	if _, err := Read(bufio.NewReader(&loop{s: "1002-a line\n"})); !errors.Is(err, ErrTooLong) {
		t.Errorf("an endless reply: %v", err)
	}
	long := "1002-" + strings.Repeat("y", maxLine-100) + "\n0000 \n"
	rep, err := Read(bufio.NewReader(strings.NewReader(long)))
	if err != nil || len(rep) != 2 || len(rep[0].Text) != maxLine-100 {
		t.Errorf("control: a long line under the limit: %v, %d lines", err, len(rep))
	}
	many := strings.Repeat("1002-a line\n", 100000) + "0000 \n"
	rep, err = Read(bufio.NewReader(strings.NewReader(many)))
	if err != nil || len(rep) != 100001 {
		t.Errorf("control: a long reply of short lines: %v, %d lines", err, len(rep))
	}
}

// Stream reads a reply longer than Do holds, line by line, to its end; Do refuses the same reply at
// its limit, which is why a peer's whole table is streamed.
func TestStreamBeyondTheLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets in a temp dir")
	}
	path := filepath.Join(t.TempDir(), "bird.ctl")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	const lines = 200000
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("0001 BIRD 3.4.0 ready.\n"))
				bufio.NewReader(c).ReadString('\n')
				w := bufio.NewWriter(c)
				pad := strings.Repeat("x", 100)
				for i := 0; i < lines; i++ {
					fmt.Fprintf(w, "1007-203.0.113.%d/32 %s\n", i%256, pad)
				}
				w.WriteString("0000 \n")
				w.Flush()
			}()
		}
	}()
	n := 0
	err = Socket{Path: path}.Stream(context.Background(), "show route", func(l Line) error {
		if l.Code == 1007 {
			n++
		}
		return nil
	})
	if err != nil || n != lines {
		t.Errorf("streamed %d of %d lines: %v", n, lines, err)
	}
	if _, err := (Socket{Path: path}).Do(context.Background(), "show route"); !errors.Is(err, ErrTooLong) {
		t.Errorf("Do of the same reply should be over its limit: %v", err)
	}
	stop := errors.New("enough")
	if err := (Socket{Path: path}).Stream(context.Background(), "show route", func(Line) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn's error should stop the stream: %v", err)
	}
	if err := (Socket{Path: path}).Stream(context.Background(), "a\nb", func(Line) error { return nil }); err == nil {
		t.Error("two lines sent as one command")
	}
}

// BIRD 3 sends a route's next hop as a 1007 line and its attributes as 1012 lines; the route is read
// whole, with its attributes by the names the filter language uses.
func TestParseRoutesBird3Codes(t *testing.T) {
	rep := Reply{
		{Code: 1007, Text: "Table import:"},
		{Code: 1007, Text: "192.0.2.0/24         unicast [bgp_x 2026-11-15 23:28:27] (100) [AS64500i]"},
		{Code: 1007, Text: "\tvia 203.0.113.1 on wan0"},
		{Code: 1012, Text: "\tbgp_path: 64500 64501"},
		{Code: 1012, Text: "\tbgp_local_pref: 100"},
		{Code: 1008, Text: "\tInternal route handling values: 0L 7G 0S id 3"},
		{Code: 1007, Text: "2001:db8:100::/48    unicast [bgp_y 2026-11-15 23:28:27] (100) [AS64500i]"},
		{Code: 1007, Text: "\tvia fe80::1 on wan0"},
		{Code: 1012, Text: "\tbgp_path: 64500"},
	}
	rs := ParseRoutes(rep)
	if len(rs) != 2 {
		t.Fatalf("%d routes: %+v", len(rs), rs)
	}
	if rs[0].Prefix != "192.0.2.0/24" || rs[0].Attrs["next-hop"] != "via 203.0.113.1 on wan0" || rs[0].Attrs["bgp_path"] != "64500 64501" || rs[0].Attrs["bgp_local_pref"] != "100" {
		t.Errorf("IPv4: %+v", rs[0])
	}
	if rs[1].Prefix != "2001:db8:100::/48" || rs[1].Attrs["next-hop"] != "via fe80::1 on wan0" || rs[1].Attrs["bgp_path"] != "64500" || rs[1].Attrs["bgp_local_pref"] != "" {
		t.Errorf("IPv6: %+v", rs[1])
	}
}
