//go:build linux

package relay

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/dhcpwire"
)

// A request that already names a giaddr is a relay's. Off by default it is dropped and counted,
// because a client can put any address there and the server would answer it; with
// allow-downstream-relays it goes on with that giaddr unchanged. The request with none is the
// control, and gets the relay's own. DHCPv4; the DHCPv6 relay has its own test for a Relay-Forward.
// What reaches the server is read when the test may bind port 67 (as root, or in a user and
// network namespace); the counters are checked either way.
func TestRequestNamingAGiaddr(t *testing.T) {
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer up.Close()
	srv, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 67})
	if srv != nil {
		defer srv.Close()
	}
	m := Model{Family: 4, MaxHops: 10, Servers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: netip.MustParseAddr("192.0.2.1")}
	send := func(c *Counters, allow bool, g string) (giaddr string, seen bool) {
		msg := &dhcpwire.Message{Op: 1, HType: 1, HLen: 6, Cookie: true, XID: 9}
		msg.Add(53, []byte{1})
		if g != "" {
			msg.GIAddr = netip.MustParseAddr(g)
		}
		m.AllowDownstream = allow
		request4(m, c, m.Local, msg.Marshal(), up)
		if srv == nil {
			return "", false
		}
		buf := make([]byte, 600)
		srv.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := srv.ReadFromUDPAddrPort(buf)
		if err != nil {
			return "", false
		}
		out, _ := dhcpwire.Parse(buf[:n])
		return out.GIAddr.String(), true
	}
	var c Counters
	g, ok := send(&c, false, "")
	if c.Requests.Load() != 1 || (srv != nil && (!ok || g != "192.0.2.1")) {
		t.Errorf("control: no giaddr -> requests %d, server saw %q %v", c.Requests.Load(), g, ok)
	}
	g, ok = send(&c, false, "203.0.113.77")
	if c.Requests.Load() != 1 || c.Downstream.Load() != 1 || ok {
		t.Errorf("a named giaddr was relayed (%q) or not counted: requests %d, dropped %d", g, c.Requests.Load(), c.Downstream.Load())
	}
	g, ok = send(&c, true, "203.0.113.77")
	if c.Requests.Load() != 2 || c.Downstream.Load() != 1 || (srv != nil && (!ok || g != "203.0.113.77")) {
		t.Errorf("allowed: requests %d, dropped %d, server saw %q %v", c.Requests.Load(), c.Downstream.Load(), g, ok)
	}
}

// A Relay-Forward that arrives on the clients' interface is a relay's, and a client can write one with
// any link address (A-3045). Off by default it is dropped and counted; with allow-downstream-relays it
// goes on, with one more hop. A plain Solicit is the control and is relayed either way. IPv6.
func TestRelayForwardFromTheClientsSide(t *testing.T) {
	up, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip(err)
	}
	defer up.Close()
	m := Model{Family: 6, MaxHops: 8, Servers: []netip.Addr{netip.MustParseAddr("::1")}, Local: netip.MustParseAddr("2001:db8:1::1")}
	src := netip.MustParseAddrPort("[fe80::1]:546")
	solicit := []byte{dhcpwire.Solicit6, 0, 0, 1}
	forward := append([]byte{dhcpwire.RelayForw6, 0}, make([]byte, 32)...)
	forward = append(forward, 0, 9, 0, 4, 1, 0, 0, 1)
	var c Counters
	request6(m, &c, solicit, src, up, 0, nil)
	if c.Requests.Load() != 1 || c.Downstream.Load() != 0 {
		t.Fatalf("control: a Solicit gave requests %d, dropped %d", c.Requests.Load(), c.Downstream.Load())
	}
	request6(m, &c, forward, src, up, 0, nil)
	if c.Requests.Load() != 1 || c.Downstream.Load() != 1 {
		t.Errorf("a client's Relay-Forward was relayed or not counted: requests %d, dropped %d", c.Requests.Load(), c.Downstream.Load())
	}
	m.AllowDownstream = true
	request6(m, &c, forward, src, up, 0, nil)
	if c.Requests.Load() != 2 || c.Downstream.Load() != 1 {
		t.Errorf("allowed: requests %d, dropped %d", c.Requests.Load(), c.Downstream.Load())
	}
}

// A Relay-Forward that arrives with hop count 255 is counted in dropped-hops and not sent;
// the count does not wrap to 0. Hop count 0 (relayed) and 7 with max-hops 8 (dropped, as 8 is the
// limit) are the controls. IPv6.
func TestRelayForwardHopCountDoesNotWrap(t *testing.T) {
	up, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip(err)
	}
	defer up.Close()
	m := Model{Family: 6, MaxHops: 8, AllowDownstream: true, Servers: []netip.Addr{netip.MustParseAddr("::1")}, Local: netip.MustParseAddr("2001:db8:1::1")}
	src := netip.MustParseAddrPort("[fe80::1]:546")
	forward := func(hops byte) []byte {
		b := append([]byte{dhcpwire.RelayForw6, hops}, make([]byte, 32)...)
		return append(b, 0, 9, 0, 4, 1, 0, 0, 1)
	}
	for _, tc := range []struct {
		hops          byte
		reqs, dropped int64
	}{{0, 1, 0}, {7, 0, 1}, {254, 0, 1}, {255, 0, 1}} {
		var c Counters
		request6(m, &c, forward(tc.hops), src, up, 0, nil)
		if c.Requests.Load() != tc.reqs || c.Hops.Load() != tc.dropped {
			t.Errorf("hop count %d: requests %d, dropped-hops %d; want %d and %d", tc.hops, c.Requests.Load(), c.Hops.Load(), tc.reqs, tc.dropped)
		}
	}
}
