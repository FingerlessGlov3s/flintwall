package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/dhcpwire"
)

// The DHCPv6 relay's reply checks (A-804, parsers review S-1), on real Relay-Reply bytes built
// here independently of the relay, each refusal with the same reply accepted where it should be.

var (
	server  = netip.MustParseAddr("2001:db8:ff::2")
	clientL = netip.MustParseAddr("fe80::c0")
)

// Interface indexes: the clients' lan0, the servers' up0, and another, dmz0.
const (
	lan0 = 2
	up0  = 3
	dmz0 = 4
)

func model6() Model {
	return Model{Family: 6, Name: "lan6", Iface: "lan0", Servers: []netip.Addr{server}, Local: netip.IPv6Unspecified(), MaxHops: 8,
		InterfaceID: []byte("lan0"), RoutePD: true, DelegMin: 48, DelegMax: 64, MaxDeleg: 1024}
}

func env6() replyEnv {
	return replyEnv{
		Expect: func(a netip.Addr) int {
			if netip.MustParsePrefix("2001:db8:ff::/64").Contains(a) {
				return up0
			}
			return 0
		},
		Link: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64"), netip.MustParsePrefix("fe80::1/64")},
	}
}

// iaPrefix is option 26: preferred and valid lifetimes, the length as given, and the address.
func iaPrefix(addr string, length byte, valid uint32) dhcpwire.Opt6 {
	b := binary.BigEndian.AppendUint32(nil, valid)
	b = binary.BigEndian.AppendUint32(b, valid)
	b = append(b, length)
	a := netip.MustParseAddr(addr).As16()
	return dhcpwire.Opt6{Code: dhcpwire.OptIAPrefix, Data: append(b, a[:]...)}
}

// clientMsg is a server's message to a client: its type, a transaction id, and an IA_PD holding
// the prefixes.
func clientMsg(typ byte, prefixes ...dhcpwire.Opt6) []byte {
	pd := make([]byte, 12)
	binary.BigEndian.PutUint32(pd, 1)
	pd = append(pd, dhcpwire.MarshalOpts6(prefixes)...)
	return append([]byte{typ, 0x12, 0x34, 0x56}, dhcpwire.MarshalOpts6([]dhcpwire.Opt6{{Code: dhcpwire.OptIAPD, Data: pd}})...)
}

func relayReply(hops byte, peer netip.Addr, inner []byte, ifid string) []byte {
	r := &dhcpwire.Relay6{Type: dhcpwire.RelayRepl6, Hops: hops, LinkAddr: netip.IPv6Unspecified(), PeerAddr: peer,
		Options: []dhcpwire.Opt6{{Code: dhcpwire.OptInterfaceID, Data: []byte(ifid)}, {Code: dhcpwire.OptRelayMsg, Data: inner}}}
	return r.Marshal()
}

// The review's attack: a Reply delegating ::/0 and a /48, for ever. Wrapped once for this relay.
func forged() []byte {
	return relayReply(0, clientL, clientMsg(dhcpwire.Reply6, iaPrefix("::", 0, 0xffffffff), iaPrefix("2001:db8:66::", 48, 0xffffffff)), "lan0")
}

// A forged reply is refused by where it came from: a source that isn't a server, a server's
// address on an interface its route doesn't use, and, with a multicast server, anything not on
// upstream-interface. The same bytes from the server on up0, the control, are accepted, and so is
// the multicast server's reply on up0.
func TestForgedRelayReplyRefusedBySource(t *testing.T) {
	m, env := model6(), env6()
	b := forged()
	for _, c := range []struct {
		name string
		m    Model
		env  replyEnv
		a    arrival
		want verdict
	}{
		{"not a server", m, env, arrival{netip.MustParseAddr("2001:db8:5::2"), dmz0}, dropUnknown},
		{"not a server, on up0", m, env, arrival{netip.MustParseAddr("2001:db8:ff::66"), up0}, dropUnknown},
		{"the server's address from the clients' side", m, env, arrival{server, lan0}, dropWrongIface},
		{"the server's address from dmz0", m, env, arrival{server, dmz0}, dropWrongIface},
		{"the server's address with no arrival interface", m, env, arrival{server, 0}, dropWrongIface},
		{"control: the server on up0", m, env, arrival{server, up0}, accepted},
	} {
		if _, v, why := checkReply6(c.m, b, c.a, c.env); v != c.want {
			t.Errorf("%s: verdict %d, want %d (%s)", c.name, v, c.want, why)
		}
	}
	// With a multicast server any unicast source may answer, but only on upstream-interface.
	mm := model6()
	mm.Servers = []netip.Addr{netip.MustParseAddr("ff05::1:3")}
	menv := env6()
	menv.Upstream = up0
	for _, c := range []struct {
		name string
		a    arrival
		want verdict
	}{
		{"multicast server, from dmz0", arrival{netip.MustParseAddr("2001:db8:5::2"), dmz0}, dropWrongIface},
		{"multicast server, from the clients' side", arrival{netip.MustParseAddr("2001:db8:1::99"), lan0}, dropWrongIface},
		{"multicast server, from a multicast source", arrival{netip.MustParseAddr("ff02::1"), up0}, dropUnknown},
		{"control: multicast server, on up0", arrival{netip.MustParseAddr("2001:db8:ff::7"), up0}, accepted},
	} {
		if _, v, why := checkReply6(mm, b, c.a, menv); v != c.want {
			t.Errorf("%s: verdict %d, want %d (%s)", c.name, v, c.want, why)
		}
	}
	// A multicast server with no upstream interface found: nothing is accepted.
	menv.Upstream = 0
	if _, v, _ := checkReply6(mm, b, arrival{netip.MustParseAddr("2001:db8:ff::7"), up0}, menv); v != dropWrongIface {
		t.Errorf("multicast server with no upstream interface: verdict %d", v)
	}
	// A link-local server: its address, on upstream-interface only.
	lm := model6()
	lm.Servers = []netip.Addr{netip.MustParseAddr("fe80::5")}
	lenv := env6()
	lenv.Upstream = up0
	if _, v, _ := checkReply6(lm, b, arrival{netip.MustParseAddr("fe80::5"), lan0}, lenv); v != dropWrongIface {
		t.Errorf("link-local server on lan0: verdict %d", v)
	}
	if _, v, why := checkReply6(lm, b, arrival{netip.MustParseAddr("fe80::5"), up0}, lenv); v != accepted {
		t.Errorf("control: link-local server on up0: verdict %d (%s)", v, why)
	}
}

// What a reply from the right place still has to be: a hop count under max-hops that agrees with
// what's inside, a message only a server sends, and a peer address on the clients' link. Each
// refusal is next to an accepted reply that differs only there.
func TestRelayReplyContentChecked(t *testing.T) {
	m, env := model6(), env6()
	from := arrival{server, up0}
	reply := clientMsg(dhcpwire.Reply6, iaPrefix("2001:db8:66::", 48, 3600))
	inner := relayReply(2, clientL, reply, "lower")
	for _, c := range []struct {
		name string
		b    []byte
		want verdict
		port uint16
	}{
		{"control: a Reply for a client", relayReply(0, clientL, reply, "lan0"), accepted, dhcpwire.ClientPort6},
		{"control: an Advertise", relayReply(0, clientL, clientMsg(dhcpwire.Advertise6), "lan0"), accepted, dhcpwire.ClientPort6},
		{"control: a global peer on the link", relayReply(0, netip.MustParseAddr("2001:db8:1::50"), reply, "lan0"), accepted, dhcpwire.ClientPort6},
		{"control: a relay below, hop count 3 around 2", relayReply(3, clientL, inner, "lan0"), accepted, dhcpwire.ServerPort6},
		{"hop count at max-hops", relayReply(8, clientL, reply, "lan0"), dropHops, 0},
		{"hop count 255", relayReply(255, clientL, reply, "lan0"), dropHops, 0},
		{"a client's message with hop count 1", relayReply(1, clientL, reply, "lan0"), dropMalformed, 0},
		{"a relay below, hop count 5 around 2", relayReply(5, clientL, inner, "lan0"), dropMalformed, 0},
		{"a relay below whose message doesn't parse", relayReply(1, clientL, []byte{dhcpwire.RelayRepl6, 0, 1}, "lan0"), dropMalformed, 0},
		{"a Solicit inside", relayReply(0, clientL, clientMsg(dhcpwire.Solicit6), "lan0"), dropMalformed, 0},
		{"a Relay-Forward inside", relayReply(0, clientL, []byte{dhcpwire.RelayForw6, 0}, "lan0"), dropMalformed, 0},
		{"a client's message of 2 bytes", relayReply(0, clientL, []byte{dhcpwire.Reply6, 0}, "lan0"), dropMalformed, 0},
		{"another relay's interface id", relayReply(0, clientL, reply, "lan1"), dropMalformed, 0},
		{"a Relay-Forward", func() []byte { b := relayReply(0, clientL, reply, "lan0"); b[0] = dhcpwire.RelayForw6; return b }(), dropMalformed, 0},
		{"a multicast peer", relayReply(0, netip.MustParseAddr("ff02::1"), reply, "lan0"), dropMalformed, 0},
		{"an unspecified peer", relayReply(0, netip.IPv6Unspecified(), reply, "lan0"), dropMalformed, 0},
		{"a loopback peer", relayReply(0, netip.IPv6Loopback(), reply, "lan0"), dropMalformed, 0},
		{"a peer off the link", relayReply(0, netip.MustParseAddr("2001:db8:99::1"), reply, "lan0"), dropMalformed, 0},
		{"a peer on the servers' link", relayReply(0, netip.MustParseAddr("2001:db8:ff::9"), reply, "lan0"), dropMalformed, 0},
		{"an IPv4-mapped peer", relayReply(0, netip.MustParseAddr("::ffff:192.0.2.9"), reply, "lan0"), dropMalformed, 0},
		{"too short", []byte{dhcpwire.RelayRepl6, 0, 1, 2}, dropMalformed, 0},
	} {
		out, v, why := checkReply6(m, c.b, from, env)
		if v != c.want {
			t.Errorf("%s: verdict %d, want %d (%s)", c.name, v, c.want, why)
			continue
		}
		if v == accepted && out.Port != c.port {
			t.Errorf("%s: to port %d, want %d", c.name, out.Port, c.port)
		}
	}
	// Without an interface id the link address has to be this relay's.
	nm := model6()
	nm.InterfaceID, nm.Local = nil, netip.MustParseAddr("2001:db8:1::1")
	r := &dhcpwire.Relay6{Type: dhcpwire.RelayRepl6, LinkAddr: nm.Local, PeerAddr: clientL, Options: []dhcpwire.Opt6{{Code: dhcpwire.OptRelayMsg, Data: reply}}}
	if _, v, why := checkReply6(nm, r.Marshal(), from, env); v != accepted {
		t.Errorf("control: this relay's link address: %d (%s)", v, why)
	}
	r.LinkAddr = netip.MustParseAddr("2001:db8:2::1")
	if _, v, _ := checkReply6(nm, r.Marshal(), from, env); v != dropMalformed {
		t.Errorf("another link address: %d", v)
	}
}

// fakeRoutes records what would have reached the kernel.
func fakeRoutes() (*routes, *[]string) {
	var calls []string
	r := &routes{m: map[netip.Prefix]pdRoute{}, conflict: func(netip.Prefix) error { return nil }}
	r.install = func(p netip.Prefix, via netip.Addr, iface string, add bool) error {
		op := "del"
		if add {
			op = "add"
		}
		calls = append(calls, op+" "+p.String()+" via "+via.String())
		return nil
	}
	return r, &calls
}

// Each delegated prefix is checked before it gets a route: what isn't a prefix, ::/0, a length
// outside the relay's, what isn't global unicast, and what overlaps the box's own prefixes are
// refused. A /48, a /56 and a /64 of documentation space, the controls, pass.
func TestDelegationChecks(t *testing.T) {
	m := model6()
	own := []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64"), netip.MustParsePrefix("2001:db8:ff::1/64"), netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:aa::1/128")}
	d := func(s string) dhcpwire.Delegated {
		p := netip.MustParsePrefix(s)
		return dhcpwire.Delegated{Prefix: p, Len: p.Bits(), Valid: 3600}
	}
	for _, c := range []struct {
		d  dhcpwire.Delegated
		ok bool
	}{
		{d("2001:db8:66::/48"), true},
		{d("2001:db8:66:100::/56"), true},
		{d("2001:db8:66:1::/64"), true},
		{d("::/0"), false},
		{dhcpwire.Delegated{Len: 200, Valid: 3600}, false},
		{d("2001:db8::/47"), false},
		{d("2001:db8:66:1::/65"), false},
		{d("fe80::/48"), false},
		{d("ff05::/48"), false},
		{d("::/48"), false},
		{d("0:0:1::/48"), false},
		{d("::ffff:0:0/96"), false},
		{d("2001:db8:1::/48"), false},  // holds the LAN's /64
		{d("2001:db8:1::/64"), false},  // the LAN's /64 itself
		{d("2001:db8:ff::/56"), false}, // holds the servers' link
		{d("2001:db8:aa::/48"), false}, // holds a box address
	} {
		err := checkDelegation(m, c.d, own)
		if (err == nil) != c.ok {
			t.Errorf("%v (length %d): %v, want ok %v", c.d.Prefix, c.d.Len, err, c.ok)
		}
	}
	// The lengths are the relay's: /40 passes with delegation-min-length 40, and /56 fails at
	// delegation-max-length 52.
	m.DelegMin, m.DelegMax = 40, 52
	if err := checkDelegation(m, d("2001:db8:6600::/40"), own); err != nil {
		t.Errorf("/40 with min 40: %v", err)
	}
	if err := checkDelegation(m, d("2001:db8:66:100::/56"), own); err == nil {
		t.Errorf("/56 with max 52 passed")
	}
}

// A forged reply, accepted as if from the server, still installs nothing but its /48: ::/0 and a
// length over 128 never reach the kernel, and each refusal is counted and raised. Without the
// delegation check, ::/0 would be the first route.
func TestDelegationsNeverInstallADefaultRoute(t *testing.T) {
	m := model6()
	rt, calls := fakeRoutes()
	c := &Counters{}
	inner := clientMsg(dhcpwire.Reply6, iaPrefix("::", 0, 0xffffffff), iaPrefix("2001:db8:77::", 200, 0xffffffff), iaPrefix("2001:db8:66::", 48, 0xffffffff))
	applyDelegations(m, c, nil, inner, clientL, nil, rt)
	if strings.Join(*calls, ";") != "add 2001:db8:66::/48 via fe80::c0" {
		t.Errorf("installed: %v", *calls)
	}
	if c.Deleg.Load() != 2 {
		t.Errorf("refused %d, want 2", c.Deleg.Load())
	}
	if _, ok := c.recent()["refused-delegation"]; !ok {
		t.Errorf("no refused-delegation condition: %v", c.recent())
	}
}

// The routes table: a relay holds at most max-delegations, renewing one it holds isn't new,
// another relay's prefix is refused and can't be taken away by this one, a conflict with the
// kernel's routes is refused before install, and nothing that isn't a prefix is ever installed.
func TestRoutesLimits(t *testing.T) {
	rt, calls := fakeRoutes()
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	if err := rt.set("a", p("2001:db8:1::/48"), clientL, "lan0", 3600, 2); err != nil {
		t.Fatal(err)
	}
	if err := rt.set("a", p("2001:db8:2::/48"), clientL, "lan0", 3600, 2); err != nil {
		t.Fatal(err)
	}
	if err := rt.set("a", p("2001:db8:3::/48"), clientL, "lan0", 3600, 2); err == nil {
		t.Errorf("a third with max-delegations 2 was taken")
	}
	if err := rt.set("a", p("2001:db8:1::/48"), clientL, "lan0", 7200, 2); err != nil {
		t.Errorf("renewing one it holds, at the limit: %v", err)
	}
	if err := rt.set("b", p("2001:db8:3::/48"), clientL, "lan1", 3600, 2); err != nil {
		t.Errorf("another relay has its own limit: %v", err)
	}
	if err := rt.set("b", p("2001:db8:1::/48"), clientL, "lan1", 3600, 2); err == nil {
		t.Errorf("relay b took relay a's prefix")
	}
	if err := rt.set("b", p("2001:db8:1::/48"), clientL, "lan1", 0, 2); err == nil || len(rt.list("a")) != 2 {
		t.Errorf("relay b released relay a's prefix: %v, %v", err, rt.list("a"))
	}
	if err := rt.set("a", p("2001:db8:2::/48"), clientL, "lan0", 0, 2); err != nil || len(rt.list("a")) != 1 {
		t.Errorf("control: relay a releasing its own: %v, %v", err, rt.list("a"))
	}
	before := len(*calls)
	rt.conflict = func(netip.Prefix) error { return errors.New("the main table has a route to it") }
	if err := rt.set("a", p("2001:db8:9::/48"), clientL, "lan0", 3600, 2); err == nil || len(*calls) != before {
		t.Errorf("a conflicting prefix: %v, calls %v", err, (*calls)[before:])
	}
	rt.conflict = func(netip.Prefix) error { return nil }
	for _, bad := range []netip.Prefix{{}, p("::/0")} {
		if err := rt.set("a", bad, clientL, "lan0", 3600, 2); err == nil || len(*calls) != before {
			t.Errorf("%v: %v, calls %v", bad, err, (*calls)[before:])
		}
	}
}

// A panic handling one message is that message dropped, counted and raised, not the core down.
// The control, a handler that returns, counts nothing.
func TestGuardRecovers(t *testing.T) {
	c := &Counters{}
	guard(c, nil, "r", func() {})
	if c.Fault.Load() != 0 || len(c.recent()) != 0 {
		t.Fatalf("a handler that returned counted a fault")
	}
	guard(c, nil, "r", func() {
		var a netip.Addr
		a.As4() // panics, as the DHCPv4 relay's reply did with no address (S-2)
	})
	if c.Fault.Load() != 1 {
		t.Errorf("faults %d", c.Fault.Load())
	}
	if _, ok := c.recent()["fault"]; !ok {
		t.Errorf("no fault condition")
	}
}

// Each condition a running relay raised is an alarm, named by family and relay.
func TestRelayAlerts(t *testing.T) {
	s := New(Options{ReadAddrs: func() map[string][]netip.Prefix { return nil }})
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("alarms with no relay: %v", a)
	}
	in := &instance{m: Model{Family: 4, Name: "lan"}, c: &Counters{kick: s.kick}, done: make(chan struct{})}
	s.running["x"] = in
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("alarms with nothing raised: %v", a)
	}
	in.c.raise(nil, "no-address", "dropped", "interface", "lan0")
	a := s.Alerts(context.Background(), nil)
	if len(a) != 1 || a[0].Kind != "dhcp-relay-no-address:4/lan" || a[0].Detail != "dropped" {
		t.Errorf("alarms: %v", a)
	}
	// A new condition asks for a pass, so the alarm goes up at once; the same again doesn't.
	select {
	case <-s.kick:
	default:
		t.Errorf("a new condition asked for no pass")
	}
	in.c.raise(nil, "no-address", "dropped")
	select {
	case <-s.kick:
		t.Errorf("the same condition again asked for another pass")
	default:
	}
}

// TestWrongInterface4: a DHCPv4 reply is believed only on the interface the route to its server
// leaves by (A-825). The control is the matching pair; the unknowns fail closed.
func TestWrongInterface4(t *testing.T) {
	for _, c := range []struct {
		in, want int
		wrong    bool
	}{
		{3, 3, false}, // the control: where the route to the server leaves by
		{2, 3, true},  // the clients' interface, say, with the server's address
		{0, 3, true},  // no PKTINFO: can't say
		{3, 0, true},  // no route to the server: nothing is right
		{0, 0, true},
		{-1, -1, true},
	} {
		if got := wrongInterface4(c.in, c.want); got != c.wrong {
			t.Errorf("wrongInterface4(%d, %d) = %v, want %v", c.in, c.want, got, c.wrong)
		}
	}
}
