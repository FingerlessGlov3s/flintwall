package table

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var t0 = time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

var (
	dev  = netip.MustParseAddr("192.0.2.20")
	dev2 = netip.MustParseAddr("192.0.2.21")
	dev6 = netip.MustParseAddr("2001:db8:1::20")
)

func tbl() *Table {
	s := Defaults()
	s.IPv6Pinholes = true
	s.Served = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	s.Taken = map[string]bool{"udp/51820": true}
	t := New(s)
	n := 0
	t.Rand = func(int) int { n++; return 40000 - 1024 + n }
	return t
}

func req(src netip.Addr, port, ext uint16, life time.Duration) Request {
	return Request{Proto: "udp", Source: src, Internal: src, InternalPort: port, SuggestedExternal: ext, Lifetime: life, Via: "pcp"}
}

// A device maps its own port, and is refused another device's address (the control is its own);
// a device outside what's served gets nothing; IPv6 is a pinhole on the device's own port, and a
// ULA one is refused.
func TestOwnAddressOnly(t *testing.T) {
	tb := tbl()
	m, c := tb.Map(req(dev, 6881, 6881, time.Hour), t0)
	if c != OK || m.ExternalPort != 6881 {
		t.Fatalf("own: %v %+v", c, m)
	}
	r := req(dev, 6882, 0, time.Hour)
	r.Internal = dev2
	if _, c := tb.Map(r, t0); c != AddressMismatch {
		t.Fatalf("another's address: %v", c)
	}
	if _, c := tb.Map(req(netip.MustParseAddr("198.51.100.9"), 6881, 0, time.Hour), t0); c != NotAuthorized {
		t.Fatalf("outside: %v", c)
	}
	m, c = tb.Map(req(dev6, 6881, 9999, time.Hour), t0)
	if c != OK || m.ExternalPort != 6881 {
		t.Fatalf("pinhole: %v %+v", c, m)
	}
	tb.S.Served = append(tb.S.Served, netip.MustParsePrefix("fd00::/64"))
	if _, c := tb.Map(req(netip.MustParseAddr("fd00::20"), 6881, 0, time.Hour), t0); c != NotAuthorized {
		t.Fatalf("ULA: %v", c)
	}
	// A device's delete-all takes only its own.
	tb.Map(req(dev2, 7000, 0, time.Hour), t0)
	if got := tb.DeleteAll(dev, "udp", ""); len(got) != 1 || len(tb.Of(dev2)) != 1 {
		t.Fatalf("delete-all: %v, left %v", got, tb.Of(dev2))
	}
}

// Lifetimes are capped both ways, a refresh keeps the port, and zero deletes.
func TestLifetimes(t *testing.T) {
	tb := tbl()
	m, _ := tb.Map(req(dev, 6881, 0, 10*time.Second), t0)
	if m.Expires != t0.Add(120*time.Second) {
		t.Fatalf("short: %s", m.Expires.Sub(t0))
	}
	m, _ = tb.Map(req(dev, 6881, 0, 24*time.Hour), t0)
	if m.Expires != t0.Add(2*time.Hour) || m.ExternalPort != 6881 {
		t.Fatalf("long: %s %d", m.Expires.Sub(t0), m.ExternalPort)
	}
	if got := tb.Expire(t0.Add(2*time.Hour-time.Second), nil); len(got) != 0 {
		t.Fatal("expired early")
	}
	if got := tb.Expire(t0.Add(2*time.Hour), nil); len(got) != 1 {
		t.Fatal("didn't expire")
	}
	tb.Map(req(dev, 6881, 0, time.Hour), t0)
	if _, c := tb.Map(req(dev, 6881, 0, 0), t0); c != OK || len(tb.Mappings) != 0 {
		t.Fatal("zero lifetime didn't delete")
	}
}

// Wildcards are refused; a taken port or another device's is moved, unless PREFER_FAILURE; low
// ports need a rule; rules decide in order; quotas per device and in total.
func TestRefusals(t *testing.T) {
	tb := tbl()
	if _, c := tb.Map(req(dev, 0, 0, time.Hour), t0); c != NotAuthorized {
		t.Fatalf("all ports: %v", c)
	}
	r := req(dev, 80, 0, time.Hour)
	r.Proto = "sctp"
	if _, c := tb.Map(r, t0); c != UnsuppProtocol {
		t.Fatalf("protocol: %v", c)
	}
	m, _ := tb.Map(req(dev, 51820, 0, time.Hour), t0)
	if m.ExternalPort == 51820 || m.ExternalPort < 1024 {
		t.Fatalf("a taken port: %d", m.ExternalPort)
	}
	tb.Map(req(dev, 6881, 0, time.Hour), t0)
	m, _ = tb.Map(req(dev2, 6881, 0, time.Hour), t0)
	if m.ExternalPort == 6881 {
		t.Fatal("another device's port given again")
	}
	r = req(dev2, 6882, 6881, time.Hour)
	r.PreferFailure = true
	if _, c := tb.Map(r, t0); c != CannotProvide {
		t.Fatalf("prefer-failure: %v", c)
	}
	m, _ = tb.Map(req(dev, 22, 22, time.Hour), t0)
	if m.ExternalPort < 1024 {
		t.Fatalf("a low port: %d", m.ExternalPort)
	}
	tb.S.Rules = []Rule{{Allow: true, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.21/32")}, External: PortRange{25, 25}},
		{Allow: false, External: PortRange{30000, 39999}}}
	if m, _ := tb.Map(req(dev2, 25, 25, time.Hour), t0); m.ExternalPort != 25 {
		t.Fatalf("a rule allowing a low port: %d", m.ExternalPort)
	}
	r = req(dev, 31000, 31000, time.Hour)
	r.PreferFailure = true
	if _, c := tb.Map(r, t0); c != NotAuthorized {
		t.Fatalf("a deny rule: %v", c)
	}
	tb = tbl()
	tb.S.MaxPerDevice, tb.S.MaxTotal = 2, 3
	tb.Map(req(dev, 1, 0, time.Hour), t0)
	tb.Map(req(dev, 2, 0, time.Hour), t0)
	if _, c := tb.Map(req(dev, 3, 0, time.Hour), t0); c != UserExQuota {
		t.Fatalf("per device: %v", c)
	}
	tb.Map(req(dev2, 1, 0, time.Hour), t0)
	if _, c := tb.Map(req(dev2, 2, 0, time.Hour), t0); c != NoResources {
		t.Fatalf("total: %v", c)
	}
}

// A mapping ends with its device: gone from the neighbour table for stale-after, or its lease
// ended. A device still seen keeps it, as the control.
func TestStaleAndLease(t *testing.T) {
	tb := tbl()
	tb.Map(req(dev, 1000, 0, 2*time.Hour), t0)
	tb.Map(req(dev2, 1000, 0, 2*time.Hour), t0)
	tb.Seen([]netip.Addr{dev, dev2}, t0)
	tb.Seen([]netip.Addr{dev}, t0.Add(9*time.Minute))
	if got := tb.Expire(t0.Add(10*time.Minute), nil); len(got) != 1 || got[0].Internal != dev2 {
		t.Fatalf("stale: %v", got)
	}
	if got := tb.Expire(t0.Add(11*time.Minute), map[string]bool{dev.String(): true}); len(got) != 0 {
		t.Fatal("a device with its lease lost its mapping")
	}
	if got := tb.Expire(t0.Add(12*time.Minute), map[string]bool{dev.String(): false}); len(got) != 1 {
		t.Fatal("a lease ending kept the mapping")
	}
}

func TestParseRange(t *testing.T) {
	for s, want := range map[string]PortRange{"80": {80, 80}, "1024-65535": {1024, 65535}, "": {}} {
		if got, err := ParseRange(s); err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"0", "10-5", "x", "1-70000"} {
		if _, err := ParseRange(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// IPv6 pinholes are off until ipv6-pinholes (A-334): refused off, and the same request made with
// it on, as the control. IPv4 mappings don't depend on it.
func TestPinholesOffUntilTurnedOn(t *testing.T) {
	tb := tbl()
	tb.S.IPv6Pinholes = false
	if _, c := tb.Map(req(dev6, 6881, 0, time.Hour), t0); c != NotAuthorized {
		t.Errorf("pinhole with it off: %v", c)
	}
	if _, c := tb.Map(req(dev, 6881, 6881, time.Hour), t0); c != OK {
		t.Errorf("IPv4 with it off: %v", c)
	}
	tb.S.IPv6Pinholes = true
	if _, c := tb.Map(req(dev6, 6881, 0, time.Hour), t0); c != OK {
		t.Errorf("pinhole with it on: %v", c)
	}
}

// One device making and deleting mappings fast is paced, whatever its family: it gets its
// quota and a few more changes at once, then the rate; the refusal is NO_RESOURCES and costs another
// device nothing (the control is the other device's own request, served at once), time refills the
// allowance, and a delete of a mapping it has is never refused. A table with the pacing off serves it all.
func TestADeviceIsPaced(t *testing.T) {
	for _, d := range []netip.Addr{dev, dev6} {
		other := dev2
		if d.Is6() {
			other = netip.MustParseAddr("2001:db8:1::21")
		}
		cycle := func(tb *Table, port uint16, at time.Time) Code {
			_, c := tb.Map(req(d, port, 0, time.Hour), at)
			if c == OK {
				if _, dc := tb.Map(req(d, port, 0, 0), at); dc != OK {
					t.Fatalf("%v: a delete of its own mapping was refused: %v", d, dc)
				}
			}
			return c
		}
		tb := tbl()
		burst := tb.S.MaxPerDevice + 4
		served := 0
		for i := 0; i < burst+5; i++ {
			if c := cycle(tb, uint16(2000+i), t0); c == OK {
				served++
			} else if c != NoResources {
				t.Fatalf("%v: refusal %v, want NO_RESOURCES", d, c)
			}
		}
		if served != burst {
			t.Errorf("%v: %d of %d made and deleted at once, want %d", d, served, burst+5, burst)
		}
		if _, c := tb.Map(req(other, 2000, 0, time.Hour), t0); c != OK {
			t.Errorf("%v: another device was refused for this one's pace: %v", d, c)
		}
		if c := cycle(tb, 3000, t0.Add(time.Second)); c != OK {
			t.Errorf("%v: a second later, one change is allowed again: %v", d, c)
		}
		if c := cycle(tb, 3001, t0.Add(time.Second)); c != NoResources {
			t.Errorf("%v: but only one: %v", d, c)
		}
		free := tbl()
		free.S.ChangesPerMinute = 0
		for i := 0; i < burst+5; i++ {
			if c := cycle(free, uint16(2000+i), t0); c != OK {
				t.Fatalf("%v: with no pacing, mapping %d: %v", d, i, c)
			}
		}
	}
}

// The neighbour table is every address on every interface, and only a device with a mapping
// is remembered: a thousand addresses seen, a hundred passes, and nothing is kept for those with no
// mapping, IPv4 and IPv6; the device with a mapping is kept (the control, which its stale-after needs),
// and goes with its mapping.
func TestLastSeenKeepsOnlyDevicesWithAMapping(t *testing.T) {
	tb := tbl()
	if _, c := tb.Map(req(dev, 6881, 0, time.Hour), t0); c != OK {
		t.Fatal(c)
	}
	if _, c := tb.Map(req(dev6, 6881, 0, time.Hour), t0); c != OK {
		t.Fatal(c)
	}
	for pass := 0; pass < 100; pass++ {
		var seen []netip.Addr
		for i := 0; i < 1000; i++ {
			seen = append(seen, netip.AddrFrom4([4]byte{198, 51, byte(pass), byte(i % 250)}), netip.MustParseAddr("2001:db8:1::").Next())
			a := netip.MustParseAddr("2001:db8:1:0:1::").As16()
			a[14], a[15] = byte(pass), byte(i)
			seen = append(seen, netip.AddrFrom16(a))
		}
		seen = append(seen, dev, dev6)
		tb.Seen(seen, t0.Add(time.Duration(pass)*time.Second))
		if n := len(tb.LastSeen); n > 2 {
			t.Fatalf("pass %d: %d addresses remembered at once, of which two have a mapping", pass, n)
		}
		tb.Expire(t0.Add(time.Duration(pass)*time.Second), nil)
	}
	if n := len(tb.LastSeen); n != 2 || tb.LastSeen[dev.String()].IsZero() || tb.LastSeen[dev6.String()].IsZero() {
		t.Errorf("%d kept: %v, want the two devices with a mapping", n, tb.LastSeen)
	}
	tb.Map(req(dev, 6881, 0, 0), t0)
	tb.Map(req(dev6, 6881, 0, 0), t0)
	tb.Expire(t0.Add(time.Minute), nil)
	if n := len(tb.LastSeen); n != 0 {
		t.Errorf("%d kept with no mapping left: %v", n, tb.LastSeen)
	}
}

// A mapping PCP made is changed by PCP with its nonce alone. A NAT-PMP or UPnP request (no
// nonce) neither deletes it, nor refreshes it, nor clears its nonce, and NAT-PMP's delete-all leaves it;
// the controls are the same requests on a mapping NAT-PMP made, and PCP's own nonce. Both families.
func TestAPCPMappingIsNotChangedByAnotherProtocol(t *testing.T) {
	for _, d := range []netip.Addr{dev, dev6} {
		tb := tbl()
		pcp := req(d, 6881, 6881, time.Hour)
		pcp.Nonce = "aa"
		if _, c := tb.Map(pcp, t0); c != OK {
			t.Fatalf("%v: pcp map %v", d, c)
		}
		for _, via := range []string{"nat-pmp", "upnp"} {
			del := req(d, 6881, 0, 0)
			del.Via = via
			if _, c := tb.Map(del, t0); c != NotAuthorized || len(tb.Of(d)) != 1 {
				t.Fatalf("%v: a %s delete of a PCP mapping: %v, %d left", d, via, c, len(tb.Of(d)))
			}
			ref := req(d, 6881, 6881, 2*time.Hour)
			ref.Via = via
			if _, c := tb.Map(ref, t0); c != NotAuthorized || tb.Of(d)[0].Nonce != "aa" {
				t.Fatalf("%v: a %s refresh of a PCP mapping: %v, nonce %q", d, via, c, tb.Of(d)[0].Nonce)
			}
		}
		if got := tb.DeleteAll(d, "udp", ""); len(got) != 0 || len(tb.Of(d)) != 1 {
			t.Fatalf("%v: NAT-PMP's delete-all took a PCP mapping: %v", d, got)
		}
		wrong := req(d, 6881, 0, 0)
		wrong.Nonce = "bb"
		if _, c := tb.Map(wrong, t0); c != NotAuthorized || len(tb.Of(d)) != 1 {
			t.Fatalf("%v: a wrong nonce deleted it: %v", d, c)
		}
		// Controls.
		if got := tb.DeleteAll(d, "udp", "aa"); len(got) != 1 {
			t.Fatalf("%v: PCP's own delete-all: %v", d, got)
		}
		np := req(d, 6882, 6882, time.Hour)
		np.Via = "nat-pmp"
		if _, c := tb.Map(np, t0); c != OK {
			t.Fatalf("%v: %v", d, c)
		}
		del := req(d, 6882, 0, 0)
		del.Via = "nat-pmp"
		if _, c := tb.Map(del, t0); c != OK || len(tb.Of(d)) != 0 {
			t.Fatalf("%v: control, NAT-PMP deleting its own: %v", d, c)
		}
	}
}

// A port that comes to be taken after a device mapped it ends the mapping, and a refresh of it is
// not a way to keep it; the same device's other mapping stays (the control). Both families.
func TestAPortTakenLaterEndsTheMapping(t *testing.T) {
	for _, d := range []netip.Addr{dev, dev6} {
		tb := tbl()
		tb.Map(req(d, 7000, 7000, time.Hour), t0)
		tb.Map(req(d, 7001, 7001, time.Hour), t0)
		tb.S.Taken["udp/7000"] = true
		if _, c := tb.Map(req(d, 7000, 7000, time.Hour), t0); c != CannotProvide || len(tb.Of(d)) != 1 {
			t.Fatalf("%v: refresh of a taken port: %v, %d left", d, c, len(tb.Of(d)))
		}
		tb.S.Taken["udp/7001"] = true
		got := tb.EndTaken()
		if len(got) != 1 || got[0].ExternalPort != 7001 || len(tb.Of(d)) != 0 {
			t.Fatalf("%v: EndTaken: %v, left %v", d, got, tb.Of(d))
		}
		if len(tb.EndTaken()) != 0 {
			t.Fatalf("%v: ended twice", d)
		}
	}
}

// A device's pace is kept for its source address, so one sending from many addresses of the served
// prefix has a full allowance for each. The instance's own pace holds the total, IPv4 and IPv6; with it off
// every address is served (the control that the many addresses are real), and the device refused its own
// pace does not spend the total's.
func TestManyAddressesArePacedTogether(t *testing.T) {
	addrs := func(v6 bool, n int) []netip.Addr {
		var out []netip.Addr
		for i := 0; i < n; i++ {
			if v6 {
				out = append(out, netip.MustParseAddr(fmt.Sprintf("2001:db8:1::%x", 0x100+i)))
			} else {
				out = append(out, netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i%250)}))
			}
		}
		return out
	}
	for _, v6 := range []bool{false, true} {
		count := func(tb *Table, as []netip.Addr, at time.Time) int {
			n := 0
			for _, a := range as {
				if _, c := tb.Map(req(a, 6881, 0, time.Hour), at); c == OK {
					n++
				} else if c != NoResources {
					t.Fatalf("v6=%v %v: %v", v6, a, c)
				}
			}
			return n
		}
		as := addrs(v6, 240) // distinct addresses; IPv4 is limited by the /24
		tb := tbl()
		tb.S.MaxTotal = 100000
		tb.S.TotalChangesPerMinute = 100
		if got := count(tb, as, t0); got != 100 {
			t.Errorf("v6=%v: %d addresses made a mapping at once, want the instance's 100", v6, got)
		}
		later := t0.Add(6 * time.Second) // 100 a minute: 10 tokens
		if got := count(tb, as[200:], later); got != 10 {
			t.Errorf("v6=%v: %d made after 6 s, want 10", v6, got)
		}
		free := tbl()
		free.S.MaxTotal = 100000
		free.S.TotalChangesPerMinute = 0
		if got := count(free, as, t0); got != len(as) {
			t.Errorf("v6=%v control: %d of %d served with no total pace", v6, got, len(as))
		}
		// A device over its own pace spends nothing of the total.
		own := tbl()
		own.S.TotalChangesPerMinute = 60
		d := as[0]
		for i := 0; i < own.S.MaxPerDevice+10; i++ {
			own.Map(req(d, uint16(3000+i), 0, time.Hour), t0)
			own.Map(req(d, uint16(3000+i), 0, 0), t0)
		}
		if own.all.tokens < 60-float64(own.S.MaxPerDevice+4)-0.001 {
			t.Errorf("v6=%v: the total was spent by refused changes: %v", v6, own.all.tokens)
		}
	}
}
