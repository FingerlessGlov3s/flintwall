package mdns

import (
	"net/netip"
	"testing"
	"time"
)

var (
	iotNet4 = netip.MustParsePrefix("198.51.100.0/24")
	iotNet6 = netip.MustParsePrefix("2001:db8:1::/64")
)

func linkCore() *Core {
	c := newTestCore(castRule())
	c.OnLink = func(ifname string, a netip.Addr) bool {
		if a.IsLinkLocalUnicast() {
			return true
		}
		return ifname == "iot" && (iotNet4.Contains(a) || iotNet6.Contains(a))
	}
	return c
}

// A packet whose TTL or hop limit is not 255, or whose source is off the link it arrived on, is
// dropped before it is read, and is not learned from (RFC 6762 section 11). The controls
// are the same announcement with 255 and an on-link source: a global one, and a link-local one on
// IPv6, which is on-link by definition. Both families.
func TestPacketsFromOffTheLinkAreDropped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := announcement("Hall TV", "hall-tv", "198.51.100.20")
	a4 := netip.MustParseAddrPort("198.51.100.20:5353")
	g6 := netip.MustParseAddrPort("[2001:db8:1::20]:5353")
	l6 := netip.MustParseAddrPort("[fe80::20]:5353")
	for _, c := range []struct {
		name string
		fam  int
		src  netip.AddrPort
		ttl  int
		want string // "" relayed, else the drop reason
	}{
		{"v4 control", 4, a4, 255, ""},
		{"v6 global control", 6, g6, 255, ""},
		{"v6 link-local control", 6, l6, 255, ""},
		{"v4 routed (ttl 64)", 4, a4, 64, DropBadTTL},
		{"v4 ttl 254", 4, a4, 254, DropBadTTL},
		{"v4 ttl 0", 4, a4, 0, DropBadTTL},
		{"v4 ttl not reported", 4, a4, -1, DropBadTTL},
		{"v6 hop limit 64", 6, g6, 64, DropBadTTL},
		{"v6 link-local hop limit 1", 6, l6, 1, DropBadTTL},
		{"v4 source off the link", 4, netip.MustParseAddrPort("203.0.113.9:5353"), 255, DropOffLink},
		{"v6 source off the link", 6, netip.MustParseAddrPort("[2001:db8:99::1]:5353"), 255, DropOffLink},
		{"v6 v4-mapped off the link", 6, netip.MustParseAddrPort("[::ffff:203.0.113.9]:5353"), 255, DropOffLink},
	} {
		core := linkCore()
		settle(core, now, m, "lan")
		out := core.Handle(now, Packet{TTL: c.ttl, Fam: c.fam, If: "iot", Src: c.src, Data: pack(t, m)})
		st, _ := core.Stats("r1", now)
		if c.want == "" {
			if len(out) != 1 {
				t.Errorf("%s: not relayed (%d out, dropped %v)", c.name, len(out), st.Dropped)
			}
			continue
		}
		if len(out) != 0 || st.Dropped[c.want] != 1 {
			t.Errorf("%s: out %d, dropped %v, want one %s", c.name, len(out), st.Dropped, c.want)
		}
		if len(core.claims["iot"]) != 0 {
			t.Errorf("%s: the packet was learned from: %v", c.name, core.claims["iot"])
		}
	}
}

// The engine's on-link test: inside an interface's prefix, or link-local, on that interface only.
func TestEngineOnLink(t *testing.T) {
	nets := map[string][]netip.Prefix{"iot": {iotNet4, iotNet6}}
	e := &Engine{nets: nets, prefixes: func() map[string][]netip.Prefix { return nets }}
	for _, c := range []struct {
		ifname, addr string
		want         bool
	}{
		{"iot", "198.51.100.77", true}, {"iot", "2001:db8:1::5", true}, {"iot", "fe80::1", true}, {"iot", "169.254.1.1", true},
		{"iot", "203.0.113.1", false}, {"iot", "2001:db8:2::5", false}, {"lan", "198.51.100.77", false}, {"iot", "::ffff:203.0.113.1", false},
	} {
		if got := e.onLink(c.ifname, netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("%s on %s = %v, want %v", c.addr, c.ifname, got, c.want)
		}
	}
}

// An address added since the engine last looked (the first packet after a commit) is found by a
// read made on the miss, and an off-link source stays off-link (the control). The read is rate
// limited, so a flood of off-link packets reads the interfaces about four times a second.
func TestOnLinkReadsAgainOnAMiss(t *testing.T) {
	reads := 0
	now := map[string][]netip.Prefix{}
	e := &Engine{nets: map[string][]netip.Prefix{}, prefixes: func() map[string][]netip.Prefix { reads++; return now }}
	host4, host6 := netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8:1::20")
	if e.onLink("iot", host4) {
		t.Fatal("on-link before the interface had an address")
	}
	now["iot"] = []netip.Prefix{iotNet4, iotNet6}
	e.netsAt = e.netsAt.Add(-time.Second) // the rate limit has passed
	if !e.onLink("iot", host4) || !e.onLink("iot", host6) {
		t.Error("an address added since the last look was not found")
	}
	if e.onLink("iot", netip.MustParseAddr("203.0.113.9")) || e.onLink("iot", netip.MustParseAddr("2001:db8:99::1")) {
		t.Error("an off-link source was on-link")
	}
	before := reads
	for i := 0; i < 1000; i++ {
		e.onLink("iot", netip.MustParseAddr("203.0.113.9"))
	}
	if reads-before > 1 {
		t.Errorf("1,000 off-link packets read the interfaces %d times", reads-before)
	}
}
