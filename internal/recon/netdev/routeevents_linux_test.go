package netdev

import (
	"context"
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/state"
)

// synth is one route as the kernel sends it in a dump or an event: an rtmsg, then attributes.
type synth struct {
	table  uint32
	proto  uint8
	dst    netip.Prefix
	src    netip.Prefix
	tos    uint8
	metric uint32
	gw     netip.Addr
	oif    uint32
	typ    uint8
	flags  uint32
}

func (s synth) bytes() []byte {
	fam := byte(unix.AF_INET)
	if s.dst.Addr().Is6() {
		fam = unix.AF_INET6
	}
	typ := s.typ
	if typ == 0 {
		typ = unix.RTN_UNICAST
	}
	hdr := make([]byte, 12)
	hdr[0], hdr[1], hdr[3], hdr[5], hdr[6], hdr[7] = fam, byte(s.dst.Bits()), s.tos, s.proto, unix.RT_SCOPE_UNIVERSE, typ
	if s.src.IsValid() {
		hdr[2] = byte(s.src.Bits())
	}
	if s.table < 256 {
		hdr[4] = byte(s.table)
	}
	binary.NativeEndian.PutUint32(hdr[8:], s.flags)
	attr := func(t uint16, v []byte) {
		n := 4 + len(v)
		b := make([]byte, (n+3)&^3)
		binary.NativeEndian.PutUint16(b, uint16(n))
		binary.NativeEndian.PutUint16(b[2:], t)
		copy(b[4:], v)
		hdr = append(hdr, b...)
	}
	u32 := func(v uint32) []byte { b := make([]byte, 4); binary.NativeEndian.PutUint32(b, v); return b }
	if s.dst.Bits() > 0 {
		attr(unix.RTA_DST, s.dst.Addr().AsSlice())
	}
	if s.src.IsValid() && s.src.Bits() > 0 {
		attr(rtaSrc, s.src.Addr().AsSlice())
	}
	if s.table >= 256 {
		attr(unix.RTA_TABLE, u32(s.table))
	}
	if s.metric != 0 {
		attr(unix.RTA_PRIORITY, u32(s.metric))
	}
	if s.gw.IsValid() {
		attr(unix.RTA_GATEWAY, s.gw.AsSlice())
	}
	if s.oif != 0 {
		attr(unix.RTA_OIF, u32(s.oif))
	}
	return hdr
}

func managedSet(keys ...string) *routeEvents {
	var e routeEvents
	m := map[string]struct{}{}
	for _, k := range keys {
		m[k] = struct{}{}
	}
	e.managed.Store(&m)
	return &e
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// The expected answers are written out as keys in the form the kernel's dump gives, not built by the
// code under test, and each drop has a pass beside it that differs in one thing.
func TestRouteEventWorth(t *testing.T) {
	gw4, gw6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:ffff::1")
	e := managedSet(
		"198.51.100.0/24 table 254 metric 20",           // a static route in the config
		"2001:db8:100::/48 table 254 metric 1024",       // the same in IPv6
		"203.0.113.0/25 table 300 metric 1000",          // a managed table's route
		"2001:db8:200::/48 table 254 metric 1024 tos 4", // key with a TOS (not valid in v6, but the key form is the same)
		"2001:db8:300::/48 table 254 metric 1024 from 2001:db8:f::/64",
		"198.51.100.128/25 table 254 metric 5 tos 8",
	)
	for _, c := range []struct {
		name string
		r    synth
		want bool
	}{
		{"bird v4 nobody's", synth{table: 254, proto: protoBird, dst: pfx("10.64.1.0/24"), metric: 32, gw: gw4}, false},
		{"bird v6 nobody's", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:5000::/48"), metric: 1024, gw: gw6}, false},
		{"bird /32 v4", synth{table: 254, proto: protoBird, dst: pfx("10.64.2.7/32"), metric: 32, gw: gw4}, false},
		{"ra v6 route", synth{table: 254, proto: protoRA, dst: pfx("2001:db8:6000::/64"), metric: 1024, gw: gw6}, false},
		{"dhcp v4 classless route", synth{table: 254, proto: protoDHCP, dst: pfx("10.65.0.0/16"), metric: 100, gw: gw4}, false},
		{"bird in a big table", synth{table: 4000, proto: protoBird, dst: pfx("10.66.0.0/24"), metric: 32, gw: gw4}, false},

		// Controls: the same routes, differing in the one thing that makes them matter.
		{"bird default v4", synth{table: 254, proto: protoBird, dst: pfx("0.0.0.0/0"), metric: 32, gw: gw4}, true},
		{"bird default v6", synth{table: 254, proto: protoBird, dst: pfx("::/0"), metric: 1024, gw: gw6}, true},
		{"ra default v6", synth{table: 254, proto: protoRA, dst: pfx("::/0"), metric: 1024, gw: gw6}, true},
		{"dhcp default v4", synth{table: 254, proto: protoDHCP, dst: pfx("0.0.0.0/0"), metric: 100, gw: gw4}, true},
		{"bird takes a configured key v4", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 20, gw: gw4}, true},
		{"bird takes a configured key v6", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:100::/48"), metric: 1024, gw: gw6}, true},
		{"managed table key, table past 255", synth{table: 300, proto: protoBird, dst: pfx("203.0.113.0/25"), metric: 1000, gw: gw4}, true},
		{"key with tos", synth{table: 254, proto: protoDHCP, dst: pfx("198.51.100.128/25"), metric: 5, tos: 8, gw: gw4}, true},
		{"key with source prefix", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:300::/48"), src: pfx("2001:db8:f::/64"), metric: 1024, gw: gw6}, true},
		{"terminal metric", synth{table: 254, proto: protoBird, dst: pfx("10.64.3.0/24"), metric: terminalMetric}, true},
		{"somebody else's static v4", synth{table: 254, proto: protoStatic, dst: pfx("10.64.1.0/24"), metric: 32, gw: gw4}, true},
		{"somebody else's static v6", synth{table: 254, proto: protoBoot, dst: pfx("2001:db8:5000::/48"), metric: 1024, gw: gw6}, true},
		{"connected route", synth{table: 254, proto: protoKernel, dst: pfx("192.0.2.0/24"), metric: 0}, true},
		{"connected v6", synth{table: 254, proto: protoKernel, dst: pfx("2001:db8:ffff::/64"), metric: 256}, true},

		// Near misses: one part of the key differs, so it is not the configured route.
		{"same prefix, another metric", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 21, gw: gw4}, false},
		{"same prefix, another table", synth{table: 100, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 20, gw: gw4}, false},
		{"longer prefix of a configured one", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/25"), metric: 20, gw: gw4}, false},
		{"same v6 prefix, no tos where the key has one", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:200::/48"), metric: 1024, gw: gw6}, false},
		{"same v6 prefix, another source", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:300::/48"), src: pfx("2001:db8:e::/64"), metric: 1024, gw: gw6}, false},
	} {
		if got := e.worth(c.r.bytes()); got != c.want {
			t.Errorf("%s: worth = %v, want %v", c.name, got, c.want)
		}
	}
	// Before the first Verify there is no set, and every event counts, as it did.
	var fresh routeEvents
	if !fresh.worth(synth{table: 254, proto: protoBird, dst: pfx("10.64.1.0/24"), metric: 32, gw: gw4}.bytes()) {
		t.Error("with no set yet, an event must count")
	}
	// A message that can't be read counts.
	if !e.worth([]byte{2, 24, 0}) {
		t.Error("a short message must count")
	}
}

// The keys the filter looks up are the ones the dump gives each route, whatever its form.
func TestRouteEventKeyMatchesDumpKey(t *testing.T) {
	gw4, gw6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:ffff::1")
	for _, r := range []synth{
		{table: 254, proto: protoBird, dst: pfx("10.1.2.0/24"), metric: 32, gw: gw4, oif: 1},
		{table: 1234, proto: protoBird, dst: pfx("10.1.2.3/32"), metric: 7, tos: 4, gw: gw4, oif: 1},
		{table: 254, proto: protoRA, dst: pfx("2001:db8:7::/64"), metric: 1024, gw: gw6, oif: 1},
		{table: 99, proto: protoBird, dst: pfx("2001:db8:8::/48"), src: pfx("2001:db8:9::/64"), metric: 5, gw: gw6, oif: 1},
	} {
		kr, ok := parseRoute(r.bytes(), int(r.bytes()[0]), map[int]string{1: "d0"})
		if !ok {
			t.Fatalf("%v: not parsed", r.dst)
		}
		key := routeKeyFull(kr.Table, kr.Dst, kr.Metric, kr.Tos, kr.Src)
		e := managedSet(key)
		if !e.worth(r.bytes()) {
			t.Errorf("%v: the dump's own key %q is not seen as managed", r.dst, key)
		}
		other := managedSet(key + " x")
		if other.worth(r.bytes()) {
			t.Errorf("%v: a different key was taken for it", r.dst)
		}
	}
}

func TestHandleRouteMsgs(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	k := &Kernel{}
	m := map[string]struct{}{"198.51.100.0/24 table 254 metric 20": {}}
	k.routeEv.managed.Store(&m)
	msg := func(typ uint16, r synth) syscall.NetlinkMessage {
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: typ}, Data: r.bytes()}
	}
	var msgs []syscall.NetlinkMessage
	// 1000 BIRD routes coming and going that nobody here wants, one that is configured, one default.
	for i := 0; i < 1000; i++ {
		typ := uint16(unix.RTM_NEWROUTE)
		if i%2 == 1 {
			typ = unix.RTM_DELROUTE
		}
		msgs = append(msgs, msg(typ, synth{table: 254, proto: protoBird, dst: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 100, byte(i >> 8), byte(i)}), 32), metric: 32, gw: gw}))
	}
	msgs = append(msgs, msg(unix.RTM_DELROUTE, synth{table: 254, proto: protoStatic, dst: pfx("198.51.100.0/24"), metric: 20, gw: gw}))
	msgs = append(msgs, msg(unix.RTM_NEWROUTE, synth{table: 254, proto: protoBird, dst: pfx("0.0.0.0/0"), metric: 32, gw: gw}))
	// Never worth a pass: an exception, and the local table.
	msgs = append(msgs, msg(unix.RTM_NEWROUTE, synth{table: 254, proto: protoStatic, dst: pfx("203.0.113.9/32"), flags: unix.RTM_F_CLONED}))
	msgs = append(msgs, msg(unix.RTM_NEWROUTE, synth{table: 255, proto: protoKernel, dst: pfx("192.0.2.5/32"), typ: unix.RTN_LOCAL}))
	// A rule is always worth one.
	msgs = append(msgs, syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWRULE}})
	var got []string
	k.handleRouteMsgs(msgs, func(c state.Change) { got = append(got, c.What) })
	if len(got) != 3 || got[0] != "route" || got[1] != "route" || got[2] != "rule" {
		t.Fatalf("events = %v, want [route route rule]", got)
	}
	if k.routeEv.dropped.Load() != 1000 || k.routeEv.passed.Load() != 2 {
		t.Errorf("dropped %d, passed %d; want 1000 and 2", k.routeEv.dropped.Load(), k.routeEv.passed.Load())
	}
	if k.routeEv.seq.Load() != 2 {
		t.Errorf("seq = %d, want 2 (one for each event let through)", k.routeEv.seq.Load())
	}
}

func TestDefaultRouteMsg(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct {
		name string
		r    synth
		want bool
	}{
		{"bird default", synth{table: 254, proto: protoBird, dst: pfx("0.0.0.0/0"), gw: gw}, true},
		{"ra default v6", synth{table: 254, proto: protoRA, dst: pfx("::/0")}, true},
		{"dhcp default", synth{table: 254, proto: protoDHCP, dst: pfx("0.0.0.0/0"), gw: gw}, true},
		{"static default is not a learned one", synth{table: 254, proto: protoStatic, dst: pfx("0.0.0.0/0"), gw: gw}, false},
		{"bird prefix", synth{table: 254, proto: protoBird, dst: pfx("10.0.0.0/8"), gw: gw}, false},
		{"v6 prefix", synth{table: 254, proto: protoRA, dst: pfx("2001:db8::/32")}, false},
	} {
		if got := defaultRouteMsg(c.r.bytes()); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// refreshDefaults parses only the default routes of a dump; what it finds there is what a full parse
// finds, for both families.
func TestParseRoutesKeepDefaults(t *testing.T) {
	gw4, gw6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:ffff::1")
	byIndex := map[int]string{3: "wan0"}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		var msgs [][]byte
		gw, def := gw4, pfx("0.0.0.0/0")
		if fam == unix.AF_INET6 {
			gw, def = gw6, pfx("::/0")
		}
		for i := 0; i < 50; i++ {
			dst := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 70, byte(i), 0}), 24)
			if fam == unix.AF_INET6 {
				dst = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, byte(i)}), 48)
			}
			msgs = append(msgs, synth{table: 254, proto: protoBird, dst: dst, metric: 32, gw: gw, oif: 3}.bytes())
		}
		msgs = append(msgs, synth{table: 254, proto: protoDHCP, dst: def, metric: 100, gw: gw, oif: 3}.bytes())
		all := parseRoutes(msgs, fam, byIndex, nil)
		kept := parseRoutes(msgs, fam, byIndex, defaultRouteMsg)
		if len(all) != 51 || len(kept) != 1 {
			t.Fatalf("family %d: %d parsed in full and %d of the defaults, want 51 and 1", fam, len(all), len(kept))
		}
		if !learnedDefault(&kept[0]) || kept[0].Hops[0].Dev != "wan0" || kept[0].Hops[0].Gw != gw {
			t.Errorf("family %d: the default was read as %+v", fam, kept[0])
		}
	}
}

func TestVerifiedReadServesOnlyWhileNothingMoved(t *testing.T) {
	now := time.Now()
	a := &RoutesActual{}
	k := &Kernel{}
	k.verified.Store(&verifiedRead{a: a, at: now, seq: 7})
	s := &Routes{k: k}
	k.routeEv.seq.Store(7)
	if got, err := s.recentRead(context.Background()); err != nil || got != a {
		t.Fatalf("with nothing moved, the Verify's read should serve: %v %v", got, err)
	}
	for name, v := range map[string]*verifiedRead{
		"an event let through since": {a: a, at: now, seq: 6},
		"too old":                    {a: a, at: now.Add(-verifiedMaxAge - time.Second), seq: 7},
	} {
		if v.usable(7, now, true) {
			t.Errorf("%s: the read must not serve", name)
		}
	}
	if !(&verifiedRead{a: a, at: now, seq: 7}).usable(7, now.Add(time.Second), false) {
		t.Error("a read a second old with nothing moved should serve")
	}
	// A lean read (A-1360) serves a pass's own readers, and no one else, who get the whole table.
	lean := &verifiedRead{a: &RoutesActual{Lean: true}, at: now, seq: 7}
	if lean.usable(7, now, false) {
		t.Error("a lean read must not serve a reader outside a pass")
	}
	if !lean.usable(7, now, true) {
		t.Error("a lean read should serve the pass it was taken in")
	}
}
