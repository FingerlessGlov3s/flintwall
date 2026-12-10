package netdev

import (
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/state"
)

// A status read keeps what a pass would, and any route at a table and destination the
// wanted routes are at (a lower metric there changes a route's status), and leaves out the rest of
// BIRD's table. Each leave-out has a keep beside it that differs in one thing.
func TestStatusKeep(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	gw6 := netip.MustParseAddr("2001:db8::1")
	k := &Kernel{}
	m := map[string]struct{}{}
	k.routeEv.managed.Store(&m)
	d := &RoutesDesired{Routes: []RouteSpec{
		{Key: "198.51.100.0/24 table 254 metric 20", Table: 254, Dst: pfx("198.51.100.0/24")},
		{Key: "2001:db8:5::/48 table 254 metric 20", Table: 254, Dst: pfx("2001:db8:5::/48")},
	}}
	keep := k.statusKeep(d)
	for _, c := range []struct {
		why  string
		r    synth
		want bool
	}{
		{"BIRD's route nobody wants (IPv4)", synth{table: 254, proto: protoBird, dst: pfx("10.100.1.0/24"), metric: 32, gw: gw}, false},
		{"BIRD's route nobody wants (IPv6)", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:77::/48"), metric: 32, gw: gw6}, false},
		{"BIRD's route at a wanted destination, another metric (IPv4)", synth{table: 254, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 10, gw: gw}, true},
		{"BIRD's route at a wanted destination, another metric (IPv6)", synth{table: 254, proto: protoBird, dst: pfx("2001:db8:5::/48"), metric: 10, gw: gw6}, true},
		{"the same destination in another table", synth{table: 100, proto: protoBird, dst: pfx("198.51.100.0/24"), metric: 10, gw: gw}, false},
		{"BIRD's default", synth{table: 254, proto: protoBird, dst: pfx("0.0.0.0/0"), metric: 32, gw: gw}, true},
		{"a connected route", synth{table: 254, proto: protoKernel, dst: pfx("192.0.2.0/24")}, true},
		{"someone's static route", synth{table: 254, proto: protoStatic, dst: pfx("203.0.113.0/24"), metric: 5, gw: gw}, true},
	} {
		if got := keep(c.r.bytes()); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.why, got, c.want)
		}
	}
	if k2 := (&Kernel{}).statusKeep(d); k2 != nil {
		t.Error("before the event filter has a first look, the whole table is kept")
	}
	if k.statusKeep(nil) != nil {
		t.Error("with no wanted routes yet, the whole table is kept")
	}
}

// Every route message counts for the read that stands, the ones the filter drops too.
func TestAnySeqCountsDroppedRouteMessages(t *testing.T) {
	k := &Kernel{}
	m := map[string]struct{}{}
	k.routeEv.managed.Store(&m)
	gw := netip.MustParseAddr("192.0.2.1")
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: synth{table: 254, proto: protoBird, dst: pfx("10.100.1.0/24"), metric: 32, gw: gw}.bytes()}
	cloned := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: synth{table: 254, proto: protoStatic, dst: pfx("203.0.113.9/32"), flags: unix.RTM_F_CLONED}.bytes()}
	k.handleRouteMsgs([]syscall.NetlinkMessage{msg, cloned}, func(state.Change) {})
	if k.routeEv.dropped.Load() != 1 || k.routeEv.seq.Load() != 0 {
		t.Fatalf("the filter dropped %d and let %d through", k.routeEv.dropped.Load(), k.routeEv.seq.Load())
	}
	if got := k.routeEv.anySeq.Load(); got != 1 {
		t.Errorf("anySeq = %d: the dropped route message counts, the cached exception does not", got)
	}
}
