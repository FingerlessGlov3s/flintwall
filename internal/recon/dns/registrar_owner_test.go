package dns

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The owner's answers to the lease-names review, A-530 to A-533, as unit tests of the registrar
// and the subsystem. Each refused or absent record has a present one beside it.

// A-531: a DHCPv6 lease or a registration takes its host's name only from the MAC its packets came
// from, as the neighbour table shows. The honest host is the control for each: the same lease from
// another MAC (claiming the host's DUID-LL) is named nothing and said, one whose source the table
// doesn't show is named nothing, and one seen once keeps its name when the entry goes.
func TestDHCPv6NamesNeedTheSourceMAC(t *testing.T) {
	own := "2001:db8:0:100::beef"
	v4 := lease4("192.0.2.100", tMAC, "Laptop1")
	reg := registered(own, tMAC)
	e := effOf(t, lanRows(nil, nil))
	lf := run(t, e, v4, reg)
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", own)

	spoofed := []Neigh{{Addr: netip.MustParseAddr(own), MAC: tOther, State: nudReachable, Iface: "lan0"}}
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, reg}, Neigh: spoofed, Sources: newSourceTracker(""), Now: tNow})
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", own)
	wantRR(t, lf, true, "laptop1."+tDomain, "A", "192.0.2.100")
	wantState(t, lf, 6, own, "", "mac-mismatch")
	if len(lf.State.Unverified) != 1 || !strings.Contains(lf.State.Unverified[0], tOther) {
		t.Errorf("unverified: %v", lf.State.Unverified)
	}
	// A spoofer sending the host's name as its own doesn't share it: the name is the host's, so
	// the spoofer's lease is a conflict.
	l6 := lease6("2001:db8:0:100::1000", tMAC, "laptop1")
	spoofed6 := []Neigh{{Addr: netip.MustParseAddr(l6.Remote), MAC: tOther, State: nudStale, Iface: "lan0"}}
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, l6}, Neigh: spoofed6, Sources: newSourceTracker(""), Now: tNow})
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", l6.Address)
	wantState(t, lf, 6, l6.Address, "laptop1."+tDomain, "conflict-lease")
	lf = run(t, e, v4, l6)
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", l6.Address)

	// One whose source isn't known, sending the host's name as its own, doesn't share it either.
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, l6}, Sources: newSourceTracker(""), Now: tNow})
	wantState(t, lf, 6, l6.Address, "laptop1."+tDomain, "conflict-lease")

	// No entry for the source: nothing, until it is seen; then remembered.
	src := newSourceTracker("")
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, reg}, Sources: src, Now: tNow})
	wantState(t, lf, 6, own, "", "mac-unknown")
	compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, reg}, Neigh: honest(reg), Sources: src, Now: tNow})
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, reg}, Sources: src, Forget: true, Now: tNow})
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", own)
	// The lease gone, it is forgotten.
	compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4}, Sources: src, Forget: true, Now: tNow})
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{v4, reg}, Sources: src, Now: tNow})
	wantState(t, lf, 6, own, "", "mac-unknown")

	// A static DHCPv6 lease by MAC names a lease only from that MAC; by DUID, from any.
	e = effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.Lease6Path: {{"server": "lan6", "mac-address": tMAC, "host-name": "v6host"}}}))
	nameless := lease6("2001:db8:0:100::1000", tMAC, "")
	other := []Neigh{{Addr: netip.MustParseAddr(nameless.Remote), MAC: tOther, State: nudReachable}}
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{nameless}, Neigh: other, Sources: newSourceTracker(""), Now: tNow})
	wantRR(t, lf, false, "v6host."+tDomain, "AAAA", nameless.Address)
	wantState(t, lf, 6, nameless.Address, "", "mac-mismatch")
	lf = run(t, e, nameless)
	wantRR(t, lf, true, "v6host."+tDomain, "AAAA", nameless.Address)
	e = effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.Lease6Path: {{"server": "lan6", "duid": duidLL(tMAC), "host-name": "v6host"}}}))
	lf = compute(nameInputs{E: e, Leases: []dhcpd.Lease{nameless}, Sources: newSourceTracker(""), Now: tNow})
	wantRR(t, lf, true, "v6host."+tDomain, "AAAA", nameless.Address)
}

// A-533: dns-register on a DHCPv6 server covers its leases and registrations, and on /ipv6/nd the
// neighbour-table names of its interface. Each none is beside something that still registers.
func TestDNSRegisterPerNetwork(t *testing.T) {
	own := "2001:db8:0:100::beef"
	v4 := lease4("192.0.2.100", tMAC, "Laptop1")
	l6 := lease6("2001:db8:0:100::1000", tMAC, "")
	reg := registered(own, tMAC)
	with := func(srv6 map[string]any, more map[string][]map[string]any) *schema.Effective {
		rows := lanRows(nil, more)
		for k, v := range srv6 {
			rows[dhcpsrv.Server6Path][0][k] = v
		}
		return effOf(t, rows)
	}
	lf := run(t, with(nil, nil), v4, l6, reg)
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", l6.Address)
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", own)
	lf = run(t, with(map[string]any{"dns-register": "none"}, nil), v4, l6, reg)
	wantRR(t, lf, true, "laptop1."+tDomain, "A", "192.0.2.100")
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", l6.Address)
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", own)
	wantState(t, lf, 6, own, "", "off")
	if strings.Contains(lf.Text, "ip6.arpa") {
		t.Errorf("a PTR with dns-register=none:\n%s", lf.Text)
	}
	// static-only: a host with no static lease isn't named; one with a static IPv4 lease is.
	lf = run(t, with(map[string]any{"dns-register": "static-only"}, nil), v4, l6, reg)
	wantRR(t, lf, false, "laptop1."+tDomain, "AAAA", own)
	wantState(t, lf, 6, l6.Address, "", "off")
	staticV4 := map[string][]map[string]any{dhcpsrv.LeasePath: {{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}}}
	lf = run(t, with(map[string]any{"dns-register": "static-only"}, staticV4), lease4("192.0.2.50", tMAC, ""), l6, reg)
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", own)
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", l6.Address)

	// /ipv6/nd: none on lan0 names nothing seen there; dmz0 has no row and still does.
	a1, a2 := netip.MustParseAddr("2001:db8:0:100::5001"), netip.MustParseAddr("2001:db8:0:200::5001")
	table := []Neigh{{Addr: a1, MAC: tMAC, State: nudReachable, Iface: "lan0"}, {Addr: a2, MAC: tMAC, State: nudReachable, Iface: "dmz0"}}
	ndRows := map[string][]map[string]any{dhcpsrv.LeasePath: staticV4[dhcpsrv.LeasePath], "/ipv6/nd": {{"interface": "lan0", "dns-register": "none"}}}
	tr := newNeighTracker("")
	e := with(nil, ndRows)
	compute(nameInputs{E: e, Neigh: table, Track: tr, Forget: true, Now: tNow.Add(-2 * time.Hour)})
	lf = compute(nameInputs{E: e, Neigh: table, Track: tr, Now: tNow})
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", a1.String())
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a2.String())
}

// A-532: an address counts as in use while REACHABLE, or confirmed within the hold; a stale entry
// confirmed longer ago doesn't, whatever the table keeps.
func TestNeighbourInUse(t *testing.T) {
	hold := time.Hour
	for _, c := range []struct {
		n    Neigh
		want bool
	}{
		{Neigh{State: nudReachable, ConfirmedAgo: 3 * time.Hour}, true},
		{Neigh{State: nudPermanent}, true},
		{Neigh{State: nudStale, ConfirmedAgo: 59 * time.Minute}, true},
		{Neigh{State: nudStale, ConfirmedAgo: 61 * time.Minute}, false},
		{Neigh{State: nudDelay, ConfirmedAgo: 2 * time.Hour}, false},
		{Neigh{State: nudFailed}, false},
		{Neigh{State: nudIncomplete}, false},
	} {
		if got := inUse(c.n, hold); got != c.want {
			t.Errorf("%+v: %v", c.n, got)
		}
	}
	// Through the registrar: the stale one isn't named, the reachable one beside it is.
	e := effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}}}))
	a1, a2 := netip.MustParseAddr("2001:db8:0:100::5001"), netip.MustParseAddr("2001:db8:0:100::5002")
	tr := newNeighTracker("")
	fresh := []Neigh{{Addr: a1, MAC: tMAC, State: nudReachable}, {Addr: a2, MAC: tMAC, State: nudReachable}}
	compute(nameInputs{E: e, Neigh: fresh, Track: tr, Forget: true, Now: tNow.Add(-2 * time.Hour)})
	aged := []Neigh{{Addr: a1, MAC: tMAC, State: nudReachable}, {Addr: a2, MAC: tMAC, State: nudStale, ConfirmedAgo: 90 * time.Minute}}
	lf := compute(nameInputs{E: e, Neigh: aged, Track: tr, Now: tNow})
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a1.String())
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", a2.String())
}

// A-530: a reverse zone in private space is static, so the box answers NXDOMAIN for what it
// doesn't hold, unless a forward covers it or is under it; public space is transparent.
func TestReverseZoneTypes(t *testing.T) {
	for _, c := range []struct {
		zone string
		fwd  []string
		want string
	}{
		{"1.10.in-addr.arpa", nil, "static"},
		{"1.16.172.in-addr.arpa", nil, "static"},
		{"1.168.192.in-addr.arpa", nil, "static"},
		{"1.64.100.in-addr.arpa", nil, "static"},
		{"2.0.192.in-addr.arpa", nil, "static"},
		{"0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa", nil, "static"},
		{"0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa", nil, "static"},
		{"1.0.0.0.0.0.0.0.0.0.0.0.1.0.0.2.ip6.arpa", nil, "transparent"},
		{"1.11.in-addr.arpa", nil, "transparent"},
		{"1.168.192.in-addr.arpa", []string{"168.192.in-addr.arpa"}, "transparent"},
		{"1.168.192.in-addr.arpa", []string{"5.1.168.192.in-addr.arpa"}, "transparent"},
		{"1.168.192.in-addr.arpa", []string{"2.168.192.in-addr.arpa"}, "static"},
	} {
		if got := reverseZoneType(c.zone, c.fwd); got != c.want {
			t.Errorf("%s with forwards %v: %s, want %s", c.zone, c.fwd, got, c.want)
		}
	}
	// Through the registrar: the lease's /24 is static, and transparent with a forward for it.
	e := effOf(t, lanRows(nil, nil))
	if lf := run(t, e, lease4("192.0.2.100", tMAC, "a")); !strings.Contains(lf.Text, `local-zone: "2.0.192.in-addr.arpa." static`) {
		t.Errorf("no static reverse zone:\n%s", lf.Text)
	}
	e = effOf(t, lanRows(nil, map[string][]map[string]any{"/ip/dns/forward": {{"zone": "192.0.2.0/24", "servers": []string{"198.51.100.53"}}}}))
	if lf := run(t, e, lease4("192.0.2.100", tMAC, "a")); !strings.Contains(lf.Text, `local-zone: "2.0.192.in-addr.arpa." transparent`) {
		t.Errorf("a forward for the zone and still static:\n%s", lf.Text)
	}
}

// A-530: with the DNS server off, the box's own lookups go to the configured servers and every
// lease is off; on, they go to unbound on loopback.
func TestDNSOffIsAClient(t *testing.T) {
	if got := resolvText(false, []string{"198.51.100.53", "2001:db8::53"}); !strings.Contains(got, "nameserver 198.51.100.53\nnameserver 2001:db8::53\n") || strings.Contains(got, "127.0.0.1") {
		t.Errorf("off: %q", got)
	}
	if got := resolvText(true, []string{"198.51.100.53"}); !strings.Contains(got, "nameserver 127.0.0.1\n") || strings.Contains(got, "198.51.100.53") {
		t.Errorf("on: %q", got)
	}
	r := Render(cfg(t, map[string][]map[string]any{"/ip/dns": {{"servers": []string{"198.51.100.53#dns.example.net", "2001:db8::53@8853"}, "disabled": true}}}), Paths{Dir: "/run/u"}, tNow, Inputs{})
	if r.Enabled || strings.Join(r.Resolvers, " ") != "198.51.100.53 2001:db8::53" {
		t.Errorf("enabled=no: %v %v", r.Enabled, r.Resolvers)
	}
	s := New(Options{Paths: Paths{Dir: t.TempDir()}, ResolvConf: filepath.Join(t.TempDir(), "resolv.conf"), Exec: func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, fmt.Errorf("not running")
	}})
	ops := s.planUnbound(Desired{Rendered: r}, Actual{})
	if len(ops) != 1 || ops[0].Kind != "resolv" {
		t.Fatalf("enabled=no with a stale resolv.conf: %v", ops)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(s.o.ResolvConf)
	if string(b) != resolvText(false, r.Resolvers) {
		t.Errorf("resolv.conf: %q", b)
	}
	if ops := s.planUnbound(Desired{Rendered: r}, Actual{Resolv: string(b)}); len(ops) != 0 {
		t.Errorf("planned again: %v", ops)
	}
	if n, st := s.LeaseName(lease4("192.0.2.100", tMAC, "a")); n != "" || st != "off" {
		t.Errorf("a lease with the server off: %q %q", n, st)
	}
	if err := s.Reregister(context.Background()); err == nil {
		t.Error("reregister with the server off")
	}
}

// A-535: a network and a DHCPv6 server with no domain of their own name their leases under their
// interface's domain; their own domain beats it, and another interface's isn't taken.
func TestLeaseNamesTakeTheInterfaceDomain(t *testing.T) {
	rows := func(net, srv6 map[string]any, settings ...map[string]any) map[string][]map[string]any {
		r := lanRows(nil, nil)
		r[dhcpsrv.NetworkPath] = []map[string]any{net}
		r[dhcpsrv.Server6Path] = []map[string]any{srv6}
		r["/ip/settings/interface"] = settings
		r["/ipv6/settings/interface"] = settings
		return r
	}
	plainNet := map[string]any{"address": "192.0.2.0/24"}
	plainSrv := map[string]any{"name": "lan6", "interface": "lan0"}
	lanDom := map[string]any{"interface": "lan0", "domain": "home.example.net"}
	v4, v6 := lease4("192.0.2.100", tMAC, "Laptop1"), lease6("2001:db8:0:100::1000", tMAC, "")

	lf := run(t, effOf(t, rows(plainNet, plainSrv, lanDom)), v4, v6)
	wantRR(t, lf, true, "laptop1.home.example.net", "A", v4.Address)
	wantRR(t, lf, true, "laptop1.home.example.net", "AAAA", v6.Address)
	lf = run(t, effOf(t, rows(plainNet, plainSrv, map[string]any{"interface": "dmz0", "domain": "dmz.example.net"})), v4, v6)
	wantState(t, lf, 4, v4.Address, "", "no-domain")
	if strings.Contains(lf.Text, "dmz.example.net") {
		t.Errorf("another interface's domain:\n%s", lf.Text)
	}
	own := map[string]any{"address": "192.0.2.0/24", "domain": tDomain}
	ownSrv := map[string]any{"name": "lan6", "interface": "lan0", "domain-search": []string{tDomain}}
	lf = run(t, effOf(t, rows(own, ownSrv, lanDom)), v4, v6)
	wantRR(t, lf, true, "laptop1."+tDomain, "A", v4.Address)
	wantRR(t, lf, true, "laptop1."+tDomain, "AAAA", v6.Address)
	wantRR(t, lf, false, "laptop1.home.example.net", "A", v4.Address)
}

// A zone a forward makes the main config declare (nodefault at one of unbound's own zones,
// transparent under one) is left to it, so unbound never reads it twice; the lease records' own zone
// and PTR beside it are the control.
func TestForwardZonesAreLeftToTheConfig(t *testing.T) {
	rows := lanRows(nil, map[string][]map[string]any{"/ip/dns/forward": {
		{"zone": "192.0.2.0/24", "servers": []string{"198.51.100.53"}},
		{"zone": "2001:db8:0:100::/64", "servers": []string{"198.51.100.53"}}}})
	rows["/ip/dns"] = []map[string]any{{"servers": []string{"198.51.100.53"}}}
	e := effOf(t, rows)
	r := Render(e.Config, Paths{Dir: "/run/u"}, tNow, Inputs{})
	for _, z := range []string{`"2.0.192.in-addr.arpa." nodefault`, `"0.0.1.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." transparent`} {
		if !strings.Contains(r.Text, "local-zone: "+z) {
			t.Fatalf("the main config lacks %s:\n%s", z, r.Text)
		}
	}
	l6 := lease6("2001:db8:0:100::1000", tMAC, "")
	lf := compute(nameInputs{E: e, Leases: []dhcpd.Lease{lease4("192.0.2.100", tMAC, "a"), l6},
		Neigh: honest(l6), Sources: newSourceTracker(""), Now: tNow, Skip: skipOf(r.declared())})
	for _, z := range []string{`"2.0.192.in-addr.arpa."`, `"0.0.1.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."`} {
		if strings.Contains(lf.Text, "local-zone: "+z) {
			t.Errorf("the lease records declare %s again:\n%s", z, lf.Text)
		}
	}
	if !strings.Contains(lf.Text, `local-zone: "lan.example.net." static`) || !strings.Contains(lf.Text, "local-data-ptr: \"192.0.2.100 ") {
		t.Errorf("the lease records' own zone and PTR:\n%s", lf.Text)
	}
}

// A state is shown only for the binding it was decided for. The next client at the same address,
// or the same client binding it again, has none until the registrar's next pass, rather than the
// last binding's: a status read just after a new lease said the old client's state (found by
// T-DNS-16 on a shard VM: "conflict-lease with a static lease" answered at once with the previous
// client's state). The binding the state was decided for is the control.
func TestLeaseStateIsTheBindings(t *testing.T) {
	s := New(Options{Paths: Paths{Dir: t.TempDir()}, Now: func() time.Time { return tNow }, Neighbours: func() []Neigh { return nil }})
	first := lease4("192.0.2.100", tMAC, "wpad")
	lf := run(t, effOf(t, lanRows(nil, nil)), first)
	s.noteRendered(Rendered{Enabled: true, Names: lf.State})
	if _, st := s.LeaseName(first); st != "invalid-name" {
		t.Fatalf("the binding the state was decided for: %q", st)
	}
	other := lease4("192.0.2.100", tOther, "")
	if n, st := s.LeaseName(other); n != "" || st != "" {
		t.Errorf("another client at the address: %q %q", n, st)
	}
	again := first
	again.Hostname, again.Start = "", first.Start.Add(time.Minute)
	if n, st := s.LeaseName(again); n != "" || st != "" {
		t.Errorf("the same client binding again: %q %q", n, st)
	}
	lf = run(t, effOf(t, lanRows(nil, nil)), again)
	s.noteRendered(Rendered{Enabled: true, Names: lf.State})
	if _, st := s.LeaseName(again); st != "no-name" {
		t.Errorf("the new binding after the registrar's pass: %q", st)
	}
}

// A commit's preview reads the neighbour table and the tracker but changes neither the tracker nor
// its file; the registrar's own pass records and saves. The preview still names an
// address the tracker has held for the hold time (the control for "preview does nothing").
func TestPreviewDoesNotChangeTheNeighbourTracker(t *testing.T) {
	e := effOf(t, lanRows(nil, map[string][]map[string]any{dhcpsrv.LeasePath: {{"server": "lan", "mac-address": tMAC, "address": "192.0.2.50", "host-name": "nas"}}}))
	a1, a2 := netip.MustParseAddr("2001:db8:0:100::5001"), netip.MustParseAddr("2001:db8:0:100::5002")
	table := []Neigh{{Addr: a1, MAC: tMAC, State: nudReachable}, {Addr: a2, MAC: tMAC, State: nudReachable}}
	file := filepath.Join(t.TempDir(), "neigh.json")
	tr := newNeighTracker(file)

	lf := compute(nameInputs{E: e, Neigh: table, Track: tr, Now: tNow.Add(-2 * time.Hour)}) // a preview
	if len(tr.m) != 0 {
		t.Errorf("a preview recorded %d sightings", len(tr.m))
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("a preview wrote the tracker's file")
	}
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", a1.String()) // seen just now: not held yet

	compute(nameInputs{E: e, Neigh: table, Track: tr, Forget: true, Now: tNow.Add(-2 * time.Hour)}) // the pass
	if len(tr.m) != 2 {
		t.Fatalf("the pass recorded %d sightings, want 2", len(tr.m))
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the pass did not save: %v", err)
	}
	before := len(tr.m)
	lf = compute(nameInputs{E: e, Neigh: append(table, Neigh{Addr: netip.MustParseAddr("2001:db8:0:100::5003"), MAC: tMAC, State: nudReachable}), Track: tr, Now: tNow})
	if len(tr.m) != before {
		t.Errorf("a preview added to the tracker: %d, was %d", len(tr.m), before)
	}
	wantRR(t, lf, true, "nas."+tDomain, "AAAA", a1.String())
	wantRR(t, lf, false, "nas."+tDomain, "AAAA", "2001:db8:0:100::5003")
}
