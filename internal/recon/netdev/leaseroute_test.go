package netdev

import (
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcp"
	"flintwall.org/flintwall/internal/schema"
)

// The rows a refused DHCP lease puts in the layer are put through the real route resolver. A
// lease cut to a host address, or put on with noprefixroute (A-3339), has no connected prefix that holds its router, so its default route must
// say the router is on the link, or the WAN has an address and no way out. The control is the same lease
// installed as sent, and the same cut lease with the mark taken off, which must fail here.
func TestACutLeasesDefaultRouteResolves(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		own   []netip.Prefix
		cut   bool
		strip bool // the mark taken off the row: what the code did before
		ok    bool
	}{
		{"a lease inside a configured prefix", []netip.Prefix{p("192.0.2.1/24")}, true, false, true},
		{"the same, without the on-link mark (break)", []netip.Prefix{p("192.0.2.1/24")}, true, true, false},
		{"a lease beside an unrelated prefix is installed as sent (control)", []netip.Prefix{p("203.0.113.1/24")}, false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
				b.Put("/ip/dhcp-client", row(t, o["/ip/dhcp-client"], "01J0000000000000000000000B", map[string]any{"interface": "wan", "add-default-route": "yes"}))
			})
			l, err := dhcp.ParseLease4(map[string]string{"new_ip_address": "192.0.2.10", "new_subnet_cidr": "24",
				"new_routers": "192.0.2.254", "new_dhcp_lease_time": "3600"}, now)
			if err != nil {
				t.Fatal(err)
			}
			rows, refused := dhcp.Rows4(e.Rows("/ip/dhcp-client")[0], l, now, c.own, nil, nil)
			if (len(refused) > 0) != c.cut {
				t.Fatalf("refused %v, want cut=%v", refused, c.cut)
			}
			w := &RouteWorld{Links: map[string]bool{"wan": true}, Local: map[netip.Addr]bool{}}
			var spec *RouteSpec
			for _, r := range rows {
				switch r.Path {
				case "/ip/address":
					if r.Fields["noprefixroute"] == true {
						continue // the kernel makes no connected route for it (A-3339)
					}
					w.Connected = append(w.Connected, Connected{Prefix: netip.MustParsePrefix(r.Fields["address"].(string)).Masked(), Iface: "wan"})
				case "/ip/route", "/ipv6/route":
					if c.strip {
						delete(r.Fields, "onlink")
					}
					ee := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
						b.Put(r.Path, row(t, o[r.Path], "01J0000000000000000000000C", r.Fields))
					})
					k := &Kernel{}
					k.init()
					k.checks = newCheckManager(time.Now)
					d, err := (&Routes{k: k}).Desired(ee)
					if err != nil {
						t.Fatal(err)
					}
					spec = &d.(*RoutesDesired).Routes[0]
				}
			}
			if spec == nil {
				t.Fatal("the lease made no default route")
			}
			res := newResolver(&RoutesDesired{Routes: []RouteSpec{*spec}}, w).resolve(spec)
			if got := res.Reason == "" && len(res.Hops) == 1; got != c.ok {
				t.Errorf("resolved=%v reason=%q hops=%v, want resolved=%v", got, res.Reason, res.Hops, c.ok)
			}
		})
	}
}

// A-3339: a lease over another port's network brings a host route to its server through
// its own port. Put through the real route builder and resolver: the route is a device route on the
// lease's port in main, with the lease's distance as its metric, and it resolves with no gateway. Then, a
// longest-prefix match over what the kernel would hold (the other port's connected /24, the lease's
// routes): the server goes by the lease's port, any other host of the subnet by the other port (the
// safety property A-3339 kept). The control is the same lease with no overlap: no host route, and the
// whole subnet by the lease's port through its connected route.
func TestALeasesServerIsReachedByItsPort(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, overlap := range []bool{true, false} {
		own := []netip.Prefix{p("203.0.113.1/24")}
		if overlap {
			own = []netip.Prefix{p("192.0.2.200/24")}
		}
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/ip/dhcp-client", row(t, o["/ip/dhcp-client"], "01J0000000000000000000000B", map[string]any{"interface": "wan", "default-route-distance": 3}))
		})
		l, err := dhcp.ParseLease4(map[string]string{"new_ip_address": "192.0.2.50", "new_subnet_cidr": "24", "new_routers": "192.0.2.1",
			"new_dhcp_server_identifier": "192.0.2.1", "new_dhcp_lease_time": "3600"}, now)
		if err != nil {
			t.Fatal(err)
		}
		rows, _ := dhcp.Rows4(e.Rows("/ip/dhcp-client")[0], l, now, own, nil, nil)
		w := &RouteWorld{Links: map[string]bool{"wan": true, "lan": true}, Local: map[netip.Addr]bool{}}
		if overlap {
			w.Connected = append(w.Connected, Connected{Prefix: p("192.0.2.0/24"), Iface: "lan"})
		}
		type held struct {
			dst netip.Prefix
			dev string
		}
		var kernel []held
		for _, c := range w.Connected {
			kernel = append(kernel, held{c.Prefix, c.Iface})
		}
		var server *RouteSpec
		for _, r := range rows {
			switch r.Path {
			case "/ip/address":
				if r.Fields["noprefixroute"] != true {
					pp := netip.MustParsePrefix(r.Fields["address"].(string)).Masked()
					w.Connected = append(w.Connected, Connected{Prefix: pp, Iface: "wan"})
					kernel = append(kernel, held{pp, "wan"})
				}
			case "/ip/route":
				ee := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
					b.Put(r.Path, row(t, o[r.Path], "01J0000000000000000000000C", r.Fields))
				})
				k := &Kernel{}
				k.init()
				k.checks = newCheckManager(time.Now)
				d, err := (&Routes{k: k}).Desired(ee)
				if err != nil {
					t.Fatal(err)
				}
				s := d.(*RoutesDesired).Routes[0]
				if s.Dst.Bits() == 32 {
					server = &s
				}
				kernel = append(kernel, held{s.Dst, s.Hops[0].Dev})
			}
		}
		if (server != nil) != overlap {
			t.Fatalf("overlap %v: a host route to the server %v", overlap, server != nil)
		}
		if server != nil {
			if server.Dst != p("192.0.2.1/32") || server.Table != 254 || server.Metric != 3000 || len(server.Hops) != 1 ||
				server.Hops[0].Dev != "wan" || server.Hops[0].Addr.IsValid() {
				t.Errorf("the host route: %+v", *server)
			}
			res := newResolver(&RoutesDesired{Routes: []RouteSpec{*server}}, w).resolve(server)
			if res.Reason != "" || len(res.Hops) != 1 || res.Hops[0].Dev != "wan" || res.Hops[0].Gw.IsValid() {
				t.Errorf("the host route resolved %+v", res)
			}
		}
		lookup := func(a string) string {
			best, dev := -1, ""
			for _, h := range kernel {
				if h.dst.Contains(netip.MustParseAddr(a)) && h.dst.Bits() > best {
					best, dev = h.dst.Bits(), h.dev
				}
			}
			return dev
		}
		wantHost := "wan"
		if overlap {
			wantHost = "lan"
		}
		if got := lookup("192.0.2.1"); got != "wan" {
			t.Errorf("overlap %v: the server is reached by %q, want wan", overlap, got)
		}
		if got := lookup("192.0.2.100"); got != wantHost {
			t.Errorf("overlap %v: a host of the subnet is reached by %q, want %s", overlap, got, wantHost)
		}
	}
}
