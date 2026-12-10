package dhcp

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/wan/hook"
)

// serverRoute is the host route to the server among rows, if there is one.
func serverRoute(rows []LayerRow) (LayerRow, bool) {
	for _, r := range rows {
		if strings.HasSuffix(r.ID, "-server") {
			return r, true
		}
	}
	return LayerRow{}, false
}

// A-3339: a lease over another port's network goes on with noprefixroute (A-3339), and
// dhcpcd's unicast renewal to the server followed the other port's connected route. The lease now brings
// a host route to its server through its own port, in main, with the lease's distance. Each case where
// it must not come has its control beside the one where it must.
func TestALeaseOverAnotherPortsNetworkRoutesItsServerByItsPort(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	lan := []netip.Prefix{pfx("192.0.2.200/24")} // another port's static address in the lease's subnet
	for _, c := range []struct {
		name, server string
		own, leased  []netip.Prefix
		here         []netip.Prefix
		want         bool
	}{
		{"over another port's network: the route", "192.0.2.1", lan, nil, nil, true},
		{"no overlap (control): none", "192.0.2.1", []netip.Prefix{pfx("203.0.113.1/24")}, nil, nil, false},
		{"the port's own static subnet (control): none", "192.0.2.1", lan, nil, lan, false},
		{"a server outside the subnet, relayed (control): none", "198.51.100.1", lan, nil, nil, false},
		{"a server that is the box's own address: none", "192.0.2.200", lan, nil, nil, false},
		{"a server that is another client's lease: none", "192.0.2.77", lan, []netip.Prefix{pfx("192.0.2.77/32")}, nil, false},
		{"no server id: none", "", lan, nil, nil, false},
		{"a broadcast server id: none", "255.255.255.255", lan, nil, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, err := ParseLease4(map[string]string{"new_ip_address": "192.0.2.50", "new_subnet_cidr": "24", "new_routers": "192.0.2.1",
				"new_dhcp_server_identifier": c.server, "new_dhcp_lease_time": "3600"}, now)
			if err != nil {
				t.Fatal(err)
			}
			e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0", "default-route-distance": 7, "default-route-table": "main"}}})
			rows, _ := Rows4(e.Rows("/ip/dhcp-client")[0], l, now, c.own, c.leased, c.here)
			hr, ok := serverRoute(rows)
			if ok != c.want {
				t.Fatalf("host route to the server %v, want %v: %+v", ok, c.want, rows)
			}
			if !ok {
				return
			}
			f := hr.Fields
			gw, _ := f["gateway"].([]any)
			if hr.Path != "/ip/route" || f["dst-address"] != c.server+"/32" || len(gw) != 1 || gw[0] != "wan0" ||
				f["routing-table"] != "main" || f["distance"] != int64(7) || f["onlink"] != nil || hr.Owner != rows[0].Owner {
				t.Errorf("the host route %s %+v (owner %q)", hr.Path, f, hr.Owner)
			}
			if rows[0].Fields["noprefixroute"] != true {
				t.Errorf("the address is not installed with noprefixroute: %+v", rows[0].Fields)
			}
			// Nothing else of the subnet goes by this port: the only route in it is the server's /32.
			for _, r := range rows[1:] {
				d, _ := netip.ParsePrefix(r.Fields["dst-address"].(string))
				if d.Bits() > 0 && pfx("192.0.2.0/24").Overlaps(d) && r.ID != hr.ID {
					t.Errorf("another route into the subnet by the lease's port: %+v", r.Fields)
				}
			}
		})
	}
}

// A-3339: through the runtime's layer, the host route comes with the lease and goes with it (released,
// and expired); the same client with no network of the box under its lease (the control) never has one.
func TestTheServersHostRouteComesAndGoesWithTheLease(t *testing.T) {
	r := newRunRig(t)
	v4 := []map[string]any{{"interface": "wan0"}}
	withLAN := effective(t, map[string][]map[string]any{"/ip/dhcp-client": v4,
		"/ip/address": {{"address": "192.0.2.200/24", "interface": "ether2"}}})
	plain := r.cfg(t, v4, nil)
	key := Key("wan0", 4)
	env := envFor("192.0.2.50", "192.0.2.1")
	env["new_dhcp_server_identifier"] = "192.0.2.1"
	env["new_dhcp_lease_time"] = "600"
	has := func(e string) bool {
		return strings.Contains(e, `dst-address="192.0.2.1/32"`)
	}
	r.s.Clients.Hook(hook.Message{Owner: key, Env: env})
	if text := layerText(r.rt.Layer(plain.Config, nil, true)); has(text) || !strings.Contains(text, "192.0.2.50/24") {
		t.Fatalf("the control: with no overlap, a host route to the server, or no lease:\n%s", text)
	}
	text := layerText(r.rt.Layer(withLAN.Config, nil, true))
	if !has(text) || !strings.Contains(text, "noprefixroute=true") {
		t.Fatalf("over the LAN's network: no host route to the server:\n%s", text)
	}
	r.s.Clients.Hook(hook.Message{Owner: key, Env: map[string]string{"reason": "RELEASE", "protocol": "dhcp"}})
	if text := layerText(r.rt.Layer(withLAN.Config, nil, true)); has(text) || strings.Contains(text, "192.0.2.50") {
		t.Errorf("released: the lease's rows stay:\n%s", text)
	}
	// Bound again, then past its end: gone with it.
	r.s.Clients.Hook(hook.Message{Owner: key, Env: env})
	if text := layerText(r.rt.Layer(withLAN.Config, nil, true)); !has(text) {
		t.Fatalf("bound again: no host route:\n%s", text)
	}
	r.now = r.now.Add(11 * time.Minute)
	if text := layerText(r.rt.Layer(withLAN.Config, nil, true)); has(text) {
		t.Errorf("expired: the host route stays:\n%s", text)
	}
}
