package ha_test

import (
	"flintwall.org/flintwall/internal/schema/ipfam"
	"slices"
	"testing"
)

const wgID = "01J000000000000000000000W1"

// wan6 is a VRRP instance for IPv6 on the WAN, so the v6 rules have a shared address to read.
func wan6() []row {
	return []row{
		{path: "/ipv6/address", fields: m{"interface": "wan0", "address": "2001:db8:2::2/64"}},
		{path: "/system/ha/vrrp", fields: m{"name": "wan6", "interface": "wan0", "virtual-router-id": 3, "virtual-address": []any{"fe80::2/64", "2001:db8:2::1/64"}}},
	}
}

func wg(endpoint string) []row {
	return []row{
		{path: "/interface/wireguard", id: wgID, fields: m{"name": "wg0"}},
		{path: "/interface/wireguard/peer", fields: m{"interface": wgID, "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint-address": endpoint, "endpoint-port": 51820}},
	}
}

func route(dst string, gw string, prefSrc string) row {
	f := m{"dst-address": dst, "gateway": []any{gw}}
	if prefSrc != "" {
		f["pref-src"] = prefSrc
	}
	return row{path: ipfam.RoutePathFor(dst), fields: f}
}

func codeIn(t *testing.T, rows []row, code string) bool {
	t.Helper()
	return slices.Contains(haCodes(problems(t, rows)), code)
}

// W-HA-2: a check bound to an active-only PPP or WireGuard interface. The same check on an interface that is
// not active-only, and a check on no interface, are the controls.
func TestW_HA_2(t *testing.T) {
	check := func(si string) row {
		f := m{"name": "up", "target": "192.0.2.9"}
		if si != "" {
			f["source-interface"] = si
		}
		return row{path: "/routing/check", fields: f}
	}
	active := set(with(pair(), wg("203.0.113.9")...), "/system/ha", m{"active-only": []any{"/interface/wireguard:wg0"}})
	if !codeIn(t, with(active, check("wg0")), "W-HA-2") {
		t.Error("a check on an active-only tunnel: no warning")
	}
	if codeIn(t, with(active, check("wan0")), "W-HA-2") || codeIn(t, with(active, check("")), "W-HA-2") {
		t.Error("a check on another interface, or none: warned")
	}
	if codeIn(t, with(with(pair(), wg("203.0.113.9")...), check("wg0")), "W-HA-2") {
		t.Error("a check on a tunnel that is not active-only: warned")
	}
	ppp := set(with(pair(), row{path: "/interface/pppoe-client", fields: m{"name": "ppp0", "interface": "wan0", "user": "u"}}), "/system/ha", m{"active-only": []any{"/interface/pppoe-client:ppp0"}})
	if !codeIn(t, with(ppp, check("ppp0")), "W-HA-2") {
		t.Error("a check on an active-only PPPoE interface: no warning")
	}
}

// W-HA-3 on both families: a tunnel whose endpoint is reached by an interface with a shared address, with
// and without a route to the endpoint whose pref-src is that address.
func TestW_HA_3(t *testing.T) {
	v4 := with(pair(), wg("198.51.100.77")...)
	v4 = with(v4, route("0.0.0.0/0", "203.0.113.6", ""))
	if !codeIn(t, v4, "W-HA-3") {
		t.Error("IPv4: no pref-src route: no warning")
	}
	if codeIn(t, with(v4, route("198.51.100.77/32", "203.0.113.6", "203.0.113.1")), "W-HA-3") {
		t.Error("IPv4: a route to the endpoint with pref-src the VIP: warned")
	}
	if !codeIn(t, with(v4, route("198.51.100.77/32", "203.0.113.6", "203.0.113.2")), "W-HA-3") {
		t.Error("IPv4: pref-src that is the box's own address, not a VIP: no warning")
	}
	if !codeIn(t, with(v4, route("203.0.113.0/24", "203.0.113.6", "203.0.113.1")), "W-HA-3") {
		t.Error("IPv4: a pref-src route that does not hold the endpoint: no warning")
	}
	if !codeIn(t, with(pair(), append(wg("198.51.100.77"), route("0.0.0.0/0", "192.0.2.77", ""))...), "W-HA-3") {
		t.Error("IPv4: an endpoint reached out of the LAN, which has a shared address too: no warning")
	}
	// A tunnel with no endpoint address, or a default route out of an interface with no VIP: nothing to say.
	noEndpoint := wg("198.51.100.77")
	delete(noEndpoint[1].fields, "endpoint-address")
	delete(noEndpoint[1].fields, "endpoint-port")
	if codeIn(t, with(pair(), append(noEndpoint, route("0.0.0.0/0", "203.0.113.6", ""))...), "W-HA-3") {
		t.Error("a peer with no endpoint: warned")
	}
	noVIP := with(pair(), row{path: "/ip/address", fields: m{"interface": "wan1", "address": "198.51.100.2/29"}})
	if codeIn(t, with(noVIP, append(wg("192.0.2.200"), route("0.0.0.0/0", "198.51.100.6", ""))...), "W-HA-3") {
		t.Error("an endpoint reached by an interface with no VIP: warned")
	}
	// IPv6.
	v6 := with(pair(), append(wan6(), append(wg("2001:db8:99::7"), route("::/0", "2001:db8:2::fe", ""))...)...)
	if !codeIn(t, v6, "W-HA-3") {
		t.Error("IPv6: no pref-src route: no warning")
	}
	if codeIn(t, with(v6, route("2001:db8:99::7/128", "2001:db8:2::fe", "2001:db8:2::1")), "W-HA-3") {
		t.Error("IPv6: a route to the endpoint with pref-src the VIP: warned")
	}
	// A host name is held only by a default route: with pref-src on it, covered, without, warned.
	named := with(pair(), append(wg("vpn.example.net"), route("0.0.0.0/0", "203.0.113.6", ""))...)
	if !codeIn(t, named, "W-HA-3") || codeIn(t, with(pair(), append(wg("vpn.example.net"), route("0.0.0.0/0", "203.0.113.6", "203.0.113.1"))...), "W-HA-3") {
		t.Error("a host name endpoint: warns with no pref-src on the default route, and not with it")
	}
}

// W-HA-6: a DHCP gateway on a VIP segment that is not a VIP, and a resolver that is the peer's own
// address. The VIP, an address elsewhere, and a resolver on the segment that is nobody's of the pair are the controls.
func TestW_HA_6(t *testing.T) {
	net := func(f m) row {
		g := m{"address": "192.0.2.0/24"}
		for k, v := range f {
			g[k] = v
		}
		return row{path: "/ip/dhcp-server/network", fields: g}
	}
	if !codeIn(t, with(pair(), net(m{"gateway": []any{"192.0.2.254"}})), "W-HA-6") {
		t.Error("a gateway that is another host on the segment: no warning")
	}
	if codeIn(t, with(pair(), net(m{"gateway": []any{"192.0.2.1"}})), "W-HA-6") || codeIn(t, with(pair(), net(m{"gateway": []any{"198.51.100.254"}})), "W-HA-6") {
		t.Error("the VIP, or a gateway off the segment: warned")
	}
	peered := setVRRP(pair(), "lan4", m{"unicast-peer": []any{"192.0.2.3"}, "unicast-source": "192.0.2.2"})
	if !codeIn(t, with(peered, net(m{"dns-server": []any{"192.0.2.3"}})), "W-HA-6") {
		t.Error("a resolver that is the peer's address: no warning")
	}
	if codeIn(t, with(peered, net(m{"dns-server": []any{"192.0.2.53"}})), "W-HA-6") {
		t.Error("a resolver that is another host: warned")
	}
	v6 := func(dns string) []row {
		r := with(set(pair(), "/system/ha", m{"active-only": []any{"/ipv6/dhcp-server:lan"}}), row{path: "/ipv6/dhcp-server", fields: m{"name": "lan", "interface": "lan0", "dns-server": []any{dns}}})
		return setVRRP(r, "lan6", m{"unicast-peer": []any{"2001:db8:1::3"}, "unicast-source": "2001:db8:1::2"})
	}
	if !codeIn(t, v6("2001:db8:1::3"), "W-HA-6") {
		t.Error("IPv6: a resolver that is the peer's address: no warning")
	}
	if codeIn(t, v6("2001:db8:1::1"), "W-HA-6") || codeIn(t, v6("2001:db8:1::53"), "W-HA-6") {
		t.Error("IPv6: the VIP, or another host: warned")
	}
}
