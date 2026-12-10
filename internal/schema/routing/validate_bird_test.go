package routing_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/routing"
)

const (
	inst   = routing.BGPInstancePath
	peer   = routing.BGPPeerPath
	tmpl   = routing.BGPTemplatePath
	filt   = routing.FilterPath
	aokey  = routing.BGPAOKeyPath
	oinst  = routing.OSPFInstancePath
	oarea  = routing.OSPFAreaPath
	oif    = routing.OSPFInterfacePath
	bfdP   = routing.BFDPath
	rpkiP  = routing.RPKIPath
	plistP = routing.PrefixListPath
	aliasP = "/firewall/alias-list"
)

func m(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// Row 0 is always the instance, so peers can name it.
var (
	edge   = r(inst, m("name", "edge", "as", 64512))
	accept = r(filt, m("chain", "in", "action", "accept"))
)

func ebgp(kv ...any) cfgRow {
	f := m("name", "p1", "instance", id(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")
	for k, v := range m(kv...) {
		if v == nil {
			delete(f, k)
		} else {
			f[k] = v
		}
	}
	return r(peer, f)
}

func TestBirdRules(t *testing.T) {
	cases := []struct {
		name, code, rule string
		rows, near       []cfgRow
	}{
		{"eBGP with no in-filter", "E-BGP-RFC8212", "", []cfgRow{edge, accept, ebgp("in-filter", nil)}, []cfgRow{edge, accept, ebgp()}},
		{"iBGP needs no in-filter", "E-BGP-RFC8212", "", nil, []cfgRow{edge, accept, ebgp("in-filter", nil, "remote-as", 64512)}},
		{"in-filter names no chain", "E-FILTER-CHAIN", "", []cfgRow{edge, accept, ebgp("in-filter", "nope")}, []cfgRow{edge, accept, ebgp()}},
		{"no instance", "E-BGP-INSTANCE", "", []cfgRow{edge, accept, ebgp("instance", nil)},
			[]cfgRow{edge, accept, r(tmpl, m("name", "t", "instance", id(0))), ebgp("instance", nil, "template", id(2))}},
		{"template's in-filter counts", "E-BGP-RFC8212", "", nil,
			[]cfgRow{edge, accept, r(tmpl, m("name", "t", "in-filter", "in")), ebgp("in-filter", nil, "template", id(2))}},
		{"source-interface on multihop", "E-BGP-MULTIHOP", "", []cfgRow{edge, accept, ebgp("multihop", "yes", "source-interface", "ppp0")},
			[]cfgRow{edge, accept, ebgp("source-interface", "ppp0")}},
		{"route reflector client on eBGP", "E-BGP-RR", "", []cfgRow{edge, accept, ebgp("route-reflector-client", true)},
			[]cfgRow{edge, accept, ebgp("route-reflector-client", true, "remote-as", 64512)}},
		{"role on iBGP", "E-BGP-ROLE", "ebgp", []cfgRow{edge, accept, ebgp("role", "customer", "remote-as", 64512)},
			[]cfgRow{edge, accept, ebgp("role", "customer")}},
		{"require-role with no role", "E-BGP-ROLE", "needs-role", []cfgRow{edge, accept, ebgp("require-role", true)},
			[]cfgRow{edge, accept, ebgp("require-role", true, "role", "peer")}},
		{"hold time 2", "E-BGP-HOLD", "range", []cfgRow{edge, accept, ebgp("hold-time", 2)}, []cfgRow{edge, accept, ebgp("hold-time", 3)}},
		{"keepalive above hold", "E-BGP-HOLD", "below-hold", []cfgRow{edge, accept, ebgp("hold-time", 9, "keepalive-time", 10)},
			[]cfgRow{edge, accept, ebgp("hold-time", 9, "keepalive-time", 3)}},
		{"IPv6 network on an IPv4-only peer", "E-BGP-NETWORK-FAMILY", "", []cfgRow{edge, accept, ebgp("network", []any{"2001:db8:1000::/48"})},
			[]cfgRow{edge, accept, ebgp("network", []any{"2001:db8:1000::/48"}, "address-families", []any{"ipv4", "ipv6"})}},
		{"IPv4 network on an IPv6 peer", "E-BGP-NETWORK-FAMILY", "", []cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"198.51.100.8/29"})},
			[]cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"2001:db8:1000::/48"})}},
		{"link-local peer with no interface", "E-BGP-ZONE", "link-local", []cfgRow{edge, accept, ebgp("remote-address", "fe80::1")},
			[]cfgRow{edge, accept, ebgp("remote-address", "fe80::1%eth1")}},
		{"peer% on a non-PPP interface", "E-BGP-PEER-LL", "", []cfgRow{edge, accept, ebgp("remote-address", "peer%eth1")},
			[]cfgRow{edge, accept, r("/interface/pppoe-client", m("name", "ppp0", "interface", "eth1", "user", "u")), ebgp("remote-address", "peer%ppp0")}},
		{"md5 with no password", "E-BGP-AUTH", "md5", []cfgRow{edge, accept, ebgp("authentication", "md5")}, []cfgRow{edge, accept, ebgp()}},
		{"ao with no key", "E-BGP-AUTH", "ao-keys", []cfgRow{edge, accept, ebgp("authentication", "ao")},
			[]cfgRow{edge, accept, ebgp("authentication", "ao"), r(aokey, m("peer", id(2), "key-id", 1, "secret", "secret:01J0000000000000000000SECR"))}},
		{"ao key on an md5 peer", "E-BGP-AO-PEER", "", []cfgRow{edge, accept, ebgp(), r(aokey, m("peer", id(2), "key-id", 1, "secret", "secret:01J0000000000000000000SECR"))}, nil},
		{"ao key with both ids", "E-BGP-AO-ID", "either", []cfgRow{edge, accept, ebgp("authentication", "ao"), r(aokey, m("peer", id(2), "key-id", 1, "send-id", 2, "secret", "secret:01J0000000000000000000SECR"))},
			[]cfgRow{edge, accept, ebgp("authentication", "ao"), r(aokey, m("peer", id(2), "send-id", 1, "recv-id", 2, "secret", "secret:01J0000000000000000000SECR"))}},
		{"min GR above max", "E-BGP-GR", "", []cfgRow{edge, accept, ebgp("min-graceful-restart-time", 200)},
			[]cfgRow{edge, accept, ebgp("min-graceful-restart-time", 100)}},
		{"two peers, one address", "E-BGP-PEER-DUP", "", []cfgRow{edge, accept, ebgp(), ebgp("name", "p2")},
			[]cfgRow{edge, accept, ebgp(), ebgp("name", "p2", "local-address", "192.0.2.9")}},
		{"AS_TRANS", "E-BGP-AS", "", []cfgRow{r(inst, m("name", "x", "as", 23456))}, []cfgRow{r(inst, m("name", "x", "as", 23457))}},
		{"instance VRF", "E-NOT-YET", "vrf", []cfgRow{r(inst, m("name", "x", "as", 64512, "vrf", "red"))}, []cfgRow{edge}},
		{"router id zero", "E-BIRD-ROUTER-ID", "", []cfgRow{r(inst, m("name", "x", "as", 64512, "router-id", "0.0.0.0"))}, []cfgRow{r(inst, m("name", "x", "as", 64512, "router-id", "192.0.2.1"))}},
		{"network with no route", "W-BGP-NETWORK-ROUTE", "no-route", []cfgRow{edge, accept, ebgp("network", []any{"198.51.100.8/29"}), r("/ip/address", m("interface", "eth1", "address", "198.51.100.9/28"))},
			[]cfgRow{edge, accept, ebgp("network", []any{"198.51.100.8/29"}), r("/ip/address", m("interface", "eth1", "address", "198.51.100.9/29"))}},
		{"IPv6 network with no route", "W-BGP-NETWORK-ROUTE", "no-route", []cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"2001:db8:1000::/48"})},
			[]cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"2001:db8:1000::/48"}), r("/ipv6/route", m("dst-address", "2001:db8:1000::/48", "type", "blackhole"))}},
		{"network with no route, announced whatever", "W-BGP-NETWORK-ROUTE", "no-route", nil,
			[]cfgRow{edge, accept, ebgp("network", []any{"198.51.100.8/29"}, "network-require-route", false)}},
		{"network with no route, and its blackhole", "W-BGP-NETWORK-ROUTE", "no-route", nil,
			[]cfgRow{edge, accept, ebgp("network", []any{"198.51.100.8/29"}, "network-blackhole", true)}},
		{"receive-limit none", "W-BGP-NO-LIMIT", "", []cfgRow{edge, accept, ebgp("receive-limit", "none")}, []cfgRow{edge, accept, ebgp("receive-limit", 5000)}},
		{"guard off", "W-BGP-GUARD", "", []cfgRow{edge, accept, ebgp("guard", false)}, []cfgRow{edge, accept, ebgp()}},
		{"scrub off", "W-BGP-GUARD", "off", []cfgRow{edge, accept, ebgp("scrub-own-communities", "no")}, []cfgRow{edge, accept, ebgp("scrub-own-communities", "auto")}},
		{"rov with nothing to check against", "W-BGP-ROV", "empty", []cfgRow{edge, accept, ebgp("rov", "yes")},
			[]cfgRow{edge, accept, ebgp("rov", "yes"), r("/routing/rpki/roa", m("prefix", "198.51.100.0/24", "as", 64512))}},
		// A static ROA turns rov on as a cache does; it is said, and the warnings for rov off count it.
		{"static ROAs alone are checked", "N-BIRD-ROV-STATIC", "static", []cfgRow{edge, accept, ebgp(), r("/routing/rpki/roa", m("prefix", "2001:db8:1000::/48", "as", 64512))},
			[]cfgRow{edge, accept, ebgp(), r("/routing/rpki/roa", m("prefix", "2001:db8:1000::/48", "as", 64512)), r(rpkiP, m("name", "cache", "remote", "192.0.2.50"))}},
		// The default prefix is default-originate's, both families.
		{"network of the default", "E-BGP-NETWORK-DEFAULT", "default", []cfgRow{edge, accept, ebgp("network", []any{"0.0.0.0/0"}, "network-require-route", false)},
			[]cfgRow{edge, accept, ebgp("network", []any{"0.0.0.0/1"}, "network-require-route", false)}},
		{"IPv6 network of the default", "E-BGP-NETWORK-DEFAULT", "default", []cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"::/0"}, "network-require-route", false)},
			[]cfgRow{edge, accept, ebgp("remote-address", "2001:db8::2", "network", []any{"2001:db8::/32"}, "network-require-route", false)}},
		// BIRD's table is main or a /routing/table row, never the kernel's local or default.
		{"instance on local", "E-BGP-TABLE", "kernel-only", []cfgRow{r(inst, m("name", "edge", "as", 64512, "routing-table", "local"))}, []cfgRow{r(inst, m("name", "edge", "as", 64512, "routing-table", "main"))}},
		{"peer igp-table default", "E-BGP-TABLE", "kernel-only", []cfgRow{edge, accept, ebgp("igp-table", "default")}, []cfgRow{edge, accept, ebgp("igp-table", "main")}},
		{"template on default", "E-BGP-TABLE", "kernel-only", []cfgRow{edge, r(tmpl, m("name", "t", "instance", id(0), "routing-table", "default"))}, []cfgRow{edge, r(tmpl, m("name", "t", "instance", id(0), "routing-table", "main"))}},
		{"OSPF on local", "E-OSPF-TABLE", "kernel-only", []cfgRow{r(oinst, m("name", "o", "routing-table", "local"))}, []cfgRow{r(oinst, m("name", "o", "routing-table", "main"))}},
		{"peer rov off with a static ROA", "W-BGP-ROV", "off", []cfgRow{edge, accept, ebgp("rov", "no"), r("/routing/rpki/roa", m("prefix", "198.51.100.0/24", "as", 64512))},
			[]cfgRow{edge, accept, ebgp("rov", "no")}},
		{"BFD on every interface", "W-OSPF-IFACE-PATTERN", "bfd-any", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"*"}, "use-bfd", true))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth*"}, "use-bfd", true))}},
		{"OSPF pattern with a ?", "W-OSPF-IFACE-PATTERN", "wide", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth?"}))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1", "eth2"}))}},
		{"OSPF exclusion nft can't say", "W-OSPF-IFACE-PATTERN", "exclusion", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"*", "-e?1"}))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"*", "-eth1"}))}},
		{"OSPFv2 on IPv6", "E-OSPF-FAMILY", "v2", []cfgRow{r(oinst, m("name", "o", "address-family", "ipv6"))},
			[]cfgRow{r(oinst, m("name", "o", "version", "3", "address-family", "ipv6"))}},
		{"stub backbone", "E-OSPF-AREA", "backbone", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0.0.0.0", "type", "stub"))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0.0.0.1", "type", "stub"))}},
		{"area 0 and 0.0.0.0 are one", "E-OSPF-AREA-DUP", "", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oarea, m("name", "b", "instance", id(0), "area-id", "0.0.0.0"))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oarea, m("name", "b", "instance", id(0), "area-id", "0.0.0.1"))}},
		{"NSSA setting on a stub area", "E-OSPF-AREA", "nssa-only", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "1", "type", "stub", "default-nssa", true))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "1", "type", "nssa", "default-nssa", true))}},
		{"IPv6 range on OSPFv2", "E-OSPF-FAMILY", "family", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0", "ranges", []any{"2001:db8::/32"}))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0", "ranges", []any{"192.0.2.0/24 hidden"}))}},
		{"networks on OSPFv3", "E-OSPF-V3", "v2-only", []cfgRow{r(oinst, m("name", "o", "version", "3")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "networks", []any{"2001:db8::/64"}))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "networks", []any{"192.0.2.0/24"}))}},
		{"auth with no key", "E-OSPF-AUTH", "required", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "hmac-sha256"))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "hmac-sha256", "auth-key", "secret:01J0000000000000000000SECR"))}},
		{"dead at hello", "E-OSPF-TIMERS", "", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "hello-interval", 10, "dead-interval", 10))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "hello-interval", 10, "dead-interval", 11))}},
		{"neither interfaces nor a virtual link", "E-OSPF-IF", "", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1)))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"ppp*"}))}},
		{"only exclusions in an OSPF interface list", "E-OSPF-IF", "positive", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"-wan0"}))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"*", "-wan0"}))}},
		{"only exclusions in a BFD interface list", "E-BFD-SCOPE", "positive", []cfgRow{r(bfdP, m("name", "a", "scope", "interface", "interfaces", []any{"-wan0"}))},
			[]cfgRow{r(bfdP, m("name", "a", "scope", "interface", "interfaces", []any{"*", "-wan0"}))}},
		{"ptmp with no neighbours", "E-OSPF-NEIGHBORS", "required", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"wg0"}, "type", "ptmp"))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"wg0"}, "type", "ptmp", "neighbors", []any{"192.0.2.9"}))}},
		{"keyed MD5 on OSPFv3", "E-OSPF-V3", "hmac", []cfgRow{r(oinst, m("name", "o", "version", "3")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "keyed-md5", "auth-key", "secret:01J0000000000000000000SECR"))},
			[]cfgRow{r(oinst, m("name", "o", "version", "3")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "hmac-sha256", "auth-key", "secret:01J0000000000000000000SECR"))}},
		{"link LSA suppression on OSPFv2", "E-OSPF-V3", "v3-only", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "link-lsa-suppression", true))},
			[]cfgRow{r(oinst, m("name", "o", "version", "3")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "link-lsa-suppression", true))}},
		{"real broadcast on OSPFv3", "E-OSPF-V2-ONLY", "", []cfgRow{r(oinst, m("name", "o", "version", "3")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "real-broadcast", true))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "real-broadcast", true))}},
		{"OSPFv3 IPv4 with instance id 0", "E-OSPF-INSTANCE-ID", "", []cfgRow{r(oinst, m("name", "o", "version", "3", "address-family", "ipv4"))},
			[]cfgRow{r(oinst, m("name", "o", "version", "3", "address-family", "ipv4", "instance-id", 64))}},
		{"NSSA type 2 cost with no NSSA default", "E-OSPF-AREA", "default-nssa", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "1", "type", "nssa", "default-cost2", 5))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "1", "type", "nssa", "default-cost2", 5, "default-nssa", true))}},
		{"NSSA default with no summaries", "E-OSPF-AREA", "summaries", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "1", "type", "nssa", "default-nssa", true, "no-summaries", true))}, nil},
		{"key times out of order", "E-OSPF-AUTH", "order", []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "hmac-sha256", "auth-key", "secret:01J0000000000000000000SECR")),
			r(routing.OSPFAuthKeyPath, m("interface", id(2), "key-id", 4, "key", "secret:01J0000000000000000000SECR", "accept-from", "2026-12-01", "accept-to", "2026-02-01"))},
			[]cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0")), r(oif, m("area", id(1), "interfaces", []any{"eth1"}, "auth", "hmac-sha256", "auth-key", "secret:01J0000000000000000000SECR")),
				r(routing.OSPFAuthKeyPath, m("interface", id(2), "key-id", 4, "key", "secret:01J0000000000000000000SECR", "accept-from", "2026-12-01", "accept-to", "2027-02-01"))}},
		{"strict bind with nothing to bind", "E-BGP-STRICT-BIND", "", []cfgRow{edge, accept, ebgp("strict-bind", true)},
			[]cfgRow{edge, accept, ebgp("strict-bind", true, "local-address", "192.0.2.1")}},
		{"local address as an interface with no address", "E-BGP-LOCAL", "resolve", []cfgRow{edge, accept, ebgp("local-address", "eth0")},
			[]cfgRow{edge, accept, ebgp("local-address", "eth0"), r("/ip/address", m("interface", "eth0", "address", "192.0.2.10/24"))}},
		{"local address as a pool", "E-BGP-LOCAL", "resolve", []cfgRow{edge, accept, ebgp("local-address", "eth0@isp"), r("/ip/address", m("interface", "eth0", "address", "192.0.2.10/24"))},
			[]cfgRow{edge, accept, ebgp("local-address", "192.0.2.10")}},
		{"BFD neighbour local address as an interface with no address", "E-BFD-NEIGHBOR", "resolve", []cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9", "neighbor-local-address", "eth0"))},
			[]cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9", "neighbor-local-address", "eth0")), r("/ip/address", m("interface", "eth0", "address", "192.0.2.10/24"))}},
		// bgp_postconfig in proto/bgp/bgp.c, round 4.
		{"LLGR with graceful restart off", "E-BGP-GR", "needs-gr", []cfgRow{edge, accept, ebgp("graceful-restart", "no", "long-lived-graceful-restart", "aware")},
			[]cfgRow{edge, accept, ebgp("graceful-restart", "aware", "long-lived-graceful-restart", "aware")}},
		{"require GR with GR off", "E-BGP-GR", "needs-gr", []cfgRow{edge, accept, ebgp("graceful-restart", "no", "require-graceful-restart", true)},
			[]cfgRow{edge, accept, ebgp("require-graceful-restart", true)}},
		{"require LLGR with LLGR off", "E-BGP-GR", "needs-llgr", []cfgRow{edge, accept, ebgp("require-long-lived-graceful-restart", true)},
			[]cfgRow{edge, accept, ebgp("require-long-lived-graceful-restart", true, "long-lived-graceful-restart", "aware")}},
		{"require extended messages with them off", "E-BGP-CAPS", "needs-extended", []cfgRow{edge, accept, ebgp("require-extended-messages", true)},
			[]cfgRow{edge, accept, ebgp("require-extended-messages", true, "extended-messages", true)}},
		{"enforce-first-as set on iBGP", "W-BGP-FIRST-AS", "ibgp", []cfgRow{edge, accept, ebgp("remote-as", "internal", "enforce-first-as", true)},
			[]cfgRow{edge, accept, ebgp("remote-as", "internal")}},
		{"enforce-first-as from a template on iBGP", "W-BGP-FIRST-AS", "ibgp",
			[]cfgRow{edge, accept, r(tmpl, m("name", "t", "enforce-first-as", true)), ebgp("remote-as", 64512, "template", id(2))},
			[]cfgRow{edge, accept, r(tmpl, m("name", "t", "enforce-first-as", true)), ebgp("template", id(2))}},
		{"no remote-as on the peer or its template", "E-REQUIRED", "required", []cfgRow{edge, accept, r(tmpl, m("name", "t")), ebgp("remote-as", nil, "template", id(2))},
			[]cfgRow{edge, accept, r(tmpl, m("name", "t", "remote-as", 64500)), ebgp("remote-as", nil, "template", id(2))}},
		{"route server client on iBGP", "E-BGP-RS", "", []cfgRow{edge, accept, ebgp("remote-as", 64512, "route-server-client", true)},
			[]cfgRow{edge, accept, ebgp("route-server-client", true)}},
		{"send hold below hold", "E-BGP-HOLD", "below-hold", []cfgRow{edge, accept, ebgp("hold-time", 90, "send-hold-time", 60)},
			[]cfgRow{edge, accept, ebgp("hold-time", 90, "send-hold-time", 0)}},
		{"min hold above hold", "E-BGP-HOLD", "above-hold", []cfgRow{edge, accept, ebgp("hold-time", 9, "min-hold-time", 10)},
			[]cfgRow{edge, accept, ebgp("hold-time", 9, "min-hold-time", 9)}},
		{"min keepalive above keepalive", "E-BGP-HOLD", "above-keepalive", []cfgRow{edge, accept, ebgp("hold-time", 9, "min-keepalive-time", 4)},
			[]cfgRow{edge, accept, ebgp("hold-time", 9, "min-keepalive-time", 3)}},
		{"keepalive above half the hold", "W-BGP-KEEPALIVE", "", []cfgRow{edge, accept, ebgp("hold-time", 9, "keepalive-time", 5)},
			[]cfgRow{edge, accept, ebgp("hold-time", 9, "keepalive-time", 4)}},
		{"check-link on multihop", "E-BGP-MULTIHOP", "direct-only", []cfgRow{edge, accept, ebgp("multihop", "yes", "check-link", "yes")},
			[]cfgRow{edge, accept, ebgp("check-link", "yes")}},
		{"multihop to a link-local peer", "E-BGP-MULTIHOP", "direct-only", []cfgRow{edge, accept, ebgp("multihop", "yes", "remote-address", "fe80::1%eth1")},
			[]cfgRow{edge, accept, ebgp("remote-address", "fe80::1%eth1")}},
		{"multihop BFD with no local address", "E-BGP-BFD", "multihop", []cfgRow{edge, accept, ebgp("multihop", "yes", "use-bfd", "yes")},
			[]cfgRow{edge, accept, ebgp("multihop", "yes", "use-bfd", "yes", "local-address", "192.0.2.1")}},
		{"four-octet AS with AS4 off", "E-BGP-AS", "as4", []cfgRow{edge, accept, ebgp("remote-as", 4200000001, "enable-as4", false)},
			[]cfgRow{edge, accept, ebgp("remote-as", 4200000001)}},
		{"OSPF with no area", "E-OSPF-NO-AREA", "", []cfgRow{r(oinst, m("name", "o"))}, []cfgRow{r(oinst, m("name", "o")), r(oarea, m("name", "a", "instance", id(0), "area-id", "0"))}},
		{"IPv4-keyed extended community in a list", "E-FILTER-EXT-COMMUNITY", "", []cfgRow{r(routing.CommunityListPath, m("name", "x", "ext-communities", []any{"ro:192.0.2.1:5"}))},
			[]cfgRow{r(routing.CommunityListPath, m("name", "x", "ext-communities", []any{"ro:64500:5"}))}},
		{"a wildcard in a community that is added", "E-COMMUNITY-WILDCARD", "", []cfgRow{r(filt, m("chain", "a", "add-community", []any{"64500:*"}))},
			[]cfgRow{r(filt, m("chain", "a", "add-community", []any{"64500:1"}))}},
		{"a wildcard asked for with all of them", "E-COMMUNITY-WILDCARD", "", []cfgRow{r(filt, m("chain", "a", "match-community", []any{"64500:*"}, "match-community-mode", "all"))},
			[]cfgRow{r(filt, m("chain", "a", "match-community", []any{"64500:*"}))}},
		{"a wildcard in a community a peer sends", "E-COMMUNITY-WILDCARD", "", []cfgRow{edge, accept, ebgp("output-communities", []any{"64500:*"})},
			[]cfgRow{edge, accept, ebgp("output-communities", []any{"64500:1"})}},
		{"match-rpki with every cache disabled", "E-FILTER-RPKI", "", []cfgRow{r(filt, m("chain", "a", "match-rpki", "valid")), r(routing.RPKIPath, m("name", "c", "remote", "192.0.2.50", "disabled", true))},
			[]cfgRow{r(filt, m("chain", "a", "match-rpki", "valid")), r(routing.RPKIPath, m("name", "c", "remote", "192.0.2.50"))}},
		{"IPv4-keyed extended community with a wildcard", "E-FILTER-EXT-COMMUNITY", "", []cfgRow{r(filt, m("chain", "a", "match-ext-community", []any{"ro:192.0.2.1:*"}))},
			[]cfgRow{r(filt, m("chain", "a", "match-ext-community", []any{"ro:192.0.2.1:5", "rt:64500:*"}))}},
		{"two multihop BFD blocks", "E-BFD-MULTIHOP", "", []cfgRow{r(bfdP, m("name", "a", "scope", "multihop")), r(bfdP, m("name", "b", "scope", "multihop"))},
			[]cfgRow{r(bfdP, m("name", "a", "scope", "multihop")), r(bfdP, m("name", "b"))}},
		{"multihop neighbour with no local address", "E-BFD-NEIGHBOR", "multihop", []cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9", "neighbor-multihop", true))},
			[]cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9", "neighbor-multihop", true, "neighbor-local-address", "192.0.2.1"))}},
		{"timers on a block for a neighbour", "E-BFD-NEIGHBOR", "own-params", []cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9", "passive", true))},
			[]cfgRow{r(bfdP, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.9")), r(bfdP, m("name", "b", "passive", true))}},
		{"BFD auth with no password", "E-BFD-AUTH", "", []cfgRow{r(bfdP, m("name", "a", "authentication", "keyed-sha1"))}, []cfgRow{r(bfdP, m("name", "a"))}},
		{"raw with no text", "E-FILTER-RAW", "required", []cfgRow{r(filt, m("chain", "c", "action", "raw"))}, []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "accept;"))}},
		{"raw holds a secret placeholder", "E-FILTER-RAW", "placeholder", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "print \"{{secret:01J0000000000000000000PASS}}\";"))}, []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "print \"secret:01J0000000000000000000PASS\";"))}},
		{"raw closes its function", "E-FILTER-RAW", "braces", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "accept; } protocol device x { "))},
			[]cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "if net.len > 24 then { reject; } accept;"))}},
		{"raw with a brace never closed", "E-FILTER-RAW", "braces", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "if net.len > 24 then { reject;"))},
			[]cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "if net.len > 24 then { reject; } else { accept; }"))}},
		{"raw with a brace in a string and a comment", "E-FILTER-RAW", "braces", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "print \"}\"; } # {"))},
			[]cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "print \"}\"; # } ignored\n/* } */ accept;"))}},
		{"raw with a brace open at a last-line comment", "E-FILTER-RAW", "braces", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "if net.len > 24 then { reject; # note"))},
			[]cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "if net.len > 24 then { reject; } # note"))}},
		{"raw with include", "E-FILTER-RAW", "braces", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "include \"/etc/passwd\"; accept;"))},
			[]cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "bgp_community.add((1,2)); # include is fine in a comment\naccept;"))}},
		{"raw row with a match", "E-FILTER-RAW", "raw", []cfgRow{r(filt, m("chain", "c", "action", "raw", "raw", "accept;", "match-med", "5"))}, nil},
		{"jump into a loop", "E-FILTER-JUMP", "loop", []cfgRow{r(filt, m("chain", "a", "action", "jump", "jump-target", "b")), r(filt, m("chain", "b", "action", "jump", "jump-target", "a"))},
			[]cfgRow{r(filt, m("chain", "a", "action", "jump", "jump-target", "b")), r(filt, m("chain", "b", "action", "accept"))}},
		{"jump with no target", "E-FILTER-JUMP", "required", []cfgRow{r(filt, m("chain", "a", "action", "jump"))}, nil},
		{"lengths below the prefix", "E-FILTER-PREFIX", "", []cfgRow{r(filt, m("chain", "a", "match-prefix", []any{"192.0.2.0/24{16,28}"}))},
			[]cfgRow{r(filt, m("chain", "a", "match-prefix", []any{"192.0.2.0/24{24,28}", "2001:db8::/32+"}))}},
		{"AS path outside the subset", "E-FILTER-AS-PATH", "", []cfgRow{r(filt, m("chain", "a", "match-as-path", "^(64500|64501)_"))},
			[]cfgRow{r(filt, m("chain", "a", "match-as-path", "^64500_"))}},
		{"a list that isn't there", "E-FILTER-LIST", "", []cfgRow{r(filt, m("chain", "a", "match-prefix-list", []any{"customers"}))},
			[]cfgRow{r(plistP, m("name", "customers", "prefixes", []any{"198.51.100.0/24+"})), r(filt, m("chain", "a", "match-prefix-list", []any{"customers"}))}},
		// The alias object is /firewall/alias-list.
		{"prefix list alias that isn't there", "E-PREFIX-LIST-ALIAS", "exists", []cfgRow{r(plistP, m("name", "feed", "alias", "bogons"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons"))}},
		{"prefix list alias of a type with no prefixes", "E-PREFIX-LIST-ALIAS", "type", []cfgRow{r(aliasP, m("name", "bogons", "type", "host", "entries", []any{"192.0.2.1", "2001:db8::1"})), r(plistP, m("name", "feed", "alias", "bogons"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons"))}},
		// PREFIX-ALIAS-LENGTHS-1: BIRD takes {16,32} on a /24, so it is the same rule as a prefix of the list's own.
		// Each family has its own setting (A-3058): a range is held to the entries of its family only.
		{"alias-lengths below an IPv4 alias entry", "E-PREFIX-LIST-ALIAS", "lengths", []cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths", "{16,32}"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths", "{32,32}"))}},
		{"alias-lengths-ipv6 below an IPv6 alias entry", "E-PREFIX-LIST-ALIAS", "lengths", []cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths-ipv6", "{16,48}"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths-ipv6", "{32,48}"))}},
		// One family's range is not held to the other family's entries: {16,24} is under the IPv6 entry's length, and fine for the IPv4 one.
		{"alias-lengths is not held to an IPv6 entry", "E-PREFIX-LIST-ALIAS", "lengths", []cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths", "{16,20}"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"192.0.2.0/24", "2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths", "{24,28}"))}},
		{"alias-lengths past IPv4's width", "E-PREFIX-LIST-ALIAS", "lengths", []cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths", "{40,64}"))},
			[]cfgRow{r(aliasP, m("name", "bogons", "type", "network", "entries", []any{"2001:db8::/32"})), r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths-ipv6", "{40,64}"))}},
		{"alias-lengths-ipv6 past IPv6's width", "E-PREFIX-LIST-ALIAS", "lengths", []cfgRow{r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths-ipv6", "{64,129}")), r(aliasP, m("name", "bogons", "type", "url-import", "url", "https://192.0.2.9/list.txt"))},
			[]cfgRow{r(plistP, m("name", "feed", "alias", "bogons", "alias-lengths-ipv6", "{64,128}")), r(aliasP, m("name", "bogons", "type", "url-import", "url", "https://192.0.2.9/list.txt"))}},
		{"set-kernel-scope link on a chain an OSPF instance uses", "E-FILTER-SCOPE", "", []cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "in-filter", "a")), r(filt, m("chain", "a", "set-kernel-scope", "link"))},
			[]cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "in-filter", "a")), r(filt, m("chain", "a", "set-kernel-scope", "site"))}},
		{"set-kernel-scope host on a chain a used chain jumps to", "E-FILTER-SCOPE", "", []cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "out-filter", "a")), r(filt, m("chain", "a", "action", "jump", "jump-target", "b")), r(filt, m("chain", "b", "set-kernel-scope", "host"))},
			[]cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "out-filter", "a")), r(filt, m("chain", "a", "action", "jump", "jump-target", "b")), r(filt, m("chain", "b", "set-kernel-scope", "global"))}},
		{"set-kernel-scope link, then the same chain unused", "E-FILTER-SCOPE", "", []cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "in-filter", "a")), r(filt, m("chain", "a", "set-kernel-scope", "link"))},
			[]cfgRow{r(routing.OSPFInstancePath, m("name", "o", "version", "2", "in-filter", "z")), r(filt, m("chain", "a", "set-kernel-scope", "link")), r(filt, m("chain", "z"))}},
		{"match-rpki with no cache", "E-FILTER-RPKI", "", []cfgRow{r(filt, m("chain", "a", "match-rpki", "invalid"))},
			[]cfgRow{r(rpkiP, m("name", "c", "remote", "192.0.2.50")), r(filt, m("chain", "a", "match-rpki", "invalid"))}},
		{"chain rows disagree on default", "E-FILTER-DEFAULT", "", []cfgRow{r(filt, m("chain", "a", "default-action", "accept")), r(filt, m("chain", "a", "default-action", "reject"))},
			[]cfgRow{r(filt, m("chain", "a", "default-action", "accept")), r(filt, m("chain", "a"))}},
		{"RPKI md5 with no password", "E-RPKI-AUTH", "", []cfgRow{r(rpkiP, m("name", "c", "remote", "192.0.2.50", "authentication", "md5"))}, []cfgRow{r(rpkiP, m("name", "c", "remote", "192.0.2.50"))}},
		{"ROA max length short", "E-ROA-LENGTH", "", []cfgRow{r(routing.ROAPath, m("prefix", "2001:db8::/32", "max-length", 24, "as", 64500))},
			[]cfgRow{r(routing.ROAPath, m("prefix", "2001:db8::/32", "max-length", 48, "as", 64500))}},
	}
	for _, c := range cases {
		if c.rows != nil {
			if p := problems(t, c.rows...); !has(p, c.code, c.rule) {
				t.Errorf("%s: no %s %s in %v", c.name, c.code, c.rule, p)
			}
		}
		if c.near != nil {
			if p := problems(t, c.near...); has(p, c.code, c.rule) {
				t.Errorf("%s, near miss: %s %s fired: %v", c.name, c.code, c.rule, p)
			}
		}
	}
}

func TestASPathSubset(t *testing.T) {
	good := map[string]string{
		"^$":                "bgp_path.len = 0",
		"^64500_":           "bgp_path ~ [= 64500 * =]",
		"_64500$":           "bgp_path ~ [= * 64500 =]",
		"_64500_":           "bgp_path ~ [= * 64500 * =]",
		"^64500_64501$":     "bgp_path ~ [= 64500 64501 =]",
		"^64500_._64502$":   "bgp_path ~ [= 64500 ? 64502 =]",
		"^64500+_":          "bgp_path ~ [= 64500+ * =]",
		"[= 64500  * =]":    "bgp_path ~ [= 64500 * =]",
		"^4200000001_.*_1$": "bgp_path ~ [= 4200000001 * 1 =]",
	}
	for in, want := range good {
		got, err := routing.ASPathTest(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"64500", "64500$", "_64500", "^6450", "^(64500|64501)_", "^[0-9]+_", "^64500__64501$", "_4294967296_", "^64500_abc$", "_"} {
		if got, err := routing.ASPathTest(bad); err == nil {
			t.Errorf("%q compiled to %q, and should be refused", bad, got)
		}
	}
}

func TestMatchPrefix(t *testing.T) {
	for in, want := range map[string][2]int{"192.0.2.0/24": {24, 24}, "192.0.2.0/24+": {24, 32}, "192.0.2.0/24-": {0, 24}, "192.0.2.0/24{24,28}": {24, 28}, "2001:db8::/32{32,48}": {32, 48}} {
		mp, err := routing.ParseMatchPrefix(in)
		if err != nil || mp.Low != want[0] || mp.Hi != want[1] || mp.Bird() != in {
			t.Errorf("%s: %+v %v", in, mp, err)
		}
	}
	for _, bad := range []string{"192.0.2.1/24", "192.0.2.0/24{20,28}", "192.0.2.0/24{24,33}", "192.0.2.0/24{28,24}", "2001:db8::/32{32,129}", "192.0.2.0/24{24,28"} {
		if _, err := routing.ParseMatchPrefix(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// An area id is a dotted quad or a 32-bit number, as BIRD reads it. The old pattern let
// 999.0.0.0 and 4294967296 through, and the area key then read them as 0, the backbone. The
// expected numbers are worked out by hand from the dotted quad and the decimal.
func TestAreaIDRange(t *testing.T) {
	for _, bad := range []string{"999.0.0.0", "0.999.0.0", "256.0.0.1", "1.2.3", "4294967296", "9999999999", "1.2.3.4.5", "::1", "a", "-1", ""} {
		if _, err := routing.AreaID.Normalize(bad); err == nil {
			t.Errorf("area id %q was accepted", bad)
		}
	}
	for _, c := range []struct {
		id   string
		want uint32
	}{
		{"0", 0}, {"0.0.0.0", 0}, {"1", 1}, {"0.0.1.0", 256}, {"10.0.0.1", 10<<24 | 1},
		{"255.255.255.255", 4294967295}, {"4294967295", 4294967295}, {"0000000007", 7},
	} {
		if _, err := routing.AreaID.Normalize(c.id); err != nil {
			t.Errorf("area id %q was refused: %v", c.id, err)
		}
		if got := routing.AreaKey(c.id); got != c.want {
			t.Errorf("AreaKey(%q) = %d, want %d", c.id, got, c.want)
		}
	}
}

// A peer's own value, equal to the field's default, has to stay the peer's own: its template can say
// otherwise, and the peer wins (BGP-REQROUTE-1). So every setting a peer shares with the template is
// KeepDefault on the peer and not on the template, where unset means "the peer's default".
func TestPeerSettingsKeepTheirDefaults(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	po, to := reg.Object(peer), reg.Object(tmpl)
	shared := 0
	for _, f := range to.Fields {
		pf := po.Field(f.Name)
		if pf == nil || f.Name == "name" || f.Name == "instance" || f.Name == "comment" || f.Name == "disabled" {
			continue
		}
		shared++
		if !pf.KeepDefault {
			t.Errorf("peer %s: a value equal to its default would be dropped, and the template's would win", f.Name)
		}
		if f.KeepDefault {
			t.Errorf("template %s: KeepDefault is for the peer", f.Name)
		}
	}
	if shared < 50 {
		t.Errorf("only %d settings are shared by the peer and the template", shared)
	}
}

// DESC-2: /routing/bfd neighbor-address takes a global address of either family, with or without a zone.
func TestBFDNeighborAddressTakesGlobalAddresses(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	f := reg.Object(bfdP).Field("neighbor-address")
	for _, ok := range []string{"192.0.2.1", "2001:db8::1", "fe80::1%eth0"} {
		if _, err := f.Type.Normalize(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	if _, err := f.Type.Normalize("not-an-address"); err == nil {
		t.Error("control: a non-address was accepted")
	}
}
