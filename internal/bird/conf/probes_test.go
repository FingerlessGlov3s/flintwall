package conf

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/routing"
)

// The probe pack: small whole configs, each made by the generator itself from a config that uses
// one construct or a few related ones, so a lab's single round of bird -p on every file says
// everything BIRD refuses at once, and the pack can't drift from what the generator writes. The
// placeholders the subsystem fills in are filled here, so each file goes to bird -p as it is. Two
// controls must fail, so the loop is known to be able to fail. Run with -update to rewrite them.
const probeDir = "../../../test/net/testdata/bird-probes"

type probe struct {
	name string
	rows []row
	in   func(*Input)
}

// Filled in as the subsystem fills them in when it writes the file.
func fillPlaceholders(s string) string {
	s = strings.ReplaceAll(s, RouterIDRef, "192.0.2.254")
	return regexp.MustCompile(`\{\{secret:[0-9A-Z]+\}\}`).ReplaceAllString(s, "probesecret")
}

// bgpProbe is an instance, an accepting chain and one peer with these settings: the peer is row 2.
func bgpProbe(name string, peer ...any) probe {
	f := m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")
	for k, v := range m(peer...) {
		f[k] = v
	}
	return probe{name: "bgp-" + name, rows: []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1")},
		{routing.FilterPath, m("chain", "in", "action", "accept")},
		{routing.BGPPeerPath, f},
	}}
}

// filterProbe is a chain used by a peer on both families, with one row of these fields first.
func filterProbe(name string, extra []row, fields ...any) probe {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "c",
			"out-filter", "c", "address-families", []any{"ipv4", "ipv6"})},
		{routing.FilterPath, m(append([]any{"chain", "c"}, fields...)...)},
		{routing.FilterPath, m("chain", "c", "action", "accept")},
	}
	return probe{name: "filter-" + name, rows: append(rows, extra...)}
}

// ospfProbe is an instance of a version with a backbone and one interface row of these settings.
func ospfProbe(name, version string, inst []any, iface ...any) probe {
	i := m(append([]any{"name", "o", "version", version, "router-id", "192.0.2.1"}, inst...)...)
	f := m("area", rid(1), "interfaces", []any{"eth1"})
	for k, v := range m(iface...) {
		f[k] = v
	}
	return probe{name: "ospf" + version + "-" + name, rows: []row{
		{routing.OSPFInstancePath, i},
		{routing.OSPFAreaPath, m("name", "bb", "instance", rid(0), "area-id", "0")},
		{routing.OSPFInterfacePath, f},
	}}
}

func probes() []probe {
	l := []any{"64500:1"}
	var ps []probe
	ps = append(ps,
		bgpProbe("minimal"),
		bgpProbe("ipv6-peer", "remote-address", "2001:db8::2"),
		bgpProbe("both-families", "address-families", []any{"ipv4", "ipv6"}),
		bgpProbe("link-local", "remote-address", "fe80::2%eth1"),
		bgpProbe("source-interface", "source-interface", "wan0", "onlink", true),
		bgpProbe("local-address-ports", "local-address", "192.0.2.1", "local-port", 1179, "remote-port", 1179),
		bgpProbe("md5-password", "password", sec),
		bgpProbe("multihop-ttl", "multihop", "yes", "ttl", 3),
		bgpProbe("direct-ttl-security", "multihop", "no", "ttl-security", true),
		bgpProbe("timers", "hold-time", 9, "keepalive-time", 3, "min-hold-time", 3, "min-keepalive-time", 1, "send-hold-time", 18,
			"startup-hold-time", 60, "connect-retry", 30, "connect-delay", 2, "error-wait-time", "30,120", "error-forget-time", 60),
		bgpProbe("hold-time-zero", "hold-time", 0),
		bgpProbe("disable-after", "disable-after-error", true, "disable-after-cease", []any{"admin-shutdown", "prefix-limit", "peer-deconfigured",
			"admin-reset", "connection-rejected", "configuration-change", "connection-collision", "out-of-resources"}),
		bgpProbe("disable-after-cease-all", "disable-after-cease", []any{"all"}),
		bgpProbe("binds-links", "local-address", "192.0.2.1", "strict-bind", true, "free-bind", true, "check-link", "no", "passive", true),
		bgpProbe("tx-size-warning", "tx-size-warning", "8M"),
		bgpProbe("bfd-on", "use-bfd", "yes"),
		bgpProbe("bfd-graceful-options", "use-bfd", "graceful", "bfd-min-rx", "200ms", "bfd-min-tx", "200ms", "bfd-idle-tx", "1s",
			"bfd-multiplier", 4, "bfd-passive", true),
		bgpProbe("graceful-restart-yes", "graceful-restart", "yes", "graceful-restart-time", 60, "require-graceful-restart", true,
			"min-graceful-restart-time", 10, "max-graceful-restart-time", 90),
		bgpProbe("graceful-restart-no", "graceful-restart", "no"),
		bgpProbe("llgr", "long-lived-graceful-restart", "yes", "long-lived-stale-time", 600, "require-long-lived-graceful-restart", true,
			"min-long-lived-stale-time", 10, "max-long-lived-stale-time", 900),
		bgpProbe("llgr-aware", "long-lived-graceful-restart", "aware"),
		bgpProbe("role-provider", "role", "provider", "require-role", true),
		bgpProbe("role-rs-client", "role", "rs-client"),
		bgpProbe("role-rs-server", "role", "rs-server"),
		bgpProbe("allow-as-in", "allow-as-in", 2, "allow-as-sets", true, "enforce-first-as", false),
		bgpProbe("allow-as-in-any", "allow-as-in", "any"),
		bgpProbe("capabilities", "route-refresh", false, "enhanced-route-refresh", false, "enable-as4", true, "capabilities", true,
			"interpret-communities", false, "advertise-hostname", true, "extended-messages", true, "require-extended-messages", true),
		bgpProbe("local-pref-med", "default-local-pref", 50, "allow-local-pref", true, "default-med", 10, "allow-med", true,
			"input-local-pref", 200, "output-med", 5),
		bgpProbe("route-server-client", "route-server-client", true),
		bgpProbe("nexthop-v4", "next-hop-self", "yes", "next-hop-address", []any{"192.0.2.1"}, "gateway-mode", "direct", "extended-next-hop", true),
		bgpProbe("nexthop-ebgp-keep", "next-hop-self", "ebgp", "next-hop-keep", "ibgp"),
		bgpProbe("nexthop-v6", "remote-address", "2001:db8::2", "next-hop-prefer", "local", "link-local-next-hop-format", "single",
			"next-hop-address", []any{"2001:db8::1"}),
		bgpProbe("nexthop-v6-double", "remote-address", "2001:db8::2", "link-local-next-hop-format", "double"),
		bgpProbe("add-paths", "add-paths", "yes", "require-add-paths", true, "family-mandatory", []any{"ipv4"}),
		bgpProbe("add-paths-tx", "add-paths", "tx"),
		bgpProbe("limits-each-action", "input-limit", 100, "input-limit-action", "warn", "receive-limit", 200, "receive-limit-action", "block",
			"export-limit", 50, "export-limit-action", "restart"),
		bgpProbe("receive-limit-none", "receive-limit", "none", "receive-limit-ipv6", "none"),
		bgpProbe("tables-off", "import-table", false, "export-table", false, "keep-filtered", false),
		bgpProbe("network", "network", []any{"198.51.100.8/29"}, "network-blackhole", true, "address-families", []any{"ipv4", "ipv6"}),
		bgpProbe("network-no-route", "network", []any{"198.51.100.8/29", "2001:db8:1000::/48"}, "network-require-route", false,
			"address-families", []any{"ipv4", "ipv6"}),
		bgpProbe("default-originate-always", "default-originate", "always", "address-families", []any{"ipv4", "ipv6"}),
		bgpProbe("default-originate-if-installed", "default-originate", "if-installed"),
		bgpProbe("redistribute", "redistribute", []any{"connected", "static", "ospf", "bgp", "dhcp", "ppp", "slaac", "addon"}),
		bgpProbe("blackhole", "network", []any{"198.51.100.8/29"}, "blackhole-communities", []any{"64500:666"}, "accept-blackhole", true),
		bgpProbe("guard-parts", "guard-special-purpose", false, "guard-own-prefixes", false, "guard-private-as", "yes",
			"scrub-own-communities", "yes", "keep-own-communities", []any{"64512:100"}, "keep-own-large-communities", []any{"64512:1:2"}, "honour-graceful-shutdown", false,
			"max-prefix-length", 25, "max-prefix-length-ipv6", 64),
		bgpProbe("guard-off", "guard", false),
		bgpProbe("output", "output-prepend", 2, "output-communities", []any{"64512:1", "no-export"}, "output-large-communities", []any{"64512:1:2"},
			"output-ext-communities", []any{"rt:64512:1", "ro:192.0.2.1:7"}, "remove-private-as", true, "as-override", true),
		bgpProbe("debug", "debug", []any{"states", "routes", "filters", "interfaces", "events", "packets"}),
		bgpProbe("ibgp", "remote-as", "internal", "in-filter", "in", "route-reflector-client", true, "cluster-id", "192.0.2.1",
			"next-hop-keep", "yes", "gateway-mode", "recursive", "igp-table", "main"),
		bgpProbe("external-word", "remote-as", "external"),
		bgpProbe("rov", "rov", "yes"),
	)
	// The peer's instance and template variants.
	ps = append(ps,
		probe{name: "bgp-template", rows: []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1", "confederation", 65000, "med-metric", true,
				"deterministic-med", true, "igp-metric", false, "prefer-older", true, "ignore-as-path-len", true, "cluster-id", "192.0.2.1")},
			{routing.FilterPath, m("chain", "in", "action", "accept")},
			{routing.BGPTemplatePath, m("name", "t", "instance", rid(0), "hold-time", 9, "use-bfd", "yes", "in-filter", "in")},
			{routing.BGPPeerPath, m("name", "p", "template", rid(2), "remote-address", "192.0.2.2", "remote-as", 64500, "confederation-member", true)},
		}},
		probe{name: "bgp-own-table-multipath", rows: []row{
			{routing.Table.Path, m("name", "isp", "multipath", true, "multipath-limit", 4, "scan-time", 30, "netlink-rx-buffer", "16M")},
			{routing.BGPInstancePath, m("name", "edge", "as", 64512, "router-id", "192.0.2.1", "routing-table", rid(0))},
			{routing.FilterPath, m("chain", "in", "action", "accept")},
			{routing.BGPPeerPath, m("name", "p", "instance", rid(1), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")},
		}},
	)
	gs := bgpProbe("graceful-shutdown")
	gs.in = func(in *Input) { in.GracefulShutdown = true }
	cd := bgpProbe("check-down-disabled", "check", rid(3))
	cd.rows = append(cd.rows, row{"/routing/check", m("name", "c", "target", "192.0.2.99")})
	cd.in = func(in *Input) { in.ChecksDown = map[string]bool{rid(3): true} }
	ll := bgpProbe("peer-link-local-ppp", "remote-address", "peer%ppp0")
	ll.rows = append(ll.rows, row{"/interface/ethernet", m("name", "eth1", "default-name", "eth1")},
		row{"/interface/pppoe-client", m("name", "ppp0", "interface", "eth1", "user", "u")})
	ll.in = func(in *Input) { in.PeerLinkLocal = map[string]string{"ppp0": "fe80::2"} }
	ps = append(ps, gs, cd, ll)
	ps = append(ps, probe{name: "bird-global", rows: []row{
		{routing.BirdPath, m("router-id", "192.0.2.9", "hostname", "edge1", "threads", 2, "thread-max-latency", "500ms", "thread-min-time", "5ms",
			"thread-max-time", "200ms", "thread-wakeup-time", "60s", "graceful-restart-wait", 120, "watchdog-warning", "2s", "watchdog-timeout", "0s",
			"debug", []any{"states"})},
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "action", "accept")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(1), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")},
	}}, probe{name: "bird-router-id-generated", rows: []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "action", "accept")},
		{routing.BGPPeerPath, m("name", "p", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")},
	}})

	// Filters: one probe per match and per setting, each used on both families and both directions.
	rpki := []row{{routing.RPKIPath, m("name", "c", "remote", "192.0.2.50")}}
	lists := []row{
		{routing.PrefixListPath, m("name", "pl", "prefixes", []any{"198.51.100.0/24{24,28}", "2001:db8:2000::/36+", "203.0.113.0/24-"})},
		{routing.CommunityListPath, m("name", "cl", "communities", []any{"64500:*", "no-export"}, "large-communities", []any{"64500:1:*"},
			"ext-communities", []any{"rt:64500:10"})},
		{routing.ASPathListPath, m("name", "al", "patterns", []any{"_64501$", "[= 64500 * =]", "^$"})},
	}
	for _, f := range [][]any{
		{"match-prefix", []any{"192.0.2.0/24+", "2001:db8::/32{32,48}", "0.0.0.0/0", "::/0"}},
		{"match-prefix-length", "24-28"},
		{"match-as-path", "^64500_._64502$"}, {"match-as-path", "^64500+_"}, {"match-as-path", "^$"},
		{"match-as-path-mask", "[= * 64501 ? 64502..64510 =]"},
		{"match-as-path-length", "1-10"}, {"match-first-as", []any{64500, 64501}}, {"match-origin-as", []any{64500}},
		{"match-community", []any{"64500:1", "64500:*", "no-export", "graceful-shutdown"}},
		{"match-community", l, "match-community-mode", "all"}, {"match-community", l, "match-community-mode", "exact"},
		{"match-large-community", []any{"64500:1:2", "64500:*:*"}}, {"match-ext-community", []any{"rt:64500:10", "ro:192.0.2.1:5"}},
		{"match-next-hop", []any{"192.0.2.1", "2001:db8::/32"}}, {"match-gateway", []any{"192.0.2.0/24", "2001:db8::1"}},
		{"match-origin", "egp"}, {"match-local-pref", "100-200"}, {"match-med", "0"},
		{"match-protocol", []any{"bgp", "ospf", "ospf-ia", "ospf-ext1", "ospf-ext2", "static", "connected"}},
		{"match-kernel-origin", []any{"static", "ppp", "dhcp", "slaac", "addon"}},
		{"match-route-type", "blackhole"}, {"match-interface", []any{"wan0", "ppp0"}}, {"match-peer", []any{"p"}},
		{"match-ospf-metric", "1-100"}, {"match-ospf-tag", 3}, {"match-tag", 9},
		{"match-invert", true, "match-prefix", []any{"192.0.2.0/24"}},
		{"set-local-pref", 200}, {"set-med", 5}, {"set-prepend", 2}, {"set-prepend-as", []any{64512, 64513}}, {"set-path-delete", []any{64999}},
		{"add-community", []any{"64512:1", "no-export"}}, {"remove-community", []any{"64500:*"}}, {"set-community", []any{"64512:1"}},
		{"add-large-community", []any{"64512:1:1"}}, {"remove-large-community", []any{"64500:*:*"}}, {"set-large-community", []any{"64512:1:1"}},
		{"add-ext-community", []any{"rt:64512:1"}}, {"remove-ext-community", []any{"rt:64500:*"}}, {"set-ext-community", []any{"rt:64512:9"}},
		{"set-next-hop", "192.0.2.9"}, {"set-next-hop", "2001:db8::9"}, {"set-pref-src", "192.0.2.1"}, {"set-pref-src", "2001:db8::1"},
		{"set-distance", 30}, {"set-origin", "incomplete"}, {"set-weight", 3}, {"set-route-type", "unreachable"}, {"set-tag", 5},
		{"set-ospf-metric1", 10}, {"set-ospf-metric2", 20}, {"set-ospf-tag", 4},
		{"set-mtu", 1400}, {"set-advmss", 1360}, {"set-window", 65535}, {"set-rtt", "10ms"}, {"set-rttvar", "5ms"}, {"set-ssthresh", 10},
		{"set-cwnd", 10}, {"set-reordering", 3}, {"set-hoplimit", 64}, {"set-rto-min", "200ms"}, {"set-initcwnd", 10}, {"set-initrwnd", 10},
		{"set-quickack", true}, {"set-fastopen-no-cookie", true}, {"set-congctl", "cubic"}, {"set-ecn", true}, {"set-realm", 3},
		{"set-kernel-scope", "site"}, {"set-lock", []any{"mtu", "window", "rtt", "rttvar", "ssthresh", "cwnd", "advmss", "reordering", "hoplimit", "initcwnd", "initrwnd", "rto-min"}},
		{"action", "reject"}, {"action", "continue"}, {"action", "return"}, {"default-action", "accept"},
	} {
		name := strings.TrimPrefix(fmt.Sprint(f[0]), "match-")
		if len(f) > 2 {
			name += "-" + strings.ReplaceAll(fmt.Sprint(f[len(f)-1]), " ", "")
		} else if s, ok := f[1].(string); ok && (f[0] == "match-as-path" || f[0] == "action" || f[0] == "set-next-hop" || f[0] == "set-pref-src") {
			name += "-" + regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(s, "")
		}
		name = strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(name), "-"), "-")
		ps = append(ps, filterProbe(name, nil, f...))
	}
	ps = append(ps,
		filterProbe("match-rpki", rpki, "match-rpki", "invalid"),
		filterProbe("lists", lists, "match-prefix-list", []any{"pl"}, "match-community-list", []any{"cl"}, "match-as-path-list", []any{"al"},
			"remove-community-list", []any{"cl"}),
		filterProbe("jump", []row{{routing.FilterPath, m("chain", "d", "set-tag", 1, "action", "return")}}, "action", "jump", "jump-target", "d"),
		filterProbe("raw", nil, "action", "raw", "raw", "if net.len > 30 then reject;\nbgp_local_pref = 7;"),
	)

	// OSPF, both versions, with what each takes.
	ps = append(ps,
		ospfProbe("minimal", "2", nil), ospfProbe("minimal", "3", nil),
		ospfProbe("v3-ipv4-af", "3", []any{"address-family", "ipv4", "instance-id", 64}),
		ospfProbe("instance-options", "2", []any{"rfc1583-compat", true, "stub-router", true, "tick", 2, "ecmp", false, "merge-external", true,
			"graceful-restart", "yes", "graceful-restart-time", 60, "instance-id", 3, "passive-default", true, "debug", []any{"states"}}),
		ospfProbe("instance-options", "3", []any{"rfc5838", false, "ecmp-limit", 4, "graceful-restart", "no", "instance-id", 5}),
		ospfProbe("redistribute-type1", "2", []any{"redistribute", []any{"connected", "static", "bgp", "dhcp", "ppp", "slaac", "addon"},
			"redistribute-metric", 100, "redistribute-metric-type", "1", "redistribute-tag", 7, "originate-default", "always"}),
		ospfProbe("redistribute-type2", "3", []any{"redistribute", []any{"static"}, "originate-default", "if-installed"}),
		ospfProbe("iface-timers", "2", nil, "cost", 20, "priority", 0, "hello-interval", 5, "dead-interval", 20, "retransmit-interval", 3,
			"transmit-delay", 2, "wait-interval", 20, "poll-interval", 30, "ecmp-weight", 2, "check-link", false),
		ospfProbe("iface-timers", "3", nil, "cost", 20, "priority", 0, "hello-interval", 5, "dead-interval", 20, "retransmit-interval", 3),
		ospfProbe("type-broadcast", "2", nil, "type", "broadcast"), ospfProbe("type-ptp", "2", nil, "type", "ptp"),
		ospfProbe("type-ptp", "3", nil, "type", "ptp", "link-lsa-suppression", true),
		ospfProbe("type-nbma", "2", nil, "type", "nbma", "neighbors", []any{"192.0.2.66 eligible", "192.0.2.67"}, "strict-nonbroadcast", true),
		ospfProbe("type-ptmp", "3", nil, "type", "ptmp", "neighbors", []any{"fe80::2", "fe80::3"}),
		ospfProbe("networks", "2", nil, "networks", []any{"192.0.2.0/26", "198.51.100.0/24"}, "instance-id", 1),
		ospfProbe("v2-only", "2", nil, "real-broadcast", true, "ptp-netmask", "yes", "ptp-address", "no"),
		ospfProbe("passive", "2", nil, "passive", "yes"), ospfProbe("passive", "3", nil, "passive", "yes"),
		ospfProbe("bfd-ttl-rx", "2", nil, "use-bfd", true, "ttl-security", "yes", "rx-buffer", "large", "tx-length", 1400, "tx-class", 46),
		ospfProbe("ttl-tx-only-rx-size", "3", nil, "ttl-security", "tx-only", "rx-buffer", 2048),
		ospfProbe("auth-simple", "2", nil, "auth", "simple", "auth-key", sec),
		ospfProbe("auth-keyed-md5", "2", nil, "auth", "keyed-md5", "auth-key", sec, "auth-id", 5),
		ospfProbe("auth-keyed-sha1", "2", nil, "auth", "keyed-sha1", "auth-key", sec),
		ospfProbe("auth-hmac-sha256", "2", nil, "auth", "hmac-sha256", "auth-key", sec),
		ospfProbe("auth-hmac-sha512", "3", nil, "auth", "hmac-sha512", "auth-key", sec),
		ospfProbe("auth-hmac-sha1", "3", nil, "auth", "hmac-sha1", "auth-key", sec),
		ospfProbe("auth-hmac-sha384", "3", nil, "auth", "hmac-sha384", "auth-key", sec),
		ospfProbe("interface-patterns", "2", nil, "interfaces", []any{"eth*", "gre?", "-gre9"}),
	)
	keys := ospfProbe("extra-keys", "2", nil, "auth", "hmac-sha256", "auth-key", sec)
	keys.rows = append(keys.rows, row{routing.OSPFAuthKeyPath, m("interface", rid(2), "key-id", 4, "key", sec, "algorithm", "hmac-sha512",
		"generate-from", "2027-01-01 00:00:00", "generate-to", "2028-01-01", "accept-from", "2026-12-01 00:00:00", "accept-to", "2028-02-01 00:00:00")})
	ps = append(ps, keys)
	area := func(name, version string, a ...any) probe {
		p := ospfProbe(name, version, nil)
		p.rows = append(p.rows, row{routing.OSPFAreaPath, m(append([]any{"name", "a1", "instance", rid(0), "area-id", "0.0.0.1"}, a...)...)},
			row{routing.OSPFInterfacePath, m("area", rid(3), "interfaces", []any{"eth2"})})
		return p
	}
	ps = append(ps,
		area("area-stub", "2", "type", "stub", "default-cost", 5),
		area("area-totally-stubby", "3", "type", "stub", "no-summaries", true),
		area("area-nssa", "2", "type", "nssa", "default-cost", 10, "nssa-translator", "yes", "nssa-translator-stability", 30,
			"external-ranges", []any{"172.16.0.0/12 tag 5", "10.1.0.0/16 hidden"}),
		area("area-nssa-default", "2", "type", "nssa", "default-nssa", true, "default-cost2", 20),
		area("area-ranges-stubnets", "2", "ranges", []any{"192.0.2.0/24", "10.0.0.0/8 hidden"},
			"stubnets", []any{"192.0.2.128/25 hidden summary cost 10", "198.51.100.0/24"}),
		area("area-ranges", "3", "ranges", []any{"2001:db8::/32", "2001:db8:1::/48 hidden"}),
	)
	vl := area("virtual-link", "2")
	vl.rows = append(vl.rows, row{routing.OSPFInterfacePath, m("area", rid(1), "vlink-neighbor-id", "192.0.2.200", "vlink-transit-area", rid(3),
		"auth", "hmac-sha256", "auth-key", sec, "hello-interval", 10, "dead-interval", 40)})
	vl6 := area("virtual-link", "3")
	vl6.rows = append(vl6.rows, row{routing.OSPFInterfacePath, m("area", rid(1), "vlink-neighbor-id", "192.0.2.200", "vlink-transit-area", rid(3))})
	ps = append(ps, vl, vl6)

	// BFD.
	bfd := func(name string, b ...row) probe {
		return probe{name: "bfd-" + name, rows: b}
	}
	ps = append(ps,
		bfd("interface", row{routing.BFDPath, m("name", "w", "interfaces", []any{"wan*", "ppp0"}, "min-rx", "200ms", "min-tx", "150ms",
			"idle-tx", "2s", "multiplier", 5, "passive", true)}),
		bfd("interface-all", row{routing.BFDPath, m("name", "w")}),
		bfd("multihop", row{routing.BFDPath, m("name", "m", "scope", "multihop", "min-rx", "500ms")}),
		bfd("neighbors", row{routing.BFDPath, m("name", "a", "scope", "neighbor", "neighbor-address", "192.0.2.77", "neighbor-interface", "eth1")},
			row{routing.BFDPath, m("name", "b", "scope", "neighbor", "neighbor-address", "2001:db8::77", "neighbor-local-address", "2001:db8::1",
				"neighbor-multihop", true)},
			row{routing.BFDPath, m("name", "c", "scope", "neighbor", "neighbor-address", "fe80::77", "neighbor-interface", "eth1")}),
		bfd("protocol-options", row{routing.BirdPath, m("bfd-accept", []any{"ipv4", "ipv6", "direct", "multihop"}, "bfd-strict-bind", true,
			"bfd-zero-udp6-checksum-rx", true)}, row{routing.BFDPath, m("name", "w")}),
	)
	for _, a := range []string{"simple", "keyed-md5", "keyed-sha1", "meticulous-keyed-md5", "meticulous-keyed-sha1"} {
		ps = append(ps, bfd("auth-"+a, row{routing.BFDPath, m("name", "w", "authentication", a, "password", sec, "password-id", 3)}))
	}
	ps = append(ps, bfd("only-from-bgp", bgpProbe("x", "use-bfd", "yes").rows...))

	// RPKI and ROAs.
	ps = append(ps,
		probe{name: "rpki-minimal", rows: []row{{routing.RPKIPath, m("name", "c", "remote", "192.0.2.50")}}},
		probe{name: "rpki-hostname-options", rows: []row{{routing.RPKIPath, m("name", "c", "remote", "rpki.example.test", "port", 8282,
			"local-address", "192.0.2.1", "refresh", 600, "retry", 300, "expire", 3600, "min-version", 1, "max-version", 2, "ignore-max-length", true)}}},
		probe{name: "rpki-keep", rows: []row{{routing.RPKIPath, m("name", "c", "remote", "2001:db8::50", "refresh-keep", true, "retry-keep", true, "expire-keep", true)}}},
		probe{name: "rpki-md5", rows: []row{{routing.RPKIPath, m("name", "c", "remote", "192.0.2.50", "authentication", "md5", "password", sec)}}},
		probe{name: "rpki-two-caches-roas", rows: []row{{routing.RPKIPath, m("name", "c", "remote", "192.0.2.50")},
			{routing.RPKIPath, m("name", "d", "remote", "192.0.2.51")},
			{routing.ROAPath, m("prefix", "198.51.100.0/24", "max-length", 29, "as", 64512)},
			{routing.ROAPath, m("prefix", "2001:db8:1000::/48", "as", 64512)}}},
	)
	// An HA pair's interface with IPv6 VIPs: the device protocol's preferred addresses.
	ps = append(ps, probe{name: "device-ha-preferred", rows: haPreferredRows(), in: func(in *Input) {
		in.LinkLocals = map[string][]string{"lan0": {"fe80::1", "fe80::200:ff:fe00:2"}}
	}})
	return ps
}

// The controls must fail: if they pass, the loop isn't reading bird -p's answer.
var probeControls = map[string]string{
	"control-must-fail-syntax-error.conf":    "router id 192.0.2.254;\nprotocol device d {\n",
	"control-must-fail-unknown-keyword.conf": "router id 192.0.2.254;\nfrobnicate yes;\n",
	"control-must-fail-keyword-as-symbol.conf": "router id 192.0.2.254;\nthread group worker { threads 1; default yes; };\n" +
		"filter f { if out then accept; reject; }\n",
}

func TestProbePack(t *testing.T) {
	want := map[string]string{}
	seen := map[string]bool{}
	for _, p := range probes() {
		name := "probe-" + p.name + ".conf"
		if seen[name] {
			t.Fatalf("two probes named %s", name)
		}
		seen[name] = true
		in := Input{E: effective(t, p.rows...), ROSocket: "/run/flintwall/bird-ro.ctl"}
		if p.in != nil {
			p.in(&in)
		}
		out := Generate(in)
		for _, err := range out.Errors {
			t.Errorf("%s: %v", name, err)
		}
		if !out.Needed {
			t.Errorf("%s: nothing in it needs BIRD", name)
		}
		want[name] = "# " + name + ": made by internal/bird/conf's TestProbePack, -update to rewrite.\n" + fillPlaceholders(out.Text())
	}
	for name, text := range probeControls {
		want[name] = "# " + name + ": must fail bird -p.\n" + text
	}
	if *update {
		old, _ := filepath.Glob(filepath.Join(probeDir, "*.conf"))
		for _, f := range old {
			os.Remove(f)
		}
		os.MkdirAll(probeDir, 0o755)
		for name, text := range want {
			if err := os.WriteFile(filepath.Join(probeDir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(probeDir, "*.conf"))
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
		data, _ := os.ReadFile(f)
		if want[filepath.Base(f)] != string(data) {
			t.Errorf("%s isn't what the generator writes now, or isn't one of the probes: run with -update", filepath.Base(f))
		}
	}
	sort.Strings(names)
	if len(names) != len(want) {
		t.Errorf("%d probe files, %d probes: run with -update", len(names), len(want))
	}
	t.Logf("%d probes, %d of them controls", len(want), len(probeControls))
}
