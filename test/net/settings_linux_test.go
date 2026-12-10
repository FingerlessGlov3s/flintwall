//go:build linux

package nettest

import (
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// show turns a value from ip -j into text, the way a person would read it.
func show(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = show(e)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		b, _ := json.Marshal(x)
		return string(b)
	}
	return fmt.Sprint(v)
}

// reader reads one value from the kernel, by a route that has nothing to do with the
// product's own code.
type reader func(b *Box, name string) string

func data(key string) reader {
	return func(b *Box, name string) string {
		info, _ := b.NS.LinkJSON(name)["linkinfo"].(map[string]any)
		d, _ := info["info_data"].(map[string]any)
		return show(d[key])
	}
}

func slaveData(key string) reader {
	return func(b *Box, name string) string {
		info, _ := b.NS.LinkJSON(name)["linkinfo"].(map[string]any)
		d, _ := info["info_slave_data"].(map[string]any)
		return show(d[key])
	}
}

func link(key string) reader {
	return func(b *Box, name string) string { return show(b.NS.LinkJSON(name)[key]) }
}

func flagged(flag string) reader {
	return func(b *Box, name string) string {
		for _, f := range b.NS.LinkJSON(name)["flags"].([]any) {
			if f == flag {
				return "yes"
			}
		}
		return "no"
	}
}

func hasFlag(key, word string) reader {
	return func(b *Box, name string) string {
		info, _ := b.NS.LinkJSON(name)["linkinfo"].(map[string]any)
		d, _ := info["info_data"].(map[string]any)
		if strings.Contains(show(d[key]), word) {
			return "yes"
		}
		return "no"
	}
}

func sysctl(pattern string) reader {
	return func(b *Box, name string) string {
		return b.NS.Sysctl(strings.ReplaceAll(pattern, "%s", name))
	}
}

func wgShow(what string) reader {
	return func(b *Box, name string) string {
		return strings.TrimSpace(b.NS.Run("wg", "show", name, what))
	}
}

func ethtool(flag, line string) reader {
	return func(b *Box, name string) string {
		for _, l := range strings.Split(b.NS.Run("ethtool", flag, name), "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, line+":"); ok {
				return strings.Fields(v + " x")[0]
			}
		}
		return ""
	}
}

// fieldCase sets one field, and reads the result from the kernel.
type fieldCase struct {
	field string
	value any
	read  reader
	want  string
	// also goes in the same commit, where the field can't be set alone.
	also obj
	// on reads something other than the row's own interface.
	on string
}

// group is one row of one object, and the fields set on it in turn.
type group struct {
	name  string // for the test's name
	path  string
	iface string // the interface the row makes or configures
	base  obj
	cases []fieldCase
	// extra prepares rows this one needs.
	extra func(x *Tx)
	// flappy says the carrier moves on its own here: a bond probing targets nobody answers.
	flappy bool
}

// notKernel lists fields with nothing to read back: each says why. Anything in the schema
// has to be either read back below or listed here, so a new field can't go untested.
var notKernel = map[string]string{
	"/ip/settings neighbor-gc-thresh1":                    "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ip/settings neighbor-gc-thresh2":                    "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ip/settings neighbor-gc-thresh3":                    "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ipv6/settings neighbor-gc-thresh1":                  "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ipv6/settings neighbor-gc-thresh2":                  "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ipv6/settings neighbor-gc-thresh3":                  "global to the kernel, so read back in TestNeighbourLimitsInTheRootNamespace",
	"/ipv6/settings neighbor-gc-stale-time":               "only the root namespace has the default table, so set, read back and set back in TestNeighbourLimitsInTheRootNamespace",
	"/ipv6/address comment":                               "kept by the control plane",
	"/ipv6/neighbor comment":                              "kept by the control plane",
	"/ipv6/settings/interface comment":                    "kept by the control plane",
	"/ipv6/address address":                               "read back in every address case",
	"/ipv6/address interface":                             "read back in every address case",
	"/ipv6/neighbor address":                              "read back in the neighbour case",
	"/ipv6/neighbor interface":                            "read back in the neighbour case",
	"/ipv6/settings/interface interface":                  "read back in every settings case",
	"/ip/settings management-from":                        "the boot record's addresses and routes kept or taken away, planned in TestBootAddressesPlan and TestBootRoutesPlan and held for a confirm in TestManagementFromAndDefaultsNeedAConfirm; the installer's record exists only on an installed box, so no lab VM has one to read back",
	"/ip/settings neighbor-gc-stale-time":                 "only the root namespace has the default table, so set, read back and set back in TestNeighbourLimitsInTheRootNamespace",
	"/interface/bridge/port comment":                      "kept by the control plane",
	"/interface/bridge/vlan comment":                      "kept by the control plane",
	"/interface/wireguard/peer comment":                   "kept by the control plane",
	"/interface/wireguard/peer name":                      "kept by the control plane",
	"/ip/address comment":                                 "kept by the control plane",
	"/ip/neighbor comment":                                "kept by the control plane",
	"/ip/settings/interface comment":                      "kept by the control plane",
	"/interface/ethernet default-name":                    "which row this is, read back by the row finding its port, in the ethernet group",
	"/interface/wireguard/peer endpoint-refresh":          "resolver schedule, tested by TestWireGuardHostnameEndpoint",
	"/interface/wireguard/peer endpoint-refresh-interval": "resolver schedule, tested by TestWireGuardHostnameEndpoint",
	"/interface/wireguard/peer endpoint-stale-after":      "resolver schedule, tested by TestWireGuardHostnameEndpoint",
	"/interface/bridge pvid":                              "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/port pvid":                         "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/port frame-types":                  "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/vlan bridge":                       "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/vlan vlan-ids":                     "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/vlan tagged":                       "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/vlan untagged":                     "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/vlan disabled":                     "read back by bridge vlan show, in TestBridgeVLANTable",
	"/interface/bridge/port disabled":                     "read back in TestBridgePortMembership",
	"/interface/bond slaves":                              "read back in TestEveryObjectComesUp and TestBondModes",
	"/interface/bridge/port interface":                    "read back in TestEveryObjectComesUp and TestBridgePortMembership",
	"/interface/bridge/port bridge":                       "read back in TestEveryObjectComesUp and TestBridgePortMembership",
	"/interface/wireguard/peer interface":                 "read back in TestWireGuardPeers",
	"/interface/wireguard/peer public-key":                "read back in TestWireGuardPeers",
	"/interface/wireguard/peer disabled":                  "read back in TestWireGuardPeers",
	"/interface/wireguard/peer responder":                 "read back in TestWireGuardPeers",
	"/interface/wireguard private-key":                    "read back in TestWireGuardRealSecret",
	"/interface/wireguard/peer preshared-key":             "read back in TestWireGuardRealSecret",
	"/interface/wireguard/peer endpoint-address":          "read back in TestWireGuardPeers",
	"/interface/wireguard/peer endpoint-port":             "read back in TestWireGuardPeers",
	"/interface/wireguard/peer allowed-address":           "read back in TestWireGuardPeers",
	"/interface/wireguard/peer persistent-keepalive":      "read back in TestWireGuardPeers",
	"/ip/address address":                                 "read back in every address case",
	"/ip/address interface":                               "read back in every address case",
	"/ip/neighbor address":                                "read back in the neighbour case",
	"/ip/neighbor interface":                              "read back in the neighbour case",
	"/ip/settings/interface interface":                    "read back in every settings case",
	"/interface/vxlan vtep":                               "read back with bridge fdb, in TestVXLANForwarding",
	"/interface/ethernet advertise":                       "read back in TestEthernetLinkModes, on an emulated e1000e",
	"/interface/ethernet speed":                           "read back in TestEthernetLinkModes, on an emulated e1000e",
	"/interface/ethernet duplex":                          "read back in TestEthernetLinkModes, on an emulated e1000e",
	"/interface/ethernet auto-negotiation":                "read back in TestEthernetLinkModes, on an emulated e1000e",
	"/interface/ethernet rx-flow-control":                 "read back in TestEthernetLinkModes, on an emulated e1000e",
	"/interface/ethernet tx-flow-control":                 "read back in TestEthernetLinkModes, on an emulated e1000e",
}

// refused lists fields that can't take effect yet, each with a value and the rule that
// refuses it. T-APPLY-4 can't read these back, so it checks instead that they aren't
// accepted and ignored.
var refused = []struct {
	path, field string
	base        obj
	value       any
	rule        string
}{
	{"/ipv6/address", "from-pool", obj{"address": "2001:db8:77::1/64", "interface": "lo"}, "pool1", "no-such-pool"},
	{"/ip/route", "vrf", obj{"dst-address": "192.0.2.0/24", "type": "blackhole"}, "tenant1", "no-such-vrf"},
	{"/ipv6/route", "vrf", obj{"dst-address": "2001:db8:70::/48", "type": "blackhole"}, "tenant1", "no-such-vrf"},
	{"/routing/rule", "vrf", obj{"action": "blackhole", "src-address": "192.0.2.0/24"}, "tenant1", "no-such-vrf"},
	{"/routing/check", "vrf", obj{"name": "rc1", "target": "192.0.2.1"}, "tenant1", "no-such-vrf"},
	{"/ip/route", "check-gateway", obj{"dst-address": "192.0.2.0/24", "gateway": []string{"198.51.100.1"}}, "bfd", "needs-bfd"},
	{"/ip/route", "check-gateway", obj{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.1"}}, "arp", "not-built"},
	{"/routing/check", "target", obj{"name": "rc2", "type": "http"}, "probe.example.test", "needs-dns"},
	{"/routing/check", "http-tls-ca", obj{"name": "rc3", "type": "http", "target": "192.0.2.1"}, "mine", "no-such-certificate"},
	{"/ipv6/address", "subnet-id", obj{"address": "2001:db8:78::1/64", "interface": "lo"}, "10", "needs-from-pool"},
	{"/interface/bond", "lacp-strict", obj{"name": "rb1", "mode": "802.3ad", "slaves": []string{"nosuch1"}}, true, "no-kernel-support"},
}

func bondBase(mode string, members ...string) obj {
	return obj{"name": "b" + strings.ReplaceAll(mode, "-", "")[:6], "mode": mode, "slaves": members}
}

func tunnelCases(bool) []fieldCase {
	return []fieldCase{
		{field: "ttl", value: 42, read: data("ttl"), want: "42"},
		{field: "dscp", value: 10, read: data("tos"), want: "0x28"},
		{field: "fwmark", value: 7, read: data("fwmark"), want: "0x7"},
		{field: "mtu", value: 1300, read: link("mtu"), want: "1300"},
		{field: "comment", value: "note", read: link("ifalias"), want: "note"},
		{field: "disabled", value: true, read: flagged("UP"), want: "no"},
		{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
	}
}

func settingGroups() []group {
	return []group{
		{name: "vlan", path: "/interface/vlan", iface: "tv10", base: obj{"name": "tv10", "vlan-id": 10, "parent": "tp1"},
			// The parent, and the one the "parent" case moves it to, each need an interface row.
			extra: func(x *Tx) {
				x.Add("/interface/ethernet", obj{"default-name": "tp1"})
				x.Add("/interface/ethernet", obj{"default-name": "tp2"})
			},
			cases: append([]fieldCase{
				{field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
				{field: "loose-binding", value: true, read: hasFlag("flags", "LOOSE_BINDING"), want: "yes"},
				{field: "reorder-hdr", value: false, read: hasFlag("flags", "REORDER_HDR"), want: "no"},
				{field: "comment", value: "note", read: link("ifalias"), want: "note"},
				{field: "disabled", value: true, read: flagged("UP"), want: "no"},
				{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
				{field: "vlan-id", value: 11, read: data("id"), want: "11"},
				{field: "protocol", value: "802.1ad", read: data("protocol"), want: "802.1ad"},
				{field: "parent", value: "tp2", read: link("link"), want: "tp2"},
				{field: "name", value: "tv11", read: data("id"), want: "11", on: "tv11"},
			}, arpCases()...)},
		{name: "loopback", path: "/interface/loopback", iface: "tlo", base: obj{"name": "tlo"}, cases: []fieldCase{
			{field: "mtu", value: 9000, read: link("mtu"), want: "9000"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "tlo2", read: link("ifname"), want: "tlo2", on: "tlo2"},
		}},
		{name: "bridge", path: "/interface/bridge", iface: "tbr", base: obj{"name": "tbr"}, cases: append([]fieldCase{
			{field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
			{field: "forward-delay", value: "20s", read: data("forward_delay"), want: "2000"},
			{field: "hello-time", value: "3s", read: data("hello_time"), want: "300"},
			{field: "max-message-age", value: "25s", read: data("max_age"), want: "2500"},
			{field: "priority", value: 4096, read: data("priority"), want: "4096"},
			{field: "ageing-time", value: "10m", read: data("ageing_time"), want: "60000"},
			{field: "protocol-mode", value: "stp", read: data("stp_state"), want: "1"},
			{field: "protocol-mode", value: "none", read: data("stp_state"), want: "0"},
			{field: "igmp-snooping", value: true, read: data("mcast_snooping"), want: "1"},
			{field: "vlan-filtering", value: true, read: data("vlan_filtering"), want: "1"},
			{field: "admin-mac", value: "02:00:00:00:00:77", also: obj{"auto-mac": false}, read: link("address"), want: "02:00:00:00:00:77"},
			{field: "auto-mac", value: true, also: obj{"admin-mac": nil}, read: flagged("UP"), want: "yes"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "tbr2", read: link("ifname"), want: "tbr2", on: "tbr2"},
		}, arpCases()...)},
		{name: "bridge-port", path: "/interface/bridge/port", iface: "tp3", base: obj{"interface": "tp3", "bridge": "tbp"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tbp"}) },
			cases: []fieldCase{
				{field: "priority", value: 64, read: slaveData("priority"), want: "16"},
				{field: "path-cost", value: 77, read: slaveData("cost"), want: "77"},
				{field: "learn", value: false, read: slaveData("learning"), want: "false"},
				{field: "unknown-unicast-flood", value: false, read: slaveData("flood"), want: "false"},
				{field: "unknown-multicast-flood", value: false, read: slaveData("mcast_flood"), want: "false"},
				{field: "broadcast-flood", value: false, read: slaveData("bcast_flood"), want: "false"},
				{field: "hairpin", value: true, read: slaveData("hairpin"), want: "true"},
				{field: "bpdu-guard", value: true, read: slaveData("guard"), want: "true"},
			}},
		{name: "bond-active-backup", path: "/interface/bond", iface: "bab", base: obj{"name": "bab", "mode": "active-backup", "slaves": []string{"tp4", "tp5"}}, cases: []fieldCase{
			{field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
			{field: "mtu", value: 1400, read: link("mtu"), want: "1400", on: "tp4"},
			{field: "mac-address", value: "02:00:00:00:00:44", read: link("address"), want: "02:00:00:00:00:44"},
			{field: "miimon", value: "200ms", read: data("miimon"), want: "200"},
			{field: "up-delay", value: "400ms", read: data("updelay"), want: "400"},
			{field: "down-delay", value: "600ms", read: data("downdelay"), want: "600"},
			{field: "min-links", value: 1, read: data("min_links"), want: "1"},
			{field: "primary", value: "tp5", read: data("primary"), want: "tp5"},
			{field: "primary-reselect", value: "better", read: data("primary_reselect"), want: "better"},
			{field: "all-slaves-active", value: true, read: data("all_slaves_active"), want: "1"},
			{field: "peer-notifications", value: 3, read: data("num_peer_notif"), want: "3"},
			{field: "peer-notif-delay", value: "400ms", read: data("peer_notify_delay"), want: "400"},
			{field: "member-prio", value: []string{"tp4=5"}, read: slaveData("prio"), want: "5", on: "tp4"},
			{field: "arp", value: "no", read: flagged("NOARP"), want: "yes"},
			{field: "arp", value: "yes", read: flagged("NOARP"), want: "no"},
			{field: "arp", value: "proxy-arp", read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "1"},
			{field: "arp", value: "local-proxy-arp", read: sysctl("net.ipv4.conf.%s.proxy_arp_pvlan"), want: "1"},
			{field: "arp", value: "yes", read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "0"},
			{field: "arp-timeout", value: "1m", read: sysctl("net.ipv4.neigh.%s.base_reachable_time_ms"), want: "60000"},
			{field: "arp-timeout", value: "1m", read: sysctl("net.ipv6.neigh.%s.base_reachable_time_ms"), want: "60000"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "bab2", read: data("mode"), want: "active-backup", on: "bab2"},
		}},
		{name: "bond-arp", flappy: true, path: "/interface/bond", iface: "barp", base: obj{"name": "barp", "mode": "active-backup", "slaves": []string{"tp6"},
			"miimon": "0s", "link-monitoring": "arp", "arp-interval": "250ms", "arp-ip-targets": []string{"192.0.2.1"}}, cases: []fieldCase{
			{field: "arp-interval", value: "300ms", read: data("arp_interval"), want: "300"},
			{field: "link-monitoring", value: "arp", read: data("miimon"), want: "0"},
			{field: "arp-ip-targets", value: []string{"192.0.2.1", "192.0.2.2"}, read: data("arp_ip_target"), want: "192.0.2.1,192.0.2.2"},
			{field: "ns-ip6-targets", value: []string{"2001:db8::9"}, read: data("ns_ip6_target"), want: "2001:db8::9"},
			{field: "arp-validate", value: "active", read: data("arp_validate"), want: "active"},
			{field: "arp-all-targets", value: "all", read: data("arp_all_targets"), want: "all"},
			{field: "arp-missed-max", value: 5, read: data("arp_missed_max"), want: "5"},
		}},
		{name: "bond-failover", path: "/interface/bond", iface: "bfo", base: obj{"name": "bfo", "mode": "active-backup", "slaves": []string{"tp2b"}}, cases: []fieldCase{
			{field: "fail-over-mac", value: "active", read: data("fail_over_mac"), want: "active"},
		}},
		{name: "bond-rr", path: "/interface/bond", iface: "brr", base: obj{"name": "brr", "mode": "balance-rr", "slaves": []string{"tp7"}}, cases: []fieldCase{
			{field: "packets-per-slave", value: 4, read: data("packets_per_slave"), want: "4"},
			{field: "mode", value: "balance-xor", also: obj{"packets-per-slave": nil}, read: data("mode"), want: "balance-xor"},
			{field: "xmit-hash-policy", value: "layer3+4", read: data("xmit_hash_policy"), want: "layer3+4"},
		}},
		{name: "bond-tlb", path: "/interface/bond", iface: "btl", base: obj{"name": "btl", "mode": "balance-tlb", "slaves": []string{"tp8"}}, cases: []fieldCase{
			{field: "tlb-dynamic-lb", value: false, read: data("tlb_dynamic_lb"), want: "0"},
			{field: "lp-interval", value: 3, read: data("lp_interval"), want: "3"},
		}},
		{name: "bond-802.3ad", path: "/interface/bond", iface: "bad", base: obj{"name": "bad", "mode": "802.3ad", "slaves": []string{"tp9"}}, cases: []fieldCase{
			{field: "lacp-rate", value: "fast", read: data("ad_lacp_rate"), want: "fast"},
			{field: "lacp-mode", value: "passive", read: data("ad_lacp_active"), want: "off"},
			{field: "ad-select", value: "count", read: data("ad_select"), want: "count"},
			{field: "lacp-system-id", value: "02:00:00:00:00:55", read: data("ad_actor_system"), want: "02:00:00:00:00:55"},
			{field: "lacp-system-priority", value: 100, read: data("ad_actor_sys_prio"), want: "100"},
			{field: "member-actor-port-prio", value: []string{"tp9=7"}, read: slaveData("actor_port_prio"), want: "7", on: "tp9"},
		}},
		{name: "gre", path: "/interface/gre", iface: "tgre", base: obj{"name": "tgre", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 64}, cases: append(tunnelCases(true),
			fieldCase{field: "local-address", value: "198.51.100.3", read: data("local"), want: "198.51.100.3"},
			fieldCase{field: "remote-address", value: "198.51.100.4", read: data("remote"), want: "198.51.100.4"},
			fieldCase{field: "interface", value: "tp10", read: data("link"), want: "tp10"},
			fieldCase{field: "ignore-df", value: true, also: obj{"dont-fragment": false, "ttl": 0}, read: data("ignore_df"), want: "true"},
			fieldCase{field: "dont-fragment", value: false, read: data("pmtudisc"), want: "false"},
			fieldCase{field: "key", value: 77, read: data("ikey"), want: "0.0.0.77"},
			fieldCase{field: "checksum", value: true, read: data("ocsum"), want: "true"},
			fieldCase{field: "sequence", value: true, read: data("oseq"), want: "true"},
			fieldCase{field: "name", value: "tgre2", read: data("remote"), want: "198.51.100.4", on: "tgre2"},
		)},
		{name: "gre-v6", path: "/interface/gre", iface: "tg6", base: obj{"name": "tg6", "local-address": "2001:db8::1", "remote-address": "2001:DB8::2", "ttl": 64}, cases: []fieldCase{
			{field: "ttl", value: 42, read: data("ttl"), want: "42"},
			{field: "dscp", value: 10, read: data("tclass"), want: "0x28"},
			{field: "key", value: 77, read: data("okey"), want: "0.0.0.77"},
			{field: "fwmark", value: 9, read: data("fwmark"), want: "0x9"},
			{field: "remote-address", value: "2001:db8::4", read: data("remote"), want: "2001:db8::4"},
		}},
		{name: "ipip", path: "/interface/ipip", iface: "tip", base: obj{"name": "tip", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 64}, cases: append(tunnelCases(true),
			fieldCase{field: "local-address", value: "198.51.100.3", read: data("local"), want: "198.51.100.3"},
			fieldCase{field: "remote-address", value: "198.51.100.4", read: data("remote"), want: "198.51.100.4"},
			fieldCase{field: "interface", value: "tp11", read: data("link"), want: "tp11"},
			fieldCase{field: "dont-fragment", value: false, also: obj{"ttl": 0}, read: data("pmtudisc"), want: "false"},
			fieldCase{field: "name", value: "tip2", read: data("remote"), want: "198.51.100.4", on: "tip2"},
		)},
		{name: "sit", path: "/interface/sit", iface: "tst", base: obj{"name": "tst", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"}, cases: append(tunnelCases(true),
			fieldCase{field: "local-address", value: "198.51.100.3", read: data("local"), want: "198.51.100.3"},
			fieldCase{field: "remote-address", value: "198.51.100.4", read: data("remote"), want: "198.51.100.4"},
			fieldCase{field: "interface", value: "tp12", read: data("link"), want: "tp12"},
			fieldCase{field: "dont-fragment", value: "no", also: obj{"ttl": 0}, read: data("pmtudisc"), want: "false"},
			fieldCase{field: "mode", value: "any", read: data("proto"), want: "any"},
			fieldCase{field: "name", value: "tst2", read: data("proto"), want: "any", on: "tst2"},
		)},
		{name: "vxlan-v4", path: "/interface/vxlan", iface: "tvx", base: obj{"name": "tvx", "vni": 100, "local-address": "198.51.100.1"}, cases: []fieldCase{
			{field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
			{field: "mac-address", value: "02:00:00:00:00:66", read: link("address"), want: "02:00:00:00:00:66"},
			{field: "vni", value: 101, read: data("id"), want: "101"},
			{field: "port", value: 4790, read: data("port"), want: "4790"},
			{field: "src-port-range", value: []int{20000, 21000}, read: data("port_range"), want: `{"high":21000,"low":20000}`},
			{field: "local-address", value: "198.51.100.3", read: data("local"), want: "198.51.100.3"},
			{field: "ttl", value: 9, read: data("ttl"), want: "9"},
			{field: "dscp", value: 10, read: data("tos"), want: "0x28"},
			{field: "dont-fragment", value: "set", read: data("df"), want: "set"},
			{field: "checksum", value: true, read: data("udp_csum"), want: "true"},
			{field: "learning", value: false, read: data("learning"), want: "false"},
			{field: "ageing", value: 99, read: data("ageing"), want: "99"},
			{field: "max-fdb-size", value: 77, read: data("limit"), want: "77"},
			{field: "proxy", value: true, read: data("proxy"), want: "true"},
			{field: "interface", value: "tp13", read: data("link"), want: "tp13"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "tvx2", read: data("id"), want: "101", on: "tvx2"},
		}},
		{name: "vxlan-v6-group", path: "/interface/vxlan", iface: "tv6", base: obj{"name": "tv6", "vni": 200, "local-address": "2001:db8::1", "interface": "tp14", "group": "ff05::5"}, cases: []fieldCase{
			{field: "group", value: "ff05::6", read: data("group6"), want: "ff05::6"},
			{field: "ttl", value: 9, read: data("ttl"), want: "9"},
		}},
		{name: "wireguard", path: "/interface/wireguard", iface: "twg", base: obj{"name": "twg"}, cases: []fieldCase{
			{field: "mtu", value: 1300, read: link("mtu"), want: "1300"},
			{field: "listen-port", value: 40001, read: wgShow("listen-port"), want: "40001"},
			{field: "fwmark", value: 8, read: wgShow("fwmark"), want: "0x8"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "twg2", read: wgShow("listen-port"), want: "40001", on: "twg2"},
		}},
		{name: "address-v4", path: "/ip/address", iface: "tadd", base: obj{"address": "192.0.2.1/24", "interface": "tadd"},
			extra: func(x *Tx) { x.Add("/interface/loopback", obj{"name": "tadd"}) },
			cases: []fieldCase{
				{field: "label", value: "tadd:one", read: addrField("192.0.2.1", "label"), want: "tadd:one"},
				{field: "broadcast", value: "192.0.2.77", read: addrField("192.0.2.1", "broadcast"), want: "192.0.2.77"},
				{field: "scope", value: "site", read: addrField("192.0.2.1", "scope"), want: "site"},
				{field: "valid-lifetime", value: 8000, also: obj{"preferred-lifetime": 7000}, read: addrFieldBelow("192.0.2.1", "valid_life_time", 8000), want: "ok"},
				{field: "preferred-lifetime", value: 6000, read: addrFieldBelow("192.0.2.1", "preferred_life_time", 6000), want: "ok"},
				{field: "noprefixroute", value: true, read: addrField("192.0.2.1", "noprefixroute"), want: "true"},
				{field: "disabled", value: true, read: addrPresent("192.0.2.1"), want: "no"},
				{field: "disabled", value: false, read: addrPresent("192.0.2.1"), want: "yes"},
			}},
		{name: "address-v6", path: "/ipv6/address", iface: "tad6", base: obj{"address": "2001:DB8:0::1/64", "interface": "tad6"},
			extra: func(x *Tx) { x.Add("/interface/loopback", obj{"name": "tad6"}) },
			cases: []fieldCase{
				{field: "no-dad", value: true, read: addrField("2001:db8::1", "nodad"), want: "true"},
				{field: "preferred-lifetime", value: 7000, read: addrFieldBelow("2001:db8::1", "preferred_life_time", 7000), want: "ok"},
				{field: "valid-lifetime", value: 8000, read: addrFieldBelow("2001:db8::1", "valid_life_time", 8000), want: "ok"},
				{field: "noprefixroute", value: true, read: addrField("2001:db8::1", "noprefixroute"), want: "true"},
				{field: "disabled", value: true, read: addrPresent("2001:db8::1"), want: "no"},
				{field: "disabled", value: false, read: addrPresent("2001:db8::1"), want: "yes"},
			}},
		// The kernel refuses a multicast IPv6 address without autojoin ("Cannot assign multicast address
		// without IFA_F_MCAUTOJOIN"), so the row starts with it and the field is read back as the flag.
		{name: "address-multicast-v6", path: "/ipv6/address", iface: "tam6", base: obj{"address": "ff3e:db8::1/128", "interface": "tam6", "autojoin": true, "no-dad": true},
			extra: func(x *Tx) { x.Add("/interface/loopback", obj{"name": "tam6"}) },
			cases: []fieldCase{
				{field: "autojoin", value: true, read: addrField("ff3e:db8::1", "autojoin"), want: "true"},
				{field: "disabled", value: true, read: addrPresent("ff3e:db8::1"), want: "no"},
				{field: "disabled", value: false, read: addrField("ff3e:db8::1", "autojoin"), want: "true"},
			}},
		{name: "address-peer-v4", path: "/ip/address", iface: "tap4", base: obj{"address": "192.0.2.10/32", "interface": "tap4", "network": "198.51.100.1"},
			extra: func(x *Tx) { x.Add("/interface/loopback", obj{"name": "tap4"}) },
			cases: []fieldCase{
				{field: "network", value: "198.51.100.2", read: addrField("192.0.2.10", "address"), want: "198.51.100.2"},
			}},
		{name: "address-peer-v6", path: "/ipv6/address", iface: "tap6", base: obj{"address": "2001:db8:1::1/128", "interface": "tap6", "network": "2001:db8:2::1"},
			extra: func(x *Tx) { x.Add("/interface/loopback", obj{"name": "tap6"}) },
			cases: []fieldCase{
				{field: "network", value: "2001:db8:2::2", read: addrField("2001:db8:1::1", "address"), want: "2001:db8:2::2"},
			}},
		{name: "neighbor-v4", path: "/ip/neighbor", iface: "tne", base: obj{"address": "192.0.2.5", "interface": "tne", "mac-address": "02:00:00:00:00:05"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tne"}) },
			cases: []fieldCase{
				{field: "mac-address", value: "02:00:00:00:00:06", read: neighField("192.0.2.5", "lladdr"), want: "02:00:00:00:00:06"},
				{field: "state", value: "noarp", read: neighField("192.0.2.5", "state"), want: "NOARP"},
				{field: "state", value: "permanent", read: neighField("192.0.2.5", "state"), want: "PERMANENT"},
				{field: "disabled", value: true, read: neighField("192.0.2.5", "state"), want: ""},
				{field: "disabled", value: false, read: neighField("192.0.2.5", "state"), want: "PERMANENT"},
				// Last: published is the control (the proxy entry is in the kernel), and set back to no it
				// is gone from the kernel's proxy table and the ordinary entry is there again.
				{field: "published", value: true, read: proxyPresent("192.0.2.5"), want: "yes"},
				{field: "published", value: false, read: proxyPresent("192.0.2.5"), want: "no"},
				{field: "published", value: false, read: neighField("192.0.2.5", "lladdr"), want: "02:00:00:00:00:06"},
			}},
		{name: "neighbor-v6", path: "/ipv6/neighbor", iface: "tn6", base: obj{"address": "2001:DB8::5", "interface": "tn6", "mac-address": "02:00:00:00:00:07"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tn6"}) },
			cases: []fieldCase{
				{field: "mac-address", value: "02:00:00:00:00:08", read: neighField("2001:db8::5", "lladdr"), want: "02:00:00:00:00:08"},
				{field: "state", value: "noarp", read: neighField("2001:db8::5", "state"), want: "NOARP"},
				{field: "state", value: "permanent", read: neighField("2001:db8::5", "state"), want: "PERMANENT"},
				{field: "disabled", value: true, read: neighField("2001:db8::5", "state"), want: ""},
				{field: "disabled", value: false, read: neighField("2001:db8::5", "state"), want: "PERMANENT"},
				// Last: published is the control (the proxy entry is in the kernel), and set back to no it
				// is gone from the kernel's proxy table and the ordinary entry is there again.
				{field: "published", value: true, read: proxyPresent("2001:db8::5"), want: "yes"},
				{field: "published", value: false, read: proxyPresent("2001:db8::5"), want: "no"},
				{field: "published", value: false, read: neighField("2001:db8::5", "lladdr"), want: "02:00:00:00:00:08"},
			}},
		{name: "settings-interface-v4", path: "/ip/settings/interface", iface: "tset", base: obj{"interface": "tset"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tset"}) },
			cases: []fieldCase{
				{field: "rp-filter", value: "strict", read: sysctl("net.ipv4.conf.%s.rp_filter"), want: "1"},
				{field: "src-valid-mark", value: true, read: sysctl("net.ipv4.conf.%s.src_valid_mark"), want: "1"},
				{field: "forwarding", value: "no", read: sysctl("net.ipv4.conf.%s.forwarding"), want: "0"},
				{field: "accept-redirects", value: "yes", read: sysctl("net.ipv4.conf.%s.accept_redirects"), want: "1"},
				{field: "send-redirects", value: "yes", read: sysctl("net.ipv4.conf.%s.send_redirects"), want: "1"},
				{field: "accept-source-route", value: "no", read: sysctl("net.ipv4.conf.%s.accept_source_route"), want: "0"},
				{field: "log-martians", value: "yes", read: sysctl("net.ipv4.conf.%s.log_martians"), want: "1"},
				{field: "arp-ignore", value: "2", read: sysctl("net.ipv4.conf.%s.arp_ignore"), want: "2"},
				{field: "arp-announce", value: "1", read: sysctl("net.ipv4.conf.%s.arp_announce"), want: "1"},
				{field: "arp-filter", value: true, read: sysctl("net.ipv4.conf.%s.arp_filter"), want: "1"},
				{field: "proxy-arp", value: true, read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "1"},
				{field: "promote-secondaries", value: false, read: sysctl("net.ipv4.conf.%s.promote_secondaries"), want: "0"},
				{field: "ignore-routes-with-linkdown", value: false, read: sysctl("net.ipv4.conf.%s.ignore_routes_with_linkdown"), want: "0"},
				// A row that is off applies nothing: the proxy ARP it set goes back to the default.
				{field: "disabled", value: true, read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "0"},
				{field: "disabled", value: false, read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "1"},
			}},
		{name: "settings-interface-v6", path: "/ipv6/settings/interface", iface: "tset6", base: obj{"interface": "tset6"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tset6"}) },
			cases: []fieldCase{
				{field: "forwarding", value: "no", read: sysctl("net.ipv6.conf.%s.forwarding"), want: "0"},
				{field: "accept-redirects", value: "yes", read: sysctl("net.ipv6.conf.%s.accept_redirects"), want: "1"},
				{field: "accept-source-route", value: "no", read: sysctl("net.ipv6.conf.%s.accept_source_route"), want: "-1"},
				{field: "proxy-ndp", value: true, read: sysctl("net.ipv6.conf.%s.proxy_ndp"), want: "1"},
				{field: "ignore-routes-with-linkdown", value: false, read: sysctl("net.ipv6.conf.%s.ignore_routes_with_linkdown"), want: "0"},
				{field: "accept-ra", value: "2", read: sysctl("net.ipv6.conf.%s.accept_ra"), want: "2"},
				{field: "accept-ra-defrtr", value: false, read: sysctl("net.ipv6.conf.%s.accept_ra_defrtr"), want: "0"},
				{field: "accept-ra-pinfo", value: false, read: sysctl("net.ipv6.conf.%s.accept_ra_pinfo"), want: "0"},
				{field: "autoconf", value: true, read: sysctl("net.ipv6.conf.%s.autoconf"), want: "1"},
				{field: "addr-gen-mode", value: "none", read: sysctl("net.ipv6.conf.%s.addr_gen_mode"), want: "1"},
				{field: "accept-dad", value: "2", read: sysctl("net.ipv6.conf.%s.accept_dad"), want: "2"},
				{field: "keep-addr-on-down", value: false, read: sysctl("net.ipv6.conf.%s.keep_addr_on_down"), want: "0"},
				{field: "disable-ipv6", value: true, read: sysctl("net.ipv6.conf.%s.disable_ipv6"), want: "1"},
				{field: "disabled", value: true, read: sysctl("net.ipv6.conf.%s.disable_ipv6"), want: "0"},
			}},
		{name: "settings-global-v4", path: "/ip/settings", iface: "", base: nil, cases: []fieldCase{
			{field: "rp-filter", value: "strict", read: sysctl("net.ipv4.conf.default.rp_filter"), want: "1"},
			{field: "accept-redirects", value: true, read: sysctl("net.ipv4.conf.default.accept_redirects"), want: "1"},
			{field: "send-redirects", value: true, read: sysctl("net.ipv4.conf.default.send_redirects"), want: "1"},
			{field: "secure-redirects", value: true, read: sysctl("net.ipv4.conf.default.secure_redirects"), want: "1"},
			{field: "accept-source-route", value: true, read: sysctl("net.ipv4.conf.default.accept_source_route"), want: "1"},
			{field: "log-martians", value: true, read: sysctl("net.ipv4.conf.default.log_martians"), want: "1"},
			{field: "tcp-syncookies", value: "force", read: sysctl("net.ipv4.tcp_syncookies"), want: "2"},
			{field: "tcp-l3mdev-accept", value: true, read: sysctl("net.ipv4.tcp_l3mdev_accept"), want: "1"},
			{field: "udp-l3mdev-accept", value: true, read: sysctl("net.ipv4.udp_l3mdev_accept"), want: "1"},
			{field: "raw-l3mdev-accept", value: false, read: sysctl("net.ipv4.raw_l3mdev_accept"), want: "0"},
			{field: "multipath-hash-policy", value: "l4", read: sysctl("net.ipv4.fib_multipath_hash_policy"), want: "1"},
			{field: "multipath-use-neighbor", value: false, read: sysctl("net.ipv4.fib_multipath_use_neigh"), want: "0"},
			{field: "local-port-range", value: []int{20000, 30000}, read: func(b *Box, _ string) string {
				return strings.Join(strings.Fields(b.NS.Sysctl("net.ipv4.ip_local_port_range")), " ")
			}, want: "20000 30000"},
			{field: "ip-nonlocal-bind", value: true, read: sysctl("net.ipv4.ip_nonlocal_bind"), want: "1"},
			{field: "no-pmtu-disc", value: "mode-1", read: sysctl("net.ipv4.ip_no_pmtu_disc"), want: "1"},
			{field: "fwmark-reflect", value: true, read: sysctl("net.ipv4.fwmark_reflect"), want: "1"},
			{field: "icmp-rate-limit", value: 500, read: sysctl("net.ipv4.icmp_ratelimit"), want: "500"},
			{field: "icmp-errors-use-inbound-address", value: true, read: sysctl("net.ipv4.icmp_errors_use_inbound_ifaddr"), want: "1"},
			{field: "icmp-echo-ignore-broadcasts", value: false, read: sysctl("net.ipv4.icmp_echo_ignore_broadcasts"), want: "0"},
			{field: "forward", value: false, read: sysctl("net.ipv4.ip_forward"), want: "0"},
			{field: "forward", value: true, read: sysctl("net.ipv4.ip_forward"), want: "1"},
		}},
		{name: "settings-global-v6", path: "/ipv6/settings", iface: "", base: nil, cases: []fieldCase{
			{field: "accept-redirects", value: true, read: sysctl("net.ipv6.conf.default.accept_redirects"), want: "1"},
			{field: "accept-source-route", value: false, read: sysctl("net.ipv6.conf.all.accept_source_route"), want: "-1"},
			{field: "accept-source-route", value: true, read: sysctl("net.ipv6.conf.all.accept_source_route"), want: "1"},
			{field: "multipath-hash-policy", value: "l4", read: sysctl("net.ipv6.fib_multipath_hash_policy"), want: "1"},
			{field: "ip-nonlocal-bind", value: true, read: sysctl("net.ipv6.ip_nonlocal_bind"), want: "1"},
			{field: "fwmark-reflect", value: true, read: sysctl("net.ipv6.fwmark_reflect"), want: "1"},
			{field: "icmp-echo-ignore-multicast", value: true, read: sysctl("net.ipv6.icmp.echo_ignore_multicast"), want: "1"},
			{field: "icmp-echo-ignore-anycast", value: true, read: sysctl("net.ipv6.icmp.echo_ignore_anycast"), want: "1"},
			{field: "auto-flowlabels", value: "forced", read: sysctl("net.ipv6.auto_flowlabels"), want: "3"},
			{field: "flowlabel-consistency", value: false, read: sysctl("net.ipv6.flowlabel_consistency"), want: "0"},
			{field: "flowlabel-state-ranges", value: true, read: sysctl("net.ipv6.flowlabel_state_ranges"), want: "1"},
			{field: "flowlabel-reflect", value: 3, read: sysctl("net.ipv6.flowlabel_reflect"), want: "3"},
			{field: "max-dst-opts-number", value: 4, read: sysctl("net.ipv6.max_dst_opts_number"), want: "4"},
			{field: "max-hbh-opts-number", value: 4, read: sysctl("net.ipv6.max_hbh_opts_number"), want: "4"},
			{field: "max-dst-opts-length", value: 1024, read: sysctl("net.ipv6.max_dst_opts_length"), want: "1024"},
			{field: "max-hbh-opts-length", value: 1024, read: sysctl("net.ipv6.max_hbh_length"), want: "1024"},
			{field: "forward", value: false, read: sysctl("net.ipv6.conf.all.forwarding"), want: "0"},
			{field: "forward", value: true, read: sysctl("net.ipv6.conf.all.forwarding"), want: "1"},
		}},
		{name: "ethernet", path: "/interface/ethernet", iface: "tpe", base: obj{"default-name": "tpe"}, cases: append(arpCases(), []fieldCase{
			{field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
			{field: "l2mtu", value: 1508, read: link("mtu"), want: "1508"},
			{field: "mac-address", value: "02:00:00:00:00:88", read: link("address"), want: "02:00:00:00:00:88"},
			{field: "comment", value: "note", read: link("ifalias"), want: "note"},
			{field: "gro", value: "no", read: ethtool("-k", "generic-receive-offload"), want: "off"},
			{field: "gso", value: "no", read: ethtool("-k", "generic-segmentation-offload"), want: "off"},
			{field: "tso", value: "no", read: ethtool("-k", "tcp-segmentation-offload"), want: "off"},
			{field: "rx-checksum", value: "no", read: ethtool("-k", "rx-checksumming"), want: "off"},
			{field: "tx-checksum", value: "no", read: ethtool("-k", "tx-checksumming"), want: "off"},
			{field: "rx-vlan", value: "no", read: ethtool("-k", "rx-vlan-offload"), want: "off"},
			{field: "lro", value: "no", read: ethtool("-k", "large-receive-offload"), want: "off"},
			// And back on, as a driver can reset in one direction only: e1000 keeps its carrier
			// when rx-checksum goes off and resets when it comes on (measured, 66 to 68 carrier
			// changes). Each direction is its own case, so each is counted, or settled after.
			// tso and lro aren't asked back on: e1000 may have either fixed.
			{field: "tx-checksum", value: "yes", read: ethtool("-k", "tx-checksumming"), want: "on"},
			{field: "rx-checksum", value: "yes", read: ethtool("-k", "rx-checksumming"), want: "on"},
			{field: "rx-vlan", value: "yes", read: ethtool("-k", "rx-vlan-offload"), want: "on"},
			{field: "gso", value: "yes", read: ethtool("-k", "generic-segmentation-offload"), want: "on"},
			{field: "gro", value: "yes", read: ethtool("-k", "generic-receive-offload"), want: "on"},
			{field: "disabled", value: true, read: flagged("UP"), want: "no"},
			{field: "disabled", value: false, read: flagged("UP"), want: "yes"},
			{field: "name", value: "tpe9", read: link("ifname"), want: "tpe9", on: "tpe9"},
		}...)},
	}
}

// arpCases are an interface row's own ARP settings, each set and set back.
func arpCases() []fieldCase {
	return []fieldCase{
		{field: "arp", value: "no", read: flagged("NOARP"), want: "yes"},
		{field: "arp", value: "yes", read: flagged("NOARP"), want: "no"},
		{field: "arp", value: "proxy-arp", read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "1"},
		{field: "arp", value: "local-proxy-arp", read: sysctl("net.ipv4.conf.%s.proxy_arp_pvlan"), want: "1"},
		{field: "arp", value: "yes", read: sysctl("net.ipv4.conf.%s.proxy_arp_pvlan"), want: "0"},
		{field: "arp", value: "yes", read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "0"},
		{field: "arp-timeout", value: "1m", read: sysctl("net.ipv6.neigh.%s.base_reachable_time_ms"), want: "60000"},
		{field: "arp-timeout", value: "auto", read: sysctl("net.ipv4.neigh.%s.base_reachable_time_ms"), want: "30000"},
	}
}

func addrJSON(b *Box, name, addr string) map[string]any {
	var out []struct {
		AddrInfo []map[string]any `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(b.NS.IP("-j", "addr", "show", "dev", name)), &out); err != nil {
		b.t.Fatal(err)
	}
	for _, l := range out {
		for _, a := range l.AddrInfo {
			if a["local"] == addr {
				return a
			}
		}
	}
	return nil
}

func addrField(addr, key string) reader {
	return func(b *Box, name string) string { return show(addrJSON(b, name, addr)[key]) }
}

// addrFieldBelow reads a lifetime, which the kernel counts down, so it's checked as being
// that number or just under it.
func addrFieldBelow(addr, key string, limit int) reader {
	return func(b *Box, name string) string {
		v, ok := addrJSON(b, name, addr)[key].(float64)
		if ok && int(v) <= limit && int(v) > limit-30 {
			return "ok"
		}
		return fmt.Sprint(addrJSON(b, name, addr)[key])
	}
}

func addrPresent(addr string) reader {
	return func(b *Box, name string) string {
		if addrJSON(b, name, addr) != nil {
			return "yes"
		}
		return "no"
	}
}

func neighField(addr, key string) reader {
	return func(b *Box, name string) string {
		var out []map[string]any
		if err := json.Unmarshal([]byte(b.NS.IP("-j", "neigh", "show", addr, "dev", name, "nud", "all")), &out); err != nil {
			b.t.Fatal(err)
		}
		for _, e := range out {
			if e["dst"] == addr {
				return show(e[key])
			}
		}
		return ""
	}
}

func proxyPresent(addr string) reader {
	return func(b *Box, name string) string {
		if strings.Contains(b.NS.IP("neigh", "show", "proxy", "dev", name), addr) {
			return "yes"
		}
		return "no"
	}
}

// T-APPLY-4: every setting, applied, read back from the kernel, and compared. It's driven
// from the schema: a field with no read-back and no written reason fails the test, so a new
// field can't go untested. Each change also has to stay within its declared impact: anything
// but a recreate keeps the ifindex, and a live one doesn't move the carrier.
func TestEverySetting(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	for i := 1; i <= 14; i++ {
		veth(t, b.NS, fmt.Sprintf("tp%d", i), peer, fmt.Sprintf("q%d", i))
	}
	veth(t, b.NS, "tp2b", peer, "q2b")
	b.moveNIC("eth2", "tpe")
	b.Start()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	cases := 0
	for _, g := range append(settingGroups(), routingGroups()...) {
		g := g
		t.Run(g.name, func(t *testing.T) {
			b.t = t
			b.NS.t = t
			o := reg.Object(g.path)
			x := b.Begin()
			if g.extra != nil {
				g.extra(x)
			}
			selector := ""
			if g.base != nil {
				selector = x.Add(g.path, g.base)
				x.Commit()
			}
			name := g.iface
			// unsettled: a change since the last settle may have reset the port, the base commit first.
			unsettled := true
			for _, c := range g.cases {
				f := o.Field(c.field)
				if f == nil {
					t.Fatalf("%s has no field %s", g.path, c.field)
				}
				seen[g.path+" "+c.field] = true
				cases++
				before := map[string]int{}
				// A live change can't move the carrier, counted from before it to after it has
				// settled. A bond probing nobody moves its own.
				carrierCounted := f.Impact == schema.Live && c.field != "disabled" && c.field != "name" && !g.flappy
				nic := false
				if name != "" && b.NS.Has(name) {
					nic = isNIC(b, name)
					up := !nic || carrierUp(b, name)
					if nic && unsettled && carrierCounted {
						up, unsettled = settleCarrier(t, b, name), false
					}
					if carrierCounted && !up {
						t.Errorf("%s: the carrier is down before the change, so a reset it causes can't be seen", c.field)
					}
					before["index"] = b.NS.Index(name)
					before["carrier"] = carrierChanges(b, name)
				}
				x := b.Begin()
				x.Set(g.path, selector, obj{c.field: c.value})
				if c.also != nil {
					x.Set(g.path, selector, c.also)
				}
				r := x.Commit()
				target := name
				if c.field == "name" {
					target = c.on
				} else if c.on != "" {
					target = c.on
				}
				got := c.read(b, target)
				want := c.want
				if got != want {
					t.Errorf("%s=%v: the kernel has %q, not %q\nplan: %+v\ndrift: %+v", c.field, c.value, got, want, r.Plan, r.Drift)
				}
				if c.field == "name" {
					name = c.on
				}
				unsettled = unsettled || !carrierCounted
				if len(before) > 0 && f.Impact != schema.Recreate && c.field != "name" {
					if now := b.NS.Index(name); now != before["index"] {
						t.Errorf("%s: declared %s, but the interface was recreated", c.field, f.Impact)
					}
					if carrierCounted {
						if nic {
							settleCarrier(t, b, name)
						}
						if now := carrierChanges(b, name); now != before["carrier"] {
							t.Errorf("%s: declared live, but the carrier moved %d times", c.field, now-before["carrier"])
						}
					}
				}
			}
		})
		b.t = t
		b.NS.t = t
	}
	t.Logf("T-APPLY-4: %d settings applied and read back", cases)

	// Asked for one group by name, as a break check does, there's no whole to measure.
	if f := flag.Lookup("test.run"); f != nil && strings.Contains(f.Value.String(), "/") {
		return
	}

	// Coverage, generated from the schema.
	missing := 0
	covered, skipped := 0, 0
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for i := range o.Fields {
			key := path + " " + o.Fields[i].Name
			_, listed := notKernel[key]
			if _, r := routingNotKernel[key]; r {
				listed = true
			}
			if _, r := set1Elsewhere()[key]; r {
				listed = true
			}
			if _, r := elsewhere[key]; r {
				listed = true
			}
			if _, r := m7Elsewhere()[key]; r {
				listed = true
			}
			isRefused := false
			for _, r := range refused {
				if r.path+" "+r.field == key {
					isRefused = true
				}
			}
			switch {
			case seen[key]:
				covered++
			case listed || isRefused:
				skipped++
			case path == "/system/identity":
				covered++ // TestRealHostnameInANamespace
			case strings.HasPrefix(path, "/firewall/") || path == "/tool/firewall-trace":
				skipped++ // TestEveryFirewallSetting
			case strings.HasPrefix(path, "/interface/") && (o.Fields[i].Name == "allow-from" || o.Fields[i].Name == "mss-clamp"):
				skipped++ // TestEveryFirewallSetting
			case (path == "/ip/settings/interface" || path == "/ipv6/settings/interface") && o.Fields[i].Name == "return-path":
				skipped++ // TestReturnPathOnBothWANs
			case strings.HasPrefix(path, "/ip/dhcp-server") || strings.HasPrefix(path, "/ipv6/dhcp-server") || path == "/ip/pool" ||
				path == "/ip/dhcp-relay" || path == "/ipv6/dhcp-relay":
				skipped++ // TestEveryDHCPSetting, read back from Kea and the relays
			case strings.HasPrefix(path, "/ip/dns"):
				// TestEveryDNSSetting reads /ip/dns from the running unbound and names where the rest are
				// read, and the other DNS tests read records, forwards and access with dig.
				skipped++
			case path == "/interface/usb-tether":
				// A row for one real phone: a veth or virtio NIC cannot stand in for a USB network function, so no
				// lab VM can read these back. The writes (NCM sysfs values, MTU, MAC, arp) are tested against a
				// fake sysfs in internal/recon/netdev (tether_test.go), the standby and expect-present rows in
				// TestUSBTetherStandbyBackupWAN, and the real-phone run is hardware-only.
				skipped++
			case strings.HasPrefix(path, "/system/"):
				// TestEverySystemSetting, with sshd and the account files, and
				// TestSystemSettingsAreAccountedFor holds each to a case or a reason.
				skipped++
			default:
				missing++
				t.Errorf("%s isn't read back by any case, and isn't listed with a reason", key)
			}
		}
	}
	t.Logf("schema coverage: %d fields read back here, %d by other tests or refused, each with a reason, %d missing", covered, skipped, missing)
	if cases < 180 {
		t.Errorf("only %d cases ran, so this isn't checking what it says", cases)
	}
}

// carrierQuiet is how long a port's carrier count has to stay the same to be taken as settled:
// longer than e1000's watchdog, which runs every 2 seconds and is what notices a link that
// QEMU's autonegotiation took down and brought back after a reset.
const carrierQuiet = 2500 * time.Millisecond

// isNIC says whether a port has a device behind it, whose driver moves the carrier in its own
// time. A veth's carrier moves within the call that moves it.
func isNIC(b *Box, name string) bool {
	_, err := b.NS.Try("test", "-e", "/sys/class/net/"+name+"/device")
	return err == nil
}

func carrierUp(b *Box, name string) bool {
	up, _ := b.NS.Try("cat", "/sys/class/net/"+name+"/carrier")
	return strings.TrimSpace(up) == "1"
}

// settleCarrier waits for a NIC's carrier to be up, with its count the same for carrierQuiet,
// and says whether it's up. It's used on both sides of a change whose carrier is counted. After
// the change, so a reset the change causes is counted against it in full: e1000 drops the
// carrier within the call and raises it later, from its watchdog (measured with rx-checksum
// on: one move at once, the second after). Before the change, after one that may reset the
// port, so what that one set going isn't counted against this one: a live lro once counted a
// move an earlier case left.
func settleCarrier(t testing.TB, b *Box, name string) bool {
	t.Helper()
	if ethNoCable {
		// A port with nothing plugged in has no carrier to settle or to lose (A-2540).
		return true
	}
	last, since := carrierChanges(b, name), time.Now()
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if now := carrierChanges(b, name); now != last {
			last, since = now, time.Now()
			continue
		}
		if time.Since(since) >= carrierQuiet && carrierUp(b, name) {
			return true
		}
	}
	t.Logf("%s: the carrier wasn't up and settled after 12s", name)
	return carrierUp(b, name)
}

// ethNoCable is set by the driver-settings test for a port with no cable: its carrier never comes
// up, so the carrier checks are vacuous there and the test says so. Ports with a cable keep them.
var ethNoCable bool

func carrierChanges(b *Box, name string) int {
	s, err := b.NS.Try("cat", "/sys/class/net/"+name+"/carrier_changes")
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// What can't take effect yet has to be refused, with a reason. Accepted and ignored would
// be the worst of the choices (R-08).
func TestSettingsNotBuiltYetAreRefused(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	for _, c := range refused {
		x := b.Begin()
		fields := obj{c.field: c.value}
		for k, v := range c.base {
			fields[k] = v
		}
		x.Add(c.path, fields)
		r := x.CommitRaw()
		found := false
		for _, p := range r.Problems {
			if p.Field == c.field && p.Rule == c.rule && p.Severity == "error" {
				found = true
			}
		}
		if r.Status == "applied" || !found {
			t.Errorf("%s %s=%v: %s, and no %s problem:\n%s", c.path, c.field, c.value, r.Status, c.rule, r)
		}
	}
	// Positive control: the same row without that field is fine.
	x := b.Begin()
	x.Add("/interface/wireguard", obj{"name": "ok1"})
	if r := x.Commit(); r.Status != "applied" {
		t.Errorf("the control didn't apply: %s", r)
	}
}

// elsewhere holds fields an area's own tests read back, each with the test that does, so
// TestEverySetting can count them. An area adds to it from its own file, with coveredBy in an
// init, rather than every area editing one list.
var elsewhere = map[string]string{}

func coveredBy(fields map[string]string) {
	for k, v := range fields {
		elsewhere[k] = v
	}
}
