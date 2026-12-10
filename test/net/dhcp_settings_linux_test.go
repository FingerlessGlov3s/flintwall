//go:build linux

package nettest

import (
	"encoding/hex"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// at reads a value out of Kea's config-get by a dotted path: a number indexes a list,
// name=X finds the list item named X, and opt:X is the data of the option named X.
func at(v any, path string) any {
	for _, seg := range strings.Split(path, ".") {
		switch {
		case strings.HasPrefix(seg, "opt:"):
			l, _ := v.([]any)
			v = nil
			for _, it := range l {
				m, _ := it.(map[string]any)
				if m["name"] == seg[4:] || fmt.Sprint(m["code"]) == seg[4:] {
					v = m["data"]
					if v == nil || v == "" {
						v = "present"
					}
				}
			}
		case strings.HasPrefix(seg, "name="):
			l, _ := v.([]any)
			v = nil
			for _, it := range l {
				if m, _ := it.(map[string]any); m["name"] == seg[5:] {
					v = m
				}
			}
		default:
			if n, err := strconv.Atoi(seg); err == nil {
				l, _ := v.([]any)
				if n >= len(l) {
					return nil
				}
				v = l[n]
				continue
			}
			m, _ := v.(map[string]any)
			v = m[seg]
		}
	}
	return v
}

func keaShow(v any) string {
	switch x := v.(type) {
	case nil:
		return "none"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		var parts []string
		for _, it := range x {
			parts = append(parts, keaShow(it))
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprint(v)
}

type keaCase struct {
	field string
	value any
	also  obj
	// path in kea-dhcpN's config-get, and what it should hold
	at, want string
	// contains, when set, is a string the whole config must hold instead
	contains string
	// text says Kea holds the option's data hex-encoded (an option of a type Kea has no definition for), so want, a
	// text, is compared with the decoded bytes. A value that does not decode is compared as it is.
	text bool
}

type keaGroup struct {
	path   string
	family int
	row    string // the key of the base row the cases set; empty for a singleton
	cases  []keaCase
}

// dhcpElsewhere are fields read back by another test, or with no backend of their own, each with
// where or why. TestEveryDHCPSetting's coverage check counts them.
var dhcpElsewhere = map[string]string{
	"/ipv6/dhcp-relay delegation-min-length":       "a /40 refused at 48 and given a route at 40: TestDHCPv6RelayRefusesForgedReplies",
	"/ipv6/dhcp-relay delegation-max-length":       "a /60 given a route at 64 and refused at 56: TestDHCPv6RelayRefusesForgedReplies",
	"/ipv6/dhcp-relay max-delegations":             "with 2 held at 3, one new prefix taken and the next refused: TestDHCPv6RelayRefusesForgedReplies",
	"/ip/dhcp-server name":                         "the shared network's name and every status read: TestDHCPServerGivesALease",
	"/ip/dhcp-server interface":                    "interfaces-config and the subnet's interface: TestDHCPServerGivesALease",
	"/ip/dhcp-server address-pool":                 "the pool the client's address came from: TestDHCPServerGivesALease",
	"/ip/dhcp-server aliases":                      "alias entries, read from nft: TestDHCPLeaseAliases",
	"/ip/dhcp-server comment":                      "control plane only",
	"/ip/dhcp-server disabled":                     "Kea stops and the client gets nothing: TestDHCPServerGivesALease",
	"/ip/dhcp-server/network address":              "the subnet: TestDHCPServerGivesALease",
	"/ip/dhcp-server/network comment":              "control plane only",
	"/ip/dhcp-server/network dns-register":         "none and static-only against all: TestDNSLeaseNamesV4 and TestDNSLeaseNamesConflicts",
	"/ip/dhcp-server/network dns-zone-type":        "static answers an unknown name NXDOMAIN and transparent sends it upstream: TestDNSLeaseNamesV4",
	"/ip/dhcp-server/network dns-ptr":              "the PTR present, then absent: TestDNSLeaseNamesV4",
	"/ip/dhcp-server/network dns-ttl-max":          "the TTL dig prints, against the lease time without it: TestDNSLeaseNamesConflicts",
	"/ip/dhcp-server/network ignore-client-names":  "the client's name, then the generated one: TestDNSLeaseNamesConflicts",
	"/ip/dhcp-server/network generate-names":       "a client with no name, before and after: TestDNSLeaseNamesConflicts",
	"/ip/dhcp-server/network register-self":        "the box's own name, then not, with a lease's name answering throughout: TestDNSLeaseNamesV4",
	"/ip/dhcp-server/lease dns-register":           "a static lease's name, out and back in: TestDNSLeaseNamesV4",
	"/ip/dhcp-server rogue-detection":              "no clears the other-server alarm and yes brings it back: TestDHCPOtherServerIsNoticed",
	"/ipv6/dhcp-server dns-register":               "none against all on one box, the LAN's DHCPv6 lease and registration named and the DMZ's not, then all naming them: TestDNSRegisterPerNetwork",
	"/ipv6/dhcp-server/lease dns-register":         "a static DHCPv6 lease's name, out and back in: TestDNSLeaseNamesV6",
	"/ip/dhcp-server/network disabled":             "the network leaves Kea: TestDHCPServerWaitsAndFollows",
	"/ip/dhcp-server/lease server":                 "the reservation's subnet: TestDHCPStaticLeasesAndClasses",
	"/ip/dhcp-server/lease aliases":                "alias entries: TestDHCPLeaseAliases",
	"/ip/dhcp-server/lease alias-mode":             "alias entries while the host is off: TestDHCPLeaseAliases",
	"/ip/dhcp-server/lease comment":                "control plane only",
	"/ip/dhcp-server/lease disabled":               "the reservation leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ip/dhcp-server/option name":                  "what networks, leases and classes name: every option case",
	"/ip/dhcp-server/option comment":               "control plane only",
	"/ip/dhcp-server/option disabled":              "the option leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ip/dhcp-server/class name":                   "the class's Kea name: every class case",
	"/ip/dhcp-server/class comment":                "control plane only",
	"/ip/dhcp-server/class disabled":               "the class leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ip/dhcp-server/settings forensic-log-days":   "files older than it are removed: TestDHCPForensicLog",
	"/ip/dhcp-server/settings other-server-probe":  "how often the probe runs: TestDHCPOtherServerIsNoticed",
	"/ip/pool name":                                "what a server's address-pool names: TestDHCPServerGivesALease",
	"/ip/pool comment":                             "control plane only",
	"/ip/pool disabled":                            "the pool's ranges leave Kea: TestDHCPServerWaitsAndFollows",
	"/ipv6/dhcp-server name":                       "status reads: TestDHCPv6ServerAddressesAndDelegation",
	"/ipv6/dhcp-server interface":                  "interfaces-config: TestDHCPv6ServerAddressesAndDelegation",
	"/ipv6/dhcp-server aliases":                    "alias entries: TestDHCPLeaseAliases",
	"/ipv6/dhcp-server comment":                    "control plane only",
	"/ipv6/dhcp-server disabled":                   "Kea stops and the route goes: TestDHCPv6ServerAddressesAndDelegation",
	"/ipv6/dhcp-server/lease server":               "the reservation's subnets: TestDHCPStaticLeasesAndClasses",
	"/ipv6/dhcp-server/lease aliases":              "alias entries: TestDHCPLeaseAliases",
	"/ipv6/dhcp-server/lease alias-mode":           "alias entries: TestDHCPLeaseAliases",
	"/ipv6/dhcp-server/lease comment":              "control plane only",
	"/ipv6/dhcp-server/lease disabled":             "the reservation leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ipv6/dhcp-server/option name":                "every option case",
	"/ipv6/dhcp-server/option comment":             "control plane only",
	"/ipv6/dhcp-server/option disabled":            "the option leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ipv6/dhcp-server/class name":                 "every class case",
	"/ipv6/dhcp-server/class comment":              "control plane only",
	"/ipv6/dhcp-server/class disabled":             "the class leaves Kea: TestDHCPStaticLeasesAndClasses",
	"/ipv6/dhcp-server/settings forensic-log-days": "files older than it are removed: TestDHCPForensicLog",
	"/ip/dhcp-relay name":                          "status reads: TestDHCPRelay",
	"/ip/dhcp-relay interface":                     "the clients' side: TestDHCPRelay",
	"/ip/dhcp-relay servers":                       "where requests went: TestDHCPRelay",
	"/ip/dhcp-relay comment":                       "control plane only",
	"/ip/dhcp-relay disabled":                      "nothing relays: TestDHCPRelay",
	"/ipv6/dhcp-relay name":                        "status reads: TestDHCPv6Relay",
	"/ipv6/dhcp-relay interface":                   "the clients' side: TestDHCPv6Relay",
	"/ipv6/dhcp-relay servers":                     "where messages went: TestDHCPv6Relay",
	"/ipv6/dhcp-relay comment":                     "control plane only",
	"/ipv6/dhcp-relay disabled":                    "nothing relays: TestDHCPv6Relay",
}

func dhcpGroups() []keaGroup {
	srv := "subnet4.0."
	srv6 := "shared-networks.0."
	return []keaGroup{
		{path: "/ip/dhcp-server", family: 4, row: "lan", cases: []keaCase{
			{field: "lease-time", value: "20m", at: srv + "valid-lifetime", want: "1200"},
			{field: "min-lease-time", value: "5m", at: srv + "min-valid-lifetime", want: "300"},
			{field: "max-lease-time", value: "1h", at: srv + "max-valid-lifetime", want: "3600"},
			{field: "t1-percent", value: 4000, at: srv + "t1-percent", want: "0.4"},
			{field: "t2-percent", value: 7000, at: srv + "t2-percent", want: "0.7"},
			{field: "renew-time", value: "4m", at: srv + "renew-timer", want: "240"},
			{field: "rebind-time", value: "8m", at: srv + "rebind-timer", want: "480"},
			{field: "authoritative", value: false, at: srv + "authoritative", want: "false"},
			{field: "offer-lifetime", value: "30s", at: srv + "offer-lifetime", want: "30"},
			{field: "match-client-id", value: false, at: srv + "match-client-id", want: "false"},
			{field: "allocator", value: "random", at: srv + "allocator", want: "random"},
			{field: "cache-threshold", value: 25, at: srv + "cache-threshold", want: "0.25"},
			{field: "cache-max-age", value: "10m", at: srv + "cache-max-age", want: "600"},
			{field: "lease-max", value: 10, at: srv + "user-context.limits.address-limit", want: "10"},
			{field: "ping-count", value: 3, at: srv + "user-context.ping-check.min-ping-requests", want: "3"},
			{field: "ping-timeout", value: 200, at: srv + "user-context.ping-check.reply-timeout", want: "200"},
			{field: "ping-skip-recent", value: "2m", at: srv + "user-context.ping-check.ping-cltt-secs", want: "120"},
			{field: "conflict-detection", value: false, also: obj{"ping-count": nil, "ping-timeout": nil, "ping-skip-recent": nil}, at: srv + "user-context.ping-check", want: "none"},
			{field: "allowed-classes", value: []any{"c1"}, at: srv + "client-classes", want: "fw-c-c1"},
			{field: "unknown-client-policy", value: "deny", contains: "member('KNOWN')"},
			{field: "parking-lease-time", value: "2m", also: obj{"unknown-client-policy": "parking"}, contains: `"valid-lifetime": 120`},
			{field: "bootp-support", value: "none", contains: "member('BOOTP') and"},
			{field: "relay", value: []any{"198.51.100.9"}, at: srv + "relay.ip-addresses", want: "198.51.100.9"},
		}},
		{path: "/ip/dhcp-server/network", family: 4, row: "net", cases: []keaCase{
			{field: "gateway", value: []any{"192.0.2.254"}, at: srv + "option-data.opt:routers", want: "192.0.2.254"},
			{field: "netmask", value: 23, at: srv + "option-data.opt:subnet-mask", want: "255.255.254.0"},
			{field: "dns-server", value: []any{"198.51.100.53"}, at: srv + "option-data.opt:domain-name-servers", want: "198.51.100.53"},
			{field: "dns-none", value: true, also: obj{"dns-server": nil}, at: srv + "option-data.opt:domain-name-servers", want: "none"},
			{field: "ntp-server", value: []any{"198.51.100.123"}, at: srv + "option-data.opt:ntp-servers", want: "198.51.100.123"},
			{field: "domain", value: "lan.example.net", at: srv + "option-data.opt:domain-name", want: "lan.example.net"},
			{field: "domain-search", value: []any{"a.example.net", "b.example.net"}, at: srv + "option-data.opt:domain-search", want: "a.example.net, b.example.net"},
			{field: "lease-max", value: 7, at: srv + "user-context.limits.address-limit", want: "7"},
			{field: "routes", value: []any{"198.51.100.0/24,192.0.2.254"}, at: srv + "option-data.opt:classless-static-route", want: "198.51.100.0/24 - 192.0.2.254"},
			{field: "routes-legacy", value: true, at: srv + "option-data.opt:fw-ms-classless-static-route", want: "18c63364c00002fe"},
			{field: "mtu", value: 1400, at: srv + "option-data.opt:interface-mtu", want: "1400"},
			{field: "wins-server", value: []any{"192.0.2.5"}, at: srv + "option-data.opt:netbios-name-servers", want: "192.0.2.5"},
			{field: "server-identifier", value: "192.0.2.1", at: srv + "option-data.opt:dhcp-server-identifier", want: "192.0.2.1"},
			{field: "ipv6-only-preferred", value: "30m", at: srv + "option-data.opt:v6-only-preferred", want: "1800"},
			{field: "captive-portal-url", value: "https://portal.example.net/", at: srv + "option-data.opt:v4-captive-portal", want: "https://portal.example.net/", text: true},
			{field: "next-server", value: "192.0.2.10", at: srv + "next-server", want: "192.0.2.10"},
			{field: "boot-file-name", value: "pxelinux.0", at: srv + "boot-file-name", want: "pxelinux.0"},
			{field: "boot-file-option", value: true, at: srv + "option-data.opt:boot-file-name", want: "pxelinux.0", text: true},
			{field: "boot-server-name", value: "tftp.example.net", at: srv + "server-hostname", want: "tftp.example.net"},
			{field: "tftp-server-name", value: "192.0.2.10", at: srv + "option-data.opt:tftp-server-name", want: "192.0.2.10", text: true},
			{field: "dhcp-options", value: []any{"o1", "o2"}, at: srv + "option-data.opt:fw-o-o1", want: "http://wpad.example.net/"},
		}},
		{path: "/ip/dhcp-server/lease", family: 4, row: "lease", cases: []keaCase{
			{field: "address", value: "192.0.2.60", at: srv + "reservations.0.ip-address", want: "192.0.2.60"},
			{field: "host-name", value: "printer", at: srv + "reservations.0.hostname", want: "printer"},
			{field: "classes", value: []any{"c1"}, at: srv + "reservations.0.client-classes", want: "fw-c-c1"},
			{field: "lease-time", value: "10m", contains: `"valid-lifetime": 600`},
			{field: "dhcp-options", value: []any{"o1"}, at: srv + "reservations.0.option-data.opt:fw-o-o1", want: "http://wpad.example.net/"},
			{field: "routes", value: []any{"198.51.100.0/24,192.0.2.254"}, at: srv + "reservations.0.option-data.opt:classless-static-route", want: "198.51.100.0/24 - 192.0.2.254"},
			{field: "next-server", value: "192.0.2.10", at: srv + "reservations.0.next-server", want: "192.0.2.10"},
			{field: "boot-file-name", value: "x.efi", at: srv + "reservations.0.boot-file-name", want: "x.efi"},
			{field: "boot-server-name", value: "boot", at: srv + "reservations.0.server-hostname", want: "boot"},
			{field: "client-id", value: "01:02:00:00:00:00:21", also: obj{"mac-address": nil}, at: srv + "reservations.0.client-id", want: "01020000000021"},
			{field: "agent-circuit-id", value: "eth1", also: obj{"mac-address": nil, "client-id": nil}, at: srv + "reservations.0.circuit-id", want: "65746831"},
			{field: "mac-address", value: "02:00:00:00:00:22", also: obj{"agent-circuit-id": nil}, at: srv + "reservations.0.hw-address", want: "02:00:00:00:00:22"},
			{field: "block-access", value: true, contains: "pkt4.mac == 0x020000000022"},
		}},
		{path: "/ip/dhcp-server/option", family: 4, row: "o2", cases: []keaCase{
			{field: "code", value: 253, at: "option-def.name=fw-o-o2.code", want: "253"},
			{field: "type", value: "uint16", also: obj{"value": "8080"}, at: "option-def.name=fw-o-o2.type", want: "uint16"},
			{field: "array", value: true, also: obj{"value": "1,2"}, at: "option-def.name=fw-o-o2.array", want: "true"},
			{field: "value", value: "3,4", at: srv + "option-data.opt:fw-o-o2", want: "3,4"},
			{field: "force", value: true, contains: `"always-send": true`},
			{field: "never-send", value: true, also: obj{"force": false}, contains: `"never-send": true`},
			{field: "space", value: "vivso", also: obj{"vendor-id": 4491}, at: "option-def.name=fw-o-o2.space", want: "vendor-4491"},
			{field: "vendor-id", value: 4492, at: "option-def.name=fw-o-o2.space", want: "vendor-4492"},
			{field: "vendor-class", value: "Aastra", also: obj{"space": "vendor-encapsulated", "vendor-id": "none"}, contains: `"name": "fw-vc-o2"`},
		}},
		{path: "/ip/dhcp-server/class", family: 4, row: "c1", cases: []keaCase{
			{field: "vendor-class", value: "PXEClient", at: "client-classes.name=fw-c-c1.test", want: "substring(option[60].hex,0,9) == 0x505845436c69656e74"},
			{field: "match", value: "any", also: obj{"user-class": "u"}, contains: "or (option[77].hex"},
			{field: "user-class", value: "iPXE", contains: "option[77].hex == 0x69505845"},
			{field: "mac-prefix", value: []any{"00:1b:63"}, contains: "substring(pkt4.mac,0,3) == 0x001b63"},
			{field: "client-arch", value: []any{7}, contains: "substring(option[93].hex,0,2) == 0x0007"},
			{field: "interface", value: "lan0", contains: "pkt.iface == 'lan0'"},
			{field: "circuit-id", value: "eth1", contains: "relay4[1].hex == 0x65746831"},
			{field: "remote-id", value: "r1", contains: "relay4[2].hex == 0x7231"},
			{field: "relay-address", value: []any{"198.51.100.9"}, contains: "pkt4.giaddr == 198.51.100.9"},
			{field: "expression", value: "option[12].exists", contains: "(option[12].exists)"},
			{field: "dhcp-options", value: []any{"o1"}, at: "client-classes.name=fw-c-c1.option-data.opt:fw-o-o1", want: "http://wpad.example.net/"},
			{field: "lease-time", value: "7m", at: "client-classes.name=fw-c-c1.valid-lifetime", want: "420"},
			{field: "min-lease-time", value: "6m", at: "client-classes.name=fw-c-c1.min-valid-lifetime", want: "360"},
			{field: "max-lease-time", value: "8m", at: "client-classes.name=fw-c-c1.max-valid-lifetime", want: "480"},
			{field: "offer-lifetime", value: "20s", at: "client-classes.name=fw-c-c1.offer-lifetime", want: "20"},
			{field: "next-server", value: "192.0.2.11", at: "client-classes.name=fw-c-c1.next-server", want: "192.0.2.11"},
			{field: "boot-file-name", value: "ipxe.efi", at: "client-classes.name=fw-c-c1.boot-file-name", want: "ipxe.efi"},
			{field: "boot-server-name", value: "boot2", at: "client-classes.name=fw-c-c1.server-hostname", want: "boot2"},
			{field: "drop", value: true, contains: "member('fw-c-c1')"},
			{field: "packet-rate-limit", value: 50, at: "client-classes.name=fw-c-c1.user-context.limits.rate-limit", want: "50 packets per second"},
			{field: "lease-limit", value: 9, at: "client-classes.name=fw-c-c1.user-context.limits.address-limit", want: "9"},
		}},
		{path: "/ip/pool", family: 4, row: "lanpool", cases: []keaCase{
			{field: "ranges", value: []any{"192.0.2.120-192.0.2.129", "192.0.2.240/28"}, at: srv + "pools.1.pool", want: "192.0.2.240/28"},
			{field: "classes", value: []any{"c1"}, contains: "member('fw-c-c1')"},
		}},
		{path: "/ip/dhcp-server/settings", family: 4, cases: settingsCases(4)},
		{path: "/ipv6/dhcp-server", family: 6, row: "lan6", cases: []keaCase{
			{field: "addresses", value: true, at: srv6 + "subnet6.1.pools.0.pool", want: "2001:db8:0:100::1000-2001:db8:0:100::ffff"},
			{field: "address-range", value: "::2000-::2fff", at: srv6 + "subnet6.1.pools.0.pool", want: "2001:db8:0:100::2000/116"},
			// The delegation has a subnet of its own beside the /64, so the two share a network.
			{field: "address-prefixes", value: "ula", at: srv6 + "subnet6.0.subnet", want: "fd00:1:2:3::/64"},
			{field: "delegate-pool", value: "2001:db8:0:100::/56", also: obj{"address-prefixes": "all"}, contains: `"delegated-len": 60`},
			{field: "delegate-length", value: 64, contains: `"delegated-len": 64`},
			{field: "delegate-exclude", value: []any{"1"}, contains: `"prefix": "2001:db8:0:102::"`},
			{field: "relay", value: []any{"2001:db8:9::1"}, at: srv6 + "relay.ip-addresses", want: "2001:db8:9::1"},
			{field: "rapid-commit", value: true, at: srv6 + "rapid-commit", want: "true"},
			{field: "preference", value: 9, at: srv6 + "option-data.opt:preference", want: "9"},
			{field: "address-registration", value: false, at: srv6 + "option-data.opt:addr-reg-enable", want: "none"},
			{field: "dns-server", value: []any{"2001:db8::53"}, at: srv6 + "option-data.opt:dns-servers", want: "2001:db8::53"},
			{field: "domain-search", value: []any{"lan.example.net"}, at: srv6 + "option-data.opt:domain-search", want: "lan.example.net"},
			{field: "ntp-server", value: []any{"2001:db8::123"}, at: srv6 + "option-data.opt:sntp-servers", want: "2001:db8::123"},
			{field: "information-refresh-time", value: "2h", at: srv6 + "option-data.opt:information-refresh-time", want: "7200"},
			{field: "captive-portal-url", value: "https://portal.example.net/", at: srv6 + "option-data.opt:v6-captive-portal", want: "https://portal.example.net/", text: true},
			{field: "dhcp-options", value: []any{"p1", "p2"}, at: srv6 + "option-data.opt:fw-o-p1", want: "hello"},
			{field: "preferred-lifetime", value: "20m", at: srv6 + "subnet6.0.preferred-lifetime", want: "1200"},
			{field: "valid-lifetime", value: "40m", at: srv6 + "subnet6.0.valid-lifetime", want: "2400"},
			{field: "min-preferred-lifetime", value: "10m", at: srv6 + "min-preferred-lifetime", want: "600"},
			{field: "max-preferred-lifetime", value: "30m", at: srv6 + "max-preferred-lifetime", want: "1800"},
			{field: "min-valid-lifetime", value: "20m", at: srv6 + "min-valid-lifetime", want: "1200"},
			{field: "max-valid-lifetime", value: "1h", at: srv6 + "max-valid-lifetime", want: "3600"},
			{field: "renew-time", value: "5m", at: srv6 + "renew-timer", want: "300"},
			{field: "rebind-time", value: "8m", at: srv6 + "rebind-timer", want: "480"},
			{field: "t1-percent", value: 4000, also: obj{"renew-time": "auto", "rebind-time": "auto"}, at: srv6 + "t1-percent", want: "0.4"},
			{field: "t2-percent", value: 6000, at: srv6 + "t2-percent", want: "0.6"},
			{field: "unknown-client-policy", value: "deny", contains: "member('KNOWN')"},
			{field: "parking-lease-time", value: "3m", also: obj{"unknown-client-policy": "parking"}, contains: `"preferred-lifetime": 180`},
			{field: "allowed-classes", value: []any{"d1"}, at: srv6 + "client-classes", want: "fw-c-d1"},
			{field: "allocator", value: "random", at: srv6 + "allocator", want: "random"},
			{field: "pd-allocator", value: "flq", at: srv6 + "pd-allocator", want: "flq"},
			{field: "cache-threshold", value: 30, at: srv6 + "cache-threshold", want: "0.3"},
			{field: "cache-max-age", value: "5m", at: srv6 + "cache-max-age", want: "300"},
			{field: "lease-max", value: 11, at: srv6 + "subnet6.0.user-context.limits.address-limit", want: "11"},
			{field: "delegation-max", value: 12, at: srv6 + "subnet6.0.user-context.limits.prefix-limit", want: "12"},
		}},
		{path: "/ipv6/dhcp-server/lease", family: 6, row: "lease6", cases: []keaCase{
			{field: "address", value: "::51", contains: `"2001:db8:0:100::51"`},
			{field: "prefix-id", value: "3", contains: `"2001:db8:0:103::/64"`},
			{field: "host-name", value: "nas", contains: `"hostname": "nas"`},
			{field: "classes", value: []any{"d1"}, contains: `"fw-c-d1"`},
			{field: "dhcp-options", value: []any{"p1"}, contains: `"name": "fw-o-p1"`},
			{field: "mac-address", value: "02:00:00:00:00:61", also: obj{"duid": nil}, contains: `"hw-address": "02:00:00:00:00:61"`},
			{field: "duid", value: "00:03:00:01:02:00:00:00:00:62", also: obj{"mac-address": nil}, contains: `"duid": "00:03:00:01:02:00:00:00:00:62"`},
			{field: "block-access", value: true, contains: "option[1].hex == 0x00030001020000000062"},
		}},
		{path: "/ipv6/dhcp-server/option", family: 6, row: "p2", cases: []keaCase{
			{field: "code", value: 65001, at: "option-def.name=fw-o-p2.code", want: "65001"},
			{field: "type", value: "uint32", also: obj{"value": "7"}, at: "option-def.name=fw-o-p2.type", want: "uint32"},
			{field: "array", value: true, also: obj{"value": "7,8"}, at: "option-def.name=fw-o-p2.array", want: "true"},
			{field: "value", value: "9,10", contains: `"data": "9,10"`},
			{field: "force", value: true, contains: `"always-send": true`},
			{field: "never-send", value: true, also: obj{"force": false}, contains: `"never-send": true`},
			{field: "space", value: "vendor", also: obj{"vendor-id": 4491, "code": 5}, at: "option-def.name=fw-o-p2.space", want: "vendor-4491"},
			{field: "vendor-id", value: 4492, at: "option-def.name=fw-o-p2.space", want: "vendor-4492"},
			{field: "vendor-class", value: "cpe", contains: `"name": "fw-vc-p2"`},
		}},
		{path: "/ipv6/dhcp-server/class", family: 6, row: "d1", cases: []keaCase{
			{field: "vendor-class", value: "cpe", contains: "substring(option[16].hex,6,3) == 0x637065"},
			{field: "match", value: "any", also: obj{"user-class": "u"}, contains: " or substring(option[15]"},
			{field: "user-class", value: "iPXE", contains: "substring(option[15].hex,2,4) == 0x69505845"},
			{field: "mac-prefix", value: []any{"00:1b:63"}, contains: "substring(option[1].hex,4,3) == 0x001b63"},
			{field: "client-arch", value: []any{16}, contains: "substring(option[61].hex,0,2) == 0x0010"},
			{field: "interface", value: "lan0", contains: "pkt.iface == 'lan0'"},
			{field: "interface-id", value: "eth1", contains: "relay6[0].option[18].hex == 0x65746831"},
			{field: "remote-id", value: "r6", contains: "substring(relay6[0].option[37].hex,4,all) == 0x7236"},
			{field: "relay-address", value: []any{"2001:db8:9::1"}, contains: "relay6[0].linkaddr == 2001:db8:9::1"},
			{field: "expression", value: "option[39].exists", contains: "(option[39].exists)"},
			{field: "dhcp-options", value: []any{"p1"}, at: "client-classes.name=fw-c-d1.option-data.opt:fw-o-p1", want: "hello"},
			{field: "lease-time", value: "7m", at: "client-classes.name=fw-c-d1.valid-lifetime", want: "420"},
			{field: "min-lease-time", value: "6m", at: "client-classes.name=fw-c-d1.min-valid-lifetime", want: "360"},
			{field: "max-lease-time", value: "8m", at: "client-classes.name=fw-c-d1.max-valid-lifetime", want: "480"},
			{field: "preferred-lifetime", value: "5m", at: "client-classes.name=fw-c-d1.preferred-lifetime", want: "300"},
			{field: "drop", value: true, contains: "member('fw-c-d1')"},
			{field: "packet-rate-limit", value: 40, at: "client-classes.name=fw-c-d1.user-context.limits.rate-limit", want: "40 packets per second"},
			{field: "lease-limit", value: 8, at: "client-classes.name=fw-c-d1.user-context.limits.prefix-limit", want: "8"},
		}},
		{path: "/ipv6/dhcp-server/settings", family: 6, cases: append(settingsCases(6),
			keaCase{field: "server-duid-type", value: "LL", at: "server-id.type", want: "LL"},
			keaCase{field: "server-duid-enterprise-id", value: 32473, also: obj{"server-duid-type": "EN"}, at: "server-id.enterprise-id", want: "32473"},
			keaCase{field: "server-duid-identifier", value: "0a0b0c", at: "server-id.identifier", want: "0A0B0C"},
		)},
	}
}

func settingsCases(family int) []keaCase {
	cs := []keaCase{
		{field: "decline-probation", value: "1h", at: "decline-probation-period", want: "3600"},
		{field: "reclaim-interval", value: "20s", at: "expired-leases-processing.reclaim-timer-wait-time", want: "20"},
		{field: "max-reclaim-leases", value: 50, at: "expired-leases-processing.max-reclaim-leases", want: "50"},
		{field: "max-reclaim-time", value: 100, at: "expired-leases-processing.max-reclaim-time", want: "100"},
		{field: "unwarned-reclaim-cycles", value: 3, at: "expired-leases-processing.unwarned-reclaim-cycles", want: "3"},
		{field: "hold-reclaimed-time", value: "2h", at: "expired-leases-processing.hold-reclaimed-time", want: "7200"},
		{field: "flush-reclaimed-interval", value: "30s", at: "expired-leases-processing.flush-reclaimed-timer-wait-time", want: "30"},
		{field: "lfc-interval", value: "2h", at: "lease-database.lfc-interval", want: "7200"},
		{field: "lease-checks", value: "fix", at: "sanity-checks.lease-checks", want: "fix"},
		{field: "thread-pool-size", value: 2, at: "multi-threading.thread-pool-size", want: "2"},
		{field: "packet-queue-size", value: 32, at: "multi-threading.packet-queue-size", want: "32"},
		{field: "multi-threading", value: false, also: obj{"thread-pool-size": nil, "packet-queue-size": nil}, at: "multi-threading.enable-multi-threading", want: "false"},
		{field: "parked-packet-limit", value: 100, at: "parked-packet-limit", want: "100"},
		{field: "statistic-sample-count", value: 10, at: "statistic-default-sample-count", want: "10"},
		{field: "statistic-sample-age", value: "1m", at: "statistic-default-sample-age", want: "60"},
		{field: "log-level", value: "error", at: "loggers.0.severity", want: "ERROR"},
		{field: "log-dhcp", value: true, contains: fmt.Sprintf(`"name": "kea-dhcp%d.packets"`, family)},
		{field: "lenient-option-parsing", value: true, at: "compatibility.lenient-option-parsing", want: "true"},
		{field: "forensic-log", value: true, contains: "libdhcp_legal_log.so"},
		{field: "forensic-request-format", value: "pkt4.mac", contains: `"request-parser-format": "pkt4.mac"`},
		{field: "forensic-response-format", value: "pkt4.yiaddr", contains: `"response-parser-format": "pkt4.yiaddr"`},
	}
	if family == 6 {
		cs[19].value, cs[19].contains = "option[1].hex", `"request-parser-format": "option[1].hex"`
		cs[20].value, cs[20].contains = "option[1].hex", `"response-parser-format": "option[1].hex"`
		return cs
	}
	return append(cs,
		keaCase{field: "socket-type", value: "udp", at: "interfaces-config.dhcp-socket-type", want: "udp"},
		keaCase{field: "outbound-interface", value: "use-routing", at: "interfaces-config.outbound-interface", want: "use-routing"},
		keaCase{field: "echo-client-id", value: false, at: "echo-client-id", want: "false"},
		keaCase{field: "ignore-server-identifier", value: true, at: "compatibility.ignore-dhcp-server-identifier", want: "true"},
		keaCase{field: "ignore-link-selection", value: true, at: "compatibility.ignore-rai-link-selection", want: "true"},
		keaCase{field: "exclude-first-last-24", value: true, at: "compatibility.exclude-first-last-24", want: "true"},
	)
}

// T-APPLY-4 for the DHCP servers: every setting, committed, and read back from the config Kea
// itself says it runs, through its control socket, with the test's own JSON. Kea's config-get
// gives what Kea parsed, so a setting written but refused or ignored by Kea shows. Each change is a
// reload, so the Kea process must be the same one throughout: every setting is live.
func TestEveryDHCPSetting(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	ids := map[string]string{}
	ids["addr4"] = x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:0:100::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "fd00:1:2:3::1/64", "interface": "lan0"})
	ids["lanpool"] = x.Add("/ip/pool", obj{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.149"}})
	ids["net"] = x.Add("/ip/dhcp-server/network", obj{"address": "192.0.2.0/24"})
	ids["lan"] = x.Add("/ip/dhcp-server", obj{"name": "lan", "interface": "lan0", "address-pool": "lanpool"})
	ids["c1"] = x.Add("/ip/dhcp-server/class", obj{"name": "c1", "vendor-class": "x"})
	ids["o1"] = x.Add("/ip/dhcp-server/option", obj{"name": "o1", "code": 252, "type": "string", "value": "http://wpad.example.net/"})
	ids["o2"] = x.Add("/ip/dhcp-server/option", obj{"name": "o2", "code": 253, "type": "uint8", "value": "1"})
	ids["lease"] = x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:00:21"})
	ids["lan6"] = x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "address-prefixes": "all"})
	ids["d1"] = x.Add("/ipv6/dhcp-server/class", obj{"name": "d1", "vendor-class": "y"})
	ids["p1"] = x.Add("/ipv6/dhcp-server/option", obj{"name": "p1", "code": 65000, "type": "string", "value": "hello"})
	ids["p2"] = x.Add("/ipv6/dhcp-server/option", obj{"name": "p2", "code": 65001, "type": "uint8", "value": "1"})
	ids["lease6"] = x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:61"})
	x.Commit()
	// Options and classes are only in Kea's config while something names them.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", ids["net"], obj{"dhcp-options": []any{"o2"}})
	x.Set("/ipv6/dhcp-server", ids["lan6"], obj{"dhcp-options": []any{"p2"}, "delegate-pool": "2001:db8:0:100::/56"})
	x.Commit()
	pid := [2]int{l.keaPID(4), l.keaPID(6)}
	if pid[0] == 0 || pid[1] == 0 {
		t.Fatalf("Kea isn't running: %v\n%s", pid, l.keaLogs(4))
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	cases := 0
	for _, g := range dhcpGroups() {
		g := g
		t.Run(strings.TrimPrefix(g.path, "/"), func(t *testing.T) {
			o := reg.Object(g.path)
			for _, c := range g.cases {
				if o.Field(c.field) == nil {
					t.Fatalf("%s has no field %s", g.path, c.field)
				}
				seen[g.path+" "+c.field] = true
				cases++
				x := l.b.Begin()
				fields := obj{c.field: c.value}
				for k, v := range c.also {
					fields[k] = v
				}
				sel := ""
				if g.row != "" {
					sel = ids[g.row]
				}
				x.Set(g.path, sel, fields)
				if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
					t.Fatalf("%s=%v: %s\n%s", c.field, c.value, r, l.keaLogs(g.family))
				}
				root := l.keaConfig(t, g.family)
				if c.contains != "" {
					cfg := l.keaCall(t, g.family, "config-get", nil)
					text := strings.ReplaceAll(fmt.Sprintf("%s", jsonText(cfg)), "\n", "")
					if !strings.Contains(text, c.contains) {
						t.Errorf("%s=%v: Kea's running config doesn't hold %s", c.field, c.value, c.contains)
					}
				}
				if c.at != "" {
					got := keaShow(at(root, c.at))
					if b, err := hex.DecodeString(got); c.text && err == nil {
						got = string(b)
					}
					if !strings.EqualFold(got, c.want) {
						t.Errorf("%s=%v: Kea runs %s=%s, not %s", c.field, c.value, c.at, got, c.want)
					}
				}
			}
		})
	}
	// Every change was a config-reload: the same Kea served throughout.
	if now := [2]int{l.keaPID(4), l.keaPID(6)}; now != pid {
		t.Errorf("Kea was restarted, %v then %v, though every DHCP setting is live", pid, now)
	}
	t.Logf("%d DHCP settings applied and read back from Kea", cases)
	if f := flag.Lookup("test.run"); f != nil && strings.Contains(f.Value.String(), "/") {
		return
	}
	missing := 0
	for _, path := range reg.Paths() {
		if !(strings.HasPrefix(path, "/ip/dhcp-server") || strings.HasPrefix(path, "/ipv6/dhcp-server") || path == "/ip/pool" ||
			path == "/ip/dhcp-relay" || path == "/ipv6/dhcp-relay") {
			continue
		}
		o := reg.Object(path)
		for i := range o.Fields {
			key := path + " " + o.Fields[i].Name
			if seen[key] || dhcpElsewhere[key] != "" || relayCovered[key] {
				continue
			}
			missing++
			t.Errorf("%s isn't read back by any case, and isn't listed with a reason", key)
		}
	}
	if missing > 0 {
		t.Errorf("%d DHCP fields have no read-back", missing)
	}
}
