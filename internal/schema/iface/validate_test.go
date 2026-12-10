package iface

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

func reg(t *testing.T) *schema.Registry {
	t.Helper()
	r, err := schema.NewRegistry(Objects(), Lint)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type rowSpec struct {
	path   string
	fields map[string]any
}

func problems(t *testing.T, r *schema.Registry, rows []rowSpec) []schema.Problem {
	t.Helper()
	b := schema.EmptyConfig().Edit()
	for i, s := range rows {
		o := r.Object(s.path)
		if o == nil {
			t.Fatalf("no object %s", s.path)
		}
		row := schema.NewRow("01J"+strings.Repeat("0", 22)+string(rune('A'+i)), "")
		for name, v := range s.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", s.path, name)
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", s.path, name, err)
			}
			row = row.With(name, val)
		}
		b.Put(s.path, row)
	}
	c := b.Done()
	return append(schema.ValidateRows(r, c), schema.ValidateConfig(r, c, nil, "")...)
}

func has(ps []schema.Problem, code string) bool {
	for _, p := range ps {
		if p.Code == code {
			return true
		}
	}
	return false
}

func anySlice(s ...string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func bondRow(extra map[string]any) rowSpec {
	f := map[string]any{"name": "b0", "mode": "active-backup", "slaves": anySlice("eth1")}
	for k, v := range extra {
		f[k] = v
	}
	return rowSpec{Bond.Path, f}
}

// Each rule, with a case that sets it off and a near miss that doesn't.
func TestRulesFireAndNearMissesDont(t *testing.T) {
	r := reg(t)
	lacp := map[string]any{"mode": "802.3ad"}
	cases := []struct {
		name string
		code string
		bad  []rowSpec
		good []rowSpec
	}{
		{"LACP setting in another mode", "E-BOND-LACP",
			[]rowSpec{bondRow(map[string]any{"lacp-rate": "fast"})},
			[]rowSpec{bondRow(map[string]any{"mode": "802.3ad", "lacp-rate": "fast"})}},
		{"primary outside the active modes", "E-BOND-PRIMARY",
			[]rowSpec{bondRow(map[string]any{"mode": "balance-rr", "primary": "eth1"})},
			[]rowSpec{bondRow(map[string]any{"primary": "eth1"})}},
		{"primary that isn't a member", "E-BOND-PRIMARY",
			[]rowSpec{bondRow(map[string]any{"primary": "eth9"})},
			[]rowSpec{bondRow(map[string]any{"primary": "eth1"})}},
		{"packets-per-slave outside balance-rr", "E-BOND-PPS",
			[]rowSpec{bondRow(map[string]any{"packets-per-slave": 3})},
			[]rowSpec{bondRow(map[string]any{"mode": "balance-rr", "packets-per-slave": 3})}},
		{"tlb setting outside tlb", "E-BOND-TLB",
			[]rowSpec{bondRow(map[string]any{"tlb-dynamic-lb": false})},
			[]rowSpec{bondRow(map[string]any{"mode": "balance-tlb", "tlb-dynamic-lb": false})}},
		{"ARP in 802.3ad", "E-BOND-ARP",
			[]rowSpec{bondRow(map[string]any{"mode": "802.3ad", "arp-ip-targets": anySlice("192.0.2.1")})},
			[]rowSpec{bondRow(lacp)}},
		{"ARP with no target", "E-BOND-ARP",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s"})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s", "arp-ip-targets": anySlice("192.0.2.1")})}},
		{"ARP with an IPv6 target only is a target", "E-BOND-ARP",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s"})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s", "ns-ip6-targets": anySlice("2001:DB8::1")})}},
		{"miimon and arp both on", "E-BOND-MON",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "100ms", "arp-ip-targets": anySlice("192.0.2.1")})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s", "arp-ip-targets": anySlice("192.0.2.1")})}},
		{"min-links above the member count", "E-BOND-MIN",
			[]rowSpec{bondRow(map[string]any{"min-links": 2})},
			[]rowSpec{bondRow(map[string]any{"min-links": 1})}},
		{"peer-notif-delay without miimon", "E-BOND-DELAY",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "arp", "arp-interval": "100ms", "miimon": "0s", "arp-ip-targets": anySlice("192.0.2.1"), "peer-notif-delay": "100ms"})},
			[]rowSpec{bondRow(map[string]any{"peer-notif-delay": "100ms"})}},
		// Nothing watching the links, and values under link-monitoring=none that do nothing.
		{"mii with miimon off", "W-BOND-MON",
			[]rowSpec{bondRow(map[string]any{"miimon": "0s"})},
			[]rowSpec{bondRow(map[string]any{"miimon": "100ms"})}},
		{"none with miimon set", "E-BOND-DELAY",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "100ms"})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "0s"})}},
		{"none with up-delay set", "E-BOND-DELAY",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "0s", "up-delay": "200ms"})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "0s"})}},
		{"none with down-delay set", "E-BOND-DELAY",
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "0s", "down-delay": "200ms"})},
			[]rowSpec{bondRow(map[string]any{"link-monitoring": "none", "miimon": "0s"})}},
		{"mac with fail-over-mac", "E-BOND-MAC",
			[]rowSpec{bondRow(map[string]any{"mac-address": "02:00:00:00:00:01", "fail-over-mac": "active"})},
			[]rowSpec{bondRow(map[string]any{"mac-address": "02:00:00:00:00:01"})}},
		{"lacp-strict on a kernel without it", "E-KERNEL",
			[]rowSpec{bondRow(map[string]any{"mode": "802.3ad", "lacp-strict": true})},
			[]rowSpec{bondRow(lacp)}},
		{"a member in two bonds", "E-BOND-MEMBER",
			[]rowSpec{bondRow(nil), {Bond.Path, map[string]any{"name": "b1", "mode": "active-backup", "slaves": anySlice("eth1")}}},
			[]rowSpec{bondRow(nil), {Bond.Path, map[string]any{"name": "b1", "mode": "active-backup", "slaves": anySlice("eth2")}}}},
		{"VLAN on a bond member", "E-VLAN-MEMBER",
			[]rowSpec{bondRow(nil), {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "eth1"}}},
			[]rowSpec{bondRow(nil), {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "b0"}}}},
		{"two of one VLAN on one parent", "E-VLAN-DUP",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}, {VLAN.Path, map[string]any{"name": "v2", "vlan-id": 5, "parent": "e0"}}},
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}, {VLAN.Path, map[string]any{"name": "v2", "vlan-id": 5, "protocol": "802.1ad", "parent": "e0"}}}},
		{"a VLAN over a port with no row", "E-VLAN-NOROW",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}}},
		{"an 802.1ad VLAN over a port with no row", "E-VLAN-NOROW",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "protocol": "802.1ad", "parent": "e0"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "protocol": "802.1ad", "parent": "e0"}}}},
		{"a VLAN over a bond that has a row", "E-VLAN-NOROW",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "b0"}}},
			[]rowSpec{bondRow(nil), {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "b0"}}}},
		// A disabled VLAN is made nowhere, so its parent needs no row.
		{"an enabled VLAN over a port with no row, as the control of a disabled one", "E-VLAN-NOROW",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}},
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "disabled": true}}}},
		// A-3946: a VLAN over a disabled parent is accepted and left down, with a warning.
		{"an enabled VLAN over a disabled port", "W-VLAN-PARENT-DOWN",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}}},
		{"an enabled VLAN over a VLAN over a disabled port", "W-VLAN-PARENT-DOWN",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}, {VLAN.Path, map[string]any{"name": "v2", "vlan-id": 6, "protocol": "802.1ad", "parent": "v1"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v2", "vlan-id": 6, "protocol": "802.1ad", "parent": "v1", "disabled": true}}}},
		{"an enabled VLAN over a disabled port with loose-binding is held by nothing", "W-VLAN-PARENT-DOWN",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "disabled": true}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "loose-binding": true}}}},
		// A-3400: fwp<number> is the spare name a port is bound under.
		{"a port named for a spare name", "E-IF-RESERVED",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "name": "fwp3"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "name": "fwp3x"}}}},
		{"MVRP on an 802.1ad VLAN", "W-VLAN-MVRP",
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mvrp": true, "protocol": "802.1ad"}}},
			[]rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mvrp": true}}}},
		{"bridge binding off a bridge", "W-VLAN-BINDING",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "bridge-binding": true}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "bridge-binding": true}}}},
		{"a VLAN's snooping on a bridge that doesn't snoop per VLAN", "E-BRV-SNOOP",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "vlan-filtering": true}}, {BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("10"), "mcast-querier": true}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "vlan-filtering": true, "mcast-vlan-snooping": true}}, {BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("10"), "mcast-querier": true}}}},
		// The backend ignores a disabled VLAN row, so a port named only in one has no entry.
		{"a tagged-only port named only in a disabled VLAN row", "E-BR-EMPTY",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "vlan-filtering": true}}, {BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "frame-types": "admit-only-vlan-tagged"}},
				{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("10"), "tagged": anySlice("e1"), "disabled": true}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "vlan-filtering": true}}, {BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "frame-types": "admit-only-vlan-tagged"}},
				{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("10"), "tagged": anySlice("e1")}}}},
		{"a bridge forwarding STP frames", "E-BR-FWDMASK",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "group-fwd-mask": 0x4001}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "group-fwd-mask": 0x4000}}}},
		{"per-VLAN snooping with no VLANs", "E-BR-VLANSNOOP",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "mcast-vlan-snooping": true}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "mcast-vlan-snooping": true, "vlan-filtering": true}}}},
		{"a query answered after the next one", "E-BR-QUERY",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "query-interval": "10s", "query-response-interval": "10s"}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "query-interval": "10s", "query-response-interval": "9s"}}}},
		{"a port forwarding pause frames", "E-PORT-FWDMASK",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "group-fwd-mask": 2}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "group-fwd-mask": 4}}}},
		{"mab on a port that isn't locked", "E-PORT-MAB",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "mab": true}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "mab": true, "locked": true}}}},
		{"a backup in another bridge", "E-PORT-BACKUP",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "backup-port": "e2"}}, {BridgePort.Path, map[string]any{"interface": "e2", "bridge": "br1"}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "backup-port": "e2"}}, {BridgePort.Path, map[string]any{"interface": "e2", "bridge": "br0"}}}},
		{"a port its own backup", "E-PORT-BACKUP",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0", "backup-port": "e1"}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e1", "bridge": "br0"}}}},
		{"a queue id for something not a member", "E-BOND-PRIO",
			[]rowSpec{bondRow(map[string]any{"member-queue-id": anySlice("eth9=2")})},
			[]rowSpec{bondRow(map[string]any{"member-queue-id": anySlice("eth1=2")})}},
		{"an LACP key outside 802.3ad", "E-BOND-LACP",
			[]rowSpec{bondRow(map[string]any{"lacp-user-key": 5})},
			[]rowSpec{bondRow(map[string]any{"mode": "802.3ad", "lacp-user-key": 5})}},
		{"wake-on-LAN off with something on", "E-ETH-WOL",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "wol": anySlice("d", "g")}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "wol": anySlice("u", "g")}}}},
		{"a flow type hashed two ways", "E-ETH-FLOWHASH",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "rx-flow-hash": anySlice("udp4=sd", "udp4=sdfn")}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "rx-flow-hash": anySlice("udp4=sd", "udp6=sdfn")}}}},
		{"a private flag given twice", "E-ETH-PRIVFLAG",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "priv-flags": anySlice("disable-fw-lldp=on", "disable-fw-lldp=off")}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "priv-flags": anySlice("disable-fw-lldp=on", "link-down-on-close=off")}}}},
		{"flow steering with no steering", "W-ETH-RFS",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "rps-flow-count": 4096}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "rps-flow-count": 4096, "rps-cpus": "3"}}}},
		{"VLAN MTU above its parent", "E-VLAN-MTU",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "mtu": 1400}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mtu": 1500}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "mtu": 1400}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mtu": 1400}}}},
		{"VLAN on l2mtu room", "E-VLAN-MTU",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mtu": 1508}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "l2mtu": 1508}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0", "mtu": 1508}}}},
		{"speed with negotiation on", "E-ETH-SPEED",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "speed": "1G"}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "auto-negotiation": false, "speed": "1G"}}}},
		{"advertise with negotiation off", "E-ETH-ADV",
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "auto-negotiation": false, "advertise": anySlice("1G-baseT-full")}}},
			[]rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "advertise": anySlice("1G-baseT-full")}}}},
		{"STP timers out of relation", "E-BR-TIMERS",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "protocol-mode": "stp", "forward-delay": "4s"}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "protocol-mode": "stp"}}}},
		{"rstp with no daemon", "E-BR-RSTP",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "protocol-mode": "rstp"}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br0", "protocol-mode": "stp"}}}},
		{"a port priority off the step", "E-PORT-PRIO",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e0", "bridge": "br0", "priority": 17}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e0", "bridge": "br0", "priority": 16}}}},
		{"a bridge as a port", "E-PORT-BRIDGE",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br1"}}, {BridgePort.Path, map[string]any{"interface": "br1", "bridge": "br0"}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "br1"}}, {BridgePort.Path, map[string]any{"interface": "e0", "bridge": "br0"}}}},
		{"a port both tagged and untagged", "E-BRV-BOTH",
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e0", "bridge": "br0"}}, {BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("5"), "tagged": anySlice("e0"), "untagged": anySlice("e0")}}},
			[]rowSpec{{BridgePort.Path, map[string]any{"interface": "e0", "bridge": "br0"}}, {BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("5"), "tagged": anySlice("e0")}}}},
		{"a VLAN entry for what isn't a port", "E-BRV-PORT",
			[]rowSpec{{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("5"), "tagged": anySlice("e9")}}},
			[]rowSpec{{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("5"), "tagged": anySlice("br0")}}}},
		{"a bad VLAN range", "E-BRV-RANGE",
			[]rowSpec{{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("20-10")}}},
			[]rowSpec{{BridgeVLAN.Path, map[string]any{"bridge": "br0", "vlan-ids": anySlice("10-20")}}}},
		{"GRE families differ", "E-TUN-FAMILY",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "local-address": "192.0.2.1", "remote-address": "2001:DB8::2"}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "local-address": "2001:db8::1", "remote-address": "2001:DB8::2"}}}},
		// A-1740: an IPv6 GRE remote needs a local address. The near miss names one; an IPv4 remote
		// with none is fine, as the kernel's IPv4 GRE picks one by the route.
		{"an IPv6 GRE tunnel with no local address", "E-GRE-V6LOCAL",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "2001:db8::2"}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "local-address": "2001:db8::1", "remote-address": "2001:db8::2"}}}},
		{"an IPv4 GRE tunnel with no local address is fine", "E-GRE-V6LOCAL",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "2001:db8::2"}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.2"}}}},
		{"no DF with a fixed TTL", "E-TUN-DF",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1", "dont-fragment": false, "ttl": 9}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1", "dont-fragment": false}}}},
		{"ignore-df with DF", "E-TUN-DF",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1", "ignore-df": true}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1", "ignore-df": true, "dont-fragment": false}}}},
		{"two GRE tunnels the kernel can't tell apart", "E-GRE-DUP",
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1"}}, {GRE.Path, map[string]any{"name": "g2", "remote-address": "192.0.2.1"}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "g1", "remote-address": "192.0.2.1", "key": 1}}, {GRE.Path, map[string]any{"name": "g2", "remote-address": "192.0.2.1", "key": 2}}}},
		{"VXLAN group and vtep", "E-VX-GROUP",
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "group": "239.1.1.1", "interface": "e0", "vtep": anySlice("192.0.2.1")}}},
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "group": "239.1.1.1", "interface": "e0"}}}},
		{"VXLAN group that isn't multicast", "E-VX-GROUP",
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "group": "192.0.2.1", "interface": "e0"}}},
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "group": "ff05::1", "interface": "e0"}}}},
		{"VXLAN vtep of another family", "E-VX-FAMILY",
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "local-address": "192.0.2.1", "vtep": anySlice("2001:db8::1")}}},
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "local-address": "2001:db8::2", "vtep": anySlice("2001:db8::1")}}}},
		// A-3072: the kernel takes a VXLAN's family from its local address or group, so IPv6 vteps alone
		// can't be made. The near miss names a local address; an IPv4 vtep with none is fine.
		{"an IPv6 VXLAN with only vteps", "E-VX-V6LOCAL",
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "vtep": anySlice("2001:db8::1")}}},
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "local-address": "2001:db8::2", "vtep": anySlice("2001:db8::1")}}}},
		{"an IPv4 VXLAN with only vteps is fine", "E-VX-V6LOCAL",
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "vtep": anySlice("2001:db8::1")}}},
			[]rowSpec{{VXLAN.Path, map[string]any{"name": "v1", "vni": 5, "vtep": anySlice("192.0.2.1")}}}},
		{"a kernel device's name", "E-IF-RESERVED",
			[]rowSpec{{GRE.Path, map[string]any{"name": "gre0", "remote-address": "192.0.2.1"}}},
			[]rowSpec{{GRE.Path, map[string]any{"name": "gre1", "remote-address": "192.0.2.1"}}}},
		{"a virtual MAC's macvlan name (A-3178): a warning, so a stored config still commits", "W-IF-VMAC",
			[]rowSpec{{Bridge.Path, map[string]any{"name": "fwv1-4"}}, {Loopback.Path, map[string]any{"name": "fwv12-6"}}},
			[]rowSpec{{Bridge.Path, map[string]any{"name": "fwv1-5"}}, {Loopback.Path, map[string]any{"name": "fwv1-4x"}}}},
		{"one name on two objects", "E-IF-NAME",
			[]rowSpec{{Loopback.Path, map[string]any{"name": "x0"}}, {Bridge.Path, map[string]any{"name": "x0"}}},
			[]rowSpec{{Loopback.Path, map[string]any{"name": "x0"}}, {Bridge.Path, map[string]any{"name": "x1"}}}},
		{"two tunnels on one port", "E-WG-PORT",
			[]rowSpec{{WireGuard.Path, map[string]any{"name": "w1", "listen-port": 5000}}, {WireGuard.Path, map[string]any{"name": "w2", "listen-port": 5000}}},
			[]rowSpec{{WireGuard.Path, map[string]any{"name": "w1", "listen-port": 5000}}, {WireGuard.Path, map[string]any{"name": "w2", "listen-port": 5001}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if ps := problems(t, r, c.bad); !has(ps, c.code) {
				t.Errorf("%s didn't fire: %+v", c.code, ps)
			}
			if ps := problems(t, r, c.good); has(ps, c.code) {
				t.Errorf("%s fired on the near miss: %+v", c.code, ps)
			}
		})
	}
}

// Removing or renaming an interface something still names is refused, listing what does.
func TestReferencesByName(t *testing.T) {
	r := reg(t)
	build := func(rows []rowSpec) *schema.Config {
		b := schema.EmptyConfig().Edit()
		for i, s := range rows {
			row := schema.NewRow("01J"+strings.Repeat("0", 22)+string(rune('A'+i)), "")
			for name, v := range s.fields {
				val, err := r.Object(s.path).Field(name).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				row = row.With(name, val)
			}
			b.Put(s.path, row)
		}
		return b.Done()
	}
	lo := rowSpec{Loopback.Path, map[string]any{"name": "x0"}}
	vl := rowSpec{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "x0"}}
	before := build([]rowSpec{lo, vl})
	// The parent's row goes, and the VLAN still names it.
	after := build([]rowSpec{vl})
	if ps := schema.ValidateConfig(r, after, before, ""); !has(ps, "E-IF-REF") {
		t.Errorf("removing a referenced interface: %+v", ps)
	}
	// A name that was never defined here is a plain port, or one to come, and that's fine.
	if ps := schema.ValidateConfig(r, before, schema.EmptyConfig(), ""); has(ps, "E-IF-REF") {
		t.Errorf("a name never defined: %+v", ps)
	}
	// Both going together is fine.
	if ps := schema.ValidateConfig(r, schema.EmptyConfig(), before, ""); has(ps, "E-IF-REF") {
		t.Errorf("removing both: %+v", ps)
	}
}

func TestKeyChecks(t *testing.T) {
	if err := wgKeyCheck([]byte("not a key")); err == nil {
		t.Error("a bad key passed")
	}
	k, err := wgGenerate()
	if err != nil {
		t.Fatal(err)
	}
	if err := wgKeyCheck(k); err != nil {
		t.Errorf("a generated key failed: %v", err)
	}
	if WGPublic(k) == "" || WGPublic(k) == string(k) {
		t.Errorf("public key %q", WGPublic(k))
	}
	if WGPublic([]byte("short")) != "" {
		t.Error("a bad key has a public key")
	}
	// RFC 7748 section 6.1's pair, so this is checked against something this code didn't make.
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	pub, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if got := WGPublic([]byte(base64.StdEncoding.EncodeToString(priv))); got != base64.StdEncoding.EncodeToString(pub) {
		t.Errorf("the public key of the RFC's private key came out as %s", got)
	}
}

// A-350: a setting put back to its automatic value is not written, so the commit says the kernel keeps
// the old one. Each warning has its control: a change to another value, and auto that was auto already.
func TestAutoKeepsTheOldValueIsWarned(t *testing.T) {
	r := reg(t)
	build := func(path string, fields map[string]any) *schema.Config {
		b := schema.EmptyConfig().Edit()
		row := schema.NewRow("01J"+strings.Repeat("0", 22)+"A", "")
		for name, v := range fields {
			val, err := r.Object(path).Field(name).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(name, val)
		}
		b.Put(path, row)
		return b.Done()
	}
	warned := func(path string, before, after map[string]any) bool {
		return has(schema.ValidateConfig(r, build(path, after), build(path, before), ""), "W-IF-AUTO")
	}
	cases := []struct {
		what, path, field string
		set, other        any
		base              map[string]any
	}{
		{"bridge mtu", Bridge.Path, "mtu", 1400, 1300, map[string]any{"name": "br0"}},
		{"gre mtu over IPv4", GRE.Path, "mtu", 1300, 1400, map[string]any{"name": "g0", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"}},
		{"gre mtu over IPv6", GRE.Path, "mtu", 1400, 1500, map[string]any{"name": "g6", "local-address": "2001:db8::1", "remote-address": "2001:db8::2"}},
		{"ipip mtu", IPIP.Path, "mtu", 1300, 1400, map[string]any{"name": "i0", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"}},
		{"bridge port path-cost", BridgePort.Path, "path-cost", 77, 78, map[string]any{"interface": "p0", "bridge": "br0"}},
	}
	for _, c := range cases {
		with := func(v any) map[string]any {
			m := map[string]any{c.field: v}
			for k, x := range c.base {
				m[k] = x
			}
			return m
		}
		if !warned(c.path, with(c.set), with("auto")) {
			t.Errorf("%s: set back to auto, no warning", c.what)
		}
		if !warned(c.path, with(c.set), c.base) {
			t.Errorf("%s: unset, no warning", c.what)
		}
		if warned(c.path, with(c.set), with(c.other)) {
			t.Errorf("%s: a change to another value warned", c.what)
		}
		if warned(c.path, with("auto"), with("auto")) {
			t.Errorf("%s: auto that was auto warned", c.what)
		}
		if warned(c.path, c.base, with(c.set)) {
			t.Errorf("%s: setting a value warned", c.what)
		}
	}
}

// A VLAN that names a port by its kernel name when a row calls that port something else is told
// the name the row gives it, not told to add a row that exists. Control: with no row at all, the old text.
func TestVLANOverARenamedPortIsToldItsName(t *testing.T) {
	r := reg(t)
	msg := func(rows []rowSpec) string {
		for _, p := range problems(t, r, rows) {
			if p.Code == "E-VLAN-NOROW" {
				return p.Message
			}
		}
		return ""
	}
	renamed := []rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "name": "trunk"}}, {VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}}
	if m := msg(renamed); !strings.Contains(m, "called trunk here") {
		t.Errorf("a renamed port: %q", m)
	}
	none := []rowSpec{{VLAN.Path, map[string]any{"name": "v1", "vlan-id": 5, "parent": "e0"}}}
	if m := msg(none); !strings.Contains(m, "add an /interface/ethernet row") || strings.Contains(m, "called") {
		t.Errorf("control, no row at all: %q", m)
	}
}
