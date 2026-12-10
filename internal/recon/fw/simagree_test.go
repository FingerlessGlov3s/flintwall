package fw

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// The box of the agreement test (A-2263). Addresses:
//
//	LAN   lan0  192.0.2.0/25    2001:db8:1::/64   box .1, ::1     management: ssh
//	DMZ   dmz0  192.0.2.128/25  2001:db8:2::/64   box .129, ::1
//	WAN   wan0  203.0.113.0/24  2001:db8:ff::/64  box .1, ::1     role wan, rpf strict; wan1 a second WAN
//	the outside: 198.51.100.0/24, 2001:db8:99::/48, by wan0
//
// The policy, as an operator writes it and reads it:
//
//	LAN may go out (LAN>WAN accepts), but not telnet (rejected); the DMZ may go out (DMZ>WAN accepts).
//	The outside may reach the DMZ's web server on 443, and the box's echo; nothing else of the box.
//	198.51.100.66 and 2001:db8:99::66 are blocked from the box at raw, ahead of everything.
//	203.0.113.1:8443 is forwarded to the DMZ server's 443, with its companion accept (IPv4).
//	LAN may ask the box for DNS (udp 53) and the proxy (tcp 3128); LAN's web (tcp 80) is redirected to
//	the proxy, on both families. LAN out of wan0 is masqueraded on IPv4, and NPTv6'd to 2001:db8:fe::/64.
//	The DMZ may not reach the LAN. LAN to the DMZ on udp 9999 is untracked and allowed.
//	WireGuard listens on 51820 for the outside. Neighbour discovery reaches the box from any zone.
//
// Every expectation below is written from that text, not from either implementation. Each deny has an
// accepted twin that differs in one thing.
func agreeRows() map[string][]map[string]any {
	return map[string][]map[string]any{
		fwschema.ZonePath: {
			{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}},
			{"name": "DMZ", "interfaces": []string{"dmz0"}},
			{"name": "WAN", "interfaces": []string{"wan0", "wan1"}, "role": "wan", "rpf": "strict"},
		},
		fwschema.PolicyPath: {
			{"from": "LAN", "to": "WAN", "default-action": "accept"},
			{"from": "DMZ", "to": "WAN", "default-action": "accept"},
		},
		fwschema.NATPath: {
			{"name": "pf-web", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-address": []string{"203.0.113.1"}, "dst-port": []string{"8443"},
				"to-addresses": "192.0.2.130", "to-ports": "443", "companion-accept": true},
			{"name": "proxy4", "action": "redirect", "in-interface": "lan0", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "to-ports": "3128"},
			{"name": "proxy6", "action": "redirect", "family": "ipv6", "in-interface": "lan0", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "to-ports": "3128"},
			{"name": "masq", "action": "masquerade", "out-interface": "wan0"},
			{"name": "npt", "action": "nptv6", "family": "ipv6", "inside-prefix": "2001:db8:1::/64", "outside-prefix": "2001:db8:fe::/64", "out-interface": "wan0"},
		},
		fwschema.RulePath: {
			{"name": "blocklist-raw", "from": "WAN", "to": "self", "stage": "raw", "action": "drop", "src-address": []string{"198.51.100.66", "2001:db8:99::66"}},
			{"name": "dmz-web", "from": "WAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"443"}},
			{"name": "no-telnet", "from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"23"}, "action": "reject"},
			{"name": "lan-dns", "from": "LAN", "to": "self", "protocol": []string{"udp"}, "dst-port": []string{"53"}},
			{"name": "proxy-in", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"3128"}},
			{"name": "ping-in", "from": "WAN", "to": "self", "icmp-type": []string{"echo-request"}},
			{"name": "dmz-no-lan", "from": "DMZ", "to": "LAN", "action": "drop"},
			{"name": "lan-dmz-notrack", "from": "LAN", "to": "DMZ", "protocol": []string{"udp"}, "dst-port": []string{"9999"}, "track": "no"},
		},
		"/interface/wireguard": {{"name": "wg0", "listen-port": 51820, "allow-from": []string{"WAN"}}},
	}
}

func agreeLookup() Lookup {
	pfx := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	routes := []struct {
		p   netip.Prefix
		dev string
	}{
		{pfx("192.0.2.0/25"), "lan0"}, {pfx("2001:db8:1::/64"), "lan0"}, {pfx("2001:db8:5::/64"), "lan0"},
		{pfx("192.0.2.128/25"), "dmz0"}, {pfx("2001:db8:2::/64"), "dmz0"},
		{pfx("203.0.113.0/24"), "wan0"}, {pfx("2001:db8:ff::/64"), "wan0"},
	}
	own := map[netip.Addr]bool{}
	for _, a := range []string{"192.0.2.1", "2001:db8:1::1", "192.0.2.129", "2001:db8:2::1", "203.0.113.1", "2001:db8:ff::1"} {
		own[netip.MustParseAddr(a)] = true
	}
	return Lookup{
		Route: func(dst, _ netip.Addr, _ uint32, _ string) (string, netip.Addr, error) {
			for _, r := range routes {
				if r.p.Contains(dst) {
					return r.dev, netip.Addr{}, nil
				}
			}
			if dst.IsLinkLocalUnicast() {
				return "", netip.Addr{}, errors.New("a link-local address needs its interface")
			}
			return "wan0", netip.Addr{}, nil
		},
		Local: func(a netip.Addr) bool { return own[a] },
		IfAddr: func(dev string, v6 bool) (netip.Addr, bool) {
			m := map[string][2]string{"lan0": {"192.0.2.1", "2001:db8:1::1"}, "dmz0": {"192.0.2.129", "2001:db8:2::1"}, "wan0": {"203.0.113.1", "2001:db8:ff::1"}}
			a, ok := m[dev]
			if !ok {
				return netip.Addr{}, false
			}
			if v6 {
				return netip.MustParseAddr(a[1]), true
			}
			return netip.MustParseAddr(a[0]), true
		},
		Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} },
	}
}

type agreeCase struct {
	what       string
	p          Packet
	verdict    string
	rule       string
	pair       string
	newDst     string // "" is not checked
	newSrc     string
	tracking   string
	mayInclude string // a may-match entry holds this
}

func pk(src, dst, proto string, dport int, in string) Packet {
	p := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, In: in}
	if proto == "icmp" || proto == "ipv6-icmp" {
		p.ICMP = "echo-request"
	} else {
		p.SPort, p.DPort = 40000, dport
	}
	return p
}

func agreeCases() []agreeCase {
	return []agreeCase{
		// ssh: the box's management from the LAN; nothing from the outside.
		{what: "ssh from the outside", p: pk("198.51.100.7", "203.0.113.1", "tcp", 22, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>self", mayInclude: "per-source connection rate"},
		{what: "ssh from the LAN (control)", p: pk("192.0.2.10", "192.0.2.1", "tcp", 22, "lan0"), verdict: "accepted", rule: "management", pair: "LAN>self"},
		{what: "ssh from the outside, IPv6", p: pk("2001:db8:99::7", "2001:db8:ff::1", "tcp", 22, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>self"},
		{what: "ssh from the LAN, IPv6 (control)", p: pk("2001:db8:1::10", "2001:db8:1::1", "tcp", 22, "lan0"), verdict: "accepted", rule: "management", pair: "LAN>self"},
		// The raw blocklist, ahead of the echo row.
		{what: "echo from the blocked source", p: pk("198.51.100.66", "203.0.113.1", "icmp", 0, "wan0"), verdict: "dropped", rule: "blocklist-raw", pair: "WAN>self"},
		{what: "echo from another source (control)", p: pk("198.51.100.7", "203.0.113.1", "icmp", 0, "wan0"), verdict: "accepted", rule: "ping-in", pair: "WAN>self"},
		{what: "echo from the blocked source, IPv6", p: pk("2001:db8:99::66", "2001:db8:ff::1", "ipv6-icmp", 0, "wan0"), verdict: "dropped", rule: "blocklist-raw", pair: "WAN>self"},
		{what: "echo from another source, IPv6 (control)", p: pk("2001:db8:99::7", "2001:db8:ff::1", "ipv6-icmp", 0, "wan0"), verdict: "accepted", rule: "ping-in", pair: "WAN>self"},
		// The DMZ's web server.
		{what: "the DMZ's 443", p: pk("198.51.100.7", "192.0.2.130", "tcp", 443, "wan0"), verdict: "accepted", rule: "dmz-web", pair: "WAN>DMZ"},
		{what: "the DMZ's 444", p: pk("198.51.100.7", "192.0.2.130", "tcp", 444, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>DMZ"},
		{what: "the DMZ's 443, IPv6", p: pk("2001:db8:99::7", "2001:db8:2::130", "tcp", 443, "wan0"), verdict: "accepted", rule: "dmz-web", pair: "WAN>DMZ"},
		{what: "the DMZ's 444, IPv6", p: pk("2001:db8:99::7", "2001:db8:2::130", "tcp", 444, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>DMZ"},
		// The port forward, by its companion.
		{what: "the forwarded port", p: pk("198.51.100.7", "203.0.113.1", "tcp", 8443, "wan0"), verdict: "accepted", rule: "dnat-companion:pf-web", pair: "WAN>DMZ", newDst: "192.0.2.130"},
		{what: "the port beside it", p: pk("198.51.100.7", "203.0.113.1", "tcp", 8444, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>self"},
		// Out, with telnet rejected, and source NAT.
		{what: "telnet out", p: pk("192.0.2.10", "198.51.100.20", "tcp", 23, "lan0"), verdict: "rejected", rule: "no-telnet", pair: "LAN>WAN"},
		{what: "https out (control)", p: pk("192.0.2.10", "198.51.100.20", "tcp", 443, "lan0"), verdict: "accepted", rule: "default", pair: "LAN>WAN", newSrc: "203.0.113.1"},
		{what: "telnet out, IPv6", p: pk("2001:db8:1::10", "2001:db8:99::20", "tcp", 23, "lan0"), verdict: "rejected", rule: "no-telnet", pair: "LAN>WAN"},
		{what: "https out, IPv6 (control)", p: pk("2001:db8:1::10", "2001:db8:99::20", "tcp", 443, "lan0"), verdict: "accepted", rule: "default", pair: "LAN>WAN", newSrc: "2001:db8:fe::10"},
		// NPTv6 inward: the outside prefix maps to the inside one, and WAN to LAN has no row.
		{what: "NPTv6 inward", p: pk("2001:db8:99::7", "2001:db8:fe::10", "tcp", 443, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>LAN", newDst: "2001:db8:1::10"},
		// The box's DNS for the LAN.
		{what: "DNS to the box", p: pk("192.0.2.10", "192.0.2.1", "udp", 53, "lan0"), verdict: "accepted", rule: "lan-dns", pair: "LAN>self"},
		{what: "udp 54 to the box", p: pk("192.0.2.10", "192.0.2.1", "udp", 54, "lan0"), verdict: "dropped", rule: "default (no row)", pair: "LAN>self"},
		{what: "DNS to the box, IPv6", p: pk("2001:db8:1::10", "2001:db8:1::1", "udp", 53, "lan0"), verdict: "accepted", rule: "lan-dns", pair: "LAN>self"},
		{what: "udp 54 to the box, IPv6", p: pk("2001:db8:1::10", "2001:db8:1::1", "udp", 54, "lan0"), verdict: "dropped", rule: "default (no row)", pair: "LAN>self"},
		// The transparent proxy: web out is the box's, and proxy-in lets it in.
		{what: "web out, redirected", p: pk("192.0.2.10", "198.51.100.20", "tcp", 80, "lan0"), verdict: "accepted", rule: "proxy-in", pair: "LAN>self"},
		{what: "web out, redirected, IPv6", p: pk("2001:db8:1::10", "2001:db8:99::20", "tcp", 80, "lan0"), verdict: "accepted", rule: "proxy-in", pair: "LAN>self"},
		{what: "3129 to the box (deny beside the proxy)", p: pk("192.0.2.10", "192.0.2.1", "tcp", 3129, "lan0"), verdict: "dropped", rule: "default (no row)", pair: "LAN>self"},
		// DMZ to LAN is dropped; DMZ out is accepted.
		{what: "DMZ to the LAN", p: pk("192.0.2.130", "192.0.2.10", "tcp", 443, "dmz0"), verdict: "dropped", rule: "dmz-no-lan", pair: "DMZ>LAN"},
		{what: "DMZ out (control)", p: pk("192.0.2.130", "198.51.100.20", "tcp", 443, "dmz0"), verdict: "accepted", rule: "default", pair: "DMZ>WAN"},
		{what: "DMZ to the LAN, IPv6", p: pk("2001:db8:2::130", "2001:db8:1::10", "tcp", 443, "dmz0"), verdict: "dropped", rule: "dmz-no-lan", pair: "DMZ>LAN"},
		{what: "DMZ out, IPv6 (control)", p: pk("2001:db8:2::130", "2001:db8:99::20", "tcp", 443, "dmz0"), verdict: "accepted", rule: "default", pair: "DMZ>WAN"},
		// Untracked LAN to DMZ.
		{what: "udp 9999 to the DMZ", p: pk("192.0.2.10", "192.0.2.130", "udp", 9999, "lan0"), verdict: "accepted", rule: "lan-dmz-notrack", pair: "LAN>DMZ", tracking: "untracked"},
		{what: "udp 9998 to the DMZ", p: pk("192.0.2.10", "192.0.2.130", "udp", 9998, "lan0"), verdict: "dropped", rule: "default (no row)", pair: "LAN>DMZ", tracking: "stateful"},
		{what: "udp 9999 to the DMZ, IPv6", p: pk("2001:db8:1::10", "2001:db8:2::130", "udp", 9999, "lan0"), verdict: "accepted", rule: "lan-dmz-notrack", pair: "LAN>DMZ", tracking: "untracked"},
		// WireGuard's port, from the outside.
		{what: "WireGuard's port", p: pk("198.51.100.7", "203.0.113.1", "udp", 51820, "wan0"), verdict: "accepted", rule: "tunnel wg0's listen port", pair: "WAN>self"},
		{what: "the port beside WireGuard's", p: pk("198.51.100.7", "203.0.113.1", "udp", 51821, "wan0"), verdict: "dropped", rule: "default (no row)", pair: "WAN>self"},
		{what: "WireGuard's port, IPv6", p: pk("2001:db8:99::7", "2001:db8:ff::1", "udp", 51820, "wan0"), verdict: "accepted", rule: "tunnel wg0's listen port", pair: "WAN>self"},
		// Neighbour discovery reaches the box; an echo the same way doesn't.
		{what: "neighbour solicitation from the LAN", p: Packet{Src: netip.MustParseAddr("fe80::10"), Dst: netip.MustParseAddr("2001:db8:1::1"), Proto: "ipv6-icmp", ICMP: "nd-neighbor-solicit", In: "lan0"},
			verdict: "accepted", rule: "neighbour discovery", pair: "LAN>self", tracking: "untracked"},
		{what: "echo from the LAN, IPv6 (deny beside it)", p: pk("2001:db8:1::10", "2001:db8:1::1", "ipv6-icmp", 0, "lan0"), verdict: "dropped", rule: "default (no row)", pair: "LAN>self"},
		// Strict rpf on the WAN: the LAN's addresses can't come in from it.
		{what: "a LAN source on wan0", p: pk("192.0.2.10", "192.0.2.130", "tcp", 443, "wan0"), verdict: "dropped", rule: "reverse path filtering on zone WAN", pair: "WAN>DMZ"},
		{what: "a LAN source on wan0, IPv6", p: pk("2001:db8:1::10", "2001:db8:2::130", "tcp", 443, "wan0"), verdict: "dropped", rule: "reverse path filtering on zone WAN", pair: "WAN>DMZ"},
	}
}

func checkAgree(t *testing.T, sim *Simulation, c agreeCase) {
	t.Helper()
	var bad []string
	if sim.Verdict != c.verdict {
		bad = append(bad, "verdict "+sim.Verdict)
	}
	if sim.Rule != c.rule {
		bad = append(bad, "rule "+sim.Rule)
	}
	if c.pair != "" && sim.Pair != c.pair {
		bad = append(bad, "pair "+sim.Pair)
	}
	if c.newDst != "" && sim.NewDst != c.newDst {
		bad = append(bad, "translated-dst "+sim.NewDst)
	}
	if c.newSrc != "" && sim.NewSrc != c.newSrc {
		bad = append(bad, "translated-src "+sim.NewSrc)
	}
	if c.tracking != "" && sim.Tracking != c.tracking {
		bad = append(bad, "tracking "+sim.Tracking)
	}
	if c.mayInclude != "" && !strings.Contains(strings.Join(sim.MayMatch, "; "), c.mayInclude) {
		bad = append(bad, "may-match "+strings.Join(sim.MayMatch, "; "))
	}
	if sim.MayLetIn {
		bad = append(bad, "something undecided could let it in: "+strings.Join(sim.MayMatch, "; "))
	}
	if len(bad) > 0 {
		t.Errorf("%s: %s\n\tpath: %s", c.what, strings.Join(bad, ", "), strings.Join(sim.Path, " | "))
	}
}

// One config and a set of packets, IPv4 and IPv6, through the compiled table: the simulator's answers
// are the policy's (A-2263).
func TestSimulatorAgreesWithThePolicy(t *testing.T) {
	c := simConfig(t, agreeRows())
	lk := agreeLookup()
	tbl, err := CompileConfig(c, lk)
	if err != nil {
		t.Fatal(err)
	}
	for _, ac := range agreeCases() {
		sim, err := EvaluateTable(c, tbl, ac.p, lk)
		if err != nil {
			t.Errorf("%s: %v", ac.what, err)
			continue
		}
		checkAgree(t, sim, ac)
	}
}

// The checks outside a pair: the WAN guard and the stale prefix reject, from what the box gives the
// compiler (A-1751, RFC 7084 L-14), and the takeover gate, named, not decided.
func TestSimulatorAgreesOutsideThePair(t *testing.T) {
	c := simConfig(t, agreeRows())
	lk := agreeLookup()
	tbl, err := CompileConfig(c, lk, func(in *nft.Input) {
		// wan0 owns its address and the LAN's delegated prefix; wan1 owns its own.
		in.Return = []nft.ReturnPin{
			{Iface: "wan0", Slot: 1, Owns: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("2001:db8:1::/64")}},
			{Iface: "wan1", Slot: 2, Owns: []netip.Prefix{netip.MustParsePrefix("198.51.100.250/32"), netip.MustParsePrefix("2001:db8:3::/64")}},
		}
		in.Stale = []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/64")}
		in.Own = []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/64")}
	})
	if err != nil {
		t.Fatal(err)
	}
	out := func(p Packet, dev string) Packet { p.Out = dev; return p }
	for _, ac := range []agreeCase{
		// The box's own wan0 address, sent out of wan1: the WAN guard; out of wan0 it goes.
		{what: "wan0's address out of wan1", p: out(pk("203.0.113.1", "198.51.100.20", "tcp", 443, ""), "wan1"), verdict: "dropped", rule: "the WAN guard on wan0"},
		{what: "wan0's address out of wan0 (control)", p: out(pk("203.0.113.1", "198.51.100.20", "tcp", 443, ""), "wan0"), verdict: "accepted", rule: "default", pair: "self>WAN"},
		// A LAN host by wan0's delegated prefix, NPTv6 only on wan0, sent by wan1: the guard.
		{what: "the delegated prefix out of wan1", p: out(pk("2001:db8:1::10", "2001:db8:99::20", "tcp", 443, "lan0"), "wan1"), verdict: "dropped", rule: "the WAN guard on wan0"},
		{what: "the delegated prefix out of wan0 (control)", p: pk("2001:db8:1::10", "2001:db8:99::20", "tcp", 443, "lan0"), verdict: "accepted", rule: "default", pair: "LAN>WAN"},
		// A stale prefix's host is told so at once; between the box's own prefixes it still flows. IPv6
		// only: delegated prefixes are.
		{what: "a stale source out", p: pk("2001:db8:5::10", "2001:db8:99::20", "tcp", 443, "lan0"), verdict: "rejected", rule: "the reject of a stale delegated prefix"},
		{what: "a current source out (control)", p: pk("2001:db8:1::11", "2001:db8:99::20", "tcp", 443, "lan0"), verdict: "accepted", rule: "default", pair: "LAN>WAN"},
	} {
		sim, err := EvaluateTable(c, tbl, ac.p, lk)
		if err != nil {
			t.Errorf("%s: %v", ac.what, err)
			continue
		}
		checkAgree(t, sim, ac)
	}
	// The takeover gate: a set the HA code opens, which a described packet can't know. Named for a
	// forwarded new connection, and the answer is what the rest says.
	rows := agreeRows()
	rows["/system/ha"] = []map[string]any{{"disabled": false}}
	cg := simConfig(t, rows)
	gated, err := CompileConfig(cg, lk)
	if err != nil {
		t.Fatal(err)
	}
	p := pk("192.0.2.10", "198.51.100.20", "tcp", 443, "lan0")
	sim, err := EvaluateTable(cg, gated, p, lk)
	if err != nil {
		t.Fatal(err)
	}
	if sim.Verdict != "accepted" || !strings.Contains(strings.Join(sim.MayMatch, ";"), "the takeover gate") || sim.MayLetIn {
		t.Errorf("with the gate: %+v", sim)
	}
	// Control: without HA, nothing is named.
	sim, err = EvaluateTable(c, tbl, p, lk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(sim.MayMatch, ";"), "takeover") {
		t.Errorf("without HA: %+v", sim)
	}
	// And the box's own traffic isn't gated: only forwarded connections are.
	sim, err = EvaluateTable(cg, gated, pk("192.0.2.10", "192.0.2.1", "tcp", 22, "lan0"), lk)
	if err != nil {
		t.Fatal(err)
	}
	if sim.Rule != "management" || strings.Contains(strings.Join(sim.MayMatch, ";"), "takeover") {
		t.Errorf("ssh to the box with the gate: %+v", sim)
	}
}

// What the simulator says has no internal ids in it: no decision, review or test ids (A-1440).
func TestSimulatorTextHasNoIDs(t *testing.T) {
	c := simConfig(t, agreeRows())
	lk := agreeLookup()
	tbl, err := CompileConfig(c, lk)
	if err != nil {
		t.Fatal(err)
	}
	for _, ac := range agreeCases() {
		sim, err := EvaluateTable(c, tbl, ac.p, lk)
		if err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprint(sim.Rule, sim.Note, sim.MayMatch, sim.Path, sim.Checked)
		for _, w := range strings.FieldsFunc(text, func(r rune) bool {
			return r == ' ' || r == ',' || r == '(' || r == ')' || r == ';' || r == '[' || r == ']'
		}) {
			if len(w) > 2 && (w[0] == 'A' || w[0] == 'D' || w[0] == 'R' || w[0] == 'T' || w[0] == 'P') && w[1] == '-' {
				t.Errorf("%s: an id in %q", ac.what, text)
			}
		}
	}
}
