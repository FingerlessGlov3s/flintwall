//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// apply commits, accepting whatever warnings come, and fails if it didn't apply.
func (x *Tx) apply() *Report {
	x.b.t.Helper()
	r := x.commitAcked()
	if r.Status != "applied" && r.Status != "no-change" {
		x.b.t.Fatalf("the commit didn't apply: %s\n%s", r.Status, r)
	}
	return r
}

// T-STATELESS-1: no conntrack entries for a stateless pair, at a sustained rate, with the stateful
// pair as the control. Replies work, a rule still decides, NAT on the pair fails the commit, and the
// per-rule exceptions work both ways.
func TestStatelessPairs(t *testing.T) {
	b := newFWBox(t, "fw")
	pub, inet, lan := addHost(t, b, "pub0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "lan0", 3)
	for _, h := range []*fwHost{pub, inet, lan} {
		serveAll(t, h, []int{443, 80}, []int{53})
	}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{pub, inet, lan} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "PUBLIC", "interfaces": []string{"pub0"}})
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "INTERNET", "to": "PUBLIC", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "PUBLIC", "to": "INTERNET", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "INTERNET"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, inet.ns, "tcp", joinPort(pub.addr(f), 443), "pub0", "across the stateless pair, "+f.name)
		wantAnswer(t, pub.ns, "tcp", joinPort(inet.addr(f), 443), "wan0", "the other way, "+f.name)
		// A sustained rate: 500 packets, 2 ms apart, then the table.
		if _, err := inet.ns.Try("ping", "-c", "500", "-i", "0.002", "-q", "-W", "1", pub.addr(f)); err != nil {
			t.Errorf("%s: pings across the stateless pair: %v", f.name, err)
		}
		if got := ctEntries(b.NS, f, pub.addr(f)); len(got) != 0 {
			t.Errorf("%s: %d conntrack entries for a stateless pair: %v", f.name, len(got), got)
		}
		// The control: the same box, a stateful pair, the same read.
		wantAnswer(t, lan.ns, "tcp", joinPort(inet.addr(f), 443), "wan0", "stateful control, "+f.name)
		if got := ctEntries(b.NS, f, lan.addr(f)); len(got) == 0 {
			t.Errorf("%s: no conntrack entry for the stateful control, so the read above says nothing", f.name)
		}
	}
	// NAT on a stateless pair fails the commit, and the reason names the pair.
	x = b.Begin()
	x.Add("/firewall/nat", obj{"action": "masquerade", "out-zone": []string{"INTERNET"}, "in-zone": []string{"PUBLIC"}})
	if r := x.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-05", "error") {
		t.Errorf("NAT on a stateless pair: %s", r)
	}
	x.Discard()
	// The near miss commits: the same rule, from a stateful zone.
	x = b.Begin()
	x.Add("/firewall/nat", obj{"action": "masquerade", "out-zone": []string{"INTERNET"}, "in-zone": []string{"LAN"}})
	x.apply()

	// A rule in a stateless pair still decides, per packet.
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "PUBLIC", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "action": "drop", "name": "no-80"})
	x.apply()
	for _, f := range fams {
		wantNoAnswer(t, inet.ns, "tcp", joinPort(pub.addr(f), 80), "a drop rule in a stateless pair, "+f.name)
		wantAnswer(t, inet.ns, "tcp", joinPort(pub.addr(f), 443), "pub0", "its control, "+f.name)
	}

	// track=no in a stateful pair: this flow goes untracked, and others stay tracked. Each way has
	// its own rule, as the spec says.
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "INTERNET", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "track": "no", "name": "dns-out"})
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "LAN", "protocol": []string{"udp"}, "src-port": []string{"53"}, "track": "no", "name": "dns-back"})
	x.apply()
	for _, f := range fams {
		b.NS.Try("conntrack", "-F")
		wantAnswer(t, lan.ns, "udp", joinPort(inet.addr(f), 53), "wan0", "track=no, "+f.name)
		if got := ctEntries(b.NS, f, "dport=53"); len(got) != 0 {
			t.Errorf("%s: track=no left an entry: %v", f.name, got)
		}
		wantAnswer(t, lan.ns, "tcp", joinPort(inet.addr(f), 443), "wan0", "another flow in that pair, "+f.name)
		if got := ctEntries(b.NS, f, "dport=443"); len(got) == 0 {
			t.Errorf("%s: another flow in the pair wasn't tracked", f.name)
		}
	}

	// track=yes in a stateless pair: this flow is tracked anyway.
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "PUBLIC", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "track": "yes", "name": "mon", "both-directions": true})
	x.apply()
	for _, f := range fams {
		b.NS.Try("conntrack", "-F")
		wantAnswer(t, inet.ns, "tcp", joinPort(pub.addr(f), 443), "pub0", "track=yes, "+f.name)
		if got := ctEntries(b.NS, f, "dport=443"); len(got) == 0 {
			t.Errorf("%s: track=yes in a stateless pair isn't tracked", f.name)
		}
	}
	if got := nftCounter(t, b.NS, "p_INTERNET.PUBLIC.stateless-miss"); got != 0 {
		t.Errorf("the classifier disagreed with the real route %d times", got)
	}
}

// T-NAT-1 and the NAT half of T-ROUTE-2: source and destination filters on a forward, two rules
// differing only by destination, and first match terminates, on both families.
func TestNATFiltersAndOrder(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, srv := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "srv0", 3)
	srv2 := addHost(t, b, "srv1", 4)
	serveAll(t, srv, []int{8080, 8081}, nil)
	serveAll(t, srv2, []int{8080, 8081}, nil)
	serveAll(t, wan, []int{443}, nil)
	pub := map[string][2]string{"ipv4": {"203.0.113.10", "203.0.113.11"}, "ipv6": {"2001:db8:113::10", "2001:db8:113::11"}}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, srv, srv2} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "SRV", "interfaces": []string{"srv0", "srv1"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	for _, f := range fams {
		fam := f.name
		// Two forwards, differing only by destination, with a companion accept each.
		x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "dst-address": []string{pub[fam][0]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"},
			"to-addresses": srv.addr(f), "to-ports": "8080", "companion-accept": true, "companion-to": "SRV", "name": "a-" + fam})
		x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "dst-address": []string{pub[fam][1]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"},
			"to-addresses": srv2.addr(f), "to-ports": "8080", "companion-accept": true, "companion-to": "SRV", "name": "b-" + fam})
		// Source-filtered: only this client gets this forward.
		x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "src-address": []string{wan.addr(f)}, "protocol": []string{"tcp"}, "dst-port": []string{"8443"},
			"to-addresses": srv.addr(f), "to-ports": "8081", "companion-accept": true, "companion-to": "SRV", "name": "c-" + fam})
		x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "src-address": []string{f.pick("198.51.100.200", "2001:db8:bad::1")}, "protocol": []string{"tcp"}, "dst-port": []string{"8444"},
			"to-addresses": srv.addr(f), "to-ports": "8081", "companion-accept": true, "companion-to": "SRV", "name": "d-" + fam})
		// The box answers ARP and neighbour discovery for the public addresses.
		wan.ns.IP(f.flag, "route", "add", pub[fam][0]+f.pick("/32", "/128"), "via", wan.gw(f))
		wan.ns.IP(f.flag, "route", "add", pub[fam][1]+f.pick("/32", "/128"), "via", wan.gw(f))
		x.Add("/ipv6/address", obj{"address": pub[fam][0] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
		x.Add("/ipv6/address", obj{"address": pub[fam][1] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
	}
	x.apply()
	for _, f := range fams {
		fam := f.name
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[fam][0], 443), "srv0", "the forward on the first address, "+fam)
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[fam][1], 443), "srv1", "the forward on the second address, "+fam)
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[fam][0], 8443), "srv0", "a source-filtered forward, from its source, "+fam)
		wantNoAnswer(t, wan.ns, "tcp", joinPort(pub[fam][0], 8444), "a source-filtered forward, from another source, "+fam)
		// A companion row only covers its own tuple, so the same server on another port is denied.
		wantNoAnswer(t, wan.ns, "tcp", joinPort(srv.addr(f), 8081+0), "directly to the server, with no forward, "+fam)
	}
	// Two overlapping forwards: the first wins, and moving it swaps them.
	x = b.Begin()
	rows := map[string]string{}
	for _, f := range fams {
		fam := f.name
		rows["one"+fam] = x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "dst-port": []string{"9000"}, "dst-address": []string{pub[fam][0]},
			"to-addresses": srv.addr(f), "to-ports": "8080", "companion-accept": true, "companion-to": "SRV", "name": "one-" + fam})
		rows["two"+fam] = x.Add("/firewall/nat", obj{"family": fam, "action": "dest-nat", "in-zone": []string{"WAN"}, "protocol": []string{"tcp"}, "dst-port": []string{"9000-9001"}, "dst-address": []string{pub[fam][0]},
			"to-addresses": srv2.addr(f), "to-ports": "8080", "companion-accept": true, "companion-to": "SRV", "name": "two-" + fam})
	}
	x.apply()
	for _, f := range fams {
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[f.name][0], 9000), "srv0", "first match, "+f.name)
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[f.name][0], 9001), "srv1", "what only the second rule matches, "+f.name)
	}
	x = b.Begin()
	for _, f := range fams {
		x.Move("/firewall/nat", rows["two"+f.name], rows["one"+f.name])
	}
	x.apply()
	b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		wantAnswer(t, wan.ns, "tcp", joinPort(pub[f.name][0], 9000), "srv1", "first match after a move, "+f.name)
	}

	// Masquerade, and it's the box's address the far end sees, on both families.
	x = b.Begin()
	for _, f := range fams {
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-interface": "wan0", "src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")}, "name": "out-" + f.name})
	}
	x.apply()
	for _, f := range fams {
		stop := capText(t, wan.ns, "e0", "tcp port 443")
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "masqueraded, "+f.name)
		text := stop()
		if !strings.Contains(text, wan.gw(f)) || strings.Contains(text, lan.addr(f)) {
			t.Errorf("%s: masquerade: the far end's capture should show %s and not %s:\n%s", f.name, wan.gw(f), lan.addr(f), text)
		}
	}
	// no-nat exempts, ahead of a broader rule.
	x = b.Begin()
	first := map[string]string{}
	for _, r := range b.Rows("/rest/firewall/nat") {
		first[fmt.Sprint(r["name"])] = fmt.Sprint(r["id"])
	}
	for _, f := range fams {
		x.AddBefore("/firewall/nat", first["out-"+f.name], obj{"family": f.name, "action": "no-nat", "dst-address": []string{wan.addr(f)}, "name": "exempt-" + f.name})
	}
	x.apply()
	b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		stop := capText(t, wan.ns, "e0", "tcp port 443")
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "exempt from NAT, "+f.name)
		if text := stop(); !strings.Contains(text, lan.addr(f)) {
			t.Errorf("%s: no-nat: the far end should see the client's own address:\n%s", f.name, text)
		}
	}
}

// Redirect, netmap and hairpin, each read from what the far side really sees. On IPv6, netmap is the
// stateful prefix translation that NPTv6 is Later as, and so what that form does is tested here.
func TestNATFormsOnBothFamilies(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, srv := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "srv0", 3)
	serveAll(t, wan, []int{443}, nil)
	serveAll(t, srv, []int{8080}, nil)
	b.Start()
	pub := map[string]string{"ipv4": "203.0.113.10", "ipv6": "2001:db8:113::10"}
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, srv} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "SRV", "interfaces": []string{"srv0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"2222"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "SRV", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}})
	x.Add("/firewall/policy", obj{"from": "SRV", "to": "SRV", "default-action": "accept"})
	for _, f := range fams {
		// Redirect to this box.
		x.Add("/firewall/nat", obj{"family": f.name, "action": "redirect", "in-interface": "lan0", "protocol": []string{"tcp"}, "dst-port": []string{"7777"}, "to-ports": "2222"})
		// Netmap: the client's whole prefix onto another, host part kept.
		x.Add("/firewall/nat", obj{"family": f.name, "action": "netmap", "out-interface": "wan0", "src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")},
			"to-addresses": f.pick("198.51.100.0/24", "2001:db8:51::/64"), "name": "map-" + f.name})
		// A hairpin forward: the inside, reaching the server by the public address.
		x.Add("/ipv6/address", obj{"address": pub[f.name] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{pub[f.name]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"},
			"to-addresses": srv.addr(f), "to-ports": "8080", "companion-accept": true, "companion-to": "SRV", "hairpin": "auto", "name": "web-" + f.name})
	}
	x.apply()
	for _, f := range fams {
		serve(t, b.NS, "tcp", joinPort(lan.gw(f), 2222), "box")
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 7777), "box", "redirect, "+f.name)
		wan.ns.IP(f.flag, "route", "replace", f.pick("198.51.100.0/24", "2001:db8:51::/64"), "via", wan.gw(f))
		stop := capText(t, wan.ns, "e0", "tcp port 443")
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "netmap, "+f.name)
		want := f.pick("198.51.100.2", "2001:db8:51::2")
		if text := stop(); !strings.Contains(text, want) {
			t.Errorf("%s: netmap: the far end should see %s, the host part kept:\n%s", f.name, want, text)
		}
		wantAnswer(t, srv.ns, "tcp", joinPort(pub[f.name], 443), "srv0", "hairpin from the server's own zone, "+f.name)
	}
}

// T-MSS-1: read from a capture on the far side. Both directions are clamped to the MTU less 40 or
// 60, and an MSS already below passes unchanged. T-MSS-2: the same with the small link only in a
// policy routing table, which rt mtu alone can't see, so clamp-interface has to, and it follows a
// change of MTU with no commit.
func TestMSSClampBothDirections(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
			serveAll(t, wan, []int{8081}, nil)
			b.Start()
			// Only the box's side is small, so the far end's own SYN-ACK really is too big for it.
			b.NS.IP("link", "set", "wan0", "mtu", "1420")
			x := b.Begin()
			lan.addrRows(x)
			wan.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
			x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-mss", "clamp-interface": "wan0", "name": "wan-clamp"})
			x.apply()
			target := 1420 - f.pick2(40, 60)
			full := 1500 - f.pick2(40, 60)
			read := func(what string, wantSyn, wantSynAck int) {
				t.Helper()
				cs := capText(t, wan.ns, "e0", "tcp port 8081")
				cc := capText(t, lan.ns, "e0", "tcp port 8081")
				wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 8081), "wan0", what)
				s, c := cs(), cc()
				if got := mssOfFlag(s, "S"); got != wantSyn {
					t.Errorf("%s: the SYN reached the server with MSS %d, wanted %d", what, got, wantSyn)
				}
				if got := mssOfFlag(c, "S."); got != wantSynAck {
					t.Errorf("%s: the SYN-ACK reached the client with MSS %d, wanted %d", what, got, wantSynAck)
				}
			}
			read("clamped", target, target)
			// The control: with the clamp off, the full size reaches the far end, or the check above
			// was reading something other than the clamp.
			off := b.Rows("/rest/firewall/mangle")[0]
			x = b.Begin()
			x.Set("/firewall/mangle", fmt.Sprint(off["id"]), obj{"disabled": true})
			x.apply()
			b.NS.Try("conntrack", "-F")
			read("no clamp", full, full)
			x = b.Begin()
			x.Set("/firewall/mangle", fmt.Sprint(off["id"]), obj{"disabled": false})
			x.apply()
			// A client already below the limit: 1200 passes unchanged, and only that direction.
			lan.ns.IP(f.flag, "route", "replace", "default", "via", lan.gw(f), "advmss", "1200")
			read("a low MSS passes", 1200, target)
			// A number instead of the route's: on what leaves, and on what arrives.
			lan.ns.IP(f.flag, "route", "replace", "default", "via", lan.gw(f))
			x = b.Begin()
			x.Set("/firewall/mangle", fmt.Sprint(off["id"]), obj{"new-mss": 1100})
			x.apply()
			b.NS.Try("conntrack", "-F")
			read("a fixed value", 1100, 1100)
		})
	}
}

// T-MSS-2.
func TestMSSClampUnderPolicyRouting(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan, vpn := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "vpn0", 3)
			far := f.pick("198.51.100.77", "2001:db8:77::77")
			vpn.ns.IP(f.flag, "addr", "add", far+f.pick("/32", "/128"), "dev", "lo")
			serveMany(t, vpn.ns, "vpn0", []string{far}, []int{8081}, nil)
			b.Start()
			b.NS.IP("link", "set", "vpn0", "mtu", "1420")
			x := b.Begin()
			for _, h := range []*fwHost{lan, wan, vpn} {
				h.addrRows(x)
			}
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "VPN", "interfaces": []string{"vpn0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "VPN"})
			// The small link is only in another table, as with a VPN.
			tbl := x.Add("/routing/table", obj{"name": "tun"})
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{vpn.addr(f)}, "routing-table": tbl})
			x.Add("/routing/rule", obj{"family": f.name, "src-address": lan.addr(f) + f.pick("/32", "/128"), "table": tbl})
			// rt mtu alone is what W-FW-35 warns about.
			bad := x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-mss", "name": "rt-only"})
			r := x.CommitRaw()
			if !r.hasProblem("W-FW-35", "warning") {
				t.Errorf("rt mtu under policy routing wasn't warned about: %s", r)
			}
			x.apply()
			target := 1420 - f.pick2(40, 60)
			full := 1500 - f.pick2(40, 60)
			read := func(what string) (int, int) {
				t.Helper()
				cs := capText(t, vpn.ns, "e0", "tcp port 8081")
				cc := capText(t, lan.ns, "e0", "tcp port 8081")
				wantAnswer(t, lan.ns, "tcp", joinPort(far, 8081), "vpn0", what)
				s, c := cs(), cc()
				return mssOfFlag(s, "S"), mssOfFlag(c, "S.")
			}
			if s, c := read("rt mtu alone"); s != target || c != full {
				t.Errorf("rt mtu alone: SYN %d, SYN-ACK %d. The spike's finding is SYN %d, SYN-ACK %d, the gap this test needs to be able to see", s, c, target, full)
			} else {
				t.Logf("rt mtu alone: SYN %d, SYN-ACK %d", s, c)
			}
			x = b.Begin()
			x.Del("/firewall/mangle", bad)
			x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-mss", "clamp-interface": "vpn0", "name": "vpn-clamp"})
			x.apply()
			b.NS.Try("conntrack", "-F")
			if s, c := read("clamp-interface"); s != target || c != target {
				t.Errorf("clamp-interface: SYN %d, SYN-ACK %d, wanted %d both", s, c, target)
			}
			// The interface's MTU changes, as a PPP renegotiation would, with no commit.
			rev := b.revisions()
			b.NS.IP("link", "set", "vpn0", "mtu", "1400")
			want := 1400 - f.pick2(40, 60)
			eventually(t, 5*time.Second, "the clamp follows the MTU", func() bool {
				return regexp.MustCompile(fmt.Sprintf(`meta nfproto %s iifname "vpn0".*size set %d`, f.name, want)).MatchString(chainText(t, b.NS, "mangle_fwd"))
			})
			b.NS.Try("conntrack", "-F")
			if s, c := read("after an MTU change"); s != want || c != want {
				t.Errorf("after the MTU changed: SYN %d, SYN-ACK %d, wanted %d both", s, c, want)
			}
			if got := b.revisions(); got != rev {
				t.Errorf("an MTU change made a revision: %d to %d", rev, got)
			}
		})
	}
}
