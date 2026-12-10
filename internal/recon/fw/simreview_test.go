package fw

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// simConfig builds a config from rows of any path. A zone's name in from= or to= becomes its id, and
// ref:<name> is the id of a row put earlier with that name.
func simConfig(t *testing.T, rows map[string][]map[string]any) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	n := 0
	ids := map[string]string{}
	put := func(path string, f map[string]any) {
		n++
		o := reg.Object(path)
		if o == nil {
			t.Fatalf("no object %s", path)
		}
		id := schema.NewID()
		row := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			row = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			row = schema.NewRow(id, string(rune('a'+n)))
		}
		for k, v := range f {
			fd := o.Field(k)
			if fd == nil {
				t.Fatalf("%s has no %s", path, k)
			}
			if s, ok := v.(string); ok && (k == "from" || k == "to") && ids[s] != "" {
				v = ids[s]
			}
			if s, ok := v.(string); ok && strings.HasPrefix(s, "ref:") {
				v = ids[strings.TrimPrefix(s, "ref:")]
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, x := range ss {
					as[i] = x
				}
				v = as
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
		if name, ok := f["name"].(string); ok {
			ids[name] = id
		}
	}
	for _, z := range rows[fwschema.ZonePath] {
		put(fwschema.ZonePath, z)
	}
	// In a fixed order, so the ordered rows keep the order they're written in.
	for _, path := range []string{fwschema.PolicyPath, fwschema.NATPath, fwschema.ManglePath, fwschema.RulePath} {
		for _, f := range rows[path] {
			put(path, f)
		}
	}
	for path, list := range rows {
		switch path {
		case fwschema.ZonePath, fwschema.PolicyPath, fwschema.NATPath, fwschema.ManglePath, fwschema.RulePath:
			continue
		}
		for _, f := range list {
			put(path, f)
		}
	}
	return b.Done()
}

// The review's box: LAN on lan0 (192.0.2.254, 2001:db8:1::1), WAN on wan0 (203.0.113.1,
// 2001:db8:ff::1), the default route out of wan0, and 192.0.2.0/24 and 2001:db8:1::/64 on lan0.
var (
	revLAN4, revLAN6 = netip.MustParseAddr("192.0.2.254"), netip.MustParseAddr("2001:db8:1::1")
	revWAN4, revWAN6 = netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:ff::1")
)

func reviewLookup() Lookup {
	lan4, lan6 := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")
	wan4, wan6 := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:ff::/64")
	return Lookup{
		Route: func(dst, _ netip.Addr, _ uint32, _ string) (string, netip.Addr, error) {
			switch {
			case lan4.Contains(dst) || lan6.Contains(dst) || dst.IsLinkLocalUnicast():
				return "lan0", netip.Addr{}, nil
			case wan4.Contains(dst) || wan6.Contains(dst):
				return "wan0", netip.Addr{}, nil
			}
			if dst.Is4() {
				return "wan0", netip.MustParseAddr("203.0.113.254"), nil
			}
			return "wan0", netip.MustParseAddr("2001:db8:ff::fe"), nil
		},
		Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} },
		Local: func(a netip.Addr) bool { return a == revLAN4 || a == revLAN6 || a == revWAN4 || a == revWAN6 },
	}
}

func reviewZones() []map[string]any {
	return []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}}
}

func revEval(t *testing.T, rows map[string][]map[string]any, p Packet) *Simulation {
	t.Helper()
	if rows[fwschema.ZonePath] == nil {
		rows[fwschema.ZonePath] = reviewZones()
	}
	sim, err := Evaluate(simConfig(t, rows), p, reviewLookup())
	if err != nil {
		t.Fatal(err)
	}
	return sim
}

// The implicit rows a pair's chain holds ahead of the operator's are what the kernel does too.
func TestSimulatorKnowsTheImplicitRows(t *testing.T) {
	// Neighbour discovery to the box, with no rules: the box answers it.
	ns := Packet{Src: netip.MustParseAddr("fe80::1"), Dst: revLAN6, Proto: "ipv6-icmp", ICMP: "nd-neighbor-solicit", In: "lan0"}
	if sim := revEval(t, map[string][]map[string]any{}, ns); sim.Verdict != "accepted" {
		t.Errorf("neighbour solicitation: %+v", sim)
	}
	// Control: an echo request the same way has no row and is dropped.
	echo := ns
	echo.ICMP = "echo-request"
	if sim := revEval(t, map[string][]map[string]any{}, echo); sim.Verdict != "dropped" {
		t.Errorf("echo request, the control: %+v", sim)
	}
	// A tunnel's allow-from, on both families.
	for _, src := range []string{"198.51.100.7", "2001:db8:99::7"} {
		a := netip.MustParseAddr(src)
		dst := revWAN4
		if a.Is6() {
			dst = revWAN6
		}
		wg := map[string][]map[string]any{"/interface/wireguard": {{"name": "wg0", "listen-port": 51820, "allow-from": []string{"WAN"}}}}
		p := Packet{Src: a, Dst: dst, Proto: "udp", SPort: 40000, DPort: 51820, In: "wan0"}
		if sim := revEval(t, wg, p); sim.Verdict != "accepted" {
			t.Errorf("%s: a tunnel's listen port from the zone it allows: %+v", src, sim)
		}
		// Control: the next port is closed.
		p.DPort = 51821
		if sim := revEval(t, wg, p); sim.Verdict != "dropped" {
			t.Errorf("%s: the port beside it, the control: %+v", src, sim)
		}
	}
}

// A raw row drops at raw priority, ahead of management and NAT, on the packet as it arrived.
func TestSimulatorRawStageComesFirst(t *testing.T) {
	for _, fam := range []struct{ src, other, box string }{{"192.0.2.1", "192.0.2.2", "192.0.2.254"}, {"2001:db8:1::10", "2001:db8:1::11", "2001:db8:1::1"}} {
		zones := []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}}, {"name": "WAN", "interfaces": []string{"wan0"}}}
		rows := map[string][]map[string]any{fwschema.ZonePath: zones, fwschema.RulePath: {{"from": "LAN", "to": "self", "stage": "raw", "action": "drop", "src-address": []string{fam.src}, "name": "rawdrop"}}}
		ssh := Packet{Src: netip.MustParseAddr(fam.src), Dst: netip.MustParseAddr(fam.box), Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}
		if sim := revEval(t, rows, ssh); sim.Verdict != "dropped" || sim.Rule != "rawdrop" {
			t.Errorf("%s: ssh from the source a raw row drops: %+v", fam.src, sim)
		}
		// Control: another source reaches management.
		ssh.Src = netip.MustParseAddr(fam.other)
		rows[fwschema.ZonePath] = []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}}, {"name": "WAN", "interfaces": []string{"wan0"}}}
		if sim := revEval(t, rows, ssh); sim.Verdict != "accepted" || sim.Rule != "management" {
			t.Errorf("%s: ssh from another source, the control: %+v", fam.other, sim)
		}
	}
	// A port forward on the box's public address, IPv4 (dest-nat is IPv4's here).
	fwd := func(raw map[string]any) map[string][]map[string]any {
		return map[string][]map[string]any{
			fwschema.NATPath:  {{"action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-address": []string{"203.0.113.1"}, "dst-port": []string{"443"}, "to-addresses": "192.0.2.10", "name": "web"}},
			fwschema.RulePath: {raw, {"from": "WAN", "to": "LAN", "name": "allow"}},
		}
	}
	in := Packet{Src: netip.MustParseAddr("198.51.100.7"), Dst: revWAN4, Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
	// A raw drop on the public address drops it before it is translated.
	if sim := revEval(t, fwd(map[string]any{"from": "WAN", "to": "self", "stage": "raw", "action": "drop", "dst-address": []string{"203.0.113.1"}, "name": "rawdrop"}), in); sim.Verdict != "dropped" || sim.Rule != "rawdrop" {
		t.Errorf("a raw drop on the public address: %+v", sim)
	}
	// A raw drop written on the inside address never sees the arriving packet: it's translated and accepted.
	if sim := revEval(t, fwd(map[string]any{"from": "WAN", "to": "LAN", "stage": "raw", "action": "drop", "dst-address": []string{"192.0.2.10"}, "name": "rawdrop"}), in); sim.Verdict != "accepted" || sim.Rule != "allow" {
		t.Errorf("a raw drop on the inside address: %+v", sim)
	}
	// Control: a packet sent to the inside address itself is the one that raw row drops.
	direct := in
	direct.Dst = netip.MustParseAddr("192.0.2.10")
	if sim := revEval(t, fwd(map[string]any{"from": "WAN", "to": "LAN", "stage": "raw", "action": "drop", "dst-address": []string{"192.0.2.10"}, "name": "rawdrop"}), direct); sim.Verdict != "dropped" || sim.Rule != "rawdrop" {
		t.Errorf("the inside address sent to directly, the control: %+v", sim)
	}
}

// A redirected packet is delivered to the box, so its pair is <zone> -> self.
func TestSimulatorRedirectGoesToTheBox(t *testing.T) {
	for _, dst := range []string{"198.51.100.20", "2001:db8:99::20"} {
		redirect := map[string]any{"action": "redirect", "in-interface": "lan0", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "to-ports": "3128", "name": "proxy"}
		src := "192.0.2.1"
		if strings.Contains(dst, ":") {
			// A NAT row is IPv4's unless it says otherwise.
			src, redirect["family"] = "2001:db8:1::10", "ipv6"
		}
		p := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 80, In: "lan0"}
		// Out is open, to the box is not: the proxy isn't reached.
		sim := revEval(t, map[string][]map[string]any{fwschema.NATPath: {redirect}, fwschema.RulePath: {{"from": "LAN", "to": "WAN", "name": "out"}}}, p)
		if sim.Verdict != "dropped" || sim.Pair != "LAN>self" {
			t.Errorf("%s: redirected with nothing to the box: %+v", dst, sim)
		}
		// To the box is open, out is closed: the proxy works.
		sim = revEval(t, map[string][]map[string]any{fwschema.NATPath: {redirect}, fwschema.RulePath: {{"from": "LAN", "to": "self", "dst-port": []string{"3128"}, "name": "proxy-in"}, {"from": "LAN", "to": "WAN", "action": "drop", "name": "no-out"}}}, p)
		if sim.Verdict != "accepted" || sim.Rule != "proxy-in" || sim.Pair != "LAN>self" {
			t.Errorf("%s: redirected to an open proxy port: %+v", dst, sim)
		}
		// Control: port 443 isn't redirected, and goes out by the LAN to WAN rows.
		p.DPort = 443
		sim = revEval(t, map[string][]map[string]any{fwschema.NATPath: {redirect}, fwschema.RulePath: {{"from": "LAN", "to": "WAN", "name": "out"}}}, p)
		if sim.Verdict != "accepted" || sim.Pair != "LAN>WAN" {
			t.Errorf("%s: not redirected, the control: %+v", dst, sim)
		}
	}
}

// The two matches the simulator read differently from the compiler.
func TestSimulatorMatchesAsCompiled(t *testing.T) {
	// A negated ICMP type matches only ICMP.
	for _, src := range []string{"192.0.2.1", "2001:db8:1::10"} {
		dst := "198.51.100.20"
		if strings.Contains(src, ":") {
			dst = "2001:db8:99::20"
		}
		rows := map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "icmp-type": []string{"!echo-request"}, "action": "drop", "name": "not-echo"}, {"from": "LAN", "to": "WAN", "name": "rest"}}}
		tcp := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 443, In: "lan0"}
		if sim := revEval(t, rows, tcp); sim.Verdict != "accepted" || sim.Rule != "rest" {
			t.Errorf("%s: tcp against a negated icmp type: %+v", src, sim)
		}
		// Control: an ICMP type that isn't echo-request is what the row drops.
		icmp := tcp
		icmp.Proto, icmp.SPort, icmp.DPort = "icmp", 0, 0
		icmp.ICMP = "destination-unreachable"
		if icmp.Src.Is6() {
			icmp.Proto = "ipv6-icmp"
			icmp.ICMP = "packet-too-big"
		}
		if sim := revEval(t, map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "icmp-type": []string{"!echo-request"}, "action": "drop", "name": "not-echo"}, {"from": "LAN", "to": "WAN", "name": "rest"}}}, icmp); sim.Rule == "rest" {
			t.Errorf("%s: an icmp type the row doesn't negate, the control: %+v", src, sim)
		}
	}
	// A service of protocol icmp matches ICMPv6 on IPv6, as it compiles.
	for _, src := range []string{"192.0.2.1", "2001:db8:1::10"} {
		dst := "198.51.100.20"
		proto := "icmp"
		if strings.Contains(src, ":") {
			dst, proto = "2001:db8:99::20", "ipv6-icmp"
		}
		rows := map[string][]map[string]any{
			fwschema.ServicePath: {{"name": "pings", "protocol": []string{"icmp"}}},
			fwschema.RulePath:    {{"from": "LAN", "to": "WAN", "dst-service": []string{"pings"}, "action": "drop", "name": "no-icmp"}, {"from": "LAN", "to": "WAN", "name": "rest"}},
		}
		p := Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, ICMP: "echo-request", In: "lan0"}
		if sim := revEval(t, rows, p); sim.Verdict != "dropped" || sim.Rule != "no-icmp" {
			t.Errorf("%s: an echo request against a service of icmp: %+v", src, sim)
		}
		// Control: tcp isn't in the service.
		p.Proto, p.ICMP, p.SPort, p.DPort = "tcp", "", 40000, 443
		if sim := revEval(t, rows, p); sim.Verdict != "accepted" || sim.Rule != "rest" {
			t.Errorf("%s: tcp, the control: %+v", src, sim)
		}
	}
}

// The drops outside a pair's rows are walked or named.
func TestSimulatorSeesTheDropsOutsideThePair(t *testing.T) {
	// Strict rpf on WAN: a source whose route back leaves by lan0 is dropped coming in on wan0.
	for _, f := range []struct{ spoof, real, dst string }{{"192.0.2.9", "198.51.100.7", "192.0.2.10"}, {"2001:db8:1::9", "2001:db8:99::7", "2001:db8:1::10"}} {
		zones := []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}, "rpf": "strict"}}
		rows := map[string][]map[string]any{fwschema.ZonePath: zones, fwschema.RulePath: {{"from": "WAN", "to": "LAN", "name": "in"}}}
		p := Packet{Src: netip.MustParseAddr(f.spoof), Dst: netip.MustParseAddr(f.dst), Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
		if sim := revEval(t, rows, p); sim.Verdict != "dropped" {
			t.Errorf("%s: a forged source with strict rpf: %+v", f.spoof, sim)
		}
		// Control: a real outside source is let in.
		p.Src = netip.MustParseAddr(f.real)
		rows[fwschema.ZonePath] = []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}, "rpf": "strict"}}
		if sim := revEval(t, rows, p); sim.Verdict != "accepted" || sim.Rule != "in" {
			t.Errorf("%s: a real source, the control: %+v", f.real, sim)
		}
	}
	// A per-source connection rate on the pair is named, as a packet can't say how many came before.
	for _, src := range []string{"198.51.100.7", "2001:db8:99::7"} {
		dst := "192.0.2.10"
		if strings.Contains(src, ":") {
			dst = "2001:db8:1::10"
		}
		rows := map[string][]map[string]any{
			fwschema.PolicyPath: {{"from": "WAN", "to": "LAN", "source-connection-rate": "10/second"}},
			fwschema.RulePath:   {{"from": "WAN", "to": "LAN", "name": "in"}},
		}
		sim := revEval(t, rows, Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"})
		// Once: the other family's line is never met.
		if sim.Verdict != "accepted" || strings.Count(strings.Join(sim.MayMatch, ";"), "connection rate") != 1 {
			t.Errorf("%s: a per-source rate: %+v", src, sim)
		}
		// Control: with none, nothing is named.
		rows = map[string][]map[string]any{fwschema.RulePath: {{"from": "WAN", "to": "LAN", "name": "in"}}}
		sim = revEval(t, rows, Packet{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"})
		if sim.Verdict != "accepted" || len(sim.MayMatch) != 0 {
			t.Errorf("%s: no per-source rate, the control: %+v", src, sim)
		}
	}
}
