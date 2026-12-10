package nftwalk

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// The walker's own tests, on hand-written lines: each nft behaviour it follows, with a near miss
// beside it. Expectations are nft's documented behaviour, not what the compiler happens to write.

type chainSpec struct {
	name, base string
	lines      []string
}

func table(t *testing.T, sets []nft.Set, chains ...chainSpec) *Table {
	t.Helper()
	out := &nft.Output{Sets: sets}
	for _, c := range chains {
		ch := &nft.Chain{Name: c.name, Base: c.base}
		for i, l := range c.lines {
			tag := c.name + ":" + string(rune('a'+i))
			ch.Rules = append(ch.Rules, nft.Rule{Text: l + ` comment "` + tag + `"`, Tag: tag})
		}
		out.Chains = append(out.Chains, ch)
	}
	tbl, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if bad := tbl.Unreadable(); len(bad) > 0 {
		t.Fatalf("unreadable: %v", bad)
	}
	return tbl
}

var (
	lanNet4, lanNet6 = netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")
	box4, box6       = netip.MustParseAddr("192.0.2.254"), netip.MustParseAddr("2001:db8:1::1")
	wanBox4, wanBox6 = netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:ff::1")
)

func env() Env {
	return Env{
		Route: func(dst, _ netip.Addr, mark uint32, _ string) (string, netip.Addr, error) {
			if mark == 7 {
				return "wan1", netip.Addr{}, nil
			}
			if lanNet4.Contains(dst) || lanNet6.Contains(dst) {
				return "lan0", netip.Addr{}, nil
			}
			if dst == netip.MustParseAddr("198.51.100.99") {
				return "", netip.Addr{}, errors.New("unreachable")
			}
			return "wan0", netip.Addr{}, nil
		},
		Local: func(a netip.Addr) bool { return a == box4 || a == box6 || a == wanBox4 || a == wanBox6 },
		IfAddr: func(dev string, v6 bool) (netip.Addr, bool) {
			switch {
			case dev == "lan0" && !v6:
				return box4, true
			case dev == "lan0":
				return box6, true
			case dev == "wan0" && !v6:
				return wanBox4, true
			case dev == "wan0":
				return wanBox6, true
			}
			return netip.Addr{}, false
		},
	}
}

func walk(t *testing.T, tbl *Table, p Packet) *Result {
	t.Helper()
	r, err := tbl.Walk(p, env())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func tag(r *Result) string {
	if r.By == nil {
		return ""
	}
	return r.By.Tag
}

type fam struct {
	name              string
	in, out, box      netip.Addr
	icmp, ipw         string
	inNet, outsideNet string
}

var fams = []fam{
	{"IPv4", netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10"), wanBox4, "icmp", "ip", "192.0.2.0/24", "198.51.100.0/24"},
	{"IPv6", netip.MustParseAddr("2001:db8:99::7"), netip.MustParseAddr("2001:db8:1::10"), wanBox6, "ipv6-icmp", "ip6", "2001:db8:1::/64", "2001:db8:99::/64"},
}

const (
	pre  = "type filter hook prerouting priority raw;"
	fwd  = "type filter hook forward priority filter; policy drop;"
	inp  = "type filter hook input priority filter; policy drop;"
	natp = "type nat hook prerouting priority dstnat;"
)

// Hooks run in the kernel's order: a raw drop is before everything, input is for what's the box's,
// forward for what isn't, and a policy of drop is what falls off the end.
func TestHooksInOrder(t *testing.T) {
	for _, f := range fams {
		tbl := table(t, nil,
			chainSpec{"raw_pre", pre, []string{f.ipw + " saddr " + f.in.String() + " tcp dport 22 drop"}},
			chainSpec{"input", inp, []string{"tcp dport 22 accept"}},
			chainSpec{"forward", fwd, []string{"tcp dport 443 accept"}},
		)
		p := Packet{Src: f.in, Dst: f.box, Proto: "tcp", SPort: 40000, DPort: 22, In: "wan0"}
		if r := walk(t, tbl, p); r.Verdict != "dropped" || tag(r) != "raw_pre:a" {
			t.Errorf("%s: ssh from the source raw drops: %+v", f.name, r)
		}
		p.Src = netip.MustParseAddr(strings.Replace(f.in.String(), "7", "8", 1))
		if r := walk(t, tbl, p); r.Verdict != "accepted" || tag(r) != "input:a" || !r.Local {
			t.Errorf("%s: ssh from another source, the control: %+v", f.name, r)
		}
		fw := Packet{Src: f.in, Dst: f.out, Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
		if r := walk(t, tbl, fw); r.Verdict != "accepted" || tag(r) != "forward:a" || r.Route != "lan0" {
			t.Errorf("%s: forwarded 443: %+v", f.name, r)
		}
		fw.DPort = 444
		if r := walk(t, tbl, fw); r.Verdict != "dropped" || r.By != nil {
			t.Errorf("%s: forwarded 444, the forward chain's policy: %+v", f.name, r)
		}
	}
}

// Sets, verdict maps and concatenations, with ranges and prefixes; jump comes back, goto doesn't,
// return ends the chain.
func TestSetsMapsAndJumps(t *testing.T) {
	for _, f := range fams {
		sets := []nft.Set{
			{Name: "z_LAN", Type: "ifname", Elements: []string{`"lan0"`}},
			{Name: "svc", Type: "inet_proto . inet_service", Flags: "interval", Elements: []string{"tcp . 8000-8010", "udp . 53"}},
		}
		tbl := table(t, sets,
			chainSpec{"forward", fwd, []string{`iifname vmap { "wan0" : jump from_WAN, "lan0" : jump from_LAN }`, "drop"}},
			chainSpec{"from_WAN", "", []string{"oifname @z_LAN jump pair_WAN.LAN", "meta l4proto . th dport @svc goto ok", "tcp dport 9 return", "accept"}},
			chainSpec{"pair_WAN.LAN", "", []string{f.ipw + " saddr != { " + f.outsideNet + " } drop", "meta l4proto . th dport vmap { tcp . 100-200 : goto ok, udp . 100-200 : drop }"}},
			chainSpec{"from_LAN", "", []string{"accept"}},
			chainSpec{"ok", "", []string{"accept"}},
		)
		p := Packet{Src: f.in, Dst: f.out, Proto: "tcp", SPort: 40000, DPort: 150, In: "wan0"}
		if r := walk(t, tbl, p); r.Verdict != "accepted" || tag(r) != "ok:a" {
			t.Errorf("%s: tcp 150 through the vmap: %+v", f.name, r)
		}
		p.Proto = "udp"
		if r := walk(t, tbl, p); r.Verdict != "dropped" || tag(r) != "pair_WAN.LAN:b" {
			t.Errorf("%s: udp 150 through the vmap: %+v", f.name, r)
		}
		// Not in the vmap: back from the jump, on to the set, and the last line.
		p.Proto, p.DPort = "tcp", 8005
		if r := walk(t, tbl, p); r.Verdict != "accepted" || tag(r) != "ok:a" {
			t.Errorf("%s: tcp 8005 in the service set: %+v", f.name, r)
		}
		p.DPort = 8011
		if r := walk(t, tbl, p); r.Verdict != "accepted" || tag(r) != "from_WAN:d" {
			t.Errorf("%s: tcp 8011, past the set: %+v", f.name, r)
		}
		// return ends from_WAN with no verdict, and the base chain's next line drops.
		p.DPort = 9
		if r := walk(t, tbl, p); r.Verdict != "dropped" || tag(r) != "forward:b" {
			t.Errorf("%s: tcp 9, returned: %+v", f.name, r)
		}
		// A negated set: a source outside it is dropped.
		p.Src = netip.MustParseAddr(strings.Replace(f.in.String(), "7", "1", 1))
		p.Src = netip.MustParsePrefix(f.inNet).Addr().Next().Next()
		p.DPort = 150
		if r := walk(t, tbl, p); r.Verdict != "dropped" || tag(r) != "pair_WAN.LAN:a" {
			t.Errorf("%s: a source outside the negated set: %+v", f.name, r)
		}
	}
}

// A field of the other family's header, ICMP's or another protocol's is a dependency: the line
// can't match, negated or not.
func TestDependencies(t *testing.T) {
	for _, f := range fams {
		tbl := table(t, nil, chainSpec{"forward", fwd, []string{
			"ip saddr != 192.0.2.99 drop",
			"icmp type != echo-request drop",
			"icmpv6 type != echo-request drop",
			"udp dport != 53 drop",
			"accept",
		}})
		tcp := Packet{Src: f.in, Dst: f.out, Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
		r := walk(t, tbl, tcp)
		want := "forward:e"
		if f.name == "IPv4" {
			want = "forward:a" // the control: IPv4 has an ip saddr
		}
		if tag(r) != want {
			t.Errorf("%s: tcp: %s, want %s", f.name, tag(r), want)
		}
		if f.name == "IPv6" {
			// ICMPv6 that isn't an echo request is what the negated icmpv6 line drops; tcp isn't.
			icmp := Packet{Src: f.in, Dst: f.out, Proto: f.icmp, ICMPType: "packet-too-big", In: "wan0"}
			if r := walk(t, tbl, icmp); tag(r) != "forward:c" {
				t.Errorf("IPv6: packet-too-big: %+v", r)
			}
			icmp.ICMPType = "echo-request"
			if r := walk(t, tbl, icmp); tag(r) != "forward:e" {
				t.Errorf("IPv6: echo request, the control: %+v", r)
			}
		}
	}
}

// What a described packet can't answer is named, never decided: a line that needs it and would
// decide is in MayMatch and isn't taken; one that only counts is passed silently; one a known match
// already rules out isn't named.
func TestUnknownsAreNamed(t *testing.T) {
	for _, f := range fams {
		dscp := "ip dscp"
		if f.name == "IPv6" {
			dscp = "ip6 dscp"
		}
		tbl := table(t, nil, chainSpec{"forward", fwd, []string{
			dscp + " 46 counter",
			dscp + " 46 drop",
			"tcp dport 80 " + dscp + " 46 drop",
			"limit rate 1/second accept",
			"meta day \"Monday\" drop",
			"tcp dport 443 accept",
		}})
		p := Packet{Src: f.in, Dst: f.out, Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
		r := walk(t, tbl, p)
		if r.Verdict != "accepted" || tag(r) != "forward:f" {
			t.Fatalf("%s: %+v", f.name, r)
		}
		var got []string
		for _, m := range r.MayMatch {
			got = append(got, m.Line.Tag+"="+strings.Join(m.Why, "+")+"/"+m.Effect)
		}
		want := []string{"forward:b=the DSCP/drop", "forward:d=a rate limit/accept", "forward:e=the time of day/drop"}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: may-match %v, want %v", f.name, got, want)
		}
		if !r.MayMatch[1].CanAccept || r.MayMatch[0].CanAccept {
			t.Errorf("%s: which could let it in: %+v", f.name, r.MayMatch)
		}
	}
}

// A line the walker can't read is named, not passed silently.
func TestUnreadableLineIsNamed(t *testing.T) {
	out := &nft.Output{Chains: []*nft.Chain{{Name: "forward", Base: fwd, Rules: []nft.Rule{
		{Text: `frobnicate 3 drop comment "x"`, Tag: "x"}, {Text: `accept comment "y"`, Tag: "y"},
	}}}}
	tbl, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(tbl.Unreadable()) != 1 {
		t.Errorf("unreadable: %v", tbl.Unreadable())
	}
	r, err := tbl.Walk(Packet{Src: fams[0].in, Dst: fams[0].out, Proto: "tcp", DPort: 1, In: "wan0"}, env())
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != "accepted" || len(r.MayMatch) != 1 || !strings.Contains(r.MayMatch[0].Why[0], "can't read") {
		t.Errorf("%+v", r)
	}
}

// Conntrack: what it calls a packet, and that only a new connection's first packet meets NAT.
func TestConntrack(t *testing.T) {
	tbl := table(t, nil,
		chainSpec{"raw_pre", pre, []string{"udp dport 4789 notrack"}},
		chainSpec{"nat_pre", natp, []string{"udp dport 4789 dnat ip to 192.0.2.50"}},
		chainSpec{"input", inp, []string{"ct state untracked accept", "ct state invalid drop", "ct state new accept"}},
		chainSpec{"forward", fwd, []string{"ct state new accept"}},
	)
	cases := []struct {
		what  string
		p     Packet
		state string
		by    string
	}{
		{"neighbour solicitation", Packet{Src: netip.MustParseAddr("fe80::1"), Dst: box6, Proto: "ipv6-icmp", ICMPType: "nd-neighbor-solicit", In: "lan0"}, "untracked", "input:a"},
		{"IPv6 echo request", Packet{Src: netip.MustParseAddr("fe80::1"), Dst: box6, Proto: "ipv6-icmp", ICMPType: "echo-request", In: "lan0"}, "new", "input:c"},
		{"IPv6 packet too big with no connection", Packet{Src: netip.MustParseAddr("fe80::1"), Dst: box6, Proto: "ipv6-icmp", ICMPType: "packet-too-big", In: "lan0"}, "invalid", "input:b"},
		{"IPv4 unreachable with no connection", Packet{Src: netip.MustParseAddr("192.0.2.1"), Dst: box4, Proto: "icmp", ICMPType: "destination-unreachable", In: "lan0"}, "invalid", "input:b"},
		{"IPv4 echo request", Packet{Src: netip.MustParseAddr("192.0.2.1"), Dst: box4, Proto: "icmp", ICMPType: "echo-request", In: "lan0"}, "new", "input:c"},
		// notrack in raw: untracked, and the NAT chain isn't met, so it stays the box's.
		{"untracked VXLAN", Packet{Src: netip.MustParseAddr("198.51.100.7"), Dst: wanBox4, Proto: "udp", SPort: 1, DPort: 4789, In: "wan0"}, "untracked", "input:a"},
	}
	for _, c := range cases {
		r := walk(t, tbl, c.p)
		if r.State != c.state || tag(r) != c.by {
			t.Errorf("%s: state %s by %s, want %s by %s", c.what, r.State, tag(r), c.state, c.by)
		}
	}
	// Control: the same port, tracked, meets NAT and is forwarded.
	tbl2 := table(t, nil,
		chainSpec{"nat_pre", natp, []string{"udp dport 4789 dnat ip to 192.0.2.50"}},
		chainSpec{"forward", fwd, []string{"ct state new ct status dnat accept"}},
	)
	r := walk(t, tbl2, Packet{Src: netip.MustParseAddr("198.51.100.7"), Dst: wanBox4, Proto: "udp", SPort: 1, DPort: 4789, In: "wan0"})
	if r.Verdict != "accepted" || r.DNAT == nil || r.DNAT.To != "192.0.2.50" || r.Route != "lan0" {
		t.Errorf("tracked VXLAN, the control: %+v", r)
	}
}

// NAT: a dnat changes the route; a redirect makes the box the destination, so input decides; a dnat
// of the other family's word does nothing; masquerade takes the out interface's address.
func TestNAT(t *testing.T) {
	for _, f := range fams {
		to := "192.0.2.10:8080"
		word := "ip"
		if f.name == "IPv6" {
			to, word = "[2001:db8:1::10]:8080", "ip6"
		}
		tbl := table(t, nil,
			chainSpec{"nat_pre", natp, []string{
				"tcp dport 80 redirect to :3128",
				"meta nfproto ipv4 tcp dport 443 dnat ip6 to [2001:db8:1::99]",
				"tcp dport 443 dnat " + word + " to " + to,
			}},
			chainSpec{"input", inp, []string{"tcp dport 3128 accept"}},
			chainSpec{"forward", fwd, []string{f.ipw + " daddr " + f.out.String() + " tcp dport 8080 ct status dnat ct original proto-dst 443 accept"}},
			chainSpec{"nat_post", "type nat hook postrouting priority srcnat;", []string{"oifname \"lan0\" masquerade"}},
		)
		p := Packet{Src: f.in, Dst: netip.MustParseAddr("198.51.100.20"), Proto: "tcp", SPort: 40000, DPort: 80, In: "wan0"}
		if f.name == "IPv6" {
			p.Dst = netip.MustParseAddr("2001:db8:99::20")
		}
		if r := walk(t, tbl, p); r.Verdict != "accepted" || !r.Local || tag(r) != "input:a" || r.DNAT == nil || r.DNAT.Kind != "redirect" {
			t.Errorf("%s: redirected: %+v", f.name, r)
		}
		p.Dst, p.DPort = f.box, 443
		r := walk(t, tbl, p)
		if r.Verdict != "accepted" || r.Local || r.Route != "lan0" || tag(r) != "forward:a" || r.DNAT == nil || r.DNAT.Line.Tag != "nat_pre:c" {
			t.Errorf("%s: forwarded: %+v", f.name, r)
		}
		if r.SNAT == nil || r.SNAT.Kind != "masquerade" || r.SNAT.To != map[bool]string{false: box4.String(), true: box6.String()}[f.name == "IPv6"] {
			t.Errorf("%s: masquerade: %+v", f.name, r.SNAT)
		}
		// Control: another port isn't translated, is the box's, and input has nothing for it.
		p.DPort = 444
		if r := walk(t, tbl, p); r.Verdict != "dropped" || !r.Local || r.DNAT != nil {
			t.Errorf("%s: not translated, the control: %+v", f.name, r)
		}
	}
}

// Route lookups: fib with the mark, a local destination's missing oif, a strict reverse-path check,
// and no route at all.
func TestFib(t *testing.T) {
	for _, f := range fams {
		tbl := table(t, nil,
			chainSpec{"raw_pre", pre, []string{
				"iifname \"wan0\" fib saddr . iif oif missing drop",
				"fib daddr . mark oifname \"wan1\" drop",
				"fib daddr type local tcp dport 23 drop",
			}},
			chainSpec{"input", inp, []string{"accept"}},
			chainSpec{"forward", fwd, []string{"accept"}},
		)
		p := Packet{Src: f.in, Dst: f.out, Proto: "tcp", SPort: 40000, DPort: 443, In: "wan0"}
		if r := walk(t, tbl, p); r.Verdict != "accepted" {
			t.Errorf("%s: the control: %+v", f.name, r)
		}
		spoof := p
		spoof.Src = f.out // a LAN source arriving on wan0
		if r := walk(t, tbl, spoof); r.Verdict != "dropped" || tag(r) != "raw_pre:a" {
			t.Errorf("%s: a forged source: %+v", f.name, r)
		}
		marked := p
		marked.Mark = 7
		if r := walk(t, tbl, marked); r.Verdict != "dropped" || tag(r) != "raw_pre:b" {
			t.Errorf("%s: a mark that routes out of wan1: %+v", f.name, r)
		}
		local := p
		local.Dst, local.DPort = f.box, 23
		if r := walk(t, tbl, local); r.Verdict != "dropped" || tag(r) != "raw_pre:c" {
			t.Errorf("%s: telnet to the box: %+v", f.name, r)
		}
		local.DPort = 22
		if r := walk(t, tbl, local); r.Verdict != "accepted" || !r.Local {
			t.Errorf("%s: ssh to the box, the control: %+v", f.name, r)
		}
	}
	tbl := table(t, nil, chainSpec{"forward", fwd, []string{"accept"}})
	if r := walk(t, tbl, Packet{Src: fams[0].in, Dst: netip.MustParseAddr("198.51.100.99"), Proto: "udp", DPort: 1, In: "lan0"}); !r.NoRoute || r.Verdict != "dropped" {
		t.Errorf("no route: %+v", r)
	}
}

// Marks: a set statement's value is what later lines read, and a route chain that changes the mark of
// what the box sends routes it again.
func TestMarks(t *testing.T) {
	tbl := table(t, nil,
		chainSpec{"mangle_out", "type route hook output priority mangle;", []string{"tcp dport 25 meta mark set meta mark & 0xffffff00 | 0x7"}},
		chainSpec{"output", "type filter hook output priority filter; policy drop;", []string{
			"ct state new ct mark set ct mark & 0xff000fff | 0x00081000",
			"oifname \"wan1\" ct mark & 0x00fff000 == 0x00081000 accept",
			"oifname \"wan0\" accept",
		}},
	)
	for _, f := range fams {
		src := map[bool]netip.Addr{false: box4, true: box6}[f.name == "IPv6"]
		p := Packet{Src: src, Dst: netip.MustParseAddr("198.51.100.20"), Proto: "tcp", SPort: 40000, DPort: 25}
		if f.name == "IPv6" {
			p.Dst = netip.MustParseAddr("2001:db8:99::20")
		}
		if r := walk(t, tbl, p); r.Verdict != "accepted" || r.Route != "wan1" || tag(r) != "output:b" {
			t.Errorf("%s: marked mail: %+v", f.name, r)
		}
		p.DPort = 443
		if r := walk(t, tbl, p); r.Verdict != "accepted" || r.Route != "wan0" || tag(r) != "output:c" {
			t.Errorf("%s: unmarked, the control: %+v", f.name, r)
		}
	}
}

// Untracked and invalid packets have no connection: a match on one of its fields can't take them,
// negated or not, while a new connection's does.
func TestNoConnectionNoConnectionMatch(t *testing.T) {
	tbl := table(t, nil, chainSpec{"input", inp, []string{"ct direction original drop", "ct mark != 0x5 drop", "accept"}})
	for _, p := range []Packet{
		{Src: netip.MustParseAddr("fe80::1"), Dst: box6, Proto: "ipv6-icmp", ICMPType: "nd-neighbor-solicit", In: "lan0"},
		{Src: netip.MustParseAddr("192.0.2.1"), Dst: box4, Proto: "icmp", ICMPType: "echo-reply", In: "lan0"},
	} {
		if r := walk(t, tbl, p); r.Verdict != "accepted" || tag(r) != "input:c" {
			t.Errorf("%s %s: %+v", p.Proto, p.ICMPType, r)
		}
	}
	// Control: a new connection has a direction.
	for _, p := range []Packet{
		{Src: netip.MustParseAddr("2001:db8:1::10"), Dst: box6, Proto: "ipv6-icmp", ICMPType: "echo-request", In: "lan0"},
		{Src: netip.MustParseAddr("192.0.2.1"), Dst: box4, Proto: "icmp", ICMPType: "echo-request", In: "lan0"},
	} {
		if r := walk(t, tbl, p); r.Verdict != "dropped" || tag(r) != "input:a" {
			t.Errorf("%s %s, the control: %+v", p.Proto, p.ICMPType, r)
		}
	}
}

// fib's type is what the route lookup says (SIM-ADDRTYPE-1): a subnet's broadcast address, anycast and unicast are
// answered, where a type the walker had no word for left the row in may-match. A row for another type is a miss, a
// walk with no RouteType still leaves the row undecided, and the answer is the lookup's, not the walker's guess.
func TestFibTypeFromTheLookup(t *testing.T) {
	types := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.255"):    "broadcast",
		netip.MustParseAddr("192.0.2.77"):     "unicast",
		netip.MustParseAddr("2001:db8:1::77"): "unicast",
		netip.MustParseAddr("2001:db8:1::a"):  "anycast",
	}
	e := env()
	e.RouteType = func(a netip.Addr, _ uint32, _ string) string { return types[a] }
	for _, c := range []struct {
		dst  string
		rule string
		hit  bool
	}{
		{"192.0.2.255", "ip daddr 192.0.2.0/24 fib daddr type broadcast drop", true},
		{"192.0.2.255", "ip daddr 192.0.2.0/24 fib daddr type unicast drop", false},
		{"192.0.2.77", "ip daddr 192.0.2.0/24 fib daddr type unicast drop", true},
		{"192.0.2.77", "ip daddr 192.0.2.0/24 fib daddr type broadcast drop", false},
		{"2001:db8:1::a", "ip6 daddr 2001:db8:1::/64 fib daddr type anycast drop", true},
		{"2001:db8:1::77", "ip6 daddr 2001:db8:1::/64 fib daddr type anycast drop", false},
		{"2001:db8:1::77", "ip6 daddr 2001:db8:1::/64 fib daddr type unicast drop", true},
	} {
		// In prerouting: a broadcast address never reaches forward.
		tbl := table(t, nil, chainSpec{"pre", "type filter hook prerouting priority raw; policy accept;", []string{c.rule}})
		p := Packet{Src: netip.MustParseAddr("198.51.100.7"), Dst: netip.MustParseAddr(c.dst), Proto: "tcp", SPort: 40000, DPort: 80, In: "wan0"}
		if strings.Contains(c.dst, ":") {
			p.Src = netip.MustParseAddr("2001:db8:99::7")
		}
		r, err := tbl.Walk(p, e)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Verdict == "dropped"; got != c.hit || len(r.MayMatch) != 0 {
			t.Errorf("%s: %q: dropped %v, may-match %v, want dropped %v and none", c.dst, c.rule, got, r.MayMatch, c.hit)
		}
		// With no type from the lookup the row is undecided, as it was.
		r, _ = tbl.Walk(p, env())
		if len(r.MayMatch) == 0 {
			t.Errorf("%s: %q: no may-match without a RouteType", c.dst, c.rule)
		}
	}
}

// A packet to a broadcast address, a multicast group or a solicited-node address is
// delivered to the box, through input, and never forwarded. The controls: a unicast packet to the
// box goes through input too, and a unicast packet to another host goes through forward and is dropped.
func TestBroadcastAndMulticastGoToInput(t *testing.T) {
	tbl := table(t, nil,
		chainSpec{"input", inp, []string{
			"iifname \"lan0\" udp dport { 67, 5353 } accept",
			"iifname \"lan0\" icmpv6 type nd-neighbor-solicit accept",
			"iifname \"lan0\" icmpv6 type nd-router-solicit accept",
			"iifname \"lan0\" tcp dport 22 accept",
		}},
		chainSpec{"forward", "type filter hook forward priority filter; policy drop;", nil},
	)
	e := env()
	e.RouteType = func(a netip.Addr, _ uint32, _ string) string {
		if a == netip.MustParseAddr("192.0.2.255") {
			return "broadcast"
		}
		return "unicast"
	}
	zero, lan := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("192.0.2.10")
	for _, c := range []struct {
		name string
		p    Packet
		in   bool // delivered to the box
	}{
		{"a DHCP discover", Packet{Src: zero, Dst: netip.MustParseAddr("255.255.255.255"), Proto: "udp", SPort: 68, DPort: 67, In: "lan0"}, true},
		{"a subnet's broadcast", Packet{Src: lan, Dst: netip.MustParseAddr("192.0.2.255"), Proto: "udp", SPort: 5000, DPort: 67, In: "lan0"}, true},
		{"mDNS over IPv4", Packet{Src: lan, Dst: netip.MustParseAddr("224.0.0.251"), Proto: "udp", SPort: 5353, DPort: 5353, In: "lan0"}, true},
		{"mDNS over IPv6", Packet{Src: netip.MustParseAddr("fe80::10"), Dst: netip.MustParseAddr("ff02::fb"), Proto: "udp", SPort: 5353, DPort: 5353, In: "lan0"}, true},
		{"a neighbour solicitation", Packet{Src: netip.MustParseAddr("fe80::10"), Dst: netip.MustParseAddr("ff02::1:ff00:1"), Proto: "ipv6-icmp", ICMPType: "nd-neighbor-solicit", In: "lan0"}, true},
		{"a router solicitation", Packet{Src: netip.MustParseAddr("fe80::10"), Dst: netip.MustParseAddr("ff02::2"), Proto: "ipv6-icmp", ICMPType: "nd-router-solicit", In: "lan0"}, true},
		{"ssh to the box over IPv4 (control)", Packet{Src: lan, Dst: box4, Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}, true},
		{"ssh to the box over IPv6 (control)", Packet{Src: netip.MustParseAddr("2001:db8:1::10"), Dst: box6, Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}, true},
		{"unicast to another host (control)", Packet{Src: lan, Dst: netip.MustParseAddr("203.0.113.50"), Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}, false},
		{"IPv6 unicast to another host (control)", Packet{Src: netip.MustParseAddr("2001:db8:1::10"), Dst: netip.MustParseAddr("2001:db8:99::50"), Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}, false},
	} {
		r, err := tbl.Walk(c.p, e)
		if err != nil {
			t.Fatal(err)
		}
		if r.Local != c.in {
			t.Errorf("%s: local %v, want %v: %+v", c.name, r.Local, c.in, r)
			continue
		}
		if c.in && (r.Verdict != "accepted" || !strings.HasPrefix(tag(r), "input:")) {
			t.Errorf("%s: %s by %s, want accepted in input", c.name, r.Verdict, tag(r))
		}
		if !c.in && r.Verdict != "dropped" {
			t.Errorf("%s: %s, want dropped by forward", c.name, r.Verdict)
		}
	}
}

// The kernel lets a zero source to the limited broadcast or a link-local multicast group past a
// reverse-path check, so a DHCP discover isn't dropped by one. The controls: a source that is not zero
// with no route back, and a zero source to a unicast address, are.
func TestZeroSourceBroadcastPassesTheReversePathCheck(t *testing.T) {
	tbl := table(t, nil,
		chainSpec{"raw_pre", pre, []string{"iifname \"lan0\" fib saddr . iif oif missing drop"}},
		chainSpec{"input", inp, []string{"accept"}},
		chainSpec{"forward", fwd, []string{"accept"}},
	)
	zero := netip.MustParseAddr("0.0.0.0")
	for _, c := range []struct {
		name string
		p    Packet
		drop bool
	}{
		{"a discover", Packet{Src: zero, Dst: netip.MustParseAddr("255.255.255.255"), Proto: "udp", SPort: 68, DPort: 67, In: "lan0"}, false},
		{"a zero source to a link-local group", Packet{Src: zero, Dst: netip.MustParseAddr("224.0.0.251"), Proto: "udp", SPort: 5353, DPort: 5353, In: "lan0"}, false},
		{"a zero source to a unicast address (control)", Packet{Src: zero, Dst: netip.MustParseAddr("203.0.113.50"), Proto: "udp", SPort: 68, DPort: 67, In: "lan0"}, true},
		{"a source from the wrong side to the broadcast (control)", Packet{Src: netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("255.255.255.255"), Proto: "udp", SPort: 68, DPort: 67, In: "lan0"}, true},
	} {
		r := walk(t, tbl, c.p)
		if got := r.Verdict == "dropped"; got != c.drop {
			t.Errorf("%s: %s by %s, want dropped %v", c.name, r.Verdict, tag(r), c.drop)
		}
	}
}
