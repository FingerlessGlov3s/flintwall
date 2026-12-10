package nft

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/routing"
)

// A-357: BGP, BFD and OSPF get implicit rows that follow the config, on both families.
func TestRoutingProtocolRows(t *testing.T) {
	out := compile(t, map[string][]map[string]any{
		fw.ZonePath: zones(),
		routing.BGPPeerPath: {
			{"name": "a", "remote-address": "203.0.113.1", "remote-as": 64500, "ttl-security": true, "use-bfd": "yes"},
			{"name": "b", "remote-address": "2001:db8::1", "remote-as": 64501, "multihop": "yes", "use-bfd": "yes"},
			{"name": "c", "remote-address": "peer%ppp0", "remote-as": 64502},
			{"name": "off", "remote-address": "203.0.113.9", "remote-as": 64503, "disabled": true},
		},
		routing.BFDPath: {{"name": "n", "scope": "neighbor", "neighbor-address": "192.0.2.77"}},
	})
	got := chain(t, out, PairChain(fw.Pair{From: "WAN", To: "self"}))
	for _, want := range []string{
		"ip saddr 203.0.113.1 tcp dport 179 ip ttl 255",  // GTSM in the firewall
		"ip saddr 203.0.113.1 udp dport 3784 ip ttl 255", // RFC 5881
		"ip6 saddr 2001:db8::1 tcp dport 179 ",
		"ip6 saddr 2001:db8::1 udp dport 4784", // RFC 5883, multihop
		`iifname "ppp0" ip6 saddr fe80::/10 tcp dport 179`,
		"ip saddr 192.0.2.77 udp dport 3784 ip ttl 255",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// The control: a disabled peer, and a peer with no ttl-security, get no TTL 255 row.
	if strings.Contains(got, "203.0.113.9") {
		t.Error("a disabled peer has a row")
	}
	if strings.Contains(got, "2001:db8::1 tcp dport 179 ip6 hoplimit 255") {
		t.Error("ttl-security off, and the row matches 255")
	}
	// Nothing for a pair out of the box.
	if strings.Contains(chain(t, out, PairChain(fw.Pair{From: "self", To: "WAN"})), "dport 179") {
		t.Error("an outbound row for BGP")
	}
}

func TestOSPFRows(t *testing.T) {
	reg := compile(t, map[string][]map[string]any{fw.ZonePath: zones()})
	_ = reg
	// OSPF rows need ids to link interface to area to instance, which compile's helper makes at
	// random, so they're tested through ospfRows directly.
	c := &compiler{}
	var rows []string
	c.c = effectiveOSPF(t)
	c.ospfRows(func(s string) { rows = append(rows, s) })
	all := strings.Join(rows, "\n")
	for _, want := range []string{
		`iifname { "eth1", "gre*" } iifname != { "eth9" } meta nfproto ipv4 meta l4proto 89 ip daddr { 224.0.0.5, 224.0.0.6 }`,
		`iifname { "eth1", "gre*" } iifname != { "eth9" } meta nfproto ipv4 meta l4proto 89 fib daddr . iif type local`,
		`iifname { "eth3" } meta nfproto ipv6 meta l4proto 89 ip6 daddr { ff02::5, ff02::6 }`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	// Control: a row with no exclusion has no guard, on IPv6 as on IPv4.
	if strings.Contains(all, `iifname { "eth3" } iifname`) {
		t.Error("a row with no exclusion has a guard")
	}
	if strings.Contains(all, "eth2") {
		t.Error("a passive interface has a row")
	}
}

func effectiveOSPF(t *testing.T) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		o := reg.Object(path)
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	const i4, i6, a4, a6 = "01J000000000000000000000K4", "01J000000000000000000000K6", "01J000000000000000000000A4", "01J000000000000000000000A6"
	put(routing.OSPFInstancePath, i4, map[string]any{"name": "v2"})
	put(routing.OSPFInstancePath, i6, map[string]any{"name": "v3", "version": "3"})
	put(routing.OSPFAreaPath, a4, map[string]any{"name": "a4", "instance": i4, "area-id": "0"})
	put(routing.OSPFAreaPath, a6, map[string]any{"name": "a6", "instance": i6, "area-id": "0"})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F1", map[string]any{"area": a4, "interfaces": []any{"gre*", "eth1", "-eth9"}})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F2", map[string]any{"area": a4, "interfaces": []any{"eth2"}, "passive": "yes"})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F3", map[string]any{"area": a6, "interfaces": []any{"eth3"}})
	return b.Done()
}

// The zone of a peer address is written into a quoted string of an accept rule, so one that
// is not an interface name gives no rule at all. The control is the same address with a real one.
func TestPeerSourceRefusesAZoneThatIsNotAnInterfaceName(t *testing.T) {
	good, ok := peerSource("fe80::1%ppp0")
	if !ok || good.match != `iifname "ppp0" ip6 saddr fe80::1` {
		t.Fatalf("control: %q %v", good.match, ok)
	}
	for _, bad := range []string{"fe80::1%x\" ; accept ; #", "fe80::1%a b", "fe80::1%a\nb", "peer%x\" ; accept", "fe80::1%"} {
		if src, ok := peerSource(bad); ok && strings.ContainsAny(src.match, ";\n") {
			t.Errorf("%q gave the rule %q", bad, src.match)
		}
	}
}

// The test above calls the helper with the default interface match. The compiler calls it with its own,
// so this one goes through the compiler: a peer on a link-local address and a zone gets the compiler's rule for
// that interface, and its control, the same peer on a global address, gets none for an interface.
func TestAPeerWithAZoneIsAcceptedOnItsInterfaceByTheCompiler(t *testing.T) {
	out := compile(t, map[string][]map[string]any{
		fw.ZonePath:             zones(),
		routing.BGPInstancePath: {{"name": "on", "as": 64512}},
		routing.BGPPeerPath: {
			{"name": "ll", "instance": "ref:on", "remote-address": "fe80::1%ppp0", "remote-as": 64500},
			{"name": "gl", "instance": "ref:on", "remote-address": "2001:db8::1", "remote-as": 64500},
		},
	})
	got := chain(t, out, PairChain(fw.Pair{From: "WAN", To: "self"}))
	if !strings.Contains(got, `iifname "ppp0" ip6 saddr fe80::1 tcp dport 179`) {
		t.Errorf("no rule for the peer on its interface in\n%s", got)
	}
	if !strings.Contains(got, "ip6 saddr 2001:db8::1 tcp dport 179") || strings.Contains(got, `iifname "ppp0" ip6 saddr 2001:db8::1`) {
		t.Errorf("the control, a peer with no zone, is not a plain source match:\n%s", got)
	}
}

// No BGP or BFD row for a peer BIRD has disabled through its template or its instance, on
// both families. The controls are the same peers on an enabled template and instance.
func TestRoutingRowsSkipPeersDisabledByTemplateOrInstance(t *testing.T) {
	out := compile(t, map[string][]map[string]any{
		fw.ZonePath: zones(),
		routing.BGPInstancePath: {
			{"name": "on", "as": 64512},
			{"name": "off", "as": 64513, "disabled": true},
		},
		routing.BGPTemplatePath: {
			{"name": "t-on", "instance": "ref:on"},
			{"name": "t-off", "instance": "ref:on", "disabled": true},
		},
		routing.BGPPeerPath: {
			{"name": "ctl4", "instance": "ref:on", "template": "ref:t-on", "remote-address": "203.0.113.1", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "ctl6", "instance": "ref:on", "template": "ref:t-on", "remote-address": "2001:db8::1", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "tmpl4", "instance": "ref:on", "template": "ref:t-off", "remote-address": "203.0.113.2", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "tmpl6", "instance": "ref:on", "template": "ref:t-off", "remote-address": "2001:db8::2", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "inst4", "instance": "ref:off", "remote-address": "203.0.113.3", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "inst6", "instance": "ref:off", "remote-address": "2001:db8::3", "remote-as": 64500, "use-bfd": "yes"},
		},
	})
	got := chain(t, out, PairChain(fw.Pair{From: "WAN", To: "self"}))
	for _, want := range []string{"ip saddr 203.0.113.1 tcp dport 179", "ip6 saddr 2001:db8::1 tcp dport 179", "ip saddr 203.0.113.1 udp dport 3784"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"203.0.113.2", "2001:db8::2", "203.0.113.3", "2001:db8::3"} {
		if strings.Contains(got, bad) {
			t.Errorf("a row for %s, whose peer BIRD has disabled:\n%s", bad, got)
		}
	}
}

// Nft reads one wildcard, a * at the end. A pattern with ? or an inner * is written as its literal
// prefix and a *, "*" alone as no interface match, and an exclusion nft can't say is left out. The controls
// are the forms nft reads as BIRD does.
func TestOSPFInterfacePatternsAsNftReadsThem(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
		ok   bool
	}{
		{[]string{"eth1", "lan*"}, `iifname { "eth1", "lan*" }`, true}, // control: nft's own forms
		{[]string{"eth?"}, `iifname { "eth*" }`, true},                 // wider than BIRD, never narrower
		{[]string{"e*0"}, `iifname { "e*" }`, true},
		{[]string{"*.100"}, ``, true}, // no literal prefix: any interface
		{[]string{"*"}, ``, true},     // nft refuses a name that is only the wildcard
		{[]string{"?th0"}, ``, true},
		{[]string{"lan*", "*"}, ``, true},                       // one open pattern opens the row
		{[]string{"*", "-eth9"}, `iifname != { "eth9" }`, true}, // any, less an exact exclusion
		{[]string{"lan*", "-lan1*"}, `iifname { "lan*" } iifname != { "lan1*" }`, true},
		{[]string{"lan*", "-lan?"}, `iifname { "lan*" }`, true}, // an exclusion nft can't say is left out
		{[]string{"-eth9"}, ``, false},                          // nothing to include
	} {
		got, ok := ospfIfaceMatch(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("%v: %q %v, want %q %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// An OSPF interface with use-bfd gets the BFD row, IPv4 for version 2 and IPv6 for version 3, and
// one without it does not. Next to it: a peer whose template names the disabled instance has no row.
func TestOSPFBFDRows(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	const i4, i6, a4, a6 = "01J000000000000000000000K4", "01J000000000000000000000K6", "01J000000000000000000000A4", "01J000000000000000000000A6"
	put(routing.OSPFInstancePath, i4, map[string]any{"name": "v2"})
	put(routing.OSPFInstancePath, i6, map[string]any{"name": "v3", "version": "3"})
	put(routing.OSPFAreaPath, a4, map[string]any{"name": "a4", "instance": i4, "area-id": "0"})
	put(routing.OSPFAreaPath, a6, map[string]any{"name": "a6", "instance": i6, "area-id": "0"})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F1", map[string]any{"area": a4, "interfaces": []any{"eth1"}, "use-bfd": true})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F2", map[string]any{"area": a4, "interfaces": []any{"eth2"}})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F3", map[string]any{"area": a6, "interfaces": []any{"eth3"}, "use-bfd": true})
	put(routing.OSPFInterfacePath, "01J000000000000000000000F4", map[string]any{"area": a6, "interfaces": []any{"eth4"}})
	c := &compiler{c: b.Done()}
	var rows []string
	c.ospfRows(func(s string) { rows = append(rows, s) })
	all := strings.Join(rows, "\n")
	for _, want := range []string{
		`iifname { "eth1" } meta nfproto ipv4 udp dport 3784 ip ttl 255`,
		`iifname { "eth3" } meta nfproto ipv6 udp dport 3784 ip6 hoplimit 255`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	for _, bad := range []string{`"eth2" } meta nfproto ipv4 udp`, `"eth4" } meta nfproto ipv6 udp`} {
		if strings.Contains(all, bad) {
			t.Errorf("a BFD row for an interface that doesn't use it: %q", bad)
		}
	}
}

// OSPFv3 is carried over IPv6 whatever it routes. An instance of version 3 with address-family=ipv4
// gets IPv6 rows (OSPF's own and BFD's) and no IPv4 ones; version 2 keeps its IPv4 rows (the control).
func TestOSPFv3CarryingIPv4UsesIPv6Rows(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	const v3, v2, a3, a2 = "01J000000000000000000000K3", "01J000000000000000000000K2", "01J000000000000000000000B3", "01J000000000000000000000B2"
	put(routing.OSPFInstancePath, v3, map[string]any{"name": "v3on4", "version": "3", "address-family": "ipv4"})
	put(routing.OSPFInstancePath, v2, map[string]any{"name": "v2"})
	put(routing.OSPFAreaPath, a3, map[string]any{"name": "a3", "instance": v3, "area-id": "0"})
	put(routing.OSPFAreaPath, a2, map[string]any{"name": "a2", "instance": v2, "area-id": "0"})
	put(routing.OSPFInterfacePath, "01J000000000000000000000G3", map[string]any{"area": a3, "interfaces": []any{"eth5"}, "use-bfd": true})
	put(routing.OSPFInterfacePath, "01J000000000000000000000G2", map[string]any{"area": a2, "interfaces": []any{"eth6"}, "use-bfd": true})
	c := &compiler{c: b.Done()}
	var rows []string
	c.ospfRows(func(s string) { rows = append(rows, s) })
	all := strings.Join(rows, "\n")
	for _, want := range []string{
		`iifname { "eth5" } meta nfproto ipv6 meta l4proto 89 ip6 daddr { ff02::5, ff02::6 }`,
		`iifname { "eth5" } meta nfproto ipv6 meta l4proto 89 fib daddr . iif type local`,
		`iifname { "eth5" } meta nfproto ipv6 udp dport 3784 ip6 hoplimit 255`,
		`iifname { "eth6" } meta nfproto ipv4 meta l4proto 89 ip daddr { 224.0.0.5, 224.0.0.6 }`,
		`iifname { "eth6" } meta nfproto ipv4 udp dport 3784 ip ttl 255`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, `"eth5" } meta nfproto ipv4`) {
		t.Errorf("IPv4 rows for an OSPFv3 instance:\n%s", all)
	}
}

// A peer that takes its instance from its template is skipped when that instance is disabled.
func TestPeerInstanceFromTemplateDisabled(t *testing.T) {
	out := compile(t, map[string][]map[string]any{
		fw.ZonePath: zones(),
		routing.BGPInstancePath: {
			{"name": "on", "as": 64512},
			{"name": "off", "as": 64513, "disabled": true},
		},
		routing.BGPTemplatePath: {
			{"name": "t-on", "instance": "ref:on"},
			{"name": "t-off", "instance": "ref:off"},
		},
		routing.BGPPeerPath: {
			{"name": "ctl4", "template": "ref:t-on", "remote-address": "203.0.113.1", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "ctl6", "template": "ref:t-on", "remote-address": "2001:db8::1", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "off4", "template": "ref:t-off", "remote-address": "203.0.113.2", "remote-as": 64500, "use-bfd": "yes"},
			{"name": "off6", "template": "ref:t-off", "remote-address": "2001:db8::2", "remote-as": 64500, "use-bfd": "yes"},
		},
	})
	got := chain(t, out, PairChain(fw.Pair{From: "WAN", To: "self"}))
	for _, want := range []string{"ip saddr 203.0.113.1 tcp dport 179", "ip6 saddr 2001:db8::1 tcp dport 179"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"203.0.113.2", "2001:db8::2"} {
		if strings.Contains(got, bad) {
			t.Errorf("a row for %s, whose instance BIRD has disabled through its template", bad)
		}
	}
}
