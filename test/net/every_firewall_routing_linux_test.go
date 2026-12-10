//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
)

// The routing fields that need the firewall on: a prefix list's alias takes its prefixes from a firewall alias, and the
// test daemon's usual --no-firewall leaves the alias's prefixes out of what BIRD is given. This box runs the firewall
// (newFWBox), with a BGP peer to start BIRD, and the lists are read from BIRD's own account: eval of a prefix against
// the list's define.

// birdIn is BIRD's answer to a prefix ~ a list of the config's, from its eval command.
func (l *bfdLab) birdIn(prefix, list string) string {
	out := l.birdc("eval " + prefix + " ~ " + list)
	for _, ln := range strings.Split(out, "\n") {
		s := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		switch {
		case strings.Contains(s, "TRUE"):
			return "in"
		case strings.Contains(s, "FALSE"):
			return "out"
		case strings.Contains(s, "rror") || strings.Contains(s, "ndefined") || strings.Contains(s, "yntax"):
			return "undefined"
		}
	}
	return "unread: " + out
}

// TestEveryPrefixListAlias reads alias, alias-lengths and alias-lengths-ipv6 of a prefix list on a box with the firewall on: the list BIRD holds
// has the firewall alias's prefixes, at the lengths the setting gives, and not before the alias is named.
func TestEveryPrefixListAlias(t *testing.T) {
	requireBIRD(t)
	b := newFWBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.IP("addr", "add", bfdFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", bfdFar6+"/64", "dev", "isp0", "nodad")
	b.Start()
	l := &bfdLab{t: t, b: b, isp: isp, dir: t.TempDir(), peers: map[string]string{}}
	const net4, net6 = "198.51.100.0/24", "2001:db8:b::/48"
	x := b.Begin()
	x.Add("/ip/address", obj{"address": bfdBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bfdBox6 + "/64", "interface": "wan0"})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	x.Add("/routing/bgp/peer", obj{"name": "a4", "instance": inst, "remote-address": bfdFar4, "remote-as": 64500, "in-filter": "all"})
	x.Add("/firewall/alias-list", obj{"name": "n4", "type": "network", "entries": []string{net4}})
	x.Add("/firewall/alias-list", obj{"name": "n6", "type": "network", "entries": []string{net6}})
	// One list per family: an alias-lengths range has to fit every entry of the alias.
	pl4 := x.Add("/routing/prefix-list", obj{"name": "pl4", "prefixes": []string{"203.0.113.0/24"}})
	pl6 := x.Add("/routing/prefix-list", obj{"name": "pl6", "prefixes": []string{"2001:db8:d::/48"}})
	x.Commit()
	if !poll(30*time.Second, func() bool { return strings.Contains(l.birdc("show status"), "Daemon is up") }) {
		t.Fatalf("BIRD did not start: %s", l.birdc("show status"))
	}
	l4, l6 := conf.Name("pl", pl4)+"_4", conf.Name("pl", pl6)+"_6"
	// The control: the list's own prefix is in the list, and a prefix of the alias is not (the alias is not named yet).
	if got := l.birdIn("203.0.113.0/24", l4); got != "in" {
		t.Fatalf("the list's own prefix reads %q in %s, so BIRD cannot be asked this way:\n%s", got, l4, l.birdc("eval 203.0.113.0/24 ~ "+l4))
	}
	for _, c := range []struct{ pfx, list string }{{net4, l4}, {net6, l6}} {
		if got := l.birdIn(c.pfx, c.list); got == "in" {
			t.Fatalf("%s is in %s before the alias is named", c.pfx, c.list)
		}
	}
	set := func(id string, o obj) {
		x := b.Begin()
		x.Set("/routing/prefix-list", id, o)
		x.Commit()
		time.Sleep(2 * time.Second)
	}
	// alias: the alias's prefixes are in, at their exact lengths, and a longer prefix inside is not.
	set(pl4, obj{"alias": "n4"})
	set(pl6, obj{"alias": "n6"})
	for _, c := range []struct{ pfx, list, want string }{
		{net4, l4, "in"}, {"198.51.100.0/25", l4, "out"}, {"203.0.113.0/24", l4, "in"},
		{net6, l6, "in"}, {"2001:db8:b::/64", l6, "out"}, {"2001:db8:c::/48", l6, "out"}, {"2001:db8:d::/48", l6, "in"},
	} {
		if got := l.birdIn(c.pfx, c.list); got != c.want {
			t.Errorf("alias: %s ~ %s reads %q, want %q", c.pfx, c.list, got, c.want)
		}
	}
	// alias-lengths: the alias's prefixes at the lengths given (and no longer at their own).
	set(pl4, obj{"alias-lengths": "{25,28}"})
	set(pl6, obj{"alias-lengths-ipv6": "{49,64}"})
	for _, c := range []struct{ pfx, list, want string }{
		{"198.51.100.0/25", l4, "in"}, {"198.51.100.0/28", l4, "in"}, {"198.51.100.0/29", l4, "out"}, {net4, l4, "out"},
		{"2001:db8:b::/64", l6, "in"}, {"2001:db8:b::/65", l6, "out"}, {net6, l6, "out"},
	} {
		if got := l.birdIn(c.pfx, c.list); got != c.want {
			t.Errorf("alias-lengths: %s ~ %s reads %q, want %q", c.pfx, c.list, got, c.want)
		}
	}
	// One alias of both families on one list: each family's entry takes its own family's range, and the
	// other family's setting does not touch it. Controls: with one range set, the other family's entry stays
	// at its own length; with both, each is at its range.
	const m4, m6 = "192.0.2.0/24", "2001:db8:e::/48"
	bx := b.Begin()
	bx.Add("/firewall/alias-list", obj{"name": "both", "type": "network", "entries": []string{m4, m6}})
	plb := bx.Add("/routing/prefix-list", obj{"name": "plb", "alias": "both"})
	bx.Commit()
	time.Sleep(2 * time.Second)
	lb4, lb6 := conf.Name("pl", plb)+"_4", conf.Name("pl", plb)+"_6"
	check := func(step string, cases []struct{ pfx, list, want string }) {
		for _, c := range cases {
			if got := l.birdIn(c.pfx, c.list); got != c.want {
				t.Errorf("both families, %s: %s ~ %s reads %q, want %q", step, c.pfx, c.list, got, c.want)
			}
		}
	}
	check("no ranges", []struct{ pfx, list, want string }{{m4, lb4, "in"}, {"192.0.2.0/25", lb4, "out"}, {m6, lb6, "in"}, {"2001:db8:e::/64", lb6, "out"}})
	set(plb, obj{"alias-lengths": "{25,28}"})
	check("IPv4 range only", []struct{ pfx, list, want string }{{"192.0.2.0/26", lb4, "in"}, {m4, lb4, "out"}, {m6, lb6, "in"}, {"2001:db8:e::/64", lb6, "out"}})
	set(plb, obj{"alias-lengths-ipv6": "{49,64}"})
	check("both ranges", []struct{ pfx, list, want string }{{"192.0.2.0/26", lb4, "in"}, {m4, lb4, "out"}, {"2001:db8:e::/64", lb6, "in"}, {m6, lb6, "out"}, {"2001:db8:e::/65", lb6, "out"}})
	set(plb, obj{"alias-lengths": nil})
	check("IPv6 range only", []struct{ pfx, list, want string }{{m4, lb4, "in"}, {"192.0.2.0/26", lb4, "out"}, {"2001:db8:e::/64", lb6, "in"}, {m6, lb6, "out"}})
}
