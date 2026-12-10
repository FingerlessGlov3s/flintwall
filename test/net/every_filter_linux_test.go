//go:build linux

package nettest

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryFilterSetting reads the route filter rows' settings, and the prefix, community and AS path
// lists they use, from BIRD's account of a route it took from FRR, and from the kernel's route. A match
// field is set to a value that doesn't match the route, which has to leave its local preference at 100
// (the control), and then to one that does, which has to give it 777. A set field is read on the route
// before and after. Both families, with the routes FRR announces for each.

const (
	flPrefix4, flPrefix6 = "192.0.2.0/24", "2001:db8:300::/48"
	flMarker             = "777"
)

// bgpFRRConf is FRR's side: a session to the box per family, announcing the prefixes given and no default
// route, and with the route map putting a community, a large and an extended community and a MED on each.
func bgpFRRConf(attrs bool, nets4, nets6 []string) string {
	var b strings.Builder
	rm := ""
	if attrs {
		rm = "route-map ATTR out"
	}
	fmt.Fprintf(&b, "hostname isp\nrouter bgp 64500\n bgp router-id %s\n no bgp ebgp-requires-policy\n no bgp network import-check\n", bgpFar4)
	fmt.Fprintf(&b, " neighbor %s remote-as 64512\n neighbor %s remote-as 64512\n neighbor %s timers 3 9\n neighbor %s timers 3 9\n", bgpBox4, bgpBox6, bgpBox4, bgpBox6)
	fmt.Fprintf(&b, " address-family ipv4 unicast\n")
	for _, n := range nets4 {
		fmt.Fprintf(&b, "  network %s\n", n)
	}
	fmt.Fprintf(&b, "  neighbor %s activate\n  neighbor %s send-community all\n", bgpBox4, bgpBox4)
	if rm != "" {
		fmt.Fprintf(&b, "  neighbor %s %s\n", bgpBox4, rm)
	}
	fmt.Fprintf(&b, "  no neighbor %s activate\n exit-address-family\n address-family ipv6 unicast\n", bgpBox6)
	for _, n := range nets6 {
		fmt.Fprintf(&b, "  network %s\n", n)
	}
	fmt.Fprintf(&b, "  neighbor %s activate\n  neighbor %s send-community all\n", bgpBox6, bgpBox6)
	if rm != "" {
		fmt.Fprintf(&b, "  neighbor %s %s\n", bgpBox6, rm)
	}
	fmt.Fprintf(&b, " exit-address-family\n")
	if attrs {
		fmt.Fprintf(&b, "route-map ATTR permit 10\n set community 64500:77\n set large-community 64500:1:2\n set extcommunity rt 64500:5\n set metric 55\n")
	}
	return b.String()
}

// flLab is the BGP lab with FRR announcing one route per family, carrying a community, a large and an
// extended community and a MED, and the peers' import chain "t" falling through to accept.
func newFilterLab(t *testing.T) (*bgpEnv, string) {
	requireBIRD(t)
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", bgpFar4+"/30", "dev", "isp0")
	isp.IP("-6", "addr", "add", bgpFar6+"/64", "dev", "isp0", "nodad")
	conf := bgpFRRConf(true, []string{flPrefix4}, []string{flPrefix6})
	fa := startFRR(t, isp, map[string]string{"bgpd": conf})
	b.Start()
	e := &bgpEnv{t: t, b: b, fa: fa, peers: map[string]string{}}
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/128", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": bgpBox4 + "/30", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": bgpBox6 + "/64", "interface": "wan0"})
	e.inst = x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	// Static ROAs that make FRR's routes valid, for match-rpki: the origin AS and the length are the route's own.
	x.Add("/routing/rpki/roa", obj{"prefix": flPrefix4, "max-length": 24, "as": 64500})
	x.Add("/routing/rpki/roa", obj{"prefix": flPrefix6, "max-length": 48, "as": 64500})
	base := x.Add("/routing/filter", obj{"chain": "t", "default-action": "accept", "action": "accept"})
	e.tmpl = x.Add("/routing/bgp/template", obj{"name": "base", "instance": e.inst, "in-filter": "t", "guard-special-purpose": false})
	for _, p := range []struct{ name, fam, addr string }{{"a4", "ipv4", bgpFar4}, {"a6", "ipv6", bgpFar6}} {
		e.peers[p.fam] = x.Add("/routing/bgp/peer", obj{"name": p.name, "template": e.tmpl, "remote-address": p.addr, "remote-as": 64500, "source-interface": "wan0"})
	}
	x.Commit()
	e.up(t, 90*time.Second)
	return e, base
}

// routeAttr reads one attribute of BIRD's route for the lab's prefix from the peer.
func (e *bgpEnv) routeAttr(f family, attr string) string {
	return e.routeAttrOf(f, f.pick(flPrefix4, flPrefix6), attr)
}

func (e *bgpEnv) routeAttrOf(f family, prefix, attr string) string {
	text := e.birdc("show route " + prefix + " all")
	in := false
	for _, ln := range strings.Split(text, "\n") {
		l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if strings.Contains(l, "[bgp_") {
			in = true
			continue
		}
		if in {
			if v, ok := strings.CutPrefix(l, attr+":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	if !in {
		return "noroute"
	}
	return "absent"
}

func bird(attr string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string { return e.routeAttr(f, attr) }
}

type flCase struct {
	field string
	// A match field: miss doesn't match the route and hit does.
	miss, hit any
	// For IPv6, when it differs.
	miss6, hit6 any
	// A set field's value.
	value any
	// also is in the row, so the field has something to act on.
	also obj
	// read gives the route's value, and want is what it has with the setting.
	read        func(e *bgpEnv, f family) string
	want, want6 string
	// v4only and v6only say only one family's route shows it.
	v4only, v6only bool
}

func flCases() []flCase {
	lp := bird("bgp_local_pref")
	return []flCase{
		{field: "match-prefix", miss: []string{"203.0.113.64/26", "2001:db8:999::/48"}, hit: []string{flPrefix4, flPrefix6}},
		{field: "match-prefix-length", miss: "25-32", hit: "24-48"},
		{field: "match-as-path", miss: "^64501$", hit: "^64500$"},
		{field: "match-as-path-mask", miss: "[= 64501 =]", hit: "[= 64500 =]"},
		{field: "match-as-path-length", miss: "2", hit: "1"},
		{field: "match-first-as", miss: []int{64501}, hit: []int{64500}},
		{field: "match-origin-as", miss: []int{64501}, hit: []int{64500}},
		{field: "match-community", miss: []string{"64500:78"}, hit: []string{"64500:77"}},
		{field: "match-large-community", miss: []string{"64500:1:3"}, hit: []string{"64500:1:2"}},
		{field: "match-ext-community", miss: []string{"rt:64500:6"}, hit: []string{"rt:64500:5"}},
		{field: "match-community-mode", also: obj{"match-community": []string{"64500:77", "64500:78"}}, miss: "all", hit: "any"},
		{field: "match-next-hop", miss: []string{"203.0.113.99", "2001:db8:a::99"}, hit: []string{bgpFar4, bgpFar6}},
		{field: "match-gateway", miss: []string{"203.0.113.99", "2001:db8:a::99"}, hit: []string{bgpFar4, bgpFar6}},
		{field: "match-origin", miss: "egp", hit: "igp"},
		{field: "match-rpki", miss: "invalid", hit: "valid"},
		{field: "match-local-pref", miss: "200", hit: "100"},
		{field: "match-med", miss: "56", hit: "55"},
		{field: "match-protocol", miss: []string{"ospf"}, hit: []string{"bgp"}},
		{field: "match-route-type", miss: "blackhole", hit: "unicast"},
		{field: "match-interface", miss: []string{"wan9"}, hit: []string{"wan0"}},
		{field: "match-peer", miss: []string{"zz"}, hit: []string{"a4", "a6"}},
		{field: "match-invert", also: obj{"match-prefix": []string{"203.0.113.64/26", "2001:db8:999::/48"}}, miss: false, hit: true},
		{field: "action", value: "reject", read: lp, want: "noroute"},
		{field: "set-local-pref", value: 321, read: lp, want: "321"},
		{field: "set-med", value: 99, read: bird("bgp_med"), want: "99"},
		{field: "set-prepend-as", value: []int{64999}, read: bird("bgp_path"), want: "64999 64500"},
		{field: "set-path-delete", value: []int{64500}, read: bird("bgp_path"), want: ""},
		{field: "add-community", value: []string{"64512:9"}, read: bird("bgp_community"), want: "(64500,77) (64512,9)"},
		{field: "remove-community", value: []string{"64500:77"}, read: bird("bgp_community"), want: ""},
		{field: "set-community", value: []string{"64512:1"}, read: bird("bgp_community"), want: "(64512,1)"},
		{field: "add-large-community", value: []string{"64512:1:1"}, read: bird("bgp_large_community"), want: "(64500, 1, 2) (64512, 1, 1)"},
		{field: "remove-large-community", value: []string{"64500:1:2"}, read: bird("bgp_large_community"), want: ""},
		{field: "set-large-community", value: []string{"64512:2:2"}, read: bird("bgp_large_community"), want: "(64512, 2, 2)"},
		{field: "add-ext-community", value: []string{"rt:64512:7"}, read: bird("bgp_ext_community"), want: "(rt, 64500, 5) (rt, 64512, 7)"},
		{field: "remove-ext-community", value: []string{"rt:64500:5"}, read: bird("bgp_ext_community"), want: ""},
		{field: "set-ext-community", value: []string{"rt:64512:8"}, read: bird("bgp_ext_community"), want: "(rt, 64512, 8)"},
		{field: "set-origin", value: "egp", read: bird("bgp_origin"), want: "EGP"},
		// IPv6 only: the IPv4 link is a /30, so no other address on it resolves.
		{field: "set-next-hop", value: "2001:db8:a::4", v6only: true, read: birdVia, want: "2001:db8:a::4"},
		{field: "set-route-type", value: "blackhole", read: func(e *bgpEnv, f family) string { return kernelBlackhole(flPrefix4, flPrefix6)(e, f) }, want: "present"},
	}
}

// flList is a list a filter row names, set from a value that doesn't match the route to one that does.
type flList struct {
	path, field string
	miss, hit   any
	// match is the filter field that names the list, or remove is the set field that does.
	match, remove string
}

func flLists() []flList {
	return []flList{
		{path: "/routing/prefix-list", field: "prefixes", miss: []string{"203.0.113.64/26", "2001:db8:999::/48"}, hit: []string{flPrefix4, flPrefix6}, match: "match-prefix-list"},
		{path: "/routing/as-path-list", field: "patterns", miss: []string{"^64501$"}, hit: []string{"^64500$"}, match: "match-as-path-list"},
		{path: "/routing/community-list", field: "communities", miss: []string{"64500:78"}, hit: []string{"64500:77"}, match: "match-community-list"},
		{path: "/routing/community-list", field: "large-communities", miss: []string{"64500:1:3"}, hit: []string{"64500:1:2"}, match: "match-community-list"},
		{path: "/routing/community-list", field: "ext-communities", miss: []string{"rt:64500:6"}, hit: []string{"rt:64500:5"}, match: "match-community-list"},
		{path: "/routing/community-list", field: "communities", miss: []string{"64500:78"}, hit: []string{"64500:77"}, remove: "remove-community-list"},
	}
}

func TestEveryFilterSetting(t *testing.T) {
	e, base := newFilterLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/routing/filter")
	lp := bird("bgp_local_pref")
	for _, c := range flCases() {
		if !devOnly(c.field) {
			continue
		}
		if o.Field(c.field) == nil {
			t.Fatalf("/routing/filter has no %s", c.field)
		}
		fams := both
		if c.v4only {
			fams = []family{ipv4}
		}
		if c.v6only {
			fams = []family{ipv6}
		}
		// The route is in, with its local preference at the default, before the case.
		if !poll(60*time.Second, func() bool { return lp(e, ipv4) == "100" && lp(e, ipv6) == "100" }) {
			t.Fatalf("%s: the routes have local preference %q and %q, not 100, before the case", c.field, lp(e, ipv4), lp(e, ipv6))
		}
		if c.hit != nil {
			// A match field: a row that sets the marker, holding what doesn't match, then what does.
			x := e.b.Begin()
			row := obj{"chain": "t", "set-local-pref": 777, c.field: c.miss}
			for k, v := range c.also {
				row[k] = v
			}
			id := x.AddBefore("/routing/filter", base, row)
			x.Commit()
			time.Sleep(2 * time.Second)
			for _, f := range both {
				if got := lp(e, f); got != "100" {
					t.Errorf("%s %s: the control, with a value that doesn't match, gives local preference %s", c.field, f.name, got)
				}
			}
			x = e.b.Begin()
			x.Set("/routing/filter", id, obj{c.field: c.hit})
			x.Commit()
			ok := poll(40*time.Second, func() bool { return lp(e, ipv4) == "777" && lp(e, ipv6) == "777" })
			if !ok {
				t.Errorf("%s=%v: local preference is %s on IPv4 and %s on IPv6, not 777", c.field, c.hit, lp(e, ipv4), lp(e, ipv6))
			} else {
				seenFL["/routing/filter "+c.field] = true
			}
			x = e.b.Begin()
			x.Del("/routing/filter", id)
			x.Commit()
			continue
		}
		// A set field.
		want := func(f family) string {
			if f.v == 6 && c.want6 != "" {
				return c.want6
			}
			return c.want
		}
		for _, f := range fams {
			if got := c.read(e, f); got == want(f) {
				t.Errorf("%s %s: reads %q before the row, so this case can't fail", c.field, f.name, got)
			}
		}
		x := e.b.Begin()
		row := obj{"chain": "t", c.field: c.value}
		if c.field != "action" {
			row["action"] = "continue"
		}
		for k, v := range c.also {
			row[k] = v
		}
		id := x.AddBefore("/routing/filter", base, row)
		rep := x.Commit()
		got := map[string]string{}
		if !poll(40*time.Second, func() bool {
			ok := true
			for _, f := range fams {
				got[f.name] = c.read(e, f)
				ok = ok && got[f.name] == want(f)
			}
			return ok
		}) {
			t.Errorf("%s=%v: the route shows %v, not %q", c.field, c.value, got, c.want)
			for _, p := range rep.Problems {
				t.Logf("  problem %s %s: %s", p.Severity, p.Code, p.Message)
			}
			t.Logf("  kernel: %s  bird: %s", e.b.NS.IP("-4", "-d", "route", "show", "proto", "bird", flPrefix4), e.birdc("show route "+flPrefix4+" all"))
		} else {
			seenFL["/routing/filter "+c.field] = true
		}
		x = e.b.Begin()
		x.Del("/routing/filter", id)
		x.Commit()
	}
	for _, c := range flLists() {
		if !devOnly("lists") { // FW_ES_ONLY=lists runs just the list cases
			break
		}
		// A list row, and a filter row that names it.
		x := e.b.Begin()
		list := x.Add(c.path, obj{"name": "L1", c.field: c.miss})
		row := obj{"chain": "t"}
		if c.match != "" {
			row["set-local-pref"] = 777
			row[c.match] = []string{"L1"}
		} else {
			row[c.remove] = []string{"L1"}
			row["action"] = "continue"
		}
		id := x.AddBefore("/routing/filter", base, row)
		x.Commit()
		if !poll(60*time.Second, func() bool { return lp(e, ipv4) == "100" && lp(e, ipv6) == "100" }) {
			t.Fatalf("%s %s: the routes' local preference isn't 100 with a list that doesn't match", c.path, c.field)
		}
		comm := bird("bgp_community")
		if c.remove != "" {
			if comm(e, ipv4) != "(64500,77)" {
				t.Errorf("%s %s: the control, a list that doesn't hold the route's community, left %q", c.path, c.field, comm(e, ipv4))
			}
		}
		x = e.b.Begin()
		x.Set(c.path, list, obj{c.field: c.hit})
		x.Commit()
		ok := false
		if c.match != "" {
			ok = poll(40*time.Second, func() bool { return lp(e, ipv4) == "777" && lp(e, ipv6) == "777" })
		} else {
			ok = poll(40*time.Second, func() bool { return comm(e, ipv4) == "" && comm(e, ipv6) == "" })
		}
		if !ok {
			t.Errorf("%s %s=%v: local preference %s and %s, community %s", c.path, c.field, c.hit, lp(e, ipv4), lp(e, ipv6), bird("bgp_community")(e, ipv4))
		} else {
			seenFL[c.path+" "+c.field] = true
			if c.match != "" {
				seenFL["/routing/filter "+c.match] = true
			} else {
				seenFL["/routing/filter "+c.remove] = true
			}
		}
		// disabled: the list that matched is taken out, and the row sees none.
		x = e.b.Begin()
		x.Set(c.path, list, obj{"disabled": true})
		x.Commit()
		back := false
		if c.match != "" {
			back = poll(40*time.Second, func() bool { return lp(e, ipv4) == "100" && lp(e, ipv6) == "100" })
		} else {
			back = poll(40*time.Second, func() bool { return comm(e, ipv4) == "(64500,77)" && comm(e, ipv6) == "(64500,77)" })
		}
		if back {
			seenFL[c.path+" disabled"] = true
		} else {
			t.Errorf("%s disabled: local preference %s and %s, community %s: the list still matches", c.path, lp(e, ipv4), lp(e, ipv6), comm(e, ipv4))
		}
		x = e.b.Begin()
		x.Del("/routing/filter", id)
		x.Del(c.path, list)
		x.Commit()
	}
	e.filterExtra(t, base)
	if os.Getenv("FW_ES_ONLY") != "" {
		return
	}
	for _, c := range flCases() {
		if !seenFL["/routing/filter "+c.field] {
			t.Errorf("/routing/filter %s was not read back", c.field)
		}
	}
	for _, p := range []string{"/routing/prefix-list", "/routing/as-path-list", "/routing/community-list"} {
		if !seenFL[p+" disabled"] {
			t.Errorf("%s disabled was not read back", p)
		}
	}
	for _, c := range flLists() {
		if !seenFL[c.path+" "+c.field] {
			t.Errorf("%s %s was not read back", c.path, c.field)
		}
	}
}

var seenFL = map[string]bool{}

// The fields TestEverySetting counts as read back, each from the cases above.
func init() {
	for _, p := range []string{"/routing/prefix-list", "/routing/as-path-list", "/routing/community-list"} {
		coveredBy(map[string]string{p + " disabled": "a list that matched the route is disabled and the filter row that names it stops matching (local preference or community back to what it was), in TestEveryFilterSetting on IPv4 and IPv6"})
	}
	for _, c := range flLists() {
		coveredBy(map[string]string{c.path + " " + c.field: "set from a value that doesn't match FRR's route to one that does, and read from BIRD's local preference or community on it, in TestEveryFilterSetting on IPv4 and IPv6"})
		if c.match != "" {
			coveredBy(map[string]string{"/routing/filter " + c.match: "a list that doesn't hold the route's value, then one that does, read from BIRD's local preference on the route, in TestEveryFilterSetting on IPv4 and IPv6"})
		} else {
			coveredBy(map[string]string{"/routing/filter " + c.remove: "a list that doesn't hold the route's community, then one that does, read from BIRD's community attribute on the route, in TestEveryFilterSetting on IPv4 and IPv6"})
		}
	}
	for _, c := range flCases() {
		coveredBy(map[string]string{"/routing/filter " + c.field: "set and read back from BIRD's route and the kernel's in TestEveryFilterSetting, on IPv4 and IPv6 unless a kernel metric IPv6 routes don't carry"})
	}
}

// birdVia is the gateway BIRD has for the route it took from the neighbour.
func birdVia(e *bgpEnv, f family) string {
	for _, ln := range strings.Split(e.birdc("show route "+f.pick(flPrefix4, flPrefix6)+" all"), "\n") {
		l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if v, ok := strings.CutPrefix(l, "via "); ok {
			return strings.Fields(v)[0]
		}
	}
	return "none"
}
