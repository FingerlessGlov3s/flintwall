//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var lifeTimes = regexp.MustCompile(`(?:pltime|vltime|preferred[- ]lifetime|valid[- ]lifetime)[: ]+(\d+)`)

// T-DHCP6-3: the prefix upstream changes under a running DHCPv6 server that serves from the pool.
// The WAN client holds a delegation from the ISP and the box's DHCPv6 server on the LAN gives an address
// and a prefix out of it. When the ISP delegates another prefix, with no commit: the server's next
// address and prefix come from the new one, the old delegation's route to the router behind the LAN
// goes, and every lifetime on the wire, read from a capture on the LAN, is no longer than the upstream
// valid lifetime (1200 s here), where the server's own default would hand out 5400 s. The first round
// is the control: the same capture, the same decoding, with the old prefix, the route present, and
// lifetimes that are there at all.
func TestDHCPv6PoolPrefixChange(t *testing.T) {
	const upstreamValid = 1200
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: upstreamValid, renew: 300, rebind: 480})
	first := l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64"}, nil)
	x := l.b.Begin()
	// The lab's static 2001:db8:77::1/64 is global too, and sorts first, so with it there Kea would
	// hand out its addresses and never the pool's: the first run failed that way. It goes, so the
	// LAN's one global /64 is the pool's, and what an address comes from is the pool's doing.
	for _, r := range l.b.Rows("/rest/ipv6/address") {
		if r["address"] == "2001:db8:77::1/64" {
			x.Del("/ipv6/address", fmt.Sprint(r["id"]))
		}
	}
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "isp", "delegate-length": 60, "address-prefixes": "global"})
	x.Commit()
	l.waitLAN(t, []string{"2001:db8:a00:1::1/64"}, []string{"2001:db8:77::1/64"})
	eventually(t, 15*time.Second, "lan0 to have no tentative address", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "tentative")
	})
	dl := &dhcpLAN{b: l.b, lan: l.lan, dir: l.dir}

	// seen is what a failed round prints: what the client got, the box's LAN addresses, the server's
	// status as the product reports it, Kea's leases from its own file, and the LAN host's addresses
	// and routes, which the RAs gave it.
	seen := func(env map[string]string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "client: %v\nbox lan0: %v\nserver: %v\nclient status: %v\n", env, l.lanAddrs(),
			l.b.Status("/ipv6/dhcp-server", "lan6"), l.status(t))
		files, _ := filepath.Glob(filepath.Join(l.b.dir, "kea", "db", "*"))
		for _, f := range files {
			if data, err := os.ReadFile(f); err == nil && strings.Contains(filepath.Base(f), "6") {
				fmt.Fprintf(&b, "%s:\n%s\n", filepath.Base(f), tail(string(data), 10))
			}
		}
		// The Kea v6 config the core rendered: its subnets, which say what addresses it has to give.
		confs, _ := filepath.Glob(filepath.Join(l.b.dir, "kea", "run", "*"))
		for _, f := range confs {
			data, err := os.ReadFile(f)
			if err != nil || !strings.Contains(string(data), `"Dhcp6"`) {
				continue
			}
			var doc struct {
				Dhcp6 struct {
					Interfaces any `json:"interfaces-config"`
					Subnets    any `json:"subnet6"`
					Shared     any `json:"shared-networks"`
				} `json:"Dhcp6"`
			}
			if err := json.Unmarshal(data, &doc); err != nil {
				fmt.Fprintf(&b, "%s, not JSON: %v\n", filepath.Base(f), err)
				continue
			}
			sub, _ := json.Marshal(doc.Dhcp6)
			fmt.Fprintf(&b, "kea v6 config %s: %s\n", filepath.Base(f), sub)
		}
		// radvd's config, which says what the LAN's RAs advertise. The lab has no /ipv6/nd row, so none
		// is expected, and the host learns nothing global from RAs: the client's DHCPv6 is what's tested.
		if ra, err := os.ReadFile(filepath.Join(l.b.dir, "wan", "radvd", "radvd.conf")); err == nil {
			fmt.Fprintf(&b, "radvd.conf:\n%s\n", ra)
		} else {
			fmt.Fprintf(&b, "radvd.conf: %v\n", err)
		}
		boxRoutes, _ := l.b.NS.Try("ip", "-6", "route", "show")
		fmt.Fprintf(&b, "box routes:\n%s\n", boxRoutes)
		addrs, _ := l.lan.Try("ip", "-6", "addr", "show", "dev", "e0")
		routes, _ := l.lan.Try("ip", "-6", "route", "show")
		fmt.Fprintf(&b, "host addresses:\n%s\nhost routes, from the RAs:\n%s\ndaemon log:\n%s", addrs, routes, tail(l.b.Log(), 15))
		return b.String()
	}

	// One round: a client asks for an address and a prefix, with a capture on the LAN.
	round := func(prefix string) (addr, pfx, wire string) {
		t.Helper()
		stop := capText(t, l.lan, "e0", "udp port 547 or udp port 546")
		var env map[string]string
		until(t, 40*time.Second, "an address and a prefix in "+prefix, func() (bool, string) {
			env = dl.client6(t, l.lan, "e0", "-d")
			a, err := netip.ParseAddr(env["ipv6"])
			return err == nil && netip.MustParsePrefix(prefix).Contains(a) && env["ipv6prefix"] != "", seen(env)
		})
		wire = stop()
		a, _ := netip.ParseAddr(env["ipv6"])
		p, _ := netip.ParsePrefix(env["ipv6prefix"])
		return a.String(), p.String(), wire
	}
	maxLife := func(wire string) (max, n int) {
		for _, m := range lifeTimes.FindAllStringSubmatch(wire, -1) {
			v, _ := strconv.Atoi(m[1])
			if v > max {
				max = v
			}
			n++
		}
		return
	}
	route := func(pfx string) string { return l.b.NS.IP("-6", "route", "show", pfx) }

	addr1, pfx1, wire1 := round("2001:db8:a00:1::/64")
	if !netip.MustParsePrefix(first).Contains(netip.MustParsePrefix(pfx1).Addr()) || !strings.HasSuffix(pfx1, "/60") || strings.HasPrefix(pfx1, "2001:db8:a00:1:") {
		t.Errorf("the client's prefix %s should be a /60 of the delegation %s, not the LAN's own /64", pfx1, first)
	}
	max1, n1 := maxLife(wire1)
	if n1 == 0 || max1 == 0 {
		t.Fatalf("no lifetimes were read from the capture, so a cap on them proves nothing:\n%s", wire1)
	}
	if max1 > upstreamValid {
		t.Errorf("a lifetime of %d outlasts the upstream's %d:\n%s", max1, upstreamValid, wire1)
	}
	eventually(t, 20*time.Second, "the route to "+pfx1, func() bool { return strings.Contains(route(pfx1), "via ") })
	revs := l.b.revisions()
	// The box's IPv6 routes before the change, for a failure after it to set beside the routes then.
	routesBefore := l.b.NS.IP("-6", "route", "show")
	// What each side thinks the LAN should be after the change. The test's is A-227's and A-104's:
	// the old /60 has no route, the old piece of the LAN stays on lan0 deprecated while it's valid,
	// the whole new delegation is unreachable but for what's routed from it, and the server serves
	// and delegates only from the new prefix. The product's is its status: each delegation's route
	// as the server sees it, the WAN client's prefix, and the subnets it gave Kea.
	afterChange := func(detail string) string {
		want := fmt.Sprintf("the test expects:\n  no route to %s\n  2001:db8:a00:1::1/64 on lan0 with preferred 0 and valid left, and its /64's route (A-227)\n"+
			"  unreachable 2001:db8:b00::/56, and no unreachable 2001:db8:a00::/56\n  server subnets and delegations only from 2001:db8:b00::/56\n", pfx1)
		st := l.b.Status("/ipv6/dhcp-server", "lan6")
		product := fmt.Sprintf("the product says:\n  delegations: %v\n  subnets: %v\n  delegate-prefix: %v\n  WAN client prefix: %v\n",
			st["delegations"], st["prefixes"], st["delegate-prefix"], l.status(t)["prefix"])
		lan0, _ := l.b.NS.Try("ip", "-6", "addr", "show", "dev", "lan0")
		return detail + "\n" + want + product + "box lan0, with the kernel's flags:\n" + lan0 + "\nbox routes before the change:\n" + routesBefore +
			"\nbox routes now:\n" + l.b.NS.IP("-6", "route", "show") + "\n" + seen(nil)
	}

	// The ISP delegates another prefix.
	l.stopK()
	os.Remove(filepath.Join(l.dir, "srv", "kea", "leases6.csv"))
	k := l.kopts
	k.pdPrefix = "2001:db8:b00::"
	l.stopK = l.kea(t, k)
	time.Sleep(2 * time.Second)
	l.b.Action("/rest/ipv6/dhcp-client/"+l.client+"/action/renew", obj{})
	second := l.waitPrefix(t, "2001:db8:b00:", 40*time.Second)
	l.waitLAN(t, []string{"2001:db8:b00:1::1/64"}, nil)
	// A-227: the replaced piece stays on the LAN, deprecated, while it's valid.
	until(t, 15*time.Second, "the old piece to be deprecated on lan0", func() (bool, string) {
		a, ok := l.lanAddrs()["2001:db8:a00:1::1/64"]
		return ok && lifeSecs(a.Preferred) == 0 && lifeSecs(a.Valid) > 0, afterChange(fmt.Sprintf("old piece: %+v %v", a, ok))
	})

	// The old delegation's route goes, with no commit, and the server's status follows the new prefix.
	// Kea keeps the old delegation's lease until it ends or its router asks again, so the status may
	// still name it, as withdrawn, with no route: what matters is that nothing routes it, the server
	// delegates from the new prefix, and its subnets have none of the old one.
	until(t, 60*time.Second, "the old delegation's route to go", func() (bool, string) {
		return !strings.Contains(route(pfx1), "via "), afterChange("route to " + pfx1 + ": " + route(pfx1))
	})
	until(t, 30*time.Second, "the server's delegations and subnets to follow the pool", func() (bool, string) {
		st := l.b.Status("/ipv6/dhcp-server", "lan6")
		routes := l.b.NS.IP("-6", "route", "show")
		ok := strings.HasPrefix(fmt.Sprint(st["delegate-prefix"]), "2001:db8:b00:") && !strings.Contains(fmt.Sprint(st["prefixes"]), "2001:db8:a00:") &&
			strings.Contains(routes, "unreachable 2001:db8:b00::/56") && !strings.Contains(routes, "unreachable 2001:db8:a00::/56")
		if dels, _ := st["delegations"].([]any); ok {
			for _, d := range dels {
				if strings.Contains(fmt.Sprint(d), "2001:db8:a00:") && !strings.Contains(fmt.Sprint(d), "withdrawn") {
					ok = false
				}
			}
		}
		return ok, afterChange(fmt.Sprint(st))
	})

	// The next client's address and prefix come from the new prefix, with lifetimes still capped.
	addr2, pfx2, wire2 := round("2001:db8:b00:1::/64")
	if !netip.MustParsePrefix(second).Contains(netip.MustParsePrefix(pfx2).Addr()) || !strings.HasSuffix(pfx2, "/60") || strings.HasPrefix(pfx2, "2001:db8:b00:1:") {
		t.Errorf("the client's prefix %s should be a /60 of %s", pfx2, second)
	}
	if strings.HasPrefix(addr2, "2001:db8:a00:") || strings.HasPrefix(pfx2, "2001:db8:a00:") {
		t.Errorf("an address %s or a prefix %s of the old delegation was handed out after the change", addr2, pfx2)
	}
	max2, n2 := maxLife(wire2)
	if n2 == 0 || max2 > upstreamValid {
		t.Errorf("lifetimes after the change: %d read, longest %d, upstream %d:\n%s", n2, max2, upstreamValid, wire2)
	}
	eventually(t, 20*time.Second, "the route to "+pfx2, func() bool { return strings.Contains(route(pfx2), "via ") })
	if got := l.b.revisions(); got != revs {
		t.Errorf("the change needed a commit: %d revisions, then %d", revs, got)
	}
	_ = addr1
}
