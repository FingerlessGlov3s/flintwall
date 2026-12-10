//go:build linux

package nettest

import (
	"sort"
	"strings"
	"testing"
	"time"
)

// The filter row fields that need a multipath table (set-weight), read from the kernel's own route: the neighbour announces
// each prefix on two sessions, the table keeps both paths as one route with two next hops, and a row of the chain the
// second sessions import through gives that path its weight, which the kernel shows on the next hop (the routing
// read-back debt, part B2, A-2470).

func init() {
	coveredBy(map[string]string{
		"/routing/filter set-weight": "TestEveryFilterWeight: in a multipath table with two paths to a prefix, the kernel's route has both next hops at weight 1, and the one whose chain row has set-weight 5 shows weight 5 on its next hop, IPv4 and IPv6",
	})
}

// kernelWeights is the weight of each next hop of the kernel's route for a prefix (in any table), by gateway.
func kernelWeights(e *bgpEnv, f family, prefix string) string {
	out := e.b.NS.IP(f.flag, "route", "show", "table", "all", "proto", "bird", prefix)
	var nh []string
	for _, ln := range strings.Split(out, "\n") {
		fl := strings.Fields(ln)
		if len(fl) == 0 || fl[0] != "nexthop" {
			continue
		}
		via, w := "", "1"
		for i, s := range fl {
			if s == "via" && i+1 < len(fl) {
				via = fl[i+1]
			}
			if s == "weight" && i+1 < len(fl) {
				w = fl[i+1]
			}
		}
		nh = append(nh, via+"="+w)
	}
	sort.Strings(nh)
	if len(nh) == 0 {
		return "none"
	}
	return strings.Join(nh, " ")
}

func TestEveryFilterWeight(t *testing.T) {
	e := newBGPLab(t)
	secondPaths(true)(e)
	x := e.b.Begin()
	x.Set("/routing/table", e.alt, obj{"multipath": true})
	row := x.Add("/routing/filter", obj{"chain": "w", "action": "accept"})
	for _, r := range e.extra {
		x.Set("/routing/bgp/peer", r.id, obj{"in-filter": "w"})
	}
	x.Commit()
	read := func(f family) string {
		p := f.pick("192.0.2.0/24", "2001:db8:300::/48")
		var got string
		poll(90*time.Second, func() bool {
			got = kernelWeights(e, f, p)
			return strings.Count(got, "=") == 2
		})
		time.Sleep(3 * time.Second)
		return kernelWeights(e, f, p)
	}
	for _, f := range both {
		far, farB := f.pick(bgpFar4, bgpFar6), f.pick(bgpFar4b, bgpFar6b)
		def, want := far+"=1 "+farB+"=1", far+"=1 "+farB+"=5"
		if got := read(f); got != def {
			t.Fatalf("%s: with no weight the next hops are %q, want %q (the control)", f.name, got, def)
		}
		x := e.b.Begin()
		x.Set("/routing/filter", row, obj{"set-weight": 5})
		x.Commit()
		var got string
		if !poll(90*time.Second, func() bool {
			got = kernelWeights(e, f, f.pick("192.0.2.0/24", "2001:db8:300::/48"))
			return got == want
		}) {
			t.Errorf("%s: set-weight 5 on the second sessions' chain: the kernel's next hops are %q, not %q", f.name, got, want)
		}
		x = e.b.Begin()
		x.Set("/routing/filter", row, obj{"set-weight": nil})
		x.Commit()
		poll(90*time.Second, func() bool { return kernelWeights(e, f, f.pick("192.0.2.0/24", "2001:db8:300::/48")) == def })
	}
}
