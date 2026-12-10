//go:build linux

package nettest

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBGPScrubOwnLargeFourOctetAS: with a four-octet AS the box has no standard community of its own to
// scrub, so only the large form does anything, and it has to. The neighbour announces one route per family
// carrying large communities of the box's AS (7:9 and 1:1) and of another AS (64501:5:5); the box's
// BIRD says what it kept, per family and per role: a peer with no role and a provider scrub, a
// customer is left alone by auto and scrubbed by yes, and the kept community stays out of the scrub. The
// other AS's community is the control that stays in every step, and the customer step with auto is the
// control that the removal of the others is the setting's and not the transport's.
func TestBGPScrubOwnLargeFourOctetAS(t *testing.T) {
	e := newBGPLab(t)
	const as = 4200000001
	asS := strconv.Itoa(as)
	// The neighbour now expects the new AS, and announces the large communities.
	for _, a := range []string{bgpBox4, bgpBox6} {
		e.fa.vtyshAll("configure terminal", "router bgp 64500", "neighbor "+a+" remote-as "+asS)
	}
	prep, _ := frrRouteMap("large-community "+asS+":7:9 "+asS+":1:1 64501:5:5")
	x := e.b.Begin()
	x.Set("/routing/bgp/instance", e.inst, obj{"as": as})
	x.Commit()
	prep(e)
	peers := []bgpRow{{e.peers["ipv4"], "ipv4"}, {e.peers["ipv6"], "ipv6"}}
	est := func() bool {
		return poll(120*time.Second, func() bool {
			for _, f := range both {
				if label(e.block(f), "BGP state") != "Established" || label(e.block(f), "Local AS") != asS {
					return false
				}
			}
			return true
		})
	}
	if !est() {
		t.Fatalf("the sessions with AS %s are not up: %s", asS, e.diag())
	}
	prefixes := map[string]string{"ipv4": "192.0.2.0/24", "ipv6": "2001:db8:300::/48"}
	read := func(f family) string {
		var got string
		poll(40*time.Second, func() bool {
			got = e.routeAttrOf(f, prefixes[f.name], "bgp_large_community")
			return got != "noroute" && got != "absent"
		})
		return got
	}
	// kept(f) says which of the three communities BIRD holds for the family's route.
	check := func(step string, f family, own71, own11 bool) {
		t.Helper()
		got := read(f)
		for _, c := range []struct {
			sub  string
			want bool
		}{{"(" + asS + ", 7, 9)", own71}, {"(" + asS + ", 1, 1)", own11}, {"(64501, 5, 5)", true}} {
			if has := strings.Contains(got, c.sub); has != c.want {
				t.Errorf("%s, %s: BIRD holds %q, and %s there is %v, want %v", step, f.name, got, c.sub, has, c.want)
			}
		}
	}
	set := func(rows []bgpRow, o obj) {
		e.setKeys("/routing/bgp/peer", rows, o)
		time.Sleep(3 * time.Second)
		e.fa.vtyshAll("clear bgp * soft out")
		time.Sleep(2 * time.Second)
	}
	// No role: auto scrubs both of the box's own.
	for _, f := range both {
		check("auto, no role", f, false, false)
	}
	// A customer is left alone by auto. This is the control: the same route, the same neighbour.
	set(peers, obj{"role": "customer"})
	for _, f := range both {
		check("auto, customer", f, true, true)
	}
	// yes scrubs a customer.
	set(peers, obj{"scrub-own-communities": "yes"})
	for _, f := range both {
		check("yes, customer", f, false, false)
	}
	// The kept community is out of the scrub, the other of the box's is not.
	set(peers, obj{"keep-own-large-communities": []string{asS + ":7:9"}})
	for _, f := range both {
		check("yes with 7:9 kept", f, true, false)
	}
	// One family a customer and the other a provider, scrub auto: IPv4 is left alone and IPv6 is scrubbed.
	set(peers, obj{"scrub-own-communities": nil, "keep-own-large-communities": nil})
	set(peers[1:], obj{"role": "provider"})
	check("auto, IPv4 customer", ipv4, true, true)
	check("auto, IPv6 provider", ipv6, false, false)
	// no scrubs nothing, on a provider.
	set(peers, obj{"role": "provider", "scrub-own-communities": "no"})
	for _, f := range both {
		check("no, provider", f, true, true)
	}
}
