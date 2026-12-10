//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The fifth set of TestEveryBGPSetting's cases (the routing share of the read-back debt, A-2470): the session flags
// BIRD prints, what BIRD does when a link goes away or a session is refused, the alarms the product raises from
// BIRD's numbers, a blackhole announced with its communities, and the BFD timers read from the neighbour's wire.

// birdSessionFlags is the Session line of BIRD's account of the session, without the AS4 it always prints.
func birdSessionFlags(e *bgpEnv, f family) string {
	return strings.TrimSpace(strings.TrimSuffix(label(e.block(f), "Session"), " AS4"))
}

// linkCarrier is the state BIRD shows for a session three seconds after the neighbour's end of the cable loses its
// carrier (the box's own end keeps its addresses, which a link set down at the box would not), well inside the hold
// time of the lab's sessions. A session that drops with the link says so at once; one that doesn't is Established
// until the hold timer ends. The cable is put back and both sessions waited for. Both families are read in the one
// outage, on the first family's call.
func linkCarrier(e *bgpEnv, f family) string {
	if f.v == 4 {
		isp := e.fa.ns
		isp.Run("ip", "link", "set", "isp0", "down")
		time.Sleep(3 * time.Second)
		e.carrier = map[string]string{}
		for _, ff := range both {
			e.carrier[ff.name] = label(e.block(ff), "BGP state")
		}
		isp.Run("ip", "link", "set", "isp0", "up")
		if !e.up(e.t, 90*time.Second) {
			e.restartPeers()
			e.up(e.t, 120*time.Second)
		}
	}
	if s := e.carrier[f.name]; s != "" {
		return s
	}
	return "unread"
}

// anyAlarm says the product has raised an alarm of this kind.
func anyAlarm(kind string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		for _, k := range e.b.alarms() {
			if strings.HasPrefix(k, kind) {
				return "raised"
			}
		}
		return "none"
	}
}

// blackholeRoutes adds (or removes) a blackhole route row for each family inside the prefix the peers announce, which
// the writer puts in the kernel as a static route that the daemon takes back as its own.
func blackholeRoutes(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		x := e.b.Begin()
		if on {
			e.bhIDs = []string{x.Add("/ip/route", obj{"dst-address": bgpBH4, "type": "blackhole"}), x.Add("/ipv6/route", obj{"dst-address": bgpBH6, "type": "blackhole"})}
		} else {
			for i, id := range e.bhIDs { // IPv4 first, then IPv6, as they were added
				x.Del(both[i].route(), id)
			}
		}
		x.Commit()
		time.Sleep(3 * time.Second)
	}
}

// frrBFDShutdown has the neighbour drop its BFD session with the box (and put it back), so the box's session stays
// down, sending at its idle interval to a neighbour that answers nothing.
func frrBFDShutdown(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6} {
			if on {
				e.fa.vtyshAll("configure terminal", "bfd", "no peer "+a+" interface isp0")
				continue
			}
			e.fa.vtyshAll("configure terminal", "bfd", "peer "+a+" interface isp0", "detect-multiplier 3", "receive-interval 300", "transmit-interval 300")
		}
	}
}

// birdBFDParam is one of BIRD's own local parameters of its BFD session with the neighbour, from show bfd sessions all
// ("none" when BIRD has no session to it). A session that is not up shows the idle transmit interval as its Min TX
// interval, and one that is up the transmit interval.
func birdBFDParam(name string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		inSession, local := false, false
		for _, ln := range strings.Split(e.birdc("show bfd sessions all"), "\n") {
			l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
			switch {
			case strings.HasPrefix(l, "Address:"):
				inSession, local = strings.TrimSpace(strings.TrimPrefix(l, "Address:")) == f.pick(bgpFar4, bgpFar6), false
			case inSession && l == "Local parameters:":
				local = true
			case inSession && local && strings.HasPrefix(l, name+":"):
				return strings.TrimSpace(strings.TrimPrefix(l, name+":"))
			}
		}
		return "none"
	}
}

// birdBFDSession is BIRD's own line of show bfd sessions for the neighbour, its interface and state ("none" when BIRD
// has no session to it).
func birdBFDSession(far4, far6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		for _, ln := range strings.Split(e.birdc("show bfd sessions"), "\n") {
			fl := strings.Fields(birdCode.ReplaceAllString(ln, ""))
			if len(fl) >= 3 && fl[0] == f.pick(far4, far6) {
				return fl[1] + " " + fl[2]
			}
		}
		return "none"
	}
}

// The neighbour's other addresses, which a second session to the box runs from.
const bgpFar4b, bgpFar6b = "203.0.113.5", "2001:db8:a::5"

// secondPaths gives the box a second session per family, from its second address to the neighbour's second address, in
// the alternate table the table cases read, so the neighbour announces each prefix twice with two next hops of its own.
func secondPaths(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		var ids []string
		rows := []bgpRow{{e.tmpl, ""}}
		est := func(box string) bool {
			var m map[string]map[string]any
			return json.Unmarshal([]byte(e.fa.vtysh("show bgp neighbors "+box+" json")), &m) == nil && jpath(firstOf(m), "bgpState") == "Established"
		}
		if on {
			e.fa.ns.IP("addr", "add", bgpFar4b+"/29", "dev", "isp0")
			e.fa.ns.IP("-6", "addr", "add", bgpFar6b+"/64", "dev", "isp0", "nodad")
			e.fa.vtyshAll("configure terminal", "router bgp 64500", "neighbor "+bgpBox4b+" update-source "+bgpFar4b, "neighbor "+bgpBox6b+" update-source "+bgpFar6b)
			e.setKeys("/routing/bgp/template", rows, obj{"routing-table": "alt"})
			x := e.b.Begin()
			ids = []string{
				x.Add("/routing/bgp/peer", obj{"name": "b4", "template": e.tmpl, "remote-address": bgpFar4b, "local-address": bgpBox4b, "remote-as": 64500}),
				x.Add("/routing/bgp/peer", obj{"name": "b6", "template": e.tmpl, "remote-address": bgpFar6b, "local-address": bgpBox6b, "remote-as": 64500}),
			}
			x.Commit()
			e.extra = []bgpRow{{ids[0], "ipv4"}, {ids[1], "ipv6"}}
			if !poll(150*time.Second, func() bool {
				return est(bgpBox4b) && est(bgpBox6b) && kernelPaths("192.0.2.0/24", "2001:db8:300::/48")(e, ipv4) != "absent"
			}) {
				e.t.Errorf("the second sessions did not come up: %s", e.fa.vtysh("show bgp summary"))
			}
			return
		}
		x := e.b.Begin()
		for _, r := range e.extra {
			x.Del("/routing/bgp/peer", r.id)
		}
		e.extra = nil
		x.Commit()
		e.clearKeys("/routing/bgp/template", rows, obj{"routing-table": 1})
		e.fa.vtyshAll("configure terminal", "router bgp 64500", "no neighbor "+bgpBox4b+" update-source "+bgpFar4b, "no neighbor "+bgpBox6b+" update-source "+bgpFar6b)
		e.fa.ns.Try("ip", "addr", "del", bgpFar4b+"/29", "dev", "isp0")
		e.fa.ns.Try("ip", "-6", "addr", "del", bgpFar6b+"/64", "dev", "isp0")
	}
}

// roaRows makes the static ROAs that make the neighbour's routes invalid (the right prefixes, another origin AS), and a cache
// row that turns rejecting invalid routes on.
func roaRows(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		x := e.b.Begin()
		if on {
			e.roaIDs = []string{
				x.Add("/routing/rpki/roa", obj{"prefix": "192.0.2.0/24", "max-length": 24, "as": 64999}),
				x.Add("/routing/rpki/roa", obj{"prefix": "2001:db8:300::/48", "max-length": 48, "as": 64999}),
				// Reject-invalid is on once a cache is configured (the setting says so): this one is never reached.
				x.Add("/routing/rpki", obj{"name": "nocache", "remote": "192.0.2.50"}),
			}
		} else {
			for i, id := range e.roaIDs {
				if i == 2 {
					x.Del("/routing/rpki", id)
					continue
				}
				x.Del("/routing/rpki/roa", id)
			}
		}
		x.Commit()
		time.Sleep(3 * time.Second)
	}
}

func firstOf(m map[string]map[string]any) map[string]any {
	for _, v := range m {
		return v
	}
	return nil
}

// kernelPaths is how many next hops the kernel's BGP route for a prefix has, in any table.
func kernelPaths(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		p := f.pick(prefix4, prefix6)
		out := e.b.NS.IP(f.flag, "route", "show", "table", "all", "proto", "bird", p)
		switch n := strings.Count(out, "nexthop"); {
		case n > 0:
			return strconv.Itoa(n)
		case strings.Contains(out, p):
			return "1"
		}
		return "absent"
	}
}

// birdScanLogged says BIRD wrote a "Scanning routing table" line to the system log within 25 seconds, which a kernel
// protocol does at every scan (every 20 seconds) when the protocol logs events. The kernel protocols have no debug
// line of their own, so the daemon-wide one is what they use.
func birdScanLogged(e *bgpEnv, f family) string {
	out, _ := e.b.NS.Try("sh", "-c", "wc -l < /var/log/messages")
	start, _ := strconv.Atoi(strings.TrimSpace(out))
	time.Sleep(25 * time.Second)
	out, _ = e.b.NS.Try("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -c -F -- 'Scanning routing table'", start+1))
	if n, _ := strconv.Atoi(strings.TrimSpace(out)); n > 0 {
		return "logged"
	}
	return "silent"
}

// kernelRouteLogged says the kernel protocol's lines for a route that changed reached the system log: the neighbour's route
// goes and comes back, and the kernel protocol's export of it is logged when the protocol logs routes. The daemon-wide
// `debug protocols` is what the kernel protocols use (a peer's own line covers only that peer).
func kernelRouteLogged(e *bgpEnv, f family) string {
	return logLinesOf(false, f.pick(".ipv4 < ", ".ipv6 < "), frrFlapRoute)(e, f)
}

// frrPassiveAll makes the neighbour's neighbours at all of the box's addresses passive. The ones at the second address
// are left alone by frrPassive, and left to connect they bring a session up from the neighbour's side to the box's second
// address, which BIRD takes for the peer's own (a half-open session, when the box's own end is waiting to connect).
func frrPassiveAll(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6, bgpBox4b, bgpBox6b} {
			cmd := "neighbor " + a + " passive"
			if !on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "router bgp 64500", cmd)
		}
	}
}

func bgpCases5() []bgpCase {
	bfdPrep, bfdUnprep := bfdOn(false)
	const bfd, table = "/routing/bfd", "/routing/table"
	second4, second6 := secondPaths(true), secondPaths(false)
	paths := kernelPaths("192.0.2.0/24", "2001:db8:300::/48")
	roa4, roa6 := roaRows(true), roaRows(false)
	session := birdBFDSession(bgpFar4, bgpFar6)
	nbr4 := obj{"neighbor-address": bgpFar4, "neighbor-interface": "wan0"}
	nbr6 := obj{"neighbor-address": bgpFar6, "neighbor-interface": "wan0"}
	noIfs := obj{"interfaces": nil}
	ifsBack := obj{"interfaces": []string{"wan0"}}
	forNbr := func(o obj) obj {
		r := obj{"interfaces": nil, "scope": "neighbor"}
		for k, v := range o {
			r[k] = v
		}
		return r
	}
	backNbr := func(keys ...string) obj {
		r := obj{"interfaces": []string{"wan0"}, "scope": nil}
		for _, k := range keys {
			r[k] = nil
		}
		return r
	}

	return []bgpCase{
		{field: "route-server-client", value: true, read: birdSessionFlags, want: "external route-server"},
		// Required but not offered by the neighbour, the session is refused (the neighbour's offer is taken away first;
		// the default read is the same neighbour with the requirement off).
		{field: "require-extended-messages", value: true, also: obj{"extended-messages": true}, prep: frrNoExtMsg(true), unprep: frrNoExtMsg(false), read: peerUp, want: "down"},
		{field: "remote-port", value: 1790, prep: frrPassiveAll(true), unprep: frrPassiveAll(false), noUp: true, noSettle: true, read: connectTried("1790"), want: "seen"},
		// IPv4 only: on a lost carrier the kernel withdraws an IPv6 connected prefix, so an IPv6 session fails its next write whatever check-link says.
		{field: "check-link", value: "no", v4only: true, read: linkCarrier, want: "Established"},
		{field: "limit-warning", value: 70, base: obj{"input-limit": 4}, noSettle: true, read: anyAlarm("bgp-limit-warning"), want: "raised"},
		{field: "blackhole-communities", value: []string{"65535:666"}, prep: blackholeRoutes(true), unprep: blackholeRoutes(false),
			read: func(e *bgpEnv, f family) string {
				c := frrRoute(bgpBH4, bgpBH6, "community", "string")(e, f)
				// The neighbour prints 65535:666 by its name.
				if (strings.Contains(c, "65535:666") || strings.Contains(c, "blackhole")) && strings.Contains(c, "no-export") {
					return "announced with them"
				}
				return c
			}, want: "announced with them"},
		{field: "bfd-idle-tx", value: "4s", prep: func(e *bgpEnv) { bfdPrep(e); frrBFDShutdown(true)(e) }, unprep: func(e *bgpEnv) { frrBFDShutdown(false)(e); bfdUnprep(e) },
			noSettle: true, read: birdBFDParam("Min TX interval"), want: "4.000"},
		// Two equal paths with next hops of their own, one kernel route with both or with the first only.
		{field: "multipath", only: table, value: true, prep: second4, unprep: second6, noSettle: true, read: paths, want: "2"},
		{field: "multipath-limit", only: table, value: 1, base: obj{"multipath": true}, baseBack: obj{"multipath": nil}, prep: second4, unprep: second6, noSettle: true, read: paths, want: "1"},
		{field: "debug", only: "/routing/bird", value: []string{"events"}, noSettle: true, read: birdScanLogged, want: "logged"},
		// BIRD-DEBUG-1: routes are logged by the kernel protocols' export of a changed route, and packets by the BFD protocol (which
		// has no debug line of its own), both from the daemon-wide setting.
		{field: "debug", only: "/routing/bird", value: []string{"routes"}, noSettle: true, read: kernelRouteLogged, want: "logged"},
		{field: "debug", only: "/routing/bird", value: []string{"packets"}, prep: bfdPrep, unprep: bfdUnprep, noSettle: true, read: logLinesAll("Sending CTL"), want: "logged"},
		// A route the ROAs make invalid is rejected while a cache is configured, which is the setting's default (auto, following the
		// daemon-wide one), and kept when the peer or the daemon-wide setting says not to.
		{field: "rov", value: "no", prep: roa4, unprep: roa6, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "rov", only: "/routing/bird", value: false, prep: roa4, unprep: roa6, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "idle-tx", only: bfd, value: "4s", prep: func(e *bgpEnv) { bfdPrep(e); frrBFDShutdown(true)(e) }, unprep: func(e *bgpEnv) { frrBFDShutdown(false)(e); bfdUnprep(e) },
			noSettle: true, read: birdBFDParam("Min TX interval"), want: "4.000"},
		// A session no routing protocol asked for: the block names the neighbour, and BIRD lists the session. The lab's block
		// is for the interface, so the interfaces go while the block is for a neighbour.
		{field: "scope", only: bfd, value: "neighbor", also: nbr4, base: noIfs, baseBack: ifsBack, v4only: true, noSettle: true, read: session, want: "wan0 Up"},
		{field: "scope", only: bfd, value: "neighbor", also: nbr6, base: noIfs, baseBack: ifsBack, v6only: true, noSettle: true, read: session, want: "wan0 Up"},
		{field: "neighbor-address", only: bfd, value: bgpFar4, also: obj{"scope": "neighbor", "neighbor-interface": "wan0"}, base: noIfs, baseBack: ifsBack, v4only: true, noSettle: true, read: session, want: "wan0 Up"},
		{field: "neighbor-address", only: bfd, value: bgpFar6, also: obj{"scope": "neighbor", "neighbor-interface": "wan0"}, base: noIfs, baseBack: ifsBack, v6only: true, noSettle: true, read: session, want: "wan0 Up"},
		{field: "neighbor-interface", only: bfd, value: "wan0", also: obj{"scope": "neighbor", "neighbor-address": bgpFar4}, base: noIfs, baseBack: ifsBack, v4only: true, noSettle: true, read: session, want: "wan0 Up"},
		{field: "neighbor-interface", only: bfd, value: "wan0", also: obj{"scope": "neighbor", "neighbor-address": bgpFar6}, base: noIfs, baseBack: ifsBack, v6only: true, noSettle: true, read: session, want: "wan0 Up"},
		// first address: the second address is the control.
		// A block set disabled is left out of the daemon's configuration, so its session is gone.
		{field: "disabled", only: bfd, value: true, base: forNbr(nbr4), baseBack: backNbr("neighbor-address", "neighbor-interface"), v4only: true, noSettle: true, read: session, want: "none"},
		{field: "disabled", only: bfd, value: true, base: forNbr(nbr6), baseBack: backNbr("neighbor-address", "neighbor-interface"), v6only: true, noSettle: true, read: session, want: "none"},
	}
}
