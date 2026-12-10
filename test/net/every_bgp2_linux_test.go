//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// bfdCatalogueRxMs is /routing/bfd's min-rx default, in milliseconds as the daemons show it: what a session
// no interface block matches runs on (the generated implicit block). It is read from the catalogue, not copied.
func bfdCatalogueRxMs() string {
	reg, err := all.Registry()
	if err != nil {
		panic(err)
	}
	f := reg.Object("/routing/bfd").Field("min-rx")
	d, err := time.ParseDuration(fmt.Sprint(f.Default))
	if err != nil {
		panic(fmt.Sprintf("/routing/bfd min-rx default %v: %v", f.Default, err))
	}
	return strconv.FormatInt(d.Milliseconds(), 10)
}

// More of TestEveryBGPSetting's cases: the ones that need the neighbour changed (passive, no graceful
// restart), a packet capture on the neighbour's side, the sockets in the box's namespace, or a second
// source address.

// vtyshAll runs several vtysh commands in one session.
func (f *frr) vtyshAll(cmds ...string) string {
	args := []string{"--vty_socket", f.dir}
	for _, c := range cmds {
		args = append(args, "-c", c)
	}
	out, _ := f.ns.Try("vtysh", args...)
	return out
}

// capLine is the value of "key: value" under one of the capabilities BIRD announced in its OPEN.
func capLine(cap, key string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		caps := e.localCaps(f)
		for i, l := range caps {
			if l != cap {
				continue
			}
			for _, m := range caps[i+1:] {
				if v, ok := strings.CutPrefix(m, key+":"); ok {
					return strings.TrimSpace(v)
				}
				if !strings.Contains(m, ":") {
					break
				}
			}
			return "none"
		}
		return "absent"
	}
}

func birdCapsAnnounced(e *bgpEnv, f family) string {
	if len(e.localCaps(f)) == 0 {
		return "none"
	}
	return "some"
}

// birdFilteredRoute says BIRD keeps the route its import chain rejected, in show route filtered.
func birdFilteredRoute(e *bgpEnv, f family) string {
	if strings.Contains(e.birdc("show route filtered"), f.pick("192.0.2.0/24", "2001:db8:300::/48")) {
		return "kept"
	}
	return "absent"
}

func birdNextHop(e *bgpEnv, f family) string {
	if v := strings.Fields(birdChannel("BGP Next hop")(e, f)); len(v) > 0 {
		return v[0]
	}
	return "none"
}

func birdNextHopWords(e *bgpEnv, f family) string {
	return show(len(strings.Fields(birdChannel("BGP Next hop")(e, f))))
}

// frrNextHops is how many next hops the neighbour has on the route the box sent it.
func frrNextHops(e *bgpEnv, f family) string {
	r := e.frrReceived(f, f.pick(bgpNet4, bgpNet6))
	if r == nil {
		return "absent"
	}
	n, _ := r["nexthops"].([]any)
	return show(len(n))
}

func peerUp(e *bgpEnv, f family) string {
	if jpath(e.frrNeighbour(f), "bgpState") == "Established" {
		return "up"
	}
	return "down"
}

var ttlRE = regexp.MustCompile(`(?:ttl|hlim) (\d+)`)

// sentTTL is the TTL or hop limit of what the box sends, from a capture on the neighbour's side of the cable.
func sentTTL(e *bgpEnv, f family) string {
	out, _ := e.fa.ns.Try("timeout", "12", "tcpdump", "-nn", "-l", "-v", "-c", "3", "-i", "isp0", "tcp and src host "+f.pick(bgpBox4, bgpBox6))
	if m := ttlRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "none"
}

// connectTried says the box sent a SYN to a port on the neighbour.
func connectTried(port string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		// tcpdump's tcp[] does not index an IPv6 packet, so its SYN is found by the offsets of IPv6's fixed header: the next
		// header (6, TCP), the flags byte 13 bytes into TCP at 40, and the destination port 2 bytes in.
		filter := "tcp[tcpflags] & tcp-syn != 0 and tcp dst port " + port + " and src host " + bgpBox4
		if f.v == 6 {
			p, _ := strconv.Atoi(port)
			filter = fmt.Sprintf("ip6[6] = 6 and ip6[53] & 2 != 0 and ip6[42:2] = %d and src host %s", p, bgpBox6)
		}
		out, _ := e.fa.ns.Try("timeout", "12", "tcpdump", "-nn", "-l", "-c", "1", "-i", "isp0", filter)
		if strings.Contains(out, "."+port+":") {
			return "seen"
		}
		return "none"
	}
}

// ssFields are the sockets in the box's namespace, one line each.
func (e *bgpEnv) ss(args ...string) [][]string {
	out, _ := e.b.NS.Try("ss", append([]string{"-nH"}, args...)...)
	var rows [][]string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 4 {
			rows = append(rows, f)
		}
	}
	return rows
}

func lastPort(addr string) string { return addr[strings.LastIndex(addr, ":")+1:] }

// sessionLocalPort is the source port of the connection the box opened to the neighbour.
func sessionLocalPort(e *bgpEnv, f family) string {
	far := f.pick(bgpFar4, bgpFar6)
	for _, r := range e.ss("-t") {
		if len(r) >= 5 && strings.Contains(r[4], far) && lastPort(r[4]) == "179" {
			return lastPort(r[3])
		}
	}
	return "none"
}

// / listensOnPort says the box has a listener on a port, which BGP's local-port is: the port BIRD listens on for the
// neighbour's connections. The connections the box opens leave from a port the system picks (BGP-LOCALPORT-1).
func listensOnPort(port string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		for _, r := range e.ss("-tl") {
			a := r[3]
			wild := strings.HasPrefix(a, "*:") || strings.Contains(a, f.pick("0.0.0.0:", "[::]:"))
			if lastPort(a) == port && wild {
				return "listening on " + port
			}
		}
		return "not listening on " + port
	}
}

// listensOn says the box has a listener for BGP bound to one address.
func listensOn(a4, a6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		for _, r := range e.ss("-tl") {
			if lastPort(r[3]) == "179" && strings.Contains(r[3], f.pick(a4, a6)) {
				return "bound"
			}
		}
		return "wildcard"
	}
}

var viaRE = regexp.MustCompile(`via (\S+)`)

// kernelVia is the first group of the gateway of the kernel's BGP route for a prefix.
func kernelVia(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		out := e.b.NS.IP(f.flag, "route", "show", "proto", "bird", f.pick(prefix4, prefix6))
		if m := viaRE.FindStringSubmatch(out); m != nil {
			return strings.SplitN(m[1], ":", 2)[0]
		}
		return "absent"
	}
}

// kernelTable says which table holds the kernel's BGP route for a prefix.
func kernelTable(prefix4, prefix6 string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		out := e.b.NS.IP(f.flag, "route", "show", "table", "all", "proto", "bird", f.pick(prefix4, prefix6))
		switch {
		case !strings.Contains(out, f.pick(prefix4, prefix6)):
			return "absent"
		case strings.Contains(out, " table "):
			return "other"
		}
		return "main"
	}
}

// frrNeighbourPassive makes the neighbour only listen, so what the box does is what makes the session.
func frrPassive(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6} {
			cmd := "neighbor " + a + " passive"
			if !on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "router bgp 64500", cmd)
		}
	}
}

func frrNoGR(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6} {
			cmd := "neighbor " + a + " graceful-restart-disable"
			if !on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "router bgp 64500", cmd)
		}
	}
}

// linkDownState is the session as the box has it three seconds after the cable is cut, which is under the hold time.
func linkDownState(e *bgpEnv, f family) string {
	e.fa.ns.IP("link", "set", "isp0", "down")
	time.Sleep(3 * time.Second)
	st := label(e.block(f), "BGP state")
	e.fa.ns.IP("link", "set", "isp0", "up")
	if st == "Established" {
		return "up"
	}
	return "down"
}

// bgpBFDConf is the neighbour's BFD: a session to each of the box's addresses, at the defaults.
func bgpBFDConf() string {
	var b strings.Builder
	b.WriteString("bfd\n")
	for _, a := range []string{bgpBox4, bgpBox6} {
		b.WriteString(" peer " + a + " interface isp0\n  detect-multiplier 3\n  receive-interval 300\n  transmit-interval 300\n exit\n")
	}
	return b.String()
}

// frrBFD is one field of the neighbour's own account of its BFD session with the box.
func frrBFD(key string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		var peers []map[string]any
		if json.Unmarshal([]byte(e.fa.vtysh("show bfd peers json")), &peers) != nil {
			return "none"
		}
		for _, p := range peers {
			if jpath(p, "peer") == f.pick(bgpBox4, bgpBox6) {
				if v := jpath(p, key); v != "" {
					return v
				}
				return "unset"
			}
		}
		return "no session"
	}
}

func frrBFDPassive(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6} {
			cmd := "passive-mode"
			if !on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "bfd", "peer "+a+" interface isp0", cmd)
		}
	}
}

// bfdOn makes every peer ask for BFD through the template, and waits for the neighbour to have the sessions up.
func bfdOn(passive bool) (func(*bgpEnv), func(*bgpEnv)) {
	tmpl := []bgpRow{{"", ""}}
	return func(e *bgpEnv) {
			if passive {
				frrBFDPassive(true)(e)
			}
			tmpl[0].id = e.tmpl
			e.setKeys("/routing/bgp/template", tmpl, obj{"use-bfd": "yes"})
			poll(90*time.Second, func() bool { return frrBFD("status")(e, ipv4) == "up" && frrBFD("status")(e, ipv6) == "up" })
		}, func(e *bgpEnv) {
			tmpl[0].id = e.tmpl
			e.clearKeys("/routing/bgp/template", tmpl, obj{"use-bfd": 1})
			if passive {
				frrBFDPassive(false)(e)
			}
		}
}

// frrRouteMap makes the neighbour send what it announces with these set, on both families.
func frrRouteMap(sets ...string) (func(*bgpEnv), func(*bgpEnv)) {
	neigh := func(on bool) []string {
		var c []string
		for _, a := range []struct{ addr, af string }{{bgpBox4, "ipv4"}, {bgpBox6, "ipv6"}} {
			cmd := "neighbor " + a.addr + " route-map GT out"
			if !on {
				cmd = "no " + cmd
			}
			c = append(c, "address-family "+a.af+" unicast", cmd, "exit-address-family")
		}
		return c
	}
	return func(e *bgpEnv) {
			cmds := []string{"configure terminal", "route-map GT permit 10"}
			for _, s := range sets {
				cmds = append(cmds, "set "+s)
			}
			cmds = append(cmds, "exit", "router bgp 64500")
			e.fa.vtyshAll(append(cmds, neigh(true)...)...)
			e.fa.vtyshAll("clear bgp * soft out")
		}, func(e *bgpEnv) {
			e.fa.vtyshAll(append([]string{"configure terminal", "router bgp 64500"}, neigh(false)...)...)
			e.fa.vtyshAll("configure terminal", "no route-map GT")
			e.fa.vtyshAll("clear bgp * soft out")
		}
}

func frrOwnNetworks(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		pre := ""
		if !on {
			pre = "no "
		}
		e.fa.vtyshAll("configure terminal", "router bgp 64500", "address-family ipv4 unicast", pre+"network "+bgpNet4, "exit-address-family",
			"address-family ipv6 unicast", pre+"network "+bgpNet6, "exit-address-family")
	}
}

// birdRouteHas says one attribute of the route BIRD took from the peer has a string in it.
func birdRouteHas(prefix4, prefix6, attr, sub string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		if strings.Contains(e.routeAttrOf(f, f.pick(prefix4, prefix6), attr), sub) {
			return "has"
		}
		return "no"
	}
}

func bgpCases2() []bgpCase {
	rmComm, rmCommUn := frrRouteMap("community 64512:99")
	// The same route also carries large communities of this box's AS and of another's.
	rmLarge, rmLargeUn := frrRouteMap("large-community 64512:7:9 64512:1:1 64501:5:5")
	rmGshut, rmGshutUn := frrRouteMap("community 65535:0")
	rmBH, rmBHUn := frrRouteMap("community 65535:666")
	rmPriv, rmPrivUn := frrRouteMap("as-path prepend 64600")
	bfdPrep, bfdUnprep := bfdOn(false)
	const bfd = "/routing/bfd"
	loop4, loop6 := "192.0.2.1/32", "2001:db8:1::1/128"
	return []bgpCase{
		{field: "address-families", value: []string{"ipv4", "ipv6"}, read: capLine("Multiprotocol", "AF announced"), want: "ipv4 ipv6"},
		{field: "capabilities", value: false, read: birdCapsAnnounced, want: "none"},
		{field: "keep-filtered", value: false, base: obj{"in-filter": "none", "import-table": false}, baseBack: obj{"in-filter": "all", "import-table": nil}, read: birdFilteredRoute, want: "absent"},
		{field: "import-table", value: false, base: obj{"in-filter": "none", "keep-filtered": false}, baseBack: obj{"in-filter": "all", "keep-filtered": nil}, read: birdFilteredRoute, want: "absent"},
		{field: "next-hop-address", value: []string{bgpFar4, bgpFar6}, read: birdNextHop, want: bgpFar4, want6: bgpFar6},
		{field: "extended-next-hop", value: true, v4only: true, read: capLine("Extended next hop", "IPv6 nexthop"), want: "ipv4"},
		{field: "graceful-restart-time", value: 77, also: obj{"graceful-restart": "yes"}, read: capLine("Graceful restart", "Restart time"), want: "77"},
		{field: "graceful-restart", value: "yes", read: capLine("Graceful restart", "AF supported"), want: "ipv4", want6: "ipv6"},
		{field: "long-lived-stale-time", value: 999, also: obj{"long-lived-graceful-restart": "yes"}, read: capLine("Long-lived graceful restart", "LL stale time"), want: "999"},
		{field: "output-ext-communities", value: []string{"rt:64512:5"}, read: frrRoute(bgpNet4, bgpNet6, "extendedCommunity", "string"), want: "RT:64512:5"},
		{field: "ttl", value: 7, also: obj{"multihop": "yes"}, read: sentTTL, want: "7"},
		{field: "ttl-security", value: true, down: true, read: sentTTL, want: "255"},
		{field: "min-hold-time", value: 100, down: true, read: peerUp, want: "down"},
		{field: "min-keepalive-time", value: 50, down: true, read: peerUp, want: "down"},
		{field: "require-role", value: true, also: obj{"role": "peer"}, down: true, read: peerUp, want: "down"},
		{field: "family-mandatory", value: []string{"ipv6"}, also: obj{"address-families": []string{"ipv4", "ipv6"}}, v4only: true, down: true, read: peerUp, want: "down"},
		{field: "in-filter", value: "none", restore: "all", read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "absent"},
		{field: "in-filter-ipv6", value: "none", v6only: true, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "absent"},
		{field: "out-filter", value: "all", also: obj{"redistribute": []string{"connected"}}, read: frrRoute(loop4, loop6), want: "present"},
		{field: "redistribute", value: []string{"connected"}, also: obj{"out-filter": "all"}, read: frrRoute(loop4, loop6), want: "present"},
		{field: "out-filter-ipv6", value: "all", also: obj{"redistribute": []string{"connected"}}, v6only: true, read: frrRoute(loop4, loop6), want: "present"},
		{field: "next-hop-prefer", value: "local", v6only: true, read: kernelVia("192.0.2.0/24", "2001:db8:300::/48"), want: "fe80"},
		{field: "guard", value: false, base: obj{"max-prefix-length": 23, "max-prefix-length-ipv6": 47}, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "local-address", value: bgpBox4b, value6: bgpBox6b, peerOnly: true, down: false, read: birdLabel("Source address"), want: bgpBox4b, want6: bgpBox6b},
		{field: "passive", value: true, prep: frrPassive(true), unprep: frrPassive(false), down: true, read: peerUp, want: "down"},
		{field: "require-graceful-restart", value: true, prep: frrNoGR(true), unprep: frrNoGR(false), down: true, read: peerUp, want: "down"},
		{field: "strict-bind", value: true, also: obj{"local-address": bgpBox4}, peerOnly: true, v4only: true, read: listensOn(bgpBox4+":", ""), want: "bound"},
		{field: "strict-bind", value: true, also: obj{"local-address": bgpBox6}, peerOnly: true, v6only: true, read: listensOn("", "["+bgpBox6+"]"), want: "bound"},
		{field: "local-port", value: 17900, read: listensOnPort("17900"), want: "listening on 17900"},
		{field: "name", value: "x4", value6: "x6", restore: "@name", peerOnly: true, read: bgpNamed, want: "x4", want6: "x6"},
		{field: "local-as", value: 64999, down: true, read: birdLabel("Local AS"), want: "64999"},
		// What the neighbour sends: a community of this box's AS, graceful shutdown, blackhole, a private AS in the path, this box's own prefix.
		{field: "scrub-own-communities", value: "no", prep: rmComm, unprep: rmCommUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_community", "(64512,99)"), want: "has"},
		{field: "scrub-own-communities", value: "no", prep: rmLarge, unprep: rmLargeUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_large_community", "(64512, 1, 1)"), want: "has"},
		// A customer's own communities are kept by auto, and yes scrubs them (both read with the role set).
		{field: "scrub-own-communities", value: "yes", base: obj{"role": "customer"}, baseBack: obj{"role": nil}, prep: rmLarge, unprep: rmLargeUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_large_community", "(64512, 1, 1)"), want: "no"},
		{field: "scrub-own-communities", value: "yes", base: obj{"role": "customer"}, baseBack: obj{"role": nil}, prep: rmComm, unprep: rmCommUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_community", "(64512,99)"), want: "no"},
		{field: "keep-own-communities", value: []string{"64512:99"}, prep: rmComm, unprep: rmCommUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_community", "(64512,99)"), want: "has"},
		{field: "keep-own-large-communities", value: []string{"64512:7:9"}, prep: rmLarge, unprep: rmLargeUn, read: birdRouteHas("192.0.2.0/24", "2001:db8:300::/48", "bgp_large_community", "(64512, 7, 9)"), want: "has"},
		{field: "honour-graceful-shutdown", value: false, prep: rmGshut, unprep: rmGshutUn, read: birdRoute("192.0.2.0/24", "2001:db8:300::/48", "bgp_local_pref"), want: "100"},
		{field: "accept-blackhole", value: true, prep: rmBH, unprep: rmBHUn, read: kernelBlackhole("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "guard-private-as", value: "no", prep: rmPriv, unprep: rmPrivUn, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "guard-own-prefixes", value: false, prep: frrOwnNetworks(true), unprep: frrOwnNetworks(false), read: birdRoute(bgpNet4, bgpNet6, "bgp_path"), want: "64500"},
		{field: "routing-table", value: "alt", read: kernelTable("192.0.2.0/24", "2001:db8:300::/48"), want: "other"},
		{field: "distance-external", only: "/routing/bgp/instance", value: 30, read: kernelMetric("192.0.2.0/24", "2001:db8:300::/48"), want: "30006", explain: kernelExplain("192.0.2.0/24", "2001:db8:300::/48")},
		{field: "routing-table", only: "/routing/bgp/instance", value: "alt", read: kernelTable("192.0.2.0/24", "2001:db8:300::/48"), want: "other"},
		// BFD: the neighbour's bfdd shows what the box asked of it.
		{noSettle: true, field: "use-bfd", value: "yes", read: frrBFD("status"), want: "up"},
		{noSettle: true, field: "bfd-min-rx", value: "150ms", base: obj{"use-bfd": "yes"}, read: frrBFD("remote-receive-interval"), want: "150"},
		{noSettle: true, field: "bfd-min-tx", value: "180ms", base: obj{"use-bfd": "yes"}, read: frrBFD("remote-transmit-interval"), want: "180"},
		{noSettle: true, field: "bfd-multiplier", value: 7, base: obj{"use-bfd": "yes"}, read: frrBFD("remote-detect-multiplier"), want: "7"},
		{noSettle: true, field: "min-rx", only: bfd, value: "200ms", prep: bfdPrep, unprep: bfdUnprep, read: frrBFD("remote-receive-interval"), want: "200"},
		{noSettle: true, field: "min-tx", only: bfd, value: "250ms", prep: bfdPrep, unprep: bfdUnprep, read: frrBFD("remote-transmit-interval"), want: "250"},
		{noSettle: true, field: "multiplier", only: bfd, value: 5, prep: bfdPrep, unprep: bfdUnprep, read: frrBFD("remote-detect-multiplier"), want: "5"},
		{noSettle: true, field: "authentication", only: bfd, value: "simple", also: obj{"password": "lab-bfd-key", "password-id": 1}, prep: bfdPrep, unprep: bfdUnprep, read: frrBFD("status"), want: "down"},
		{noSettle: true, field: "interfaces", only: bfd, value: []string{"nomatch0"}, base: obj{"min-rx": "200ms"}, baseBack: obj{"min-rx": nil}, prep: bfdPrep, unprep: bfdUnprep, read: frrBFD("remote-receive-interval"), want: bfdCatalogueRxMs()},
	}
}

// bgpNamed says BIRD has a protocol whose description is the name the peer row was given.
func bgpNamed(e *bgpEnv, f family) string {
	for _, l := range strings.Split(e.birdc("show protocols all"), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(birdCode.ReplaceAllString(l, "")), "Description:"); ok && strings.TrimSpace(v) == f.pick("x4", "x6") {
			return f.pick("x4", "x6")
		}
	}
	return "absent"
}

// What every up() reads of the rows the lab makes: the neighbour address, the AS the instance gives, and what
// the template gives the peers.
func init() {
	coveredBy(map[string]string{
		"/routing/bgp/peer remote-address": "TestEveryBGPSetting: every case starts by BIRD's neighbour address for each peer being the one the row has, IPv4 and IPv6, and FRR's session to the box coming up",
		"/routing/bgp/peer instance":       "TestEveryBGPSetting: every case starts by BIRD's Local AS for each peer being the AS of the instance the row names (64512), IPv4 and IPv6",
		"/routing/bgp/peer template":       "TestEveryBGPSetting: the peers' own rows have no import chain and the sessions take FRR's routes, which an eBGP peer without one rejects, so the template's in-filter reaches BIRD; IPv4 and IPv6",
		"/routing/bgp/template instance":   "TestEveryBGPSetting: BIRD's Local AS for the peers that take the template is the AS of the instance the template names (64512), IPv4 and IPv6",
	})
}
