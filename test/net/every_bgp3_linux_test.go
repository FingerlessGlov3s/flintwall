//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// A third set of TestEveryBGPSetting's cases (every-setting-3): next-hop resolution, the export table, path
// handling, a blackhole announced, MD5 against the neighbour's own password, errors and ceases that disable a
// session, the pre-OPEN hold time, and a failing check.

// protoName is BIRD's name for the protocol of a family's peer, from show protocols all.
func (e *bgpEnv) protoName(f family) string {
	name := ""
	for _, ln := range strings.Split(e.birdc("show protocols all"), "\n") {
		clean := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if fl := strings.Fields(clean); len(fl) >= 2 && fl[1] == "BGP" {
			name = fl[0]
		}
		if v, ok := strings.CutPrefix(clean, "Description:"); ok && strings.TrimSpace(v) == f.pick("a4", "a6") {
			return name
		}
	}
	return ""
}

// protoState is the State column of show protocols for the family's peer: up, start, down.
func protoState(e *bgpEnv, f family) string {
	name := e.protoName(f)
	for _, ln := range strings.Split(e.birdc("show protocols "+name), "\n") {
		if fl := strings.Fields(birdCode.ReplaceAllString(ln, "")); len(fl) >= 4 && fl[0] == name {
			return fl[3]
		}
	}
	return "none"
}

// birdExportHas says show route export for the peer lists the prefix the box announces.
func birdExportHas(e *bgpEnv, f family) string {
	out := e.birdc("show route export " + e.protoName(f))
	if strings.Contains(out, f.pick(bgpNet4, bgpNet6)) {
		return "has"
	}
	return "no"
}

// birdHostentry says the route's next hop is resolved through a host entry, which a recursive gateway does.
func birdHostentry(e *bgpEnv, f family) string {
	if strings.Contains(e.birdc("show route "+f.pick("192.0.2.0/24", "2001:db8:300::/48")+" all"), "hostentry") {
		return "recursive"
	}
	return "direct"
}

// frrPrependState says what the box's own AS does to the path of the route it announced: it is there, or it is not.
func frrPathHas(as string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		r := e.frrReceived(f, f.pick(bgpNet4, bgpNet6))
		if r == nil {
			return "absent"
		}
		if strings.Contains(jpath(r, "aspath", "string"), as) {
			return "has " + as
		}
		return "not " + as
	}
}

// frrRouteServer makes the neighbour a route server for the box: it does not put its own AS on what it sends.
func frrRouteServer(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		pre := ""
		if !on {
			pre = "no "
		}
		for _, a := range []struct{ addr, af string }{{bgpBox4, "ipv4"}, {bgpBox6, "ipv6"}} {
			e.fa.vtyshAll("configure terminal", "router bgp 64500", "address-family "+a.af+" unicast", pre+"neighbor "+a.addr+" route-server-client", "exit-address-family")
		}
		e.fa.vtyshAll("clear bgp * soft out")
	}
}

// frrNoFirstAS has the neighbour take a path whose first AS is not the sender's, which a route server's is not.
func frrNoFirstAS(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		pre := "no "
		if !on {
			pre = ""
		}
		e.fa.vtyshAll("configure terminal", "router bgp 64500", pre+"bgp enforce-first-as")
		e.fa.vtyshAll("clear bgp * soft in")
	}
}

// frrLoop makes the neighbour send a path that already holds the box's own AS.
func frrPath(prepend string) (func(*bgpEnv), func(*bgpEnv)) { return frrRouteMap("as-path prepend " + prepend) }

// frrPassword has the neighbour sign the session with TCP MD5, so the box's session is down until it signs too.
func frrPassword(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []string{bgpBox4, bgpBox6} {
			cmd := "neighbor " + a + " password lab-md5-key"
			if !on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "router bgp 64500", cmd)
		}
		e.restartPeers()
	}
}

// kernelBlackholes puts a blackhole route in the box inside the prefix it announces.
func kernelBlackholes(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		verb := "add"
		if !on {
			verb = "del"
		}
		e.b.NS.Try("ip", "-4", "route", verb, "blackhole", bgpBH4)
		e.b.NS.Try("ip", "-6", "route", verb, "blackhole", bgpBH6)
	}
}

const bgpBH4, bgpBH6 = "198.18.0.128/25", "2001:db8:ff00:1::/64"

// dropOPEN has the neighbour's data segments dropped on the way to the box, so a session the box opens stays at OpenSent.
func dropData(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		if on {
			nftOn(e.t, e.fa.ns, "table inet esdrop {\n\tchain out {\n\t\ttype filter hook output priority 0;\n\t\ttcp sport 179 tcp flags & psh == psh drop\n\t\ttcp dport 179 tcp flags & psh == psh drop\n\t}\n}\n")
			e.restartPeers()
			return
		}
		e.fa.ns.Try("nft", "delete", "table", "inet", "esdrop")
		e.restartPeers()
	}
}

// afterCease has the neighbour reset the session the way a hard reset does, with a cease of administrative reset,
// and says whether the box's protocol is disabled after that.
func afterCease(e *bgpEnv, f family) string {
	e.fa.vtyshAll("clear bgp *")
	time.Sleep(7 * time.Second)
	if protoState(e, f) == "down" {
		return "disabled"
	}
	return "enabled"
}

// icmpDrop makes the neighbour drop pings, so a check on its address fails; checkRow makes the check.
func failingCheck() (func(*bgpEnv), func(*bgpEnv)) {
	var id string
	return func(e *bgpEnv) {
			nftOn(e.t, e.fa.ns, "table inet esicmp {\n\tchain in {\n\t\ttype filter hook input priority 0;\n\t\ticmp type echo-request drop\n\t}\n}\n")
			x := e.b.Begin()
			id = x.Add("/routing/check", obj{"name": "pk", "type": "icmp", "target": bgpFar4, "interval": "1s", "fail-threshold": 2, "recover-threshold": 1, "timeout": "500ms"})
			x.Commit()
			poll(30*time.Second, func() bool { return fmtState(e.b.Status("/routing/check", id)["state"]) == "down" })
		}, func(e *bgpEnv) {
			x := e.b.Begin()
			x.Del("/routing/check", id)
			x.Commit()
			e.fa.ns.Try("nft", "delete", "table", "inet", "esicmp")
		}
}

func fmtState(v any) string { return show(v) }

func bgpCases3() []bgpCase {
	rmLoop, rmLoopUn := frrPath("64512")
	rmFirst, rmFirstUn := frrPath("64600")
	chkPrep, chkUnprep := failingCheck()
	return []bgpCase{
		{field: "onlink", value: true, also: obj{"source-interface": "wan0"}, read: func(e *bgpEnv, f family) string {
			if strings.HasSuffix(label(e.block(f), "Neighbor address"), "onlink") {
				return "onlink"
			}
			return "plain"
		}, want: "onlink"},
		{field: "igp-table", value: "alt", read: func(e *bgpEnv, f family) string { return label(e.block(f), f.pick("IGP IPv4 table", "IGP IPv6 table")) }, want: "t4_1000", want6: "t6_1000"},
		{field: "gateway-mode", value: "recursive", read: birdHostentry, want: "recursive"},
		{field: "remove-private-as", value: true, base: obj{"output-prepend": 2}, read: frrPathHas("64512 64512"), want: "not 64512 64512"},
		{field: "allow-as-in", value: 1, base: obj{"guard-private-as": "no"}, prep: rmLoop, unprep: rmLoopUn, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "enforce-first-as", value: false, base: obj{"guard-private-as": "no"}, prep: func(e *bgpEnv) { rmFirst(e); frrRouteServer(true)(e) }, unprep: func(e *bgpEnv) { frrRouteServer(false)(e); rmFirstUn(e) }, read: kernelBGP("192.0.2.0/24", "2001:db8:300::/48"), want: "present"},
		{field: "startup-hold-time", value: 20, noUp: true, noSettle: true, prep: dropData(true), unprep: dropData(false), read: openSentTime, want: "short"},
		{field: "password", value: "lab-md5-key", noUp: true, prep: frrPassword(true), unprep: frrPassword(false), read: peerUp, want: "up"},
		{field: "authentication", value: "none", noUp: true, baseUp: true, base: obj{"password": "lab-md5-key"}, prep: frrPassword(true), unprep: frrPassword(false), read: peerUp, want: "down"},
		{field: "disable-after-error", value: true, base: obj{"min-hold-time": 100}, noUp: true, read: protoState, want: "down"},
		{field: "disable-after-cease", value: []string{"admin-reset"}, read: afterCease, want: "disabled", noSettle: false},
		{field: "require-add-paths", value: true, base: obj{"add-paths": "yes"}, read: peerUp, want: "down"},
		{field: "check", value: "pk", prep: chkPrep, unprep: chkUnprep, read: peerUp, want: "down"},
		{field: "free-bind", value: true, base: obj{"strict-bind": true, "local-address": bgpNoAddr4}, v4only: true, peerOnly: true, read: listensOn(bgpNoAddr4+":", ""), want: "bound"},
		{field: "free-bind", value: true, base: obj{"strict-bind": true, "local-address": bgpNoAddr6}, v6only: true, peerOnly: true, read: listensOn("", "["+bgpNoAddr6+"]"), want: "bound"},
	}
}

// frrBFDAt is one field of the neighbour's BFD session with a given address of the box.
func frrBFDAt(addr, key string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		var peers []map[string]any
		if json.Unmarshal([]byte(e.fa.vtysh("show bfd peers json")), &peers) != nil {
			return "none"
		}
		for _, p := range peers {
			if jpath(p, "peer") == addr {
				if v := jpath(p, key); v != "" {
					return v
				}
				return "unset"
			}
		}
		return "no session"
	}
}

const bgpNoAddr4, bgpNoAddr6 = "203.0.113.9", "2001:db8:a::9"

// synRate says the box keeps trying to open a session, from the SYNs it sends in twelve seconds.
func synRate(e *bgpEnv, f family) string {
	out, _ := e.fa.ns.Try("timeout", "12", "tcpdump", "-nn", "-l", "-c", "3", "-i", "isp0", "tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn and tcp dst port 179 and src host "+f.pick(bgpBox4, bgpBox6))
	if strings.Count(out, "Flags [S]") >= 3 {
		return "fast"
	}
	return "slow"
}

// fastShow is show protocols all read without nc's three-second wait for the socket to go quiet (which made each
// sample take seconds and the watch miss when OpenSent began): nc is cut off a second in, after BIRD has answered.
func (e *bgpEnv) fastShow() string {
	sock := filepath.Join(e.b.dir, "bird-run", "bird.ctl")
	raw, _ := e.b.NS.Try("sh", "-c", fmt.Sprintf("printf '%%s\n' 'show protocols all' | timeout 1 nc -U %s", sock))
	return raw
}

// openSentTime reads startup-hold-time by time (BGP-STARTHOLD-1): with the neighbour's data segments dropped, the
// sessions are restarted and each session's stay in OpenSent is timed, from the sample that first shows OpenSent
// to the first that doesn't. BIRD's timer lines aren't printed in OpenSent, so the setting is read from when it
// runs out. A hold time of 20 seconds ends in 12 to 32 of watching (BIRD starts the timer a few seconds before its state shows OpenSent); the default 240 is still in OpenSent when the 45 seconds
// of watching end, which is the control: "long". Anything else is said with its number, so a wrong value reads as
// itself. Both families are timed in one watch, as both sessions start together, and the answer is kept for the
// family asked second.
func openSentTime(e *bgpEnv, f family) string {
	e.restartPeers()
	start := map[string]time.Time{}
	left := map[string]time.Duration{}
	end := time.Now().Add(60 * time.Second)
	began := time.Now()
	lastSt := map[string]string{}
	for time.Now().Before(end) && len(left) < len(both) {
		if len(start) == 0 && time.Since(began) > 15*time.Second {
			break // not in OpenSent at all, which the caller says
		}
		at := time.Now()
		raw := e.fastShow()
		for _, g := range both {
			if _, done := left[g.name]; done {
				continue
			}
			blk := blockOf(raw, g)
			st := label(blk, "BGP state")
			if st != lastSt[g.name] {
				e.t.Logf("openSentTime %s: %s at %.1f s: error %q", g.name, st, time.Since(began).Seconds(), label(blk, "Last error"))
				lastSt[g.name] = st
			}
			t0, in := start[g.name]
			switch {
			case st == "OpenSent" && !in:
				start[g.name] = at
			case st != "OpenSent" && in:
				// Only BIRD's own hold timer ending the wait is the reading. A session that left OpenSent for another
				// reason (a connection replaced, a retry) says nothing of the setting: the watch for it starts again.
				if strings.Contains(label(blk, "Last error"), "Hold timer expired") {
					left[g.name] = at.Sub(t0)
				} else {
					delete(start, g.name)
				}
			case in && at.Sub(t0) > 45*time.Second:
				left[g.name] = -1
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	d, ok := left[f.name]
	switch {
	case !ok && start[f.name].IsZero():
		return "never in OpenSent"
	case !ok || d < 0:
		return "long"
	case d >= 12*time.Second && d <= 32*time.Second:
		return "short"
	}
	return fmt.Sprintf("left OpenSent after %.0f s", d.Seconds())
}
