//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The fourth set of TestEveryBGPSetting's cases (every-setting-4): what BIRD does when a session is cut, from the
// timers it prints (graceful restart, connect, error wait), what it logs, and what a limit does.

// cutSession resets the neighbour's TCP connection for a family from the neighbour's side with an RST, and drops
// what the neighbour sends after it when drop is set, so the box sees a socket error and the session stays down.
func (e *bgpEnv) cutSession(f family, drop bool) {
	box := f.pick(bgpBox4, bgpBox6)
	e.fa.ns.Try("ss", f.pick("-4", "-6"), "-tnK", "state", "established", "(", "sport", "=", ":179", "or", "dport", "=", ":179", ")")
	if drop {
		nftOn(e.t, e.fa.ns, fmt.Sprintf("table inet escut%d {\n\tchain out {\n\t\ttype filter hook output priority 0;\n\t\t%s daddr %s drop\n\t}\n}\n", f.v, f.pick("ip", "ip6"), box))
	}
}

func (e *bgpEnv) healSession(f family) {
	e.fa.ns.Try("nft", "delete", "table", "inet", fmt.Sprintf("escut%d", f.v))
}

// frrGR makes the neighbour a graceful-restart speaker with this restart time (and long-lived stale time when ll > 0).
func frrGR(restart, ll int) (func(*bgpEnv), func(*bgpEnv)) {
	return func(e *bgpEnv) {
			cmds := []string{"configure terminal", "router bgp 64500", "bgp graceful-restart", fmt.Sprintf("bgp graceful-restart restart-time %d", restart)}
			if ll > 0 {
				cmds = append(cmds, fmt.Sprintf("bgp long-lived-graceful-restart stale-time %d", ll))
			}
			e.fa.vtyshAll(cmds...)
			e.fa.vtyshAll("clear bgp *")
		}, func(e *bgpEnv) {
			e.fa.vtyshAll("configure terminal", "router bgp 64500", "no bgp graceful-restart", "no bgp graceful-restart restart-time", "no bgp long-lived-graceful-restart stale-time")
			e.fa.vtyshAll("clear bgp *")
		}
}

// restartTimer cuts the session and reads the restart timer BIRD runs for the neighbour, rounded to 5 seconds:
// the time BIRD keeps the neighbour's routes, which the neighbour's own restart time and the min and max bound.
func restartTimer(e *bgpEnv, f family) string {
	defer func() {
		e.healSession(f)
		poll(100*time.Second, func() bool { return label(e.block(f), "BGP state") == "Established" })
	}()
	e.cutSession(f, true)
	var v string
	poll(5*time.Second, func() bool {
		v = label(e.block(f), "Restart timer")
		return v != ""
	})
	n, err := strconv.ParseFloat(strings.SplitN(v, "/", 2)[0], 64)
	if err != nil {
		return "no restart timer (" + strings.TrimSpace(label(e.block(f), "BGP state")) + ")"
	}
	return strconv.Itoa(int((n+2.5)/5) * 5)
}

// llTimer is restartTimer for the long-lived stale phase: it cuts the session, waits for the restart time to pass
// and reads the long-lived stale timer.
func llTimer(wait time.Duration) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		defer func() {
			e.healSession(f)
			poll(150*time.Second, func() bool { return label(e.block(f), "BGP state") == "Established" })
		}()
		e.cutSession(f, true)
		time.Sleep(wait)
		var lines []string
		for _, l := range e.block(f) {
			if strings.Contains(strings.ToLower(l), "stale") || strings.Contains(strings.ToLower(l), "restart") {
				lines = append(lines, l)
			}
		}
		for _, l := range lines {
			if v, ok := strings.CutPrefix(l, "LL stale timer:"); ok {
				n, err := strconv.ParseFloat(strings.SplitN(strings.TrimSpace(v), "/", 2)[0], 64)
				if err == nil {
					return strconv.Itoa(int((n+2.5)/5) * 5)
				}
			}
		}
		return "no ll timer: " + strings.Join(lines, " | ")
	}
}

// frrRefuse makes the neighbour refuse the box's connections with a reset and not open any of its own, so the
// session stays down and the box keeps trying.
func frrRefuse(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		if on {
			frrPassive(true)(e)
			nftOn(e.t, e.fa.ns, "table inet esrefuse {\n\tchain in {\n\t\ttype filter hook input priority 0;\n\t\ttcp dport 179 reject with tcp reset\n\t}\n}\n")
			for _, f := range both {
				e.cutSession(f, false)
			}
			return
		}
		e.fa.ns.Try("nft", "delete", "table", "inet", "esrefuse")
		frrPassive(false)(e)
		e.fa.vtyshAll("clear bgp *")
	}
}

// connectDelayTotal is the length of the connect timer BIRD shows while the session is down, once it has one that is
// not skip (the first connection attempt's delay, when the case is about the second).
func connectDelayTotal(skip string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		var v string
		poll(130*time.Second, func() bool {
			v = label(e.block(f), "Connect delay")
			if i := strings.Index(v, "/"); i >= 0 {
				v = v[i+1:]
			}
			return v != "" && v != skip
		})
		return v
	}
}

// errorWaitTotal cuts a session that is up and reads the length of the error wait; twice runs it a second time once
// the box has connected again, which doubles the wait unless the first error has been forgotten.
func errorWaitTotal(twice bool) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		poll(100*time.Second, func() bool { return label(e.block(f), "BGP state") == "Established" })
		e.cutSession(f, false)
		if twice {
			poll(10*time.Second, func() bool { return label(e.block(f), "BGP state") != "Established" })
			poll(100*time.Second, func() bool { return label(e.block(f), "BGP state") == "Established" })
			time.Sleep(2 * time.Second)
			e.cutSession(f, false)
		}
		var v string
		poll(10*time.Second, func() bool {
			v = label(e.block(f), "Error wait")
			return v != ""
		})
		if i := strings.Index(v, "/"); i >= 0 {
			v = v[i+1:]
		}
		return v
	}
}

// logLines counts the lines the daemon wrote to syslog about a protocol while the read waited, which match a word.
func logLines(sub string, trigger func(*bgpEnv, family)) func(*bgpEnv, family) string {
	return logLinesOf(true, sub, trigger)
}

// logLinesAll is logLines for any protocol's lines.
func logLinesAll(sub string) func(*bgpEnv, family) string { return logLinesOf(false, sub, nil) }

func logLinesOf(own bool, sub string, trigger func(*bgpEnv, family)) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		name := ""
		if own {
			name = e.protoName(f)
		}
		out, _ := e.b.NS.Try("sh", "-c", "wc -l < /var/log/messages")
		start, _ := strconv.Atoi(strings.TrimSpace(out))
		if trigger != nil {
			trigger(e, f)
		}
		time.Sleep(8 * time.Second)
		out, _ = e.b.NS.Try("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -F -- '%s' | grep -c -F -- '%s'", start+1, name, sub))
		if n, _ := strconv.Atoi(strings.TrimSpace(out)); n > 0 {
			return "logged"
		}
		return "silent"
	}
}

// frrFlapRoute withdraws the neighbour's route for a moment, so the box's routes change.
func frrFlapRoute(e *bgpEnv, f family) {
	af := f.pick("ipv4", "ipv6")
	p := f.pick("192.0.2.0/24", "2001:db8:300::/48")
	e.fa.vtyshAll("configure terminal", "router bgp 64500", "address-family "+af+" unicast", "no network "+p, "exit-address-family")
	time.Sleep(2 * time.Second)
	e.fa.vtyshAll("configure terminal", "router bgp 64500", "address-family "+af+" unicast", "network "+p, "exit-address-family")
}

// frrExtMsg turns the neighbour's extended message capability off for the box.
func frrNoExtMsg(on bool) func(*bgpEnv) {
	return func(e *bgpEnv) {
		for _, a := range []struct{ addr, af string }{{bgpBox4, "ipv4"}, {bgpBox6, "ipv6"}} {
			cmd := "neighbor " + a.addr + " capability extended-message"
			if on {
				cmd = "no " + cmd
			}
			e.fa.vtyshAll("configure terminal", "router bgp 64500", cmd)
		}
		e.fa.vtyshAll("clear bgp *")
	}
}

// reenabled says a peer a limit stopped has been started again within 30 seconds, which the box does after
// limit-restart-after: BIRD's Since time for the protocol changes.
func reenabled(e *bgpEnv, f family) string {
	first := ""
	poll(40*time.Second, func() bool {
		first = protoSince(e, f)
		return protoState(e, f) == "down" || protoState(e, f) == "start"
	})
	time.Sleep(30 * time.Second)
	if protoSince(e, f) != first {
		return "started again"
	}
	return "left stopped"
}

// protoSince is the Since column of show protocols for the family's peer.
func protoSince(e *bgpEnv, f family) string {
	name := e.protoName(f)
	for _, ln := range strings.Split(e.birdc("show protocols "+name), "\n") {
		if fl := strings.Fields(birdCode.ReplaceAllString(ln, "")); len(fl) >= 6 && fl[0] == name {
			return fl[4] + " " + fl[5] + " " + fl[3]
		}
	}
	return ""
}

// birdThreads is how many OS threads the BIRD process has.
func birdThreads(e *bgpEnv, f family) string {
	pid, _ := os.ReadFile(filepath.Join(e.b.dir, "bird-run", "bird.pid"))
	ents, err := os.ReadDir("/proc/" + strings.TrimSpace(string(pid)) + "/task")
	if err != nil {
		return "no bird"
	}
	return strconv.Itoa(len(ents))
}

// bfdSockets are the UDP sockets BIRD's BFD listens on in the box, by family and port.
func bfdSockets(e *bgpEnv, f family) string {
	var out []string
	for _, r := range e.ss("-uln") {
		port := lastPort(r[3])
		if port != "3784" && port != "4784" {
			continue
		}
		fam := "4"
		if strings.Contains(r[3], "[") || strings.HasPrefix(r[3], ":::") {
			fam = "6"
		}
		out = append(out, fam+":"+port)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// bfdBound says the BFD sockets are bound to addresses, one per interface address, or are wildcards.
func bfdBound(e *bgpEnv, f family) string {
	n := 0
	wild := 0
	for _, r := range e.ss("-uln") {
		if lastPort(r[3]) != "3784" {
			continue
		}
		n++
		if strings.HasPrefix(r[3], "0.0.0.0:") || strings.HasPrefix(r[3], "[::]:") || strings.HasPrefix(r[3], "*:") {
			wild++
		}
	}
	switch {
	case n == 0:
		return "none"
	case wild == 0:
		return "bound"
	}
	return "wildcard"
}

var tableRE = regexp.MustCompile(`table (\S+)`)

// krtResync deletes the box's BGP route from the kernel's table alt three times and says BIRD put it back each time
// within four seconds, which a kernel protocol that rescans every two seconds does and one that rescans every twenty
// does not.
func krtResync(e *bgpEnv, f family) string {
	prefix := f.pick("192.0.2.0/24", "2001:db8:300::/48")
	for i := 0; i < 3; i++ {
		out := e.b.NS.IP(f.flag, "route", "show", "table", "all", "proto", "bird", prefix)
		m := tableRE.FindStringSubmatch(out)
		if m == nil {
			return "no route"
		}
		e.b.NS.Try("ip", f.flag, "route", "del", prefix, "table", m[1])
		time.Sleep(4 * time.Second)
		if !strings.Contains(e.b.NS.IP(f.flag, "route", "show", "table", "all", "proto", "bird", prefix), prefix) {
			return "slow"
		}
	}
	return "fast"
}

// netlinkBuffers are the receive buffer sizes of the netlink sockets BIRD holds, from ss.
func netlinkBuffers(e *bgpEnv, f family) string {
	out, _ := e.b.NS.Try("ss", "-f", "netlink", "-nmpH")
	var recs []string
	for _, ln := range strings.Split(out, "\n") {
		if ln != "" && ln[0] != ' ' && ln[0] != '	' || len(recs) == 0 {
			recs = append(recs, ln)
			continue
		}
		recs[len(recs)-1] += " " + ln
	}
	var sizes []string
	for _, r := range recs {
		if strings.Contains(r, "\"bird\"") {
			if m := rbRE.FindStringSubmatch(r); m != nil {
				sizes = append(sizes, m[1])
			}
		}
	}
	sort.Strings(sizes)
	return strings.Join(sizes, " ")
}

// netlinkHas says one of BIRD's netlink sockets has this receive buffer size (the kernel doubles what was asked for).
func netlinkHas(size string) func(*bgpEnv, family) string {
	return func(e *bgpEnv, f family) string {
		all := netlinkBuffers(e, f)
		if strings.Contains(" "+all+" ", " "+size+" ") {
			return "has " + size
		}
		return "lacks " + size + " (" + all + ")"
	}
}

var rbRE = regexp.MustCompile(`rb(\d+)`)

func bgpCases4() []bgpCase {
	grPrep, grUnprep := frrGR(200, 0)
	grPrep20, grUnprep20 := frrGR(20, 0)
	const bird = "/routing/bird"
	bfdPrep, bfdUnprep := bfdOn(false)
	const table = "/routing/table"
	altOn := func(on bool) func(*bgpEnv) {
		return func(e *bgpEnv) {
			rows := []bgpRow{{e.tmpl, ""}}
			if on {
				e.setKeys("/routing/bgp/template", rows, obj{"routing-table": "alt"})
				poll(60*time.Second, func() bool { return kernelTable("192.0.2.0/24", "2001:db8:300::/48")(e, ipv4) == "other" && kernelTable("192.0.2.0/24", "2001:db8:300::/48")(e, ipv6) == "other" })
				return
			}
			e.clearKeys("/routing/bgp/template", rows, obj{"routing-table": 1})
		}
	}
	return []bgpCase{
		{field: "scan-time", only: table, value: 2, prep: altOn(true), unprep: altOn(false), noSettle: true, read: krtResync, want: "fast"},
		{field: "threads", only: bird, value: 3, noSettle: true, read: birdThreads, want: "5"},
		{field: "bfd-accept", only: bird, value: []string{"ipv4"}, noSettle: true, read: bfdSockets, want: "4:3784 4:4784"},
		{field: "bfd-strict-bind", only: bird, value: true, prep: bfdPrep, unprep: bfdUnprep, noSettle: true, read: bfdBound, want: "bound"},
		{field: "max-graceful-restart-time", value: 40, prep: grPrep, unprep: grUnprep, noSettle: true, read: restartTimer, want: "40"},
		{field: "min-graceful-restart-time", value: 80, prep: grPrep20, unprep: grUnprep20, noSettle: true, read: restartTimer, want: "80"},
		{field: "require-long-lived-graceful-restart", value: true, base: obj{"long-lived-graceful-restart": "yes"}, prep: frrNoGR(true), unprep: frrNoGR(false), down: true, read: peerUp, want: "down"},
		{field: "connect-delay", value: 60, prep: frrRefuse(true), unprep: frrRefuse(false), noUp: true, noSettle: true, read: connectDelayTotal(""), want: "60"},
		{field: "debug", value: []string{"packets"}, noSettle: true, read: logLines("KEEPALIVE", nil), want: "logged"},
		{field: "debug", value: []string{"routes"}, noSettle: true, read: logLines(" > ", frrFlapRoute), want: "logged"},
		{field: "limit-restart-after", value: "10s", base: obj{"receive-limit": 1, "receive-limit-ipv6": 1, "receive-limit-action": "disable"}, noUp: true, noSettle: true, read: reenabled, want: "started again"},
	}
}
