//go:build linux

package nettest

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The fourth set of TestEveryOSPFSetting's cases (the routing share of the read-back debt, A-2470): what the
// instance does with equal-cost paths, the alarm it raises from the size of its database, and what it logs.

// ospfAlarm says the product has raised an alarm of this kind.
func ospfAlarm(kind string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		for _, k := range e.b.alarms() {
			if strings.HasPrefix(k, kind) {
				return "raised"
			}
		}
		return "none"
	}
}

// ospfLog says whether BIRD wrote a line about the instance with this text to the system log while the read waited
// (a hello interval and a little more).
func ospfLog(sub string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		out, _ := e.b.NS.Try("sh", "-c", "wc -l < /var/log/messages")
		start, _ := strconv.Atoi(strings.TrimSpace(out))
		time.Sleep(12 * time.Second)
		out, _ = e.b.NS.Try("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -F -- '%s' | grep -c -F -- '%s'", start+1, strings.ToLower(e.inst[v]), sub))
		if n, _ := strconv.Atoi(strings.TrimSpace(out)); n > 0 {
			return "logged"
		}
		return "silent"
	}
}

// kernelOSPFPaths is how many next hops the kernel's route to a prefix the neighbour announces has. The IPv6 prefix is the
// neighbour's loopback address: a prefix on the shared cable is on-link for OSPFv3 (the designated router announces it as
// attached to the network), so its route has the interface and no next hop at all.
func kernelOSPFPaths(e *ospfEnv, v string) string {
	flag, prefix := "-4", "198.51.100.128/25"
	if v == "3" {
		flag, prefix = "-6", "2001:db8:42::2/128"
	}
	out := e.b.NS.IP(flag, "route", "show", "proto", "bird", prefix)
	switch n := strings.Count(out, "nexthop"); {
	case n > 0:
		return strconv.Itoa(n)
	case strings.Contains(out, strings.TrimSuffix(prefix, "/128")):
		// A host route is printed without its length.
		return "1"
	}
	return "0"
}

// ospfSecondLink makes the lab's second cable a link the neighbour speaks OSPF on too, so the neighbour is two equal
// links away from the box.
func ospfSecondLink(on bool) func(*ospfEnv) {
	return func(e *ospfEnv) {
		nb := e.fr.ns
		x := e.b.Begin()
		if on {
			nb.IP("addr", "add", "192.0.2.82/28", "dev", "n1")
			nb.IP("-6", "addr", "add", "2001:db8:42::2/128", "dev", "lo", "nodad")
			e.fr.vtyshAll("configure terminal", "router ospf", "network 192.0.2.80/28 area 0")
			e.fr.vtyshAll("configure terminal", "interface n1", "ipv6 ospf6 area 0")
			e.fr.vtyshAll("configure terminal", "interface lo", "ipv6 ospf6 area 0")
			for _, v := range []string{"2", "3"} {
				x.Set("/routing/ospf/interface", e.passive[v], obj{"passive": "no"})
			}
			x.Commit()
			// The two paths are equal only if the box's two interfaces cost the same: a case before that left a cost on
			// one of them is the lab's fault, not the setting's (A-3146).
			for _, v := range []string{"2", "3"} {
				if c0, c1 := ospfIf("lan0", "Cost")(e, v), ospfIf("lan1", "Cost")(e, v); c0 != c1 {
					e.b.t.Errorf("version %s: lan0 costs %q and lan1 %q, so the two paths can't be equal", v, c0, c1)
				}
			}
			// Without both families' two equal paths, the case reads 1 at the default too and can't fail: say so here.
			if !poll(150*time.Second, func() bool { return kernelOSPFPaths(e, "2") == "2" && kernelOSPFPaths(e, "3") == "2" }) {
				e.b.t.Errorf("the second link didn't give two equal paths: v2 %s, v3 %s", kernelOSPFPaths(e, "2"), kernelOSPFPaths(e, "3"))
			}
			return
		}
		for _, v := range []string{"2", "3"} {
			x.Set("/routing/ospf/interface", e.passive[v], obj{"passive": "yes"})
		}
		x.Commit()
		e.fr.vtyshAll("configure terminal", "interface n1", "no ipv6 ospf6 area 0")
		e.fr.vtyshAll("configure terminal", "router ospf", "no network 192.0.2.80/28 area 0")
		nb.Try("ip", "addr", "del", "192.0.2.82/28", "dev", "n1")
		e.fr.vtyshAll("configure terminal", "interface lo", "no ipv6 ospf6 area 0")
		nb.Try("ip", "-6", "addr", "del", "2001:db8:42::2/128", "dev", "lo")
		poll(120*time.Second, func() bool { return kernelOSPFPaths(e, "2") == "1" && kernelOSPFPaths(e, "3") == "0" })
	}
}

func ospfCases4() []ospfCase {
	const in = "/routing/ospf/instance"
	link, unlink := ospfSecondLink(true), ospfSecondLink(false)
	return []ospfCase{
		{field: "lsa-alarm", path: in, value: 1, down: true, read: ospfAlarm("ospf-lsa-count"), want: "raised"},
		{field: "debug", path: in, value: []string{"packets"}, down: true, read: ospfLog("packet"), want: "logged"},
		{field: "ecmp", path: in, value: false, down: true, prep: link, unprep: unlink, read: kernelOSPFPaths, want: "1"},
		{field: "ecmp-limit", path: in, value: 1, down: true, prep: link, unprep: unlink, read: kernelOSPFPaths, want: "1"},
	}
}
