//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// T-BOND-2. A bond's mode changes only with the bond down and empty, and the kernel deletes what is on a
// link that goes down: its routes, IPv4 and IPv6, its nexthops and static neighbours, and those of the VLANs
// stacked on it, which it takes down with it and raises with it, the disabled ones as well (measured on
// 6.18.60). The policy: a mode change is applied in one commit, which puts all of that back, so verify finds
// it and the status is applied, with no drift; addresses stay, and IPv6 ones the kernel drops
// (keep-addr-on-down no) are put back; a route whose IPv6 source runs duplicate detection is in as the commit
// returns; a VLAN the config has down stays down. Everything is read with ip, never from the reply (A-5754).
//
// Controls: before the change everything is in the kernel; a commit with nothing in it, and one that
// changes a setting the bond takes while up, leave the routes and links alone (the monitor sees no deletion
// and no down); the monitor does see the mode change take the bond down and delete its routes, so the pass
// after it is the commit's doing; and with the daemon stopped, a down and up by hand deletes the routes,
// so the test could see them missing.

func TestBondModeChangeKeepsWhatIsOnIt(t *testing.T) {
	for _, keep := range []bool{true, false} {
		keep := keep
		t.Run(fmt.Sprintf("keep-addr-on-down=%v", keep), func(t *testing.T) { bondFlapRun(t, keep) })
	}
}

type flapCheck struct {
	what string
	ok   func() bool
}

func bondFlapRun(t *testing.T, keep bool) {
	r := newBondRig(t, obj{"mode": "active-backup", "miimon": "100ms"}, "mode", "active-backup", "miimon", "100")
	b, far := r.b, r.far
	// Beyond the far bond: a host route each way, and a VLAN 30.
	far.IP("addr", "add", "203.0.113.9/32", "dev", "fb")
	far.IP("-6", "addr", "add", "2001:db8:7c::9/128", "dev", "fb", "nodad")
	far.IP("link", "add", "fv", "link", "fb", "type", "vlan", "id", "30")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "fv")
	far.IP("-6", "addr", "add", "2001:db8:30::2/64", "dev", "fv", "nodad")
	far.IP("link", "set", "fv", "up")

	x := b.Begin()
	x.Add("/interface/vlan", obj{"name": "bd.30", "vlan-id": 30, "parent": "bd"})
	x.Add("/interface/vlan", obj{"name": "bd.31", "vlan-id": 31, "parent": "bd", "disabled": true})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "bd.30"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:30::1/64", "interface": "bd.30", "no-dad": true})
	if !keep {
		x.Add("/ipv6/settings/interface", obj{"interface": "bd", "keep-addr-on-down": false})
	}
	x.Add("/ip/route", obj{"dst-address": "203.0.113.128/25", "gateway": []string{"bd"}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:79::/48", "gateway": []string{"bd"}})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/26", "gateway": []string{"192.0.2.2"}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:7c::/48", "gateway": []string{"2001:db8:7::2"}})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.64/26", "gateway": []string{"bd.30"}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:31::/48", "gateway": []string{"bd.30"}, "pref-src": "2001:db8:30::1"})
	// Its source, on the bond, runs duplicate detection.
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:7e::/48", "gateway": []string{"bd"}, "pref-src": "2001:db8:7::1"})
	x.Add("/routing/nexthop", obj{"name": "nh4", "gateway": "192.0.2.2", "interface": "bd", "nexthop-id": 5000})
	x.Add("/routing/nexthop", obj{"name": "nh6", "gateway": "2001:db8:7::2", "interface": "bd", "nexthop-id": 5001})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.192/27", "nexthop-group": "nh4"})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:7d::/48", "nexthop-group": "nh6"})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.9", "interface": "bd", "mac-address": "02:00:00:00:00:09"})
	x.Add("/ipv6/neighbor", obj{"address": "2001:db8:7::9", "interface": "bd", "mac-address": "02:00:00:00:00:09"})
	x.Commit()

	route := func(f family, dst, key, want string) flapCheck {
		return flapCheck{fmt.Sprintf("%s route %s %s %s", f.name, dst, key, want), func() bool {
			rt := b.NS.route(f, "main", dst, -1)
			return rt != nil && fmt.Sprint(rt[key]) == want
		}}
	}
	neigh := func(addr string) flapCheck {
		return flapCheck{"static neighbour " + addr, func() bool {
			return strings.Contains(b.NS.IP("neigh", "show", addr, "dev", "bd", "nud", "permanent"), "PERMANENT")
		}}
	}
	addr := func(a, dev string) flapCheck {
		return flapCheck{"address " + a + " on " + dev, func() bool { return contains(b.NS.Addrs(dev), a) }}
	}
	nh := func(id int, gw string) flapCheck {
		return flapCheck{fmt.Sprintf("nexthop %d", id), func() bool { return fmt.Sprint(nexthops(b.NS)[id]["gateway"]) == gw }}
	}
	checks := []flapCheck{
		route(ipv4, "203.0.113.128/25", "dev", "bd"),
		route(ipv6, "2001:db8:79::/48", "dev", "bd"),
		route(ipv4, "203.0.113.0/26", "gateway", "192.0.2.2"),
		route(ipv6, "2001:db8:7c::/48", "gateway", "2001:db8:7::2"),
		route(ipv4, "203.0.113.64/26", "dev", "bd.30"),
		route(ipv6, "2001:db8:31::/48", "prefsrc", "2001:db8:30::1"),
		route(ipv4, "203.0.113.192/27", "nhid", "5000"),
		route(ipv6, "2001:db8:7d::/48", "nhid", "5001"),
		nh(5000, "192.0.2.2"), nh(5001, "2001:db8:7::2"),
		neigh("192.0.2.9"), neigh("2001:db8:7::9"),
		addr("192.0.2.1/24", "bd"), addr("2001:db8:7::1/64", "bd"), addr("198.51.100.1/24", "bd.30"), addr("2001:db8:30::1/64", "bd.30"),
		{"bd.30 up", func() bool { return adminUp(b.NS.LinkJSON("bd.30")) }},
		{"bd.31 down, as its row says", func() bool { return b.NS.Has("bd.31") && !adminUp(b.NS.LinkJSON("bd.31")) }},
		{"members m1 m2", func() bool {
			return fmt.Sprint(b.NS.LinkJSON("m1")["master"]) == "bd" && fmt.Sprint(b.NS.LinkJSON("m2")["master"]) == "bd"
		}},
	}
	dadRoute := route(ipv6, "2001:db8:7e::/48", "prefsrc", "2001:db8:7::1")
	missing := func(cs []flapCheck) []string {
		var out []string
		for _, c := range cs {
			if !c.ok() {
				out = append(out, c.what)
			}
		}
		return out
	}
	mode := func() string { return sysfs(b, "bd", "bonding/mode") }
	eventually(t, 20*time.Second, "the first configuration in the kernel", func() bool {
		return len(missing(append(checks, dadRoute))) == 0 && !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "bd"), "tentative")
	})
	if got := mode(); got != "active-backup 1" {
		t.Fatalf("control: the bond's mode reads %q before", got)
	}
	if !keep && b.NS.Sysctl("net.ipv6.conf.bd.keep_addr_on_down") != "0" {
		t.Fatalf("control: keep_addr_on_down is not off on bd")
	}
	idx := b.NS.Index("bd")

	mon := exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "-o", "monitor", "link", "address", "route", "neigh", "nexthop")
	buf := &lockedBuf{}
	mon.Stdout = buf
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	time.Sleep(300 * time.Millisecond)
	// events gives what the monitor saw since the last call, without the neighbour states traffic moves.
	events := func() string {
		time.Sleep(time.Second)
		var out []string
		for _, l := range strings.Split(buf.take(), "\n") {
			if l == "" || (strings.Contains(l, "lladdr") && !strings.Contains(l, "PERMANENT")) {
				continue
			}
			out = append(out, l)
		}
		return strings.Join(out, "\n")
	}
	events()

	// Control: a commit with nothing in it leaves the kernel untouched.
	if r := b.Begin().commitAcked(); r.Status != "no-change" && r.Status != "applied" {
		t.Fatalf("the empty commit was %s: %s", r.Status, r.raw)
	}
	if ev := events(); ev != "" {
		t.Errorf("control: a commit with nothing in it moved the kernel:\n%s", ev)
	}
	// Control: a setting the bond takes while up takes nothing down and deletes nothing.
	rep := commitOf(b, func(x *Tx) { x.Set("/interface/bond", r.id, obj{"miimon": "200ms"}) })
	if ev := events(); strings.Contains(ev, "Deleted") || linkWentDown(ev, "bd") {
		t.Errorf("control: a live change to the bond took it down or deleted something:\n%s", ev)
	}
	if len(linkDrift(rep)) != 0 || len(missing(checks)) != 0 {
		t.Errorf("control: after a live change, drift %v, missing %v", linkDrift(rep), missing(checks))
	}

	for i, step := range []struct{ to, reads string }{{"balance-xor", "balance-xor 2"}, {"active-backup", "active-backup 1"}} {
		y := b.Begin()
		y.Set("/interface/bond", r.id, obj{"mode": step.to})
		rep := y.commitAcked()
		// Read at once: verify passed on this, so a later pass putting anything back can't be what passes.
		miss := missing(checks)
		got := mode()
		ev := events()
		if rep.Status != "applied" {
			t.Fatalf("change %d to %s: status %s, failed %+v\n%s", i, step.to, rep.Status, rep.Failed, rep.raw)
		}
		if got != step.reads {
			t.Errorf("change %d: the mode reads %q, want %q", i, got, step.reads)
		}
		if len(miss) != 0 {
			t.Errorf("change %d to %s: missing after the commit: %s", i, step.to, strings.Join(miss, "; "))
		}
		// Its source runs duplicate detection again after the flap: the route is there as the commit returns.
		if !dadRoute.ok() {
			t.Errorf("change %d: the route with a duplicate-detecting source isn't there as the commit returns", i)
		}
		if d := linkDrift(rep); len(d) != 0 {
			t.Errorf("change %d: drift %v", i, d)
		}
		if b.NS.Index("bd") != idx {
			t.Errorf("change %d: the bond was made again", i)
		}
		// Positive control: the flap happened, and deleted routes, so what is there was put back. The kernel
		// tells of the IPv6 routes it deletes with a link, not of the IPv4 ones: the control at the end shows
		// those go too.
		if !linkWentDown(ev, "bd") || !strings.Contains(ev, "Deleted 2001:db8:79::/48") || !strings.Contains(ev, "Deleted 192.0.2.9 dev bd") {
			t.Errorf("change %d: the monitor didn't see the bond go down and its routes go, so the test proves nothing:\n%s", i, ev)
		}
		because := false
		for _, p := range rep.Plan {
			if p.Subsystem == "routes" && strings.Contains(p.Because, "bond bd") {
				because = true
			}
		}
		if !because {
			t.Errorf("change %d: the preview doesn't say why routes are made again: %+v", i, rep.Plan)
		}
	}
	// Traffic through what was put back, both families, with the far bond in the same mode again.
	for _, dst := range []string{"203.0.113.9", "2001:db8:7c::9", "198.51.100.2", "2001:db8:30::2"} {
		if !b.NS.Ping(dst) {
			t.Errorf("no traffic to %s after the mode changes", dst)
		}
	}

	// Positive control: with the daemon stopped, a down and up by hand deletes the routes, so the checks above
	// can see them missing.
	b.Stop()
	b.NS.IP("link", "set", "bd", "down")
	b.NS.IP("link", "set", "bd", "up")
	time.Sleep(300 * time.Millisecond)
	m := strings.Join(missing(checks), "; ")
	t.Logf("a down and up by hand deletes: %s", m)
	for _, want := range []string{"ipv4 route 203.0.113.128/25", "ipv6 route 2001:db8:79::/48", "nexthop 5000", "static neighbour 192.0.2.9", "ipv4 route 203.0.113.64/26 dev bd.30", "bd.31 down"} {
		if !strings.Contains(m, want) {
			t.Errorf("positive control: a down and up by hand left %q, so the checks above can't see it go", want)
		}
	}
}

// linkWentDown says the monitor saw a link without UP.
func linkWentDown(ev, name string) bool {
	for _, l := range strings.Split(ev, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && strings.TrimSuffix(f[1], ":") == name && strings.HasPrefix(f[2], "<") && !strings.Contains(f[2], ",UP") && !strings.Contains(f[2], "<UP") {
			return true
		}
	}
	return false
}
