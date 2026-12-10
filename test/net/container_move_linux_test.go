//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ctNetnsFiles lists the container network namespaces bound under /run/netns, and the user namespaces
// that own them, from the file system.
func ctNetnsFiles(t testing.TB) (netns, userns []string) {
	t.Helper()
	for _, c := range []struct {
		dir string
		out *[]string
	}{{"/run/netns", &netns}, {"/run/flintwall/userns", &userns}} {
		m, _ := filepath.Glob(c.dir + "/fw-*")
		for _, p := range m {
			*c.out = append(*c.out, filepath.Base(p))
		}
	}
	return netns, userns
}

// hasID says whether one of the files is the namespace of the container with that row id.
func hasID(files []string, id string) bool {
	for _, f := range files {
		if strings.Contains(f, id) {
			return true
		}
	}
	return false
}

// enslaved lists the ports of a bridge, from ip itself.
func enslaved(t testing.TB, n *NS, bridge string) []string {
	t.Helper()
	out, _ := n.Try("ip", "-j", "link", "show", "master", bridge)
	var rows []struct {
		Ifname string `json:"ifname"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil && strings.TrimSpace(out) != "" {
		t.Fatalf("ip link show master %s: %v\n%s", bridge, err, out)
	}
	var names []string
	for _, r := range rows {
		names = append(names, r.Ifname)
	}
	return names
}

// ctNetNS reads which network namespace a process is in, as the kernel names it.
func ctNetNS(pid string) string {
	s, _ := os.Readlink("/proc/" + pid + "/ns/net")
	return s
}

// TestContainerMovesNetwork is the move of a running container to another network, then off every
// network, then its row removed: what it had on the first network goes, and the second is what
// config says, on both families. Read from the kernel: the addresses
// and routes inside, the host end's master, the old bridge's ports and neighbours, the firewall's
// chains for the host end, and the namespaces bound under /run. The zone follows too: it reached
// the WAN through the first zone's policy and does not through the second's until one is added,
// and a source check holds it to its new address. A second container on the first network is not
// disturbed. Controls: the state before the move.
func TestContainerMovesNetwork(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{
		"t1": l.toolRow("t1", nil),
		"t2": l.toolRow("t2", nil),
	}, func(x *Tx) {
		moreNetworks(x)
		x.Add("/firewall/policy", obj{"from": "APPS", "to": "WAN", "default-action": "accept"})
	})
	t1, t2 := ids["t1"], ids["t2"]
	old4, old6 := "192.0.2.10", "2001:db8:1::10"
	new4, new6 := "198.18.0.10", "2001:db8:3::10"
	wan := func(f family) string { return f.pick(ctWAN4, ctWAN6) }
	probe := func(id string, f family) bool { return l.cping(id, f, wan(f)) }

	pidOf := func(id string) string { return fmt.Sprint(l.cstatus(id)["pid"]) }
	endOf := func(id string) string { return fmt.Sprint(l.cstatus(id)["veth-interface"]) }
	pid1, pid2, end1, end2 := pidOf(t1), pidOf(t2), endOf(t1), endOf(t2)
	ns1 := ctNetNS(pid1)
	out, _ := l.exec(t1, "cat", "/sys/class/net/eth0/address")
	mac1 := strings.TrimSpace(out)
	t.Logf("before: t1 pid %s host end %s netns %s MAC %s; t2 pid %s host end %s", pid1, end1, ns1, mac1, pid2, end2)

	// Before: everything is on the first network. These are the controls for what must be gone after.
	inside := func(id string) (addrs, routes4, routes6 string) {
		a, _ := l.exec(id, "ip", "-o", "addr", "show", "dev", "eth0")
		r4, _ := l.exec(id, "ip", "-4", "route", "show")
		r6, _ := l.exec(id, "ip", "-6", "route", "show")
		return a, r4, r6
	}
	a, r4, r6 := inside(t1)
	if !strings.Contains(a, old4) || !strings.Contains(a, old6) || !strings.Contains(r4, "default via "+ctAppsGW4) || !strings.Contains(r6, "default via fe80::") {
		t.Fatalf("control: t1 before the move:\n%s\n%s\n%s", a, r4, r6)
	}
	if got := enslaved(t, l.b.NS, "ctnet-apps"); !contains(got, end1) || !contains(got, end2) {
		t.Fatalf("control: ctnet-apps holds %v, not %s and %s", got, end1, end2)
	}
	if !strings.Contains(nftRuleset(t, l.b.NS), old4) || !strings.Contains(nftRuleset(t, l.b.NS), "ctsrc_"+end1) {
		t.Fatalf("control: the firewall has no source check for t1's address %s", old4)
	}
	for _, f := range both {
		f := f
		eventually(t, 20*time.Second, f.name+": control: t1 reaches the WAN host through APPS's policy before the move", func() bool { return probe(t1, f) })
	}
	ns0, us0 := ctNetnsFiles(t)
	if len(ns0) != 2 {
		t.Fatalf("control: %d container namespaces bound before the move: %v", len(ns0), ns0)
	}
	if !hasID(us0, t1) || !hasID(us0, t2) {
		t.Fatalf("control: the user namespaces bound before the move are not both containers': %v (t1 %s, t2 %s)", us0, t1, t2)
	}

	// The box has learned the container by the move: whether the kernel made these itself depends on who
	// talked to whom, so they are made here, as an answer would have, and read back (the control).
	ll1 := eui64LL(t, mac1)
	seedNeighbour(l.b.NS, ipv4, old4, "ctnet-apps", mac1)
	seedNeighbour(l.b.NS, ipv6, old6, "ctnet-apps", mac1)
	seedNeighbour(l.b.NS, ipv6, ll1, "ctnet-apps", mac1)
	if neighbour(l.b.NS, ipv4, old4, "ctnet-apps") != mac1 || neighbour(l.b.NS, ipv6, old6, "ctnet-apps") != mac1 || neighbour(l.b.NS, ipv6, ll1, "ctnet-apps") != mac1 {
		t.Fatalf("control: the box's entries for the container were not made")
	}

	// The move.
	x := l.b.Begin()
	x.Set("/container", t1, obj{"network": "apps2", "address": new4, "address6": new6})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the move: %s\n%s", r.Status, r.raw)
	}
	var st obj
	deadline := time.Now().Add(120 * time.Second)
	for {
		st = l.cstatus(t1)
		if st["state"] == "running" && pidOf(t1) != pid1 {
			break
		}
		if time.Now().After(deadline) {
			l.dump()
			t.Fatalf("t1 is not running on the second network after 2m: %v", st)
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("t1's status after the move: %v", st)
	pid1b, end1b := pidOf(t1), endOf(t1)
	t.Logf("after: t1 pid %s host end %s netns %s", pid1b, end1b, ctNetNS(pid1b))
	// (A namespace's inode number is reused as soon as the old one is freed, so it says nothing here.)
	if pid1b == pid1 {
		t.Errorf("t1 did not restart (pid %s)", pid1b)
	}
	// Inside: the new addresses and routes, none of the old.
	a, r4, r6 = inside(t1)
	if !strings.Contains(a, new4) || !strings.Contains(a, new6) {
		t.Errorf("the new addresses aren't on eth0:\n%s", a)
	}
	if strings.Contains(a, old4) || strings.Contains(a, old6) || strings.Contains(a, "192.0.2.") || strings.Contains(a, "2001:db8:1:") {
		t.Errorf("an address of the old network is still on eth0:\n%s", a)
	}
	if !strings.Contains(r4, "default via "+ctApps2GW4) || strings.Contains(r4, "192.0.2.") {
		t.Errorf("IPv4 routes inside after the move:\n%s", r4)
	}
	if !strings.Contains(r6, "2001:db8:3::/64") || strings.Contains(r6, "2001:db8:1:") {
		t.Errorf("IPv6 routes inside after the move:\n%s", r6)
	}
	br2LL := ""
	for _, ad := range l.b.NS.Addrs("ctnet-apps2") {
		if strings.HasPrefix(ad, "fe80:") {
			br2LL = strings.Split(ad, "/")[0]
		}
	}
	if br2LL == "" || !strings.Contains(r6, "default via "+br2LL) {
		t.Errorf("the IPv6 default route inside isn't via the second bridge's link-local %q:\n%s", br2LL, r6)
	}
	// The host end is on the second bridge and the first has not kept a port, a table entry or a name for it.
	if m, _ := l.b.NS.LinkJSON(end1b)["master"].(string); m != "ctnet-apps2" {
		t.Errorf("t1's host end %s is on %q, not ctnet-apps2", end1b, m)
	}
	if got := enslaved(t, l.b.NS, "ctnet-apps"); contains(got, end1) || contains(got, end1b) || !contains(got, end2) {
		t.Errorf("ctnet-apps holds %v after the move: t1's host end is still there, or t2's is gone", got)
	}
	if p := fdbPort(t, l.b.NS, "ctnet-apps", mac1); p != "" {
		t.Errorf("the first bridge's table still has t1's MAC on %q", p)
	}
	if p := fdbPort(t, l.b.NS, "ctnet-apps2", mac1); p != end1b {
		t.Errorf("the second bridge's table has t1's MAC on %q, not on %s", p, end1b)
	}
	if got := neighbour(l.b.NS, ipv4, old4, "ctnet-apps"); got != "" {
		t.Errorf("the box keeps a neighbour entry for the old address %s on the first bridge: %s", old4, got)
	}
	if got := neighbour(l.b.NS, ipv6, old6, "ctnet-apps"); got != "" {
		t.Errorf("the box keeps a neighbour entry for the old address %s on the first bridge: %s", old6, got)
	}
	if got := neighbour(l.b.NS, ipv6, ll1, "ctnet-apps"); got != "" {
		t.Errorf("the box keeps a neighbour entry for the old link-local %s on the first bridge: %s", ll1, got)
	}
	// The firewall: chains for the new address, nothing of the old, t2's as it was.
	rs := nftRuleset(t, l.b.NS)
	for _, s := range []string{old4, old6} {
		if strings.Contains(rs, s) {
			t.Errorf("the ruleset still holds %s after the move", s)
		}
	}
	for _, s := range []string{new4, new6, "192.0.2.11", "2001:db8:1::11"} {
		if !strings.Contains(rs, s) {
			t.Errorf("the ruleset has no %s after the move", s)
		}
	}
	if end1b != end1 && strings.Contains(rs, "ctsrc_"+end1+" ") {
		t.Errorf("the old host end's chain %s is still in the ruleset", end1)
	}
	// The namespaces: the old one unbound and none left behind.
	ns1s, us1s := ctNetnsFiles(t)
	if len(ns1s) != len(ns0) || len(us1s) != len(us0) {
		t.Errorf("namespaces bound: network %v then %v, user %v then %v", ns0, ns1s, us0, us1s)
	}
	// The zone followed: through APPS2 there is no policy, so no way out; with one, a way. The container
	// left in APPS keeps its way throughout.
	for _, f := range both {
		if probe(t1, f) {
			t.Errorf("%s: t1 reaches the WAN host from its new zone with no policy from APPS2: the old zone's policy still applies", f.name)
		}
		if !probe(t2, f) {
			t.Errorf("%s: control: t2, left on the first network, lost its way out", f.name)
		}
	}
	// The source check follows: the old address is forged now, the new one its own.
	mac2 := bridgeMAC(t, l, "ctnet-apps2")
	for _, f := range both {
		gw := f.pick(ctApps2GW4, ctApps2GW6)
		oldA, newA := f.pick(old4, old6), f.pick(new4, new6)
		verb := f.pick("ping4", "ping6")
		proto := f.pick("icmp", "icmp6")
		before := ctsrcDrops(t, l, end1b)
		stopEnd := capText(t, l.b.NS, end1b, proto+" and src "+oldA)
		stopBr := capText(t, l.b.NS, "ctnet-apps2", proto+" and src "+oldA)
		l.rawsend(t1, "-c", "4", "-m", mac2, verb, oldA, gw)
		time.Sleep(400 * time.Millisecond)
		arrived, passed := strings.Count(stopEnd(), oldA+" >"), strings.Count(stopBr(), oldA+" >")
		if arrived < 4 || passed != 0 || ctsrcDrops(t, l, end1b)-before != arrived {
			t.Errorf("%s: the old address as a source: %d arrived at the host end, %d reached the bridge, %d counted dropped", f.name, arrived, passed, ctsrcDrops(t, l, end1b)-before)
		}
		stopBr = capText(t, l.b.NS, "ctnet-apps2", proto+" and src "+newA)
		l.rawsend(t1, "-c", "4", "-m", mac2, verb, newA, gw)
		time.Sleep(400 * time.Millisecond)
		if got := strings.Count(stopBr(), newA+" >"); got < 4 {
			t.Errorf("%s: control: only %d of 4 echo requests from the new address reached the bridge", f.name, got)
		}
	}
	x = l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "APPS2", "to": "WAN", "default-action": "accept"})
	x.commitAcked()
	for _, f := range both {
		f := f
		eventually(t, 15*time.Second, f.name+": t1 reaches the WAN host once APPS2 has a policy", func() bool { return probe(t1, f) })
	}
	// t2 was not restarted by any of it.
	if pidOf(t2) != pid2 || endOf(t2) != end2 {
		t.Errorf("t2 was disturbed: pid %s then %s, host end %s then %s", pid2, pidOf(t2), end2, endOf(t2))
	}

	// Off every network: loopback only, and the host end, its chains and the namespaces are gone.
	x = l.b.Begin()
	x.Set("/container", t1, obj{"network": nil, "address": nil, "address6": nil})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("taking t1 off its network: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 120*time.Second, "t1 runs with loopback only", func() bool {
		st := l.cstatus(t1)
		if st["state"] != "running" || pidOf(t1) == pid1b {
			return false
		}
		a, _ := l.exec(t1, "ip", "-o", "addr")
		return a != "" && !strings.Contains(a, "eth0")
	})
	if l.b.NS.Has(end1b) {
		t.Errorf("t1's host end %s is still there with no network", end1b)
	}
	if got := enslaved(t, l.b.NS, "ctnet-apps2"); len(got) != 0 {
		t.Errorf("ctnet-apps2 still has ports with no container on it: %v", got)
	}
	rs = nftRuleset(t, l.b.NS)
	if strings.Contains(rs, "ctsrc_"+end1b+" ") || strings.Contains(rs, new4) || strings.Contains(rs, new6) {
		t.Errorf("the ruleset still has t1's source check with no network:\n%s", rs)
	}
	// crun makes the loopback-only namespace itself, so t1 has none of ours bound: t2's only.
	// (Other runs on this VM may have left user namespace files of their own, from a box killed without
	// its teardown, so the count is against the one before and the files are named by container.)
	if ns, us := ctNetnsFiles(t); len(ns) != 1 || len(us) != len(us0)-1 || !hasID(ns, t2) || !hasID(us, t2) || hasID(us, t1) {
		t.Errorf("namespaces bound with t1 off the network: network %v, user %v (user was %v)", ns, us, us0)
	}
	if p := fdbPort(t, l.b.NS, "ctnet-apps2", mac1); p != "" {
		t.Errorf("the second bridge's table keeps t1's MAC on %q", p)
	}

	// Row removed: nothing of it anywhere, t2 still running.
	x = l.b.Begin()
	x.Del("/container", t1)
	x.commitAcked()
	eventually(t, 60*time.Second, "t1 is gone", func() bool {
		m, _ := filepath.Glob("/sys/fs/cgroup/flintwall-containers/*" + t1 + "*")
		return len(m) == 0
	})
	if ns, us := ctNetnsFiles(t); len(ns) != 1 || len(us) != len(us0)-1 || !hasID(ns, t2) || !hasID(us, t2) || hasID(us, t1) {
		t.Errorf("namespaces bound after t1's row is removed: network %v, user %v (user was %v)", ns, us, us0)
	}
	if st := l.cstatus(t2); st["state"] != "running" || pidOf(t2) != pid2 {
		t.Errorf("t2 after t1's removal: %v", st["state"])
	}
	out, _ = l.b.NS.Try("ip", "-o", "link")
	for _, ln := range strings.Split(out, "\n") {
		if strings.Contains(ln, "container/") && !strings.Contains(ln, end2) {
			t.Errorf("a host end that isn't t2's is left: %s", ln)
		}
	}
}

// nftRuleset is the whole ruleset in the box's namespace, from nft.
func nftRuleset(t testing.TB, n *NS) string {
	t.Helper()
	out, err := n.Try("nft", "list", "ruleset")
	if err != nil {
		t.Fatalf("nft list ruleset: %v\n%s", err, out)
	}
	return out
}
