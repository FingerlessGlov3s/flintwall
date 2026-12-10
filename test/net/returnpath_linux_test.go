//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// managedTable finds a return table's number, from the kernel view. Its contents are then read
// from the kernel by that number.
func managedTable(t *testing.T, b *Box, name string) string {
	t.Helper()
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		if r["name"] == name {
			if r["kind"] != "managed" || r["read-only"] != true {
				t.Errorf("%s should be read-only: %v", name, r)
			}
			return strconv.Itoa(num(r["id"]))
		}
	}
	return ""
}

func generatedRules(t *testing.T, b *Box, f family) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range b.NS.rules(f) {
		if r["protocol"] == "240" {
			out = append(out, r)
		}
	}
	return out
}

// With one WAN, nothing appears: no table, no rule, no route. With a second default route the whole
// thing appears, on both families, ahead of every user rule, and goes again with it (D-74).
func TestReturnPathCompiles(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/ip/settings/interface", obj{"interface": w2.dev, "routed-prefix": []string{"192.0.2.128/25"}})
	x.Add("/ipv6/settings/interface", obj{"interface": w2.dev, "routed-prefix": []string{"2001:db8:b0::/48"}})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
	}
	before := x.Add("/routing/rule", obj{"before-vrf": true, "src-address": "198.51.100.128/25", "action": "blackhole"})
	x.Commit()
	nothing := func(what string) {
		t.Helper()
		if name := managedTable(t, b, "return-"+w1.dev+"-ipv4"); name != "" {
			t.Errorf("%s: a managed table: %s", what, name)
		}
		if rules := generatedRules(t, b, ipv6); len(rules) != 0 {
			t.Errorf("%s: a generated rule: %v", what, rules)
		}
		if rules := generatedRules(t, b, ipv4); len(rules) != 1 {
			t.Errorf("%s: a generated rule, with only one of ours: %v", what, rules)
		}
		for _, f := range both {
			if got := b.NS.IP(f.flag, "route", "show", "table", "all"); strings.Contains(got, "4294967295") {
				t.Errorf("%s: a terminal: %s", what, got)
			}
		}
		st := b.Status("/ip/settings/interface", w2.dev)
		if !strings.HasPrefix(fmt.Sprint(st["effective-return-path"]), "routes") {
			t.Errorf("%s: status: %v", what, st)
		}
	}
	nothing("one WAN")
	// A second one, and it all appears.
	x = b.Begin()
	second := map[int]string{}
	for _, f := range both {
		second[f.v] = x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
	}
	r := x.Commit()
	because := 0
	for _, p := range r.Plan {
		if p.Because != "" && (p.Subsystem == "routes" || p.Subsystem == "rules") {
			because++
		}
	}
	if because == 0 {
		t.Errorf("nothing in the plan says why these appeared: %s", r)
	}
	for _, f := range both {
		for _, l := range []*wanLink{w1, w2} {
			name := "return-" + l.dev + "-" + f.name
			id := managedTable(t, b, name)
			if id == "" {
				t.Fatalf("no table %s: %v", name, b.Rows("/rest/routing/table?view=kernel"))
			}
			got := b.NS.route(f, id, "default", 1000)
			if got == nil || got["gateway"] != l.gw(f) || got["dev"] != l.dev {
				t.Errorf("%s: its default: %v", name, b.NS.routes(f, id))
			}
			hole := b.NS.route(f, id, "default", 4294967295)
			if hole == nil || hole["type"] != "blackhole" {
				t.Errorf("%s: its terminal: %v", name, b.NS.routes(f, id))
			}
			// The rule to it, by fwmark, from the kernel, ahead of everyone.
			found := false
			for _, rule := range b.NS.rules(f) {
				if show(rule["table"]) == id && rule["fwmark"] != nil {
					found = true
					if show(rule["fwmask"]) != "0xff000" {
						t.Errorf("%s's rule isn't in the routing mark's field: %v", name, rule)
					}
					if p := num(rule["priority"]); p < 1000 || p > 1999 {
						t.Errorf("%s's rule is at %v, outside the return path's 1000 to 1999 (A-40)", name, rule["priority"])
					}
				}
			}
			if !found {
				t.Errorf("no rule for %s: %v", name, b.NS.rules(f))
			}
		}
		// The source rules: main without its default, then the table, in that order, ahead of a
		// before-vrf rule of the user's.
		prefix := f.pick("192.0.2.128/25", "2001:db8:b0::/48")
		var seq []string
		for _, rule := range b.NS.rules(f) {
			if show(rule["src"])+"/"+show(rule["srclen"]) == prefix {
				seq = append(seq, show(rule["priority"])+" "+show(rule["table"])+" "+show(rule["suppress_prefixlen"]))
			}
		}
		id := managedTable(t, b, "return-"+w2.dev+"-"+f.name)
		if len(seq) != 2 || !strings.HasSuffix(seq[0], "main 0") || !strings.Contains(seq[1], " "+id+" ") {
			t.Errorf("%s: the source rules for %s: %v, table %s", f.name, prefix, seq, id)
		}
	}
	if st := b.Status("/routing/rule", before); num(strings.Fields(fmt.Sprint(st["kernel-preference"]))[1]) <= 199 {
		t.Errorf("a user's rule isn't behind the generated ones: %v", st)
	}
	// Shown read-only, and a write has nothing to find.
	userPref := num(strings.Fields(fmt.Sprint(b.Status("/routing/rule", before)["kernel-preference"]))[1])
	generated, own := 0, 0
	for _, row := range b.Rows("/rest/routing/rule?view=kernel") {
		if row["origin"] == "generated" {
			generated++
			if row["read-only"] != true || row["because"] == "" {
				t.Errorf("a generated rule: %v", row)
			}
			// The box's own addresses' rules (A-785) are behind the user's (A-792).
			if strings.Contains(fmt.Sprint(row["because"]), "own address") {
				own++
				if num(row["preference"]) <= userPref || num(row["preference"]) >= 32766 {
					t.Errorf("an own address's rule isn't behind the user's, at %d, and ahead of main: %v", userPref, row)
				}
			}
		}
	}
	// A mark and an output rule per interface and family, two source rules per prefix, and two per
	// address of the box's own on an interface with a default, wan1's and wan2's of each family (A-785).
	if generated != 20 || own != 8 {
		t.Errorf("%d generated rules, %d of them for the box's own addresses: %v", generated, own, b.Rows("/rest/routing/rule?view=kernel"))
	}
	if rows := b.Rows("/rest/routing/rule"); len(rows) != 1 {
		t.Errorf("generated rules aren't rows, and there are %d: %v", len(rows), rows)
	}
	x = b.Begin()
	if code, _ := b.do("POST", "/rest/routing/table", x.id, obj{"name": "return-wan9-ipv4"}); code < 400 {
		st := x.commitAcked()
		if st.Status != "rejected" || !st.hasProblem("E-TABLE-MANAGED", "error") {
			t.Errorf("a row took a managed table's name: %s", st)
		}
	}
	st := b.Status("/ip/settings/interface", w2.dev)
	if !strings.HasPrefix(fmt.Sprint(st["effective-return-path"]), "same-interface") || !strings.Contains(fmt.Sprint(st["return-table"]), w2.gw4) {
		t.Errorf("status: %v", st)
	}
	// Numbers hold: gone and back, a table and a mark are the same.
	id2 := managedTable(t, b, "return-"+w2.dev+"-ipv4")
	var mark string
	for _, rule := range b.NS.rules(ipv4) {
		if show(rule["table"]) == id2 && rule["fwmark"] != nil {
			mark = show(rule["fwmark"])
		}
	}
	x = b.Begin()
	x.Del("/ip/route", second[4])
	x.Del("/ipv6/route", second[6])
	x.Commit()
	nothing("back to one WAN")
	x = b.Begin()
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
	}
	x.Commit()
	if got := managedTable(t, b, "return-"+w2.dev+"-ipv4"); got != id2 {
		t.Errorf("the table's number moved: %s, then %s", id2, got)
	}
	found := ""
	for _, rule := range b.NS.rules(ipv4) {
		if show(rule["table"]) == id2 && rule["fwmark"] != nil {
			found = show(rule["fwmark"])
		}
	}
	if found != mark {
		t.Errorf("the mark moved: %s, then %s", mark, found)
	}

}

// The tables are kept current, on both families: a gateway changes, a link goes and comes back,
// and what a router advertises is followed, none of it needing a commit but the first.
func TestReturnTablesAreKeptCurrent(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/ip/settings/interface", obj{"interface": w2.dev})
	x.Add("/ipv6/settings/interface", obj{"interface": w2.dev})
	rows := map[int]string{}
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
		rows[f.v] = x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
	}
	x.Commit()
	for _, f := range both {
		id := managedTable(t, b, "return-"+w2.dev+"-"+f.name)
		// A new gateway, by commit: replaced where it is, with the terminal never moved.
		next := f.pick("198.51.100.35", "2001:db8:102::35")
		stop := watchRouting(t, b.NS)
		x := b.Begin()
		x.Set(f.route(), rows[f.v], obj{"gateway": []string{next}})
		x.Commit()
		lines := stop()
		if got := b.NS.route(f, id, "default", 1000); got == nil || got["gateway"] != next {
			t.Errorf("%s: the table follows the gateway: %v", f.name, b.NS.routes(f, id))
		}
		for _, l := range lines {
			if strings.Contains(l, "4294967295") {
				t.Errorf("%s: the terminal was touched: %q", f.name, l)
			}
		}
		x = b.Begin()
		x.Set(f.route(), rows[f.v], obj{"gateway": []string{w2.gw(f)}})
		x.Commit()
		// The link goes. The kernel takes the default, and the terminal stays, as it's on no link.
		b.NS.IP("link", "set", w2.dev, "down")
		eventually(t, 10*time.Second, f.name+": the default goes with the link", func() bool { return !hasRoute(b.NS, f, id, "default", 1000) })
		if !hasRoute(b.NS, f, id, "default", 4294967295) {
			t.Errorf("%s: the terminal should stay with the link down", f.name)
		}
		if st := b.Status(f.pick("/ip/settings/interface", "/ipv6/settings/interface"), w2.dev); !strings.Contains(fmt.Sprint(st["return-table"]), "only its blackhole") {
			t.Errorf("%s: status says it's only a blackhole: %v", f.name, st)
		}
		b.NS.IP("link", "set", w2.dev, "up")
		eventually(t, 15*time.Second, f.name+": back with the link, with no commit", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })
	}
	// What a router advertises: a kernel route in main with its own protocol. No row names it.
	x = b.Begin()
	x.Del("/ipv6/route", rows[6])
	x.Commit()
	if got := managedTable(t, b, "return-"+w2.dev+"-ipv6"); got == "" {
		t.Fatalf("the interface still has its IPv4 default, so its tables stay")
	} else if hasRoute(b.NS, ipv6, got, "default", 1000) {
		t.Errorf("with no IPv6 default there's nothing to copy: %v", b.NS.routes(ipv6, got))
	}
	id6 := managedTable(t, b, "return-"+w2.dev+"-ipv6")
	b.NS.IP("-6", "route", "add", "default", "via", "fe80::2", "dev", w2.dev, "proto", "ra", "metric", "1024")
	eventually(t, 15*time.Second, "the advertised router is copied", func() bool {
		got := b.NS.route(ipv6, id6, "default", 1000)
		return got != nil && got["gateway"] == "fe80::2" && got["dev"] == w2.dev
	})
	b.NS.IP("-6", "route", "replace", "default", "via", "fe80::3", "dev", w2.dev, "proto", "ra", "metric", "1024")
	eventually(t, 15*time.Second, "a new one is followed", func() bool {
		got := b.NS.route(ipv6, id6, "default", 1000)
		return got != nil && got["gateway"] == "fe80::3"
	})
	b.NS.IP("-6", "route", "del", "default", "via", "fe80::3", "dev", w2.dev, "proto", "ra", "metric", "1024")
	eventually(t, 15*time.Second, "and one going leaves the blackhole", func() bool { return !hasRoute(b.NS, ipv6, id6, "default", 1000) })
	// A WAN found only from what a router advertises counts too: this is what makes it two.
	x = b.Begin()
	x.Del("/ip/route", rows[4])
	x.Commit()
	if got := managedTable(t, b, "return-"+w2.dev+"-ipv4"); got != "" {
		t.Errorf("with one default route left, nothing is compiled: %s", got)
	}
	b.NS.IP("-6", "route", "add", "default", "via", "fe80::4", "dev", w2.dev, "proto", "ra", "metric", "1024")
	eventually(t, 15*time.Second, "the advertised default makes it two", func() bool {
		id := managedTable(t, b, "return-"+w2.dev+"-ipv6")
		if id == "" {
			return false
		}
		got := b.NS.route(ipv6, id, "default", 1000)
		return got != nil && got["gateway"] == "fe80::4"
	})
	// That router goes away, as a dead WAN's does. Its table holds, with only its blackhole, and the
	// rule to it stays, or replies still marked for it would leave by the other WAN.
	id := managedTable(t, b, "return-"+w2.dev+"-ipv6")
	var settings string
	for _, r := range b.Rows("/rest/ipv6/settings/interface") {
		if r["interface"] == w2.dev {
			settings = r["id"].(string)
		}
	}
	x = b.Begin()
	x.Set("/ipv6/settings/interface", settings, obj{"accept-ra": "2"})
	x.Commit()
	b.NS.IP("-6", "route", "del", "default", "via", "fe80::4", "dev", w2.dev, "proto", "ra", "metric", "1024")
	eventually(t, 15*time.Second, "the default goes from the table", func() bool { return !hasRoute(b.NS, ipv6, id, "default", 1000) })
	time.Sleep(time.Second)
	if !hasRoute(b.NS, ipv6, id, "default", 4294967295) {
		t.Errorf("a WAN whose router went away should keep its blackhole: %v", b.NS.routes(ipv6, id))
	}
	found := false
	for _, rule := range b.NS.rules(ipv6) {
		found = found || show(rule["table"]) == id
	}
	if !found {
		t.Errorf("a WAN whose router went away should keep its rule: %v", b.NS.rules(ipv6))
	}
	// A restart doesn't forget, with the kernel holding nothing to say it's a WAN.
	b.Kill()
	b.Start()
	time.Sleep(time.Second)
	if got := managedTable(t, b, "return-"+w2.dev+"-ipv6"); got != id {
		t.Errorf("after a restart its table is %q, not %q", got, id)
	}
	// With nothing left to learn from, it's no WAN any more, and nothing is compiled. The pass after
	// the commit that turns accept_ra off is what has it go (A-1696), so the limit is under the 5 s a read
	// of the learned defaults may stand for: a table that only goes once a read from before the commit
	// ages out fails here.
	x = b.Begin()
	x.Set("/ipv6/settings/interface", settings, obj{"accept-ra": "0"})
	x.Commit()
	eventually(t, 4*time.Second, "it stops being a WAN once it can't learn one", func() bool { return managedTable(t, b, "return-"+w2.dev+"-ipv6") == "" })
}

// nftOn loads a hand-written ruleset: what M5's compiler will write.
func nftOn(t *testing.T, n *NS, ruleset string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", n.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s\n%s", err, out, ruleset)
	}
}

// Real traffic at the route and rule level. A hand-written mark stands for M5's connection mark,
// and T-RETURN-* proper is at M5. A reply that takes the wrong WAN really fails, and a pass needs
// the server's own token. With no mark it leaves by the default route, which is the control.
func TestReturnPathCarriesReplies(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			srv := newNS(t, "srv")
			veth(t, b.NS, "lan0", srv, "s0")
			srvAddr, lanAddr, plen := f.pick("192.0.2.50", "2001:db8:c0::50"), f.pick("192.0.2.1", "2001:db8:c0::1"), f.pick("/24", "/64")
			srv.IP(f.flag, "addr", "add", srvAddr+plen, "dev", "s0")
			srv.IP(f.flag, "route", "add", "default", "via", lanAddr)
			// The far side can reach the server through the box.
			w2.NS.IP(f.flag, "route", "add", srvAddr, "via", w2.addr(f))
			b.Start()
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, lanAddr+plen, "lan0"))
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
			// The other family's defaults too, so its tables are there as they would be.
			other := ipv6
			if f.v == 6 {
				other = ipv4
			}
			x.Add(other.route(), obj{"dst-address": other.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(other)}})
			x.Commit()
			serve(t, srv, "tcp", ":7000", "server")
			id := managedTable(t, b, "return-"+w2.dev+"-"+f.name)
			var mark string
			for _, rule := range b.NS.rules(f) {
				if show(rule["table"]) == id && rule["fwmark"] != nil {
					mark = show(rule["fwmark"])
				}
			}
			if mark == "" {
				t.Fatalf("no mark in the kernel for table %s", id)
			}
			addr := joinPort(srvAddr, 7000)
			src := farIP(f)
			wrong := pcapCount(t, b.NS, w1.dev, f.pick("ip", "ip6")+" src "+srvAddr)
			if got := ask(t, w2.NS, "tcp", addr, src, 0); got != "" {
				t.Fatalf("with no mark, the reply should have left by the other WAN and been lost, and %q answered", got)
			}
			if n := wrong(); n == 0 {
				t.Fatalf("the control: the reply should have left by WAN1, and the capture saw none")
			}
			// Mark replies from this server as if the connection had come in on WAN2.
			fam := f.pick("ip", "ip6")
			nftOn(t, b.NS, fmt.Sprintf(`table inet ret {
				chain pre { type filter hook prerouting priority mangle; policy accept;
					%s saddr %s tcp sport 7000 meta mark set meta mark & 0xfff00fff | %s
				}
			}`, fam, srvAddr, mark))
			right := pcapCount(t, b.NS, w2.dev, fam+" src "+srvAddr)
			wrong = pcapCount(t, b.NS, w1.dev, fam+" src "+srvAddr)
			if got := ask(t, w2.NS, "tcp", addr, src, 0); got != "server" {
				t.Errorf("with the mark, the server's answer should get back: %q", got)
			}
			if n := right(); n == 0 {
				t.Errorf("nothing left by WAN2")
			}
			if n := wrong(); n != 0 {
				t.Errorf("%d packets left by WAN1", n)
			}
			// WAN2 dies with the server still answering. It's dropped, and doesn't leak out of WAN1.
			nftOn(t, b.NS, fmt.Sprintf(`table inet ret2 {
				chain pre { type filter hook prerouting priority mangle; policy accept;
					%s saddr %s udp dport 7600 meta mark set meta mark & 0xfff00fff | %s
				}
			}`, fam, srvAddr, mark))
			target := joinPort(src, 7600)
			leak := pcapCount(t, b.NS, w1.dev, fam+" src "+srvAddr+" and udp port 7600")
			b.NS.IP("link", "set", w2.dev, "down")
			eventually(t, 10*time.Second, "the table's default is gone", func() bool { return !hasRoute(b.NS, f, id, "default", 1000) })
			sendFrom(t, srv, target, 100, 200, 1).Wait()
			if n := leak(); n != 0 {
				t.Errorf("%d leaked out of WAN1 with WAN2 dead", n)
			}
			// With the blackhole removed, the same leak shows, so the test can detect it.
			b.Kill()
			b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", id, "metric", "4294967295")
			leak = pcapCount(t, b.NS, w1.dev, fam+" src "+srvAddr+" and udp port 7600")
			sendFrom(t, srv, target, 100, 200, 1).Wait()
			if n := leak(); n == 0 {
				t.Errorf("with no blackhole nothing leaked, so this can't detect one")
			} else {
				t.Logf("control: %d leaked with no blackhole", n)
			}
			// A restart puts the terminal back, from nothing but the kernel and the record.
			b.Start()
			eventually(t, 15*time.Second, "the terminal is back", func() bool { return hasRoute(b.NS, f, id, "default", 4294967295) })
			b.NS.IP("link", "set", w2.dev, "up")
			eventually(t, 15*time.Second, "the default is back with the link", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })
			// The router's own answers, as for a service on it. Output needs its own route chain.
			nftOn(t, b.NS, fmt.Sprintf(`table inet ret3 {
				chain out { type route hook output priority mangle; policy accept;
					%s saddr %s tcp sport 7001 meta mark set meta mark & 0xfff00fff | %s
				}
			}`, fam, w2.addr(f), mark))
			serve(t, b.NS, "tcp", joinPort(w2.addr(f), 7001), "router")
			right = pcapCount(t, b.NS, w2.dev, fam+" src "+w2.addr(f)+" and tcp port 7001")
			wrong = pcapCount(t, b.NS, w1.dev, fam+" src "+w2.addr(f)+" and tcp port 7001")
			if got := ask(t, w2.NS, "tcp", joinPort(w2.addr(f), 7001), src, 0); got != "router" {
				t.Errorf("the router's own answer on WAN2's address: %q", got)
			}
			if n := right(); n == 0 {
				t.Errorf("nothing of the router's left by WAN2")
			}
			if n := wrong(); n != 0 {
				t.Errorf("%d of the router's left by WAN1", n)
			}
		})
	}
}

// A LAN numbered from WAN2's prefix leaves by WAN2, and still reaches local networks. Each of the
// two rules is needed, and that's shown by taking each away (D-75). Prefix delegation is at M7, so
// the prefix comes from config here.
func TestRoutedPrefixLeavesByItsWAN(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			host, other := newNS(t, "host"), newNS(t, "other")
			veth(t, b.NS, "lan0", host, "h0")
			veth(t, b.NS, "lan1", other, "o0")
			hostAddr, otherAddr := f.pick("192.0.2.130", "2001:db8:d0:1::130"), f.pick("192.0.2.10", "2001:db8:e0::10")
			lan0, lan1 := f.pick("192.0.2.129", "2001:db8:d0:1::1"), f.pick("192.0.2.1", "2001:db8:e0::1")
			p0, p1 := f.pick("/25", "/64"), f.pick("/25", "/64")
			prefix := f.pick("192.0.2.128/25", "2001:db8:d0::/48")
			host.IP(f.flag, "addr", "add", hostAddr+p0, "dev", "h0")
			host.IP(f.flag, "route", "add", "default", "via", lan0)
			other.IP(f.flag, "addr", "add", otherAddr+p1, "dev", "o0")
			other.IP(f.flag, "route", "add", "default", "via", lan1)
			// Each ISP routes the prefix back, as WAN2's would. WAN1's would drop it as not its own.
			w2.NS.IP(f.flag, "route", "add", prefix, "via", w2.addr(f))
			b.Start()
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, lan0+p0, "lan0"))
			x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, lan1+p1, "lan1"))
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
			second := x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
			settingsIf := f.pick("/ip/settings/interface", "/ipv6/settings/interface")
			row := x.Add(settingsIf, obj{"interface": w2.dev, "routed-prefix": []string{prefix}})
			x.Commit()
			serve(t, w1.NS, "tcp", ":7000", "isp1")
			serve(t, w2.NS, "tcp", ":7000", "isp2")
			serve(t, other, "tcp", ":7001", "local")
			far := joinPort(farIP(f), 7000)
			local := joinPort(otherAddr, 7001)
			if got := ask(t, host, "tcp", far, "", 0); got != "isp2" {
				t.Errorf("the prefix should leave by WAN2: %q", got)
			}
			if got := ask(t, host, "tcp", local, "", 0); got != "local" {
				t.Errorf("a local network should stay local: %q", got)
			}
			// From another address, the default route, which is the positive control.
			if got := ask(t, other, "tcp", far, "", 0); got != "isp1" {
				t.Errorf("another network follows the default route: %q", got)
			}
			// Without the first rule, local networks are lost to the WAN. It's generated, so the
			// daemon is stopped to hold it out.
			b.Kill()
			var prefs []string
			for _, r := range b.NS.rules(f) {
				if show(r["src"])+"/"+show(r["srclen"]) == prefix {
					prefs = append(prefs, strconv.Itoa(num(r["priority"])))
				}
			}
			if len(prefs) != 2 {
				t.Fatalf("two source rules, not %v", prefs)
			}
			b.NS.IP(f.flag, "rule", "del", "pref", prefs[0])
			if got := ask(t, host, "tcp", local, "", 0); got != "" {
				t.Errorf("with no first rule, the local network should be lost: %q", got)
			}
			b.Start()
			eventually(t, 15*time.Second, "put back after a restart", func() bool { return ask(t, host, "tcp", local, "", 0) == "local" })
			// Without the prefix, it follows the default route, and WAN2's address never leaves.
			x = b.Begin()
			x.Set(settingsIf, row, obj{"routed-prefix": nil})
			x.Commit()
			if got := ask(t, host, "tcp", far, "", 0); got == "isp2" {
				t.Errorf("with no source rule it can't be WAN2: %q", got)
			}
			// Nor with one WAN, even with the prefix back: nothing is compiled.
			x = b.Begin()
			x.Set(settingsIf, row, obj{"routed-prefix": []string{prefix}})
			x.Del(f.route(), second)
			x.Commit()
			for _, r := range b.NS.rules(f) {
				if show(r["src"])+"/"+show(r["srclen"]) == prefix {
					t.Errorf("with one WAN there's a source rule: %v", r)
				}
			}
		})
	}
}

// A-785, read from traffic, on both families: with the return path on, what the box sends from an
// interface's own address leaves by that interface, whatever main's default says, as a resolver view
// sends from a VPN tunnel's address and must not leave by the WAN. The control first: with one
// default there's no return path and no such rule, and the same send from wan2's address leaves by
// main's default, wan1, so the check can see a leak. A user's rule still decides ahead of these
// (A-792): TestFirstMatchTerminates and TestRuleSelectorsSteerTraffic read that from traffic.
func TestOwnAddressLeavesByItsInterface(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
	}
	x.Commit()
	serve(t, w1.NS, "tcp", ":7000", "isp1")
	serve(t, w2.NS, "tcp", ":7000", "isp2")
	for _, f := range both {
		if got := ask(t, b.NS, "tcp", joinPort(farIP(f), 7000), w2.addr(f), 0); got != "isp1" {
			t.Errorf("%s, the control: with one default, a send from wan2's address leaves by main's default, isp1, not %q", f.name, got)
		}
	}
	x = b.Begin()
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
	}
	x.Commit()
	for _, f := range both {
		addr := joinPort(farIP(f), 7000)
		if got := ask(t, b.NS, "tcp", addr, w2.addr(f), 0); got != "isp2" {
			t.Errorf("%s: a send from wan2's own address left by %q, not wan2", f.name, got)
		}
		if got := ask(t, b.NS, "tcp", addr, w1.addr(f), 0); got != "isp1" {
			t.Errorf("%s: a send from wan1's own address left by %q, not wan1", f.name, got)
		}
		// With no source chosen, main's default decides, as before.
		if got := ask(t, b.NS, "tcp", addr, "", 0); got != "isp1" {
			t.Errorf("%s: a send with no source left by %q, not main's default, isp1", f.name, got)
		}
	}
}
