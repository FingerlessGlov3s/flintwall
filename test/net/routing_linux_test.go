//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// A first look: every route type on both families, read back from the kernel, and what each
// family does differently. T-APPLY-2's first half.
func TestRouteTypesReadBack(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/routing/table", obj{"name": "blue"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.0/25", "2001:db8:1::/48"), "gateway": []string{w.gw(f)}})
		x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.128/26", "2001:db8:2::/48"), "gateway": []string{w.gw(f) + "%" + w.dev}, "distance": 5, "routing-table": "blue"})
		x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.192/27", "2001:db8:3::/48"), "gateway": []string{w.dev}, "pref-src": w.addr(f)})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.0/26", "2001:db8:4::/48"), "type": "blackhole"})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.64/26", "2001:db8:5::/48"), "type": "unreachable"})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.128/26", "2001:db8:6::/48"), "type": "prohibit"})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.200/32", "2001:db8:7::1/128"), "gateway": []string{w.gw(f)}, "mtu": 1400, "advmss": 1300})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.201/32", "2001:db8:7::2/128"), "gateway": []string{f.pick("192.0.2.77", "2001:db8:77::1") + "%" + w.dev}, "onlink": true})
		// An address in the point-to-point form: its far end is a gateway with no shared subnet.
		x.Add("/ip/address", obj{"address": f.pick("192.0.2.100/32", "2001:db8:8::10/128"), "network": f.pick("203.0.113.250", "2001:db8:8::1"), "interface": w.dev, "no-dad": f.v == 6})
		x.Add(f.route(), obj{"dst-address": f.pick("198.18.9.0/24", "2001:db8:9::/48"), "gateway": []string{f.pick("203.0.113.250", "2001:db8:8::1")}})
	}
	r := x.Commit()
	if d := r.routingDrift(); len(d) != 0 {
		t.Errorf("drift after the commit: %v", d)
	}
	for _, f := range both {
		name := f.name
		if got := b.NS.route(f, "main", f.pick("192.0.2.0/25", "2001:db8:1::/48"), 1000); got == nil || got["gateway"] != w.gw(f) || got["dev"] != w.dev || got["protocol"] != "static" {
			t.Errorf("%s gateway route: %v", name, got)
		}
		blue := num(b.Rows("/rest/routing/table")[0]["table-id"])
		_ = blue
		tables := b.Rows("/rest/routing/table?view=kernel")
		id := ""
		for _, tb := range tables {
			if tb["name"] == "blue" {
				id = strconv.Itoa(num(tb["id"]))
				if tb["kind"] != "config" || tb["read-only"] != false {
					t.Errorf("blue in the view: %v", tb)
				}
			}
		}
		if id == "" || num(id) < 1000 {
			t.Fatalf("no number for blue: %v", tables)
		}
		if got := b.NS.route(f, id, f.pick("192.0.2.128/26", "2001:db8:2::/48"), 5000); got == nil || got["gateway"] != w.gw(f) || got["dev"] != w.dev {
			t.Errorf("%s route in a table, with its gateway on a named interface: %v, in %v", name, got, b.NS.routes(f, id))
		}
		got := b.NS.route(f, "main", f.pick("192.0.2.192/27", "2001:db8:3::/48"), 1000)
		if got == nil || got["dev"] != w.dev || got["gateway"] != nil || got["prefsrc"] != w.addr(f) {
			t.Errorf("%s interface route with pref-src: %v", name, got)
		}
		if f.v == 4 && (got == nil || got["scope"] != "link") {
			t.Errorf("an interface route has link scope: %v", got)
		}
		for _, c := range []struct{ dst, kind string }{{f.pick("203.0.113.0/26", "2001:db8:4::/48"), "blackhole"}, {f.pick("203.0.113.64/26", "2001:db8:5::/48"), "unreachable"}, {f.pick("203.0.113.128/26", "2001:db8:6::/48"), "prohibit"}} {
			if got := b.NS.route(f, "main", c.dst, 1000); got == nil || got["type"] != c.kind {
				t.Errorf("%s %s: %v", name, c.kind, got)
			}
		}
		got = b.NS.route(f, "main", f.pick("203.0.113.200", "2001:db8:7::1"), 1000)
		if got == nil {
			t.Fatalf("%s host route with metrics: %v", name, b.NS.routes(f, "main"))
		}
		if m := fmt.Sprint(got["metrics"]); !strings.Contains(m, "1400") || !strings.Contains(m, "1300") {
			t.Errorf("%s mtu and advmss: %v", name, got["metrics"])
		}
		if got := b.NS.route(f, "main", f.pick("198.18.9.0/24", "2001:db8:9::/48"), 1000); got == nil || got["gateway"] != f.pick("203.0.113.250", "2001:db8:8::1") || got["dev"] != w.dev {
			t.Errorf("%s through a point-to-point peer: %v", name, b.NS.routes(f, "main"))
		}
		got = b.NS.route(f, "main", f.pick("203.0.113.201", "2001:db8:7::2"), 1000)
		if got == nil || !strings.Contains(fmt.Sprint(got["flags"]), "onlink") {
			t.Errorf("%s onlink: %v", name, got)
		}
	}
	// Status says what the kernel says, on both families.
	for _, table := range []string{ipfam.Route4, ipfam.Route6} {
		for _, row := range b.Rows("/rest" + table) {
			st := b.Status(table, row["id"].(string))
			if st["installed"] != true || st["active"] != true || st["metric"] == nil {
				t.Errorf("%v: status %v", row, st)
			}
		}
	}
	// A route of a type that takes no gateway, and the reverse, are refused, and the control shows
	// the same commit goes through without the mistake.
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "203.0.113.240/29", "type": "blackhole", "gateway": []string{w.gw4}})
	if rep := x.CommitRaw(); rep.Status == "applied" || !rep.hasProblem("E-ROUTE-GW", "error") {
		t.Errorf("a blackhole with a gateway: %s", rep)
	}
	x = b.Begin()
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:e::/48", "gateway": []string{"fe80::1"}})
	if rep := x.CommitRaw(); rep.Status == "applied" || !rep.hasProblem("E-ROUTE-GW", "error") {
		t.Errorf("a link-local gateway with no interface: %s", rep)
	}
	x = b.Begin()
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:e::/48", "gateway": []string{"fe80::1%" + w.dev}})
	x.Commit()
	if got := b.NS.route(ipv6, "main", "2001:db8:e::/48", 1000); got == nil || got["gateway"] != "fe80::1" || got["dev"] != w.dev {
		t.Errorf("a link-local gateway with one: %v", got)
	}
}

// T-ROUTE-4: a route on a missing interface is inactive in status, and comes back with no commit.
// On IPv6, with a link-local gateway too. T-APPLY-1's routes: an interface recreated takes its
// routes with it, the plan says so, and they're back in the same pass.
func TestRoutesFollowTheirInterface(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "pa", far, "qa")
	far.IP("link", "add", "qa.7", "link", "qa", "type", "vlan", "id", "7")
	far.IP("link", "set", "qa.7", "up")
	b.Start()
	// Waiting: nothing named wanmiss exists, and no row defines it.
	x := b.Begin()
	missing4 := x.Add("/ip/route", obj{"dst-address": "192.0.2.0/24", "gateway": []string{"wanmiss"}})
	missing6 := x.Add("/ipv6/route", obj{"dst-address": "2001:db8:20::/48", "gateway": []string{"fe80::1%wanmiss"}})
	// On a VLAN that's ours, for the recreate below.
	x.Add("/interface/ethernet", obj{"default-name": "pa"})
	x.Add("/interface/vlan", obj{"name": "v7", "vlan-id": 7, "parent": "pa"})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/25", "gateway": []string{"v7"}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:21::/48", "gateway": []string{"v7"}})
	r := x.Commit()
	if r.Failed != nil {
		t.Fatalf("a route on a missing interface failed the commit: %s", r)
	}
	for _, c := range []struct {
		id  string
		f   family
		dst string
	}{{missing4, ipv4, "192.0.2.0/24"}, {missing6, ipv6, "2001:db8:20::/48"}} {
		st := b.Status(c.f.route(), c.id)
		if st["installed"] != false || st["active"] != false || st["inactive-reason"] != "interface-missing" {
			t.Errorf("%s while missing: %v", c.dst, st)
		}
		if hasRoute(b.NS, c.f, "main", c.dst, -1) {
			t.Errorf("%s is in the kernel with no interface", c.dst)
		}
	}
	// It shows as waiting, rather than nothing being said.
	if !strings.Contains(fmt.Sprint(b.Rows("/rest/system/drift")), "interface-missing") {
		t.Errorf("/system/drift doesn't say what's waiting: %v", b.Rows("/rest/system/drift"))
	}
	b.NS.IP("link", "add", "wanmiss", "type", "dummy")
	b.NS.IP("link", "set", "wanmiss", "up")
	eventually(t, 10*time.Second, "IPv4 route back with no commit", func() bool { return hasRoute(b.NS, ipv4, "main", "192.0.2.0/24", 1000) })
	eventually(t, 10*time.Second, "IPv6 route back with no commit", func() bool { return hasRoute(b.NS, ipv6, "main", "2001:db8:20::/48", 1000) })
	if st := b.Status("/ipv6/route", missing6); st["active"] != true || st["immediate-interface"] != "wanmiss" || st["immediate-gw"] != "fe80::1" {
		t.Errorf("status once it's back: %v", st)
	}
	b.NS.IP("link", "del", "wanmiss")
	eventually(t, 10*time.Second, "status follows it away", func() bool {
		return b.Status("/ip/route", missing4)["inactive-reason"] == "interface-missing"
	})
	if hasRoute(b.NS, ipv4, "main", "192.0.2.0/24", 1000) {
		t.Errorf("still in the kernel with the interface gone")
	}

	// A recreate takes routes with it, in one pass, and says why.
	x = b.Begin()
	x.Set("/interface/vlan", "v7", obj{"vlan-id": 8})
	r = x.Commit()
	because := 0
	for _, p := range r.Plan {
		if p.Subsystem == "routes" && p.Kind == "create" && strings.Contains(p.Because, "destroys it") {
			because++
		}
	}
	if because != 2 {
		t.Errorf("the plan should remake 2 routes, and say why, and %d do:\n%s", because, r)
	}
	if d := r.routingDrift(); len(d) != 0 {
		t.Errorf("something was left to a later pass: %v", d)
	}
	for _, f := range both {
		if !hasRoute(b.NS, f, "main", f.pick("203.0.113.0/25", "2001:db8:21::/48"), 1000) {
			t.Errorf("%s route through the recreated VLAN: %v", f.name, b.NS.routes(f, "main"))
		}
	}
}

// A commit with nothing to do with routing changes no route or rule: read from ip monitor, and the
// kernel's own dump. The control shows monitor would have seen it.
func TestUnrelatedCommitLeavesRoutingAlone(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/routing/table", obj{"name": "kill"})
	x.Add("/routing/check", obj{"name": "c1", "target": farIP(ipv4), "gateway": w2.gw4, "source-interface": w2.dev, "interval": "1s", "fail-threshold": 2, "recover-threshold": 1})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "distance": 20})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.dev}, "routing-table": "kill"})
		x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.0/24", "2001:db8:30::/48"), "gateway": []string{w1.dev}, "pref-src": w1.addr(f)})
		x.Add("/routing/rule", obj{"src-address": f.pick("192.0.2.0/24", "2001:db8:30::/48"), "action": "lookup-only-in-table", "table": "kill"})
		// Everything a read-back could get wrong, so a comparison that's never equal shows.
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.0/25", "2001:db8:32::/48"), "gateway": []string{w1.gw(f), w2.gw(f)}, "weight": []int{3, 1}})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.128/26", "2001:db8:33::/48"), "gateway": []string{f.pick("192.0.2.77", "2001:db8:77::1") + "%" + w1.dev}, "onlink": true})
		x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.192/26", "2001:db8:34::/48"), "gateway": []string{w1.gw(f)}, "mtu": 1400, "advmss": 1300})
		x.Add(f.route(), obj{"dst-address": f.pick("198.18.0.0/24", "2001:db8:35::/48"), "type": "unreachable"})
		if f.v == 4 {
			// A gateway and an interface in one route, which IPv6 refuses, and validation with it.
			x.Add("/ip/route", obj{"dst-address": "198.18.1.0/24", "gateway": []string{w1.gw4, w2.dev}})
		}
		x.Add("/routing/rule", obj{"family": f.name, "ip-protocol": "tcp", "dst-port": "0080-0080", "src-port": "1000-2000", "table": "kill"})
		x.Add("/routing/rule", obj{"family": f.name, "uid-range": "01-02", "routing-mark": "settled", "table": "kill", "tos": 16})
	}
	x.Commit()
	// Let it all settle, including the check.
	eventually(t, 10*time.Second, "nothing left to do", func() bool {
		a := b.routeSettled()
		time.Sleep(700 * time.Millisecond)
		return a == b.routeSettled()
	})
	before := b.NS.routeDump()
	stop := watchRouting(t, b.NS)
	unrelated := []func(*Tx) string{
		func(x *Tx) string { x.Add("/interface/loopback", obj{"name": "un0"}); return "add a loopback" },
		func(x *Tx) string { x.Set("/system/identity", "", obj{"name": "elsewhere"}); return "rename the box" },
		func(x *Tx) string {
			x.Add("/ip/address", obj{"address": "192.0.2.200/32", "interface": "un0"})
			return "add an address on it"
		},
		func(x *Tx) string { x.Add("/interface/wireguard", obj{"name": "un1"}); return "add a tunnel" },
		func(x *Tx) string { x.Set("/ip/settings", "", obj{"icmp-rate-limit": 500}); return "a setting" },
		func(x *Tx) string { x.Add("/routing/table", obj{"name": "unused"}); return "a table nothing uses" },
	}
	for _, f := range unrelated {
		x := b.Begin()
		what := f(x)
		r := x.Commit()
		if r.Touches("rules") || r.Touches("checks") {
			t.Errorf("%s: the plan touches routing: %s", what, r)
		}
		for _, p := range r.Plan {
			if p.Subsystem == "routes" && p.Object != "table names" {
				t.Errorf("%s: the plan touches a route: %+v", what, p)
			}
		}
	}
	got := stop()
	var other []string
	for _, l := range got {
		// What the kernel does itself for what these commits add isn't routing's doing.
		if !strings.Contains(l, "un0") && !strings.Contains(l, "un1") && !strings.Contains(l, "192.0.2.200") {
			other = append(other, l)
		}
	}
	if len(other) != 0 {
		t.Errorf("unrelated commits disturbed routing: %q", other)
	}
	after := b.NS.routeDump()
	beforeLines, afterLines := strings.Split(before, "\n"), strings.Split(after, "\n")
	for _, l := range beforeLines {
		if !slices.Contains(afterLines, l) {
			t.Errorf("gone from the kernel: %q", l)
		}
	}
	// The control: a change that is about routing does show up, on the same monitor.
	stop = watchRouting(t, b.NS)
	x = b.Begin()
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:31::/48", "type": "blackhole"})
	x.Commit()
	if got := stop(); !strings.Contains(strings.Join(got, "\n"), "2001:db8:31::/48") {
		t.Errorf("the control didn't show on the monitor: %q", got)
	}
}

// routeSettled is a fingerprint of everything that would change if a pass still had work to do.
func (b *Box) routeSettled() string {
	return b.NS.routeDump()
}

// Drift: a route, a terminal or a rule undone by hand goes back, and is logged. Something from a
// shell is shown, and left alone. All read from the kernel.
func TestRouteDriftIsPutBack(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/routing/table", obj{"name": "kill"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.0/24", "2001:db8:40::/48"), "gateway": []string{w.gw(f)}})
		x.Add("/routing/rule", obj{"src-address": f.pick("203.0.113.0/24", "2001:db8:41::/48"), "action": "lookup-only-in-table", "table": "kill"})
	}
	x.Commit()
	id := ""
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		if r["name"] == "kill" {
			id = strconv.Itoa(num(r["id"]))
		}
	}
	for _, f := range both {
		dst := f.pick("192.0.2.0/24", "2001:db8:40::/48")
		// Removed.
		b.NS.IP(f.flag, "route", "del", dst, "metric", "1000")
		eventually(t, 15*time.Second, f.name+" route removed by hand comes back", func() bool { return hasRoute(b.NS, f, "main", dst, 1000) })
		// Changed.
		other := f.pick("198.51.100.20", "2001:db8:101::9")
		b.NS.IP(f.flag, "route", "replace", dst, "via", other, "metric", "1000")
		eventually(t, 15*time.Second, f.name+" route changed by hand goes back", func() bool {
			got := b.NS.route(f, "main", dst, 1000)
			return got != nil && got["gateway"] == w.gw(f) && got["protocol"] == "static"
		})
		// A terminal gone is put back, and said out loud, though it's back by then.
		b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", id, "metric", "4294967295")
		eventually(t, 15*time.Second, f.name+" terminal comes back", func() bool { return hasRoute(b.NS, f, id, "default", 4294967295) })
		eventually(t, 15*time.Second, f.name+" its loss raises an alarm", func() bool {
			return strings.Contains(fmt.Sprint(b.alarms()), "terminal:"+f.pick("0.0.0.0/0", "::/0"))
		})
		// A rule gone is put back.
		var pref string
		for _, r := range b.NS.rules(f) {
			if r["protocol"] == "240" {
				pref = strconv.Itoa(num(r["priority"]))
			}
		}
		if pref == "" {
			t.Fatalf("no rule of ours: %v", b.NS.rules(f))
		}
		b.NS.IP(f.flag, "rule", "del", "pref", pref)
		eventually(t, 15*time.Second, f.name+" rule comes back", func() bool {
			for _, r := range b.NS.rules(f) {
				if strconv.Itoa(num(r["priority"])) == pref {
					return true
				}
			}
			return false
		})
	}
	if !strings.Contains(b.Log(), "drift: putting it back") {
		t.Errorf("the repairs weren't logged")
	}
	// From a shell: shown, and left alone. The control is above: what's ours went back.
	b.NS.IP("route", "add", "blackhole", "203.0.113.128/25", "metric", "77")
	b.NS.IP("-6", "route", "add", "blackhole", "2001:db8:42::/48", "metric", "77")
	b.NS.IP("rule", "add", "from", "203.0.113.128/25", "lookup", "main", "pref", "12345")
	x = b.Begin()
	x.Set("/ip/settings", "", obj{"icmp-rate-limit": 400})
	x.Commit()
	time.Sleep(time.Second)
	drift := fmt.Sprint(b.Rows("/rest/system/drift"))
	for _, want := range []string{"203.0.113.128/25", "2001:db8:42::/48", "12345"} {
		if !strings.Contains(drift, want) {
			t.Errorf("%s isn't shown in /system/drift: %s", want, drift)
		}
	}
	if !hasRoute(b.NS, ipv4, "main", "203.0.113.128/25", 77) || !hasRoute(b.NS, ipv6, "main", "2001:db8:42::/48", 77) {
		t.Errorf("a route from a shell was taken away")
	}
	found := false
	for _, r := range b.NS.rules(ipv4) {
		found = found || num(r["priority"]) == 12345
	}
	if !found {
		t.Errorf("a rule from a shell was taken away")
	}
	// And a route that isn't ours, on the key ours wants, is refused rather than overwritten.
	b.NS.IP("route", "add", "203.0.113.64/26", "via", w.gw4, "metric", "1000", "proto", "boot")
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "203.0.113.64/26", "gateway": []string{w.dev}})
	if r := x.commitAcked(); r.Status == "applied" || r.Failed == nil || !strings.Contains(r.Failed.Error, "isn't Flintwall's") {
		t.Errorf("a route of someone else's was overwritten: %s", r)
	}
	if got := b.NS.route(ipv4, "main", "203.0.113.64/26", 1000); got == nil || got["gateway"] != w.gw4 {
		t.Errorf("the other route was changed: %v", got)
	}
}

// T-ROUTE-1: add, remove and reorder rules, and roll back. Everything else's numbers stay, read
// from ip rule and ip route, on both families.
func TestRuleNumbersAreStable(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	tables := map[string]string{}
	for _, n := range []string{"ta", "tb", "tc", "td"} {
		tables[n] = x.Add("/routing/table", obj{"name": n})
		for _, f := range both {
			x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w.gw(f)}, "routing-table": n})
		}
	}
	rows := map[string]string{}
	for _, n := range []string{"ma", "mb", "mc"} {
		rows[n] = x.Add("/routing/rule", obj{"routing-mark": n, "table": "t" + n[1:]})
	}
	x.Commit()
	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, f := range both {
			for _, r := range b.NS.rules(f) {
				if r["protocol"] == "240" {
					mark := show(r["fwmark"])
					out[f.name+" "+mark] = strconv.Itoa(num(r["priority"])) + " table " + show(r["table"]) + " mask " + show(r["fwmask"])
				}
			}
		}
		return out
	}
	first := snapshot()
	if len(first) != 6 {
		t.Fatalf("three rules on two families make six: %v", first)
	}
	for _, v := range first {
		if !strings.Contains(v, "mask 0xff000") {
			t.Errorf("a named mark is in its own field: %s", v)
		}
	}
	marks := map[string]bool{}
	for k := range first {
		marks[strings.Fields(k)[1]] = true
	}
	if len(marks) != 3 {
		t.Errorf("each name has its own number: %v", first)
	}
	same := func(what string, except ...string) {
		t.Helper()
		now := snapshot()
		for k, v := range first {
			if slices.Contains(except, strings.Fields(k)[1]) {
				continue
			}
			if now[k] != v {
				t.Errorf("%s: %s went from %q to %q", what, k, v, now[k])
			}
		}
	}
	markOf := func(row string) string {
		st := b.Status("/routing/rule", row)
		return fmt.Sprintf("%#x", num(st["fwmark-value"]))
	}
	// Add one in the middle: others stay.
	x = b.Begin()
	code, data := b.do("POST", "/rest/routing/rule?before="+rows["mc"], x.id, obj{"routing-mark": "mz", "table": "td"})
	if code != 201 {
		t.Fatalf("adding before: %d %s", code, data)
	}
	var added struct {
		ID string `json:"id"`
	}
	json.Unmarshal(data, &added)
	if r := x.Commit(); r.Touches("rules") {
		for _, p := range r.Plan {
			if p.Subsystem == "rules" && p.Kind != "create" && p.Kind != "update" {
				t.Errorf("adding one rule did something else: %+v", p)
			}
		}
	}
	same("adding a rule")
	// It went between its neighbours.
	prefOf := func(row string) int {
		st := b.Status("/routing/rule", row)
		f := strings.Fields(fmt.Sprint(st["kernel-preference"]))
		if len(f) < 2 {
			t.Fatalf("no preference: %v", st)
		}
		n, _ := strconv.Atoi(strings.TrimSuffix(f[1], ","))
		return n
	}
	if p := prefOf(added.ID); !(prefOf(rows["mb"]) < p && p < prefOf(rows["mc"])) {
		t.Errorf("a rule added before mc is at %d, between %d and %d", p, prefOf(rows["mb"]), prefOf(rows["mc"]))
	}
	// Remove one: others stay, and its mark isn't reused.
	mzMark := markOf(added.ID)
	x = b.Begin()
	x.Del("/routing/rule", added.ID)
	x.Commit()
	same("removing a rule")
	x = b.Begin()
	newer := x.Add("/routing/rule", obj{"routing-mark": "my", "table": "td"})
	x.Commit()
	if m := markOf(newer); m == mzMark {
		t.Errorf("the number of a retired mark was reused: %s", m)
	}
	x = b.Begin()
	x.Del("/routing/rule", newer)
	x.Commit()
	// Move one: only its own preference changes. The kernel's table and mark don't, nor anyone else's.
	movedMark := markOf(rows["ma"])
	x = b.Begin()
	code, data = b.do("POST", "/rest/routing/rule/"+rows["ma"]+"/move", x.id, obj{"after": rows["mc"]})
	if code != 200 {
		t.Fatalf("moving: %d %s", code, data)
	}
	x.Commit()
	same("moving a rule", movedMark)
	if prefOf(rows["ma"]) <= prefOf(rows["mc"]) {
		t.Errorf("the rule didn't move: %d, against %d", prefOf(rows["ma"]), prefOf(rows["mc"]))
	}
	if markOf(rows["ma"]) != movedMark {
		t.Errorf("moving changed its mark")
	}
	// Disable keeps the preference, and it returns in place.
	before := prefOf(rows["mb"])
	x = b.Begin()
	x.Set("/routing/rule", rows["mb"], obj{"disabled": true})
	x.Commit()
	for _, f := range both {
		for _, r := range b.NS.rules(f) {
			if num(r["priority"]) == before {
				t.Errorf("a disabled rule is in the kernel: %v", r)
			}
		}
	}
	x = b.Begin()
	x.Set("/routing/rule", rows["mb"], obj{"disabled": false})
	x.Commit()
	if p := prefOf(rows["mb"]); p != before {
		t.Errorf("back from disabled at %d, not %d", p, before)
	}
	same("disabling and enabling a rule", movedMark)
	// Rollback: a table's number, and a mark's, are what they were. Table ids have to hold across
	// removing the table too.
	hist := b.revisions()
	tableID := func(name string) int {
		for _, r := range b.Rows("/rest/routing/table?view=kernel") {
			if r["name"] == name {
				return num(r["id"])
			}
		}
		return 0
	}
	tdID := tableID("td")
	x = b.Begin()
	x.Del("/routing/rule", rows["mb"])
	for _, f := range both {
		for _, r := range b.Rows("/rest" + f.route()) {
			if r["routing-table"] == tables["td"] {
				x.Del(f.route(), r["id"].(string))
			}
		}
	}
	x.Del("/routing/table", tables["td"])
	x.Commit()
	if tableID("td") != 0 {
		t.Errorf("td is still in the view")
	}
	code, data = b.do("POST", "/rest/rollback", "", obj{"to": hist, "acknowledge": []string{"W-ADDR-IFACE", "W-FW-01", "W-FW-43"}})
	if code >= 300 {
		t.Fatalf("rollback: %d %s", code, data)
	}
	if got := tableID("td"); got != tdID {
		t.Errorf("after a rollback td has number %d, not %d", got, tdID)
	}
	for _, f := range both {
		if !hasRoute(b.NS, f, strconv.Itoa(tdID), "default", 1000) {
			t.Errorf("%s: td's route isn't back in table %d", f.name, tdID)
		}
	}
	same("a rollback", movedMark)
}

// T-ROUTE-2: the first match ends it. With real traffic, told apart by which WAN answers, and with
// a lookup that misses going on to the next rule, which a lookup-only one mustn't.
func TestFirstMatchTerminates(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/routing/table", obj{"name": "one"})
	x.Add("/routing/table", obj{"name": "two"})
	x.Add("/routing/table", obj{"name": "miss"})
	x.Add("/routing/table", obj{"name": "closed"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}, "routing-table": "one"})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "routing-table": "two"})
		// Main goes the other way from every answer below, so nothing is right by falling through.
		// On IPv4 it also lets a reply past reverse-path filtering, which looks in main.
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}})
	}
	// A mark that matches two rules, in that order, and one that misses first.
	x.Add("/routing/rule", obj{"fwmark": 0x10, "fwmask": 0xff, "table": "one"})
	x.Add("/routing/rule", obj{"fwmark": 0x10, "fwmask": 0xf0, "table": "two"})
	x.Add("/routing/rule", obj{"fwmark": 0x20, "fwmask": 0xff, "table": "miss"})
	x.Add("/routing/rule", obj{"fwmark": 0x20, "fwmask": 0xff, "table": "one"})
	only := x.Add("/routing/rule", obj{"fwmark": 0x30, "fwmask": 0xff, "action": "lookup-only-in-table", "table": "closed"})
	x.Add("/routing/rule", obj{"fwmark": 0x30, "fwmask": 0xff, "table": "one"})
	x.Commit()
	serve(t, w1.NS, "tcp", ":7000", "isp1")
	serve(t, w2.NS, "tcp", ":7000", "isp2")
	for _, f := range both {
		addr := joinPort(farIP(f), 7000)
		if got := ask(t, b.NS, "tcp", addr, "", 0x10); got != "isp1" {
			t.Errorf("%s: both rules match, and the first's table answers isp1, not %q", f.name, got)
		}
		if got := ask(t, b.NS, "tcp", addr, "", 0x20); got != "isp1" {
			t.Errorf("%s: a lookup that misses goes on to the next rule, so isp1, not %q", f.name, got)
		}
		if got := ask(t, b.NS, "tcp", addr, "", 0x30); got != "" {
			t.Errorf("%s: a lookup-only rule on an empty table doesn't go on to the next, and %q answered", f.name, got)
		}
		// The control for that: the same mark with the first rule gone goes through.
		x := b.Begin()
		x.Set("/routing/rule", only, obj{"disabled": true})
		x.Commit()
		if got := ask(t, b.NS, "tcp", addr, "", 0x30); got != "isp1" {
			t.Errorf("%s: control, with the lookup-only rule off: %q", f.name, got)
		}
		x = b.Begin()
		x.Set("/routing/rule", only, obj{"disabled": false})
		x.Commit()
		// The kernel says the same as the lookup action does, and that names the rule.
		res := b.Action("/rest"+f.route()+"/action/lookup", obj{"destination": farIP(f), "mark": 0x10})
		if res["interface"] != w1.dev || !strings.Contains(fmt.Sprint(res["rule"]), "fwmark 0x10/0xff") {
			t.Errorf("%s lookup action: %v", f.name, res)
		}
	}
}

// T-ROUTE-3, as far as it can go without the firewall: marks from a hand-written nft ruleset, with
// a negated set and a port range, steer through /routing/rule, and the rule's own selectors work.
// The alias half is at M5, where mangle sets the mark.
func TestRuleSelectorsSteerTraffic(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/routing/table", obj{"name": "alt"})
	x.Add("/routing/table", obj{"name": "marked"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "routing-table": "alt"})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "routing-table": "marked"})
	}
	x.Add("/routing/rule", obj{"ip-protocol": "tcp", "dst-port": "7100-7200", "table": "alt"})
	x.Add("/routing/rule", obj{"ip-protocol": "udp", "src-port": "7300", "table": "alt"})
	m := x.Add("/routing/rule", obj{"routing-mark": "steer", "table": "marked"})
	x.Commit()
	markValue := num(b.Status("/routing/rule", m)["fwmark-value"])
	if markValue == 0 || markValue&^0xff000 != 0 {
		t.Fatalf("the mark isn't in its field: %#x", markValue)
	}
	for _, port := range []int{7000, 7150, 7400, 8000} {
		serve(t, w1.NS, "tcp", ":"+strconv.Itoa(port), "isp1")
		serve(t, w2.NS, "tcp", ":"+strconv.Itoa(port), "isp2")
	}
	for _, f := range both {
		addr := func(p int) string { return joinPort(farIP(f), p) }
		if got := ask(t, b.NS, "tcp", addr(7000), "", 0); got != "isp1" {
			t.Errorf("%s: outside the range takes the default: %q", f.name, got)
		}
		if got := ask(t, b.NS, "tcp", addr(7150), "", 0); got != "isp2" {
			t.Errorf("%s: inside the range takes the rule: %q", f.name, got)
		}
		// A mark from a set, with negation and a range, written by hand, as M5's mangle will.
		fam := f.pick("ip", "ip6")
		ruleset := fmt.Sprintf(`table inet tst {
			set others { type %s; elements = { %s } }
			chain out { type route hook output priority mangle; policy accept;
				%s daddr != @others tcp dport 7400-7500 meta mark set %#x
			}
		}`, f.pick("ipv4_addr", "ipv6_addr"), f.pick("192.0.2.1", "2001:db8::1"), fam, markValue)
		cmd := exec.Command("ip", "netns", "exec", b.NS.Name, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v\n%s\n%s", err, out, ruleset)
		}
		if got := ask(t, b.NS, "tcp", addr(7400), "", 0); got != "isp2" {
			t.Errorf("%s: a mark from the negated set steers: %q", f.name, got)
		}
		if got := ask(t, b.NS, "tcp", addr(8000), "", 0); got != "isp1" {
			t.Errorf("%s: outside nft's range, no mark: %q", f.name, got)
		}
		b.NS.Run("nft", "delete", "table", "inet", "tst")
	}
}

// T-LEAK-2: a rule with no usable table is a commit error, each with a near miss that commits, and
// each forced failure, one at a time, with continuous traffic and a capture on the WAN.
func TestFailClosedTablesHold(t *testing.T) {
	t.Run("commit errors", commitErrorsForFailClosed)
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) { leakRun(t, f) })
	}
}

func commitErrorsForFailClosed(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	x.Add("/routing/table", obj{"name": "good"})
	x.Add("/routing/table", obj{"name": "off", "disabled": true})
	x.Add("/routing/table", obj{"name": "nofib", "fib": false})
	x.Add("/routing/table", obj{"name": "noterm", "terminal": "none"})
	x.Commit()
	cases := []struct {
		name string
		rule obj
		code string
	}{
		{"no action or table", obj{}, "E-RULE-TABLE"},
		{"lookup-only with no table", obj{"action": "lookup-only-in-table"}, "E-RULE-TABLE"},
		{"a table that's disabled", obj{"action": "lookup-only-in-table", "table": "off"}, "E-RULE-TABLE"},
		{"a table with fib=no", obj{"action": "lookup-only-in-table", "table": "nofib"}, "E-RULE-TABLE"},
		{"a table with terminal=none", obj{"action": "lookup-only-in-table", "table": "noterm"}, "E-RULE-TABLE"},
		{"a built-in table", obj{"action": "lookup-only-in-table", "table": "main"}, "E-RULE-TABLE"},
		{"a suppression, which could miss", obj{"action": "lookup-only-in-table", "table": "good", "suppress-prefixlength": 0}, "E-RULE-SUPPRESS"},
		{"a blackhole with a table", obj{"action": "blackhole", "table": "good"}, "E-RULE-TABLE"},
	}
	for _, c := range cases {
		x := b.Begin()
		x.Add("/routing/rule", c.rule)
		r := x.CommitRaw()
		if r.Status != "rejected" || !r.hasProblem(c.code, "error") {
			t.Errorf("%s: %s, codes %v", c.name, r.Status, r.problemCodes())
		}
		for _, f := range both {
			for _, kr := range b.NS.rules(f) {
				if kr["protocol"] == "240" {
					t.Errorf("%s: refused, and a rule reached the kernel: %v", c.name, kr)
				}
			}
		}
	}
	// A name that doesn't exist can't get as far as a commit.
	x = b.Begin()
	code, _ := b.do("POST", "/rest/routing/rule", x.id, obj{"table": "nosuch"})
	if code < 400 {
		t.Errorf("a rule naming a table that doesn't exist was taken: %d", code)
	}
	// Near misses.
	x = b.Begin()
	x.Add("/routing/rule", obj{"action": "lookup-only-in-table", "table": "good"})
	x.Add("/routing/rule", obj{"table": "main", "suppress-prefixlength": 0})
	x.Add("/routing/rule", obj{"action": "blackhole", "src-address": "192.0.2.0/24"})
	x.Commit()
	// Refused too: turning a table's protection off while a rule needs it.
	for _, change := range []obj{{"terminal": "none"}, {"fib": false}, {"terminal-family": "ipv4"}} {
		x := b.Begin()
		x.Set("/routing/table", "good", change)
		if r := x.CommitRaw(); r.Status != "rejected" {
			t.Errorf("%v on a table a rule needs: %s", change, r.Status)
		}
	}
	x = b.Begin()
	if code, _ := b.do("DELETE", "/rest/routing/table/good", x.id, nil); code < 400 {
		t.Errorf("removing a table a rule uses wasn't refused")
	}
}

// leakRun is one family's forced failures. A client network is sent through a tunnel by a
// lookup-only rule. Another network is the positive control on the same WAN.
func leakRun(t *testing.T, f family) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	client := newNS(t, "client")
	other := newNS(t, "other")
	veth(t, b.NS, "lanA", client, "c0")
	veth(t, b.NS, "lanB", other, "o0")
	clientAddr, otherAddr := f.pick("192.0.2.2", "2001:db8:a::2"), f.pick("192.0.2.66", "2001:db8:b::2")
	lanA, lanB := f.pick("192.0.2.1/26", "2001:db8:a::1/64"), f.pick("192.0.2.65/26", "2001:db8:b::1/64")
	plen := f.pick("/26", "/64")
	client.IP(f.flag, "addr", "add", clientAddr+plen, "dev", "c0")
	other.IP(f.flag, "addr", "add", otherAddr+plen, "dev", "o0")
	client.IP(f.flag, "route", "add", "default", "via", strings.Split(lanA, "/")[0])
	other.IP(f.flag, "route", "add", "default", "via", strings.Split(lanB, "/")[0])
	// The far end of the tunnel is at the ISP, as a provider would be, reached over the WAN.
	inner, innerFar := f.pick("10.99.0.1", "2001:db8:99::1"), f.pick("10.99.0.2", "2001:db8:99::2")
	w.NS.IP("tunnel", "add", "gfar", "mode", "gre", "local", w.gw4, "remote", w.addr4, "ttl", "64")
	w.NS.IP("link", "set", "gfar", "up")
	w.NS.IP(f.flag, "addr", "add", innerFar+f.pick("/30", "/64"), "dev", "gfar")
	w.NS.IP(f.flag, "route", "add", f.pick("192.0.2.0/26", "2001:db8:a::/64"), "dev", "gfar")
	w.NS.IP(f.flag, "route", "add", f.pick("192.0.2.64/26", "2001:db8:b::/64"), "via", w.addr(f))
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/ip/address", obj{"address": lanA, "interface": "lanA"})
	x.Add("/ip/address", obj{"address": lanB, "interface": "lanB"})
	x.Add("/interface/gre", obj{"name": "tun0", "local-address": w.addr4, "remote-address": w.gw4})
	x.Add("/ip/address", obj{"address": inner + f.pick("/30", "/64"), "interface": "tun0"})
	x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w.gw(f)}})
	x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "type": "blackhole", "distance": 200})
	killTable := x.Add("/routing/table", obj{"name": "kill"})
	tunRoute := x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{"tun0"}, "routing-table": "kill"})
	x.Add("/routing/rule", obj{"src-address": f.pick("192.0.2.0/26", "2001:db8:a::/64"), "action": "lookup-only-in-table", "table": "kill"})
	x.Commit()
	id := ""
	for _, r := range b.Rows("/rest/routing/table?view=kernel") {
		if r["name"] == "kill" {
			id = strconv.Itoa(num(r["id"]))
		}
	}
	_ = killTable
	if !hasRoute(b.NS, f, id, "default", 4294967295) {
		t.Fatalf("no terminal in table %s: %v", id, b.NS.routes(f, id))
	}
	serve(t, w.NS, "udp", joinPort(farIP(f), 7500), "isp")
	target := joinPort(farIP(f), 7500)
	wanFilter := func(src string) string { return f.pick("ip", "ip6") + " src " + src + " and udp port 7500" }
	// A tunnel that works: the client's traffic reaches the far end through it, and not in clear.
	stopTun := pcapCount(t, w.NS, "gfar", wanFilter(clientAddr))
	stopWan := pcapCount(t, b.NS, w.dev, wanFilter(clientAddr))
	cmd := sendFrom(t, client, target, 100, 50, 2)
	cmd.Wait()
	if n := stopTun(); n == 0 {
		t.Fatalf("nothing came through the tunnel, so what follows proves nothing")
	} else {
		t.Logf("through the tunnel: %d packets", n)
	}
	if n := stopWan(); n != 0 {
		t.Errorf("with the tunnel up, %d packets left in clear", n)
	}
	// Each failure, with the same traffic from both networks, and a capture on the WAN.
	failure := func(name string, secs int, do func(), undo func()) {
		t.Helper()
		leak := pcapCount(t, b.NS, w.dev, wanFilter(clientAddr))
		ctrl := pcapCount(t, b.NS, w.dev, wanFilter(otherAddr))
		c1 := sendFrom(t, client, target, 100, 100, secs)
		c2 := sendFrom(t, other, target, 100, 100, secs)
		do()
		c1.Wait()
		c2.Wait()
		leaked, control := leak(), ctrl()
		t.Logf("%s: %d leaked, %d from the control", name, leaked, control)
		if control == 0 {
			t.Errorf("%s: the control sent nothing, so this proves nothing", name)
		}
		if leaked != 0 {
			t.Errorf("%s: %d packets leaked out of the WAN", name, leaked)
		}
		if undo != nil {
			undo()
		}
	}
	setDisabled := func(path, id string, v bool) func() {
		return func() {
			x := b.Begin()
			x.Set(path, id, obj{"disabled": v})
			x.Commit()
		}
	}
	failure("the tunnel's route is removed", 2, setDisabled(f.route(), tunRoute, true), setDisabled(f.route(), tunRoute, false))
	failure("the tunnel is disabled", 2, setDisabled("/interface/gre", "tun0", true), setDisabled("/interface/gre", "tun0", false))
	eventually(t, 10*time.Second, "the tunnel's route is back", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })
	failure("the tunnel goes down in a shell", 2, func() { b.NS.IP("link", "set", "tun0", "down") }, nil)
	eventually(t, 15*time.Second, "the watcher brings it back", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })
	failure("the tunnel is deleted in a shell", 2, func() { b.NS.IP("link", "del", "tun0") }, nil)
	eventually(t, 15*time.Second, "the watcher remakes it, and its route", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })
	failure("commits during traffic", 3, func() {
		for i := 0; i < 5; i++ {
			x := b.Begin()
			x.Set("/ip/settings", "", obj{"icmp-rate-limit": 500 + i})
			x.Commit()
		}
	}, nil)
	rev := b.revisions()
	failure("a rollback during traffic", 3, func() {
		x := b.Begin()
		x.Set(f.route(), tunRoute, obj{"disabled": true})
		x.Commit()
		code, data := b.do("POST", "/rest/rollback", "", obj{"to": rev})
		if code >= 300 {
			t.Errorf("rollback: %d %s", code, data)
		}
	}, nil)
	eventually(t, 10*time.Second, "the route is back after the rollback", func() bool { return hasRoute(b.NS, f, id, "default", 1000) })

	// The terminal is what held all that, with the blackhole rule after the lookup-only one behind it
	// (A-779). With both and the tunnel's route gone, and nobody to put them back, the same traffic
	// does leak. This is the test showing it can fail.
	b.Kill()
	b.NS.IP(f.flag, "route", "del", "default", "table", id, "metric", "1000")
	leak := pcapCount(t, b.NS, w.dev, wanFilter(clientAddr))
	b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", id, "metric", "4294967295")
	b.NS.IP(f.flag, "rule", "del", "from", f.pick("192.0.2.0/26", "2001:db8:a::/64"), "blackhole")
	sendFrom(t, client, target, 100, 100, 1).Wait()
	if n := leak(); n == 0 {
		t.Errorf("with the terminal and the blackhole rule removed and nothing to replace them, nothing leaked, so the capture can't see a leak")
	} else {
		t.Logf("control: with no terminal, %d leaked", n)
	}
	// A restart puts it back from the kernel's state alone, and says so.
	b.Start()
	eventually(t, 15*time.Second, "the terminal is back after a restart", func() bool { return hasRoute(b.NS, f, id, "default", 4294967295) })
	leak = pcapCount(t, b.NS, w.dev, wanFilter(clientAddr))
	sendFrom(t, client, target, 100, 100, 1).Wait()
	if n := leak(); n != 0 {
		t.Errorf("%d leaked after the restart", n)
	}
}

// The terminal goes in before the rule, and comes out after it, read from the order the kernel
// reported them in. R-10.
func TestTerminalIsThereBeforeItsRule(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	stop := watchRouting(t, b.NS)
	x := b.Begin()
	tid := x.Add("/routing/table", obj{"name": "kill"})
	rid := x.Add("/routing/rule", obj{"src-address": "192.0.2.0/24", "action": "lookup-only-in-table", "table": "kill"})
	rid6 := x.Add("/routing/rule", obj{"src-address": "2001:db8:50::/48", "action": "lookup-only-in-table", "table": "kill"})
	x.Commit()
	lines := stop()
	order := func(lines []string, want string) int {
		for i, l := range lines {
			if strings.Contains(l, want) {
				return i
			}
		}
		return -1
	}
	blackhole := regexp.MustCompile(`blackhole default.*metric 4294967295`)
	check := func(lines []string, what string, wantRuleFirst bool) {
		t.Helper()
		for _, fam := range []struct{ rule, dst string }{{"192.0.2.0/24", ""}, {"2001:db8:50::/48", "lo"}} {
			r := order(lines, "from "+fam.rule)
			term := -1
			for i, l := range lines {
				if blackhole.MatchString(l) && (fam.dst == "lo") == strings.Contains(l, "dev lo") {
					term = i
				}
			}
			if r < 0 || term < 0 {
				t.Fatalf("%s: the monitor missed something: rule %d, terminal %d, in %q", what, r, term, lines)
			}
			if wantRuleFirst != (r < term) {
				t.Errorf("%s: rule at %d, terminal at %d: %q", what, r, term, lines)
			}
		}
	}
	check(lines, "adding", false)
	stop = watchRouting(t, b.NS)
	x = b.Begin()
	x.Del("/routing/rule", rid)
	x.Del("/routing/rule", rid6)
	x.Del("/routing/table", tid)
	x.Commit()
	check(stop(), "removing", true)
}

var _ = os.Getenv
