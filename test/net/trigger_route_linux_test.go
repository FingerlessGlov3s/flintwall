//go:build linux

package nettest

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

// defaultDev is the interface the kernel's best default route of a family goes out by, read with ip
// and never with the product: the policy the trigger's reading is held to.
func defaultDev(n *NS, f family) string {
	best, dev := -1, ""
	for _, r := range n.routes(f, "main") {
		if r["dst"] != "default" {
			continue
		}
		if m := num(r["metric"]); best < 0 || m < best {
			best, dev = m, fmt.Sprint(r["dev"])
		}
	}
	return dev
}

// triggerTest runs a trigger's test action and gives the one condition's reading and truth.
func triggerTest(t *testing.T, b *Box, id string) (reading string, isTrue bool) {
	t.Helper()
	out := b.Action("/rest/system/trigger/"+id+"/action/test", obj{})
	if r, ok := out["result"].(obj); ok {
		out = r
	}
	conds, _ := out["conditions"].([]any)
	if len(conds) != 1 {
		t.Fatalf("the test action's answer: %v", out)
	}
	c := conds[0].(obj)
	return fmt.Sprint(c["reading"]), c["true"] == true
}

// T-TRIG-ROUTE. The catalogue's own example: a trigger on a route of either family with via-interface, both
// forms, on both families. The default route moves from wan1 to wan2 and back, and each trigger's
// reading, its truth and its state are held to the interface ip says the default goes out by.
// Before the fix the reading was always the text <nil>: via-interface=wan1 was never true and
// via-interface=!wan1 always was, so the failover example held its objects for ever. The controls
// are the two forms against each other (never both true, never both false) and a destination with
// no route, which reads absent: the plain form is false and the negated one true.
func TestTriggerRouteViaInterface(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	for _, f := range both {
		dst := f.pick("0.0.0.0/0", "::/0")
		x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{w1.gw(f)}})
		x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{w2.gw(f)}, "distance": 3})
	}
	type probe struct {
		name, id string
		f        family
		via      string // what the condition names
		dst      string
	}
	var probes []probe
	for _, f := range both {
		for _, p := range []struct{ tag, via, dst string }{
			{"is-wan1", "wan1", f.pick("0.0.0.0/0", "::/0")},
			{"not-wan1", "!wan1", f.pick("0.0.0.0/0", "::/0")},
			{"is-wan2", "wan2", f.pick("0.0.0.0/0", "::/0")},
			{"none-plain", "wan1", f.pick("203.0.113.0/24", "2001:db8:dead::/48")},
			{"none-negated", "!wan1", f.pick("203.0.113.0/24", "2001:db8:dead::/48")},
		} {
			name := p.tag + "-" + f.name
			tid := x.Add("/system/trigger", obj{"name": name, "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
			x.Add("/system/trigger/condition", obj{"trigger": tid, "object": f.route(), "dst-address": p.dst, "via-interface": p.via})
			x.Add("/system/trigger/action", obj{"trigger": tid, "when": "on-activate", "type": "log"})
			probes = append(probes, probe{name, tid, f, p.via, p.dst})
		}
	}
	x.Commit()

	// check holds every trigger to what ip says the default route goes out by now.
	check := func(what string) {
		t.Helper()
		for _, p := range probes {
			p := p
			dev := defaultDev(b.NS, p.f)
			wantReading, want := dev, false
			switch {
			case strings.HasPrefix(p.name, "none"):
				wantReading = "absent"
				want = strings.HasPrefix(p.via, "!") // no route: only the negated form is true
			case p.via == "wan1":
				want = dev == "wan1"
			case p.via == "!wan1":
				want = dev != "wan1"
			case p.via == "wan2":
				want = dev == "wan2"
			}
			eventually(t, 20*time.Second, what+": "+p.name, func() bool {
				reading, got := triggerTest(t, b, p.id)
				if reading != wantReading || got != want {
					return false
				}
				state := fmt.Sprint(b.Status("/system/trigger", p.id)["state"])
				return state == map[bool]string{true: "active", false: "clear"}[want]
			})
		}
	}

	// Both up: the default goes by wan1, on each family.
	for _, f := range both {
		if d := defaultDev(b.NS, f); d != "wan1" {
			t.Fatalf("%s: the default goes by %q at the start, want wan1", f.name, d)
		}
	}
	check("both WANs up")

	// wan1 goes down: its default leaves the kernel and the other takes over.
	b.NS.IP("link", "set", "wan1", "down")
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+": the default moved to wan2", func() bool { return defaultDev(b.NS, f) == "wan2" })
	}
	check("wan1 down")

	// wan1 back.
	b.NS.IP("link", "set", "wan1", "up")
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+": the default back on wan1", func() bool { return defaultDev(b.NS, f) == "wan1" })
	}
	check("wan1 back")
}

// defaultHops are the interfaces of every next hop of the kernel's best default route of a family, as
// ip prints them (-d -j, so IPv6 multipath is read from its own kernel code), sorted. Hops the
// kernel marks dead are not counted.
func defaultHops(n *NS, f family) []string {
	best := -1
	var rt kroute
	for _, r := range n.routes(f, "main") {
		if r["dst"] != "default" {
			continue
		}
		if m := num(r["metric"]); best < 0 || m < best {
			best, rt = m, r
		}
	}
	var out []string
	if rt == nil {
		return out
	}
	if nh, _ := rt["nexthops"].([]any); len(nh) > 0 {
		for _, h := range nh {
			m := h.(map[string]any)
			if fl := fmt.Sprint(m["flags"]); strings.Contains(fl, "dead") {
				continue
			}
			out = append(out, fmt.Sprint(m["dev"]))
		}
	} else if !strings.Contains(fmt.Sprint(rt["flags"]), "dead") {
		out = append(out, fmt.Sprint(rt["dev"]))
	}
	sort.Strings(out)
	return out
}

// T-TRIG-ROUTE-ECMP. via-interface on a default route with two next hops (one route, two interfaces,
// on IPv4 and on IPv6): true when the named interface is any hop, the negated form when it is none.
// The expectation is the hop list ip says the kernel has, never the product's. Named interface: the
// first hop, the second hop, one that is no hop (wan3, which exists nowhere). Then wan2 goes down and
// its hop leaves the route: its plain trigger turns false and its negated one true, while wan1's do not
// change; back up, they flip again. Controls: the plain and negated forms are never both true or both
// false, and a single-hop route (the other test) still reads as before.
func TestTriggerRouteViaInterfaceECMP(t *testing.T) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f), w2.gw(f)}})
	}
	type probe struct {
		id, via string
		f       family
	}
	var probes []probe
	for _, f := range both {
		for _, via := range []string{"wan1", "wan2", "wan3", "!wan1", "!wan2", "!wan3"} {
			tid := x.Add("/system/trigger", obj{"name": "ecmp-" + strings.TrimPrefix(via, "!") + map[bool]string{true: "-not-", false: "-is-"}[strings.HasPrefix(via, "!")] + f.name, "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
			x.Add("/system/trigger/condition", obj{"trigger": tid, "object": f.route(), "dst-address": f.pick("0.0.0.0/0", "::/0"), "via-interface": via})
			x.Add("/system/trigger/action", obj{"trigger": tid, "when": "on-activate", "type": "log"})
			probes = append(probes, probe{tid, via, f})
		}
	}
	x.Commit()

	var last string
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("last mismatch: " + last)
		}
	})
	check := func(what string, wantHops []string) {
		t.Helper()
		for _, f := range both {
			if got := defaultHops(b.NS, f); strings.Join(got, ",") != strings.Join(wantHops, ",") {
				t.Fatalf("%s: %s kernel default hops %v, want %v", what, f.name, got, wantHops)
			}
		}
		for _, p := range probes {
			p := p
			hops := defaultHops(b.NS, p.f)
			neg := strings.HasPrefix(p.via, "!")
			in := false
			for _, h := range hops {
				in = in || h == strings.TrimPrefix(p.via, "!")
			}
			want := in != neg
			eventually(t, 20*time.Second, what+": "+p.f.name+" "+p.via, func() bool {
				reading, got := triggerTest(t, b, p.id)
				last = fmt.Sprintf("%s %s: reading %q true=%v, want reading %q true=%v; ip: %v", p.f.name, p.via, reading, got, strings.Join(hops, ","), want, b.NS.routes(p.f, "main"))
				if got != want || reading != strings.Join(hops, ",") {
					return false
				}
				return fmt.Sprint(b.Status("/system/trigger", p.id)["state"]) == map[bool]string{true: "active", false: "clear"}[want]
			})
		}
	}

	check("both hops", []string{"wan1", "wan2"})
	b.NS.IP("link", "set", "wan2", "down")
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+": wan2's hop left the default", func() bool { return strings.Join(defaultHops(b.NS, f), ",") == "wan1" })
	}
	check("wan2 down", []string{"wan1"})
	b.NS.IP("link", "set", "wan2", "up")
	for _, f := range both {
		f := f
		eventually(t, 30*time.Second, f.name+": wan2's hop back", func() bool { return strings.Join(defaultHops(b.NS, f), ",") == "wan1,wan2" })
	}
	check("wan2 back", []string{"wan1", "wan2"})
}
