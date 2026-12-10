//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// knh is one nexthop object as ip -j -d -s nexthop gives it.
type knh = map[string]any

// nexthops reads the kernel's nexthop objects with ip, by id, never with the product's own code.
func nexthops(n *NS) map[int]knh {
	n.t.Helper()
	var list []knh
	data := n.IP("-j", "-d", "-s", "nexthop", "show")
	if strings.TrimSpace(data) != "" {
		if err := json.Unmarshal([]byte(data), &list); err != nil {
			n.t.Fatalf("ip -j nexthop show: %v\n%s", err, data)
		}
	}
	out := map[int]knh{}
	for _, h := range list {
		out[num(h["id"])] = h
	}
	return out
}

// members is a group as the kernel has it: each id and weight, which ip leaves out at 1.
func members(h knh) string {
	g, _ := h["group"].([]any)
	var out []string
	for _, m := range g {
		mm := m.(map[string]any)
		w := num(mm["weight"])
		if w == 0 {
			w = 1
		}
		out = append(out, fmt.Sprintf("%d/%d", num(mm["id"]), w))
	}
	return strings.Join(out, " ")
}

func txPackets(n *NS, dev string) int {
	n.t.Helper()
	v, _ := strconv.Atoi(strings.TrimSpace(n.Run("cat", "/sys/class/net/"+dev+"/statistics/tx_packets")))
	return v
}

// share sends many UDP flows from a client through the box, and says what part left by wan1, read
// from the box's own interface counters.
func share(t *testing.T, b *Box, client *NS, f family) (float64, int) {
	t.Helper()
	a, c := txPackets(b.NS, "wan1"), txPackets(b.NS, "wan2")
	flowsSpread(t, client, farIP(f), 3*time.Second)
	da, dc := txPackets(b.NS, "wan1")-a, txPackets(b.NS, "wan2")-c
	if da+dc < 1000 {
		t.Fatalf("only %d packets left the box, which says nothing about a split", da+dc)
	}
	return float64(da) / float64(da+dc), da + dc
}

// A-203 on the kernel, on IPv4 and IPv6: every /routing/nexthop setting is set and read back with ip
// -j nexthop, against a kernel that had none, and a route through a group sends its flows by the
// group's weights, read from the box's own counters, with even weights and the other way round as
// the controls. A weight changes in place, with no route written, a resilient group holds the same,
// and a member whose interface goes down and comes back is put back in its group with no commit.
func TestNexthops(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			client := newNS(t, "client")
			veth(t, b.NS, "lan0", client, "eth0")
			client.IP("addr", "add", "192.0.2.2/24", "dev", "eth0")
			client.IP("-6", "addr", "add", "2001:db8:5::2/64", "dev", "eth0", "nodad")
			client.IP("route", "add", "default", "via", "192.0.2.1")
			client.IP("-6", "route", "add", "default", "via", "2001:db8:5::1")
			b.Start()
			if got := nexthops(b.NS); len(got) != 0 {
				t.Fatalf("the kernel has nexthops before any were asked for: %v", got)
			}
			dst := f.pick("203.0.113.0/24", "2001:db8:ffff::/48")
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "lan0", "no-dad": true})
			x.Set("/ip/settings", "", obj{"multipath-hash-policy": "l4", "ipv6-multipath-hash-policy": "l4"})
			n1 := x.Add("/routing/nexthop", obj{"name": "n1", "gateway": w1.gw(f), "interface": "wan1"})
			n2 := x.Add("/routing/nexthop", obj{"name": "n2", "gateway": w2.gw(f), "interface": "wan2", "protocol": 150})
			grp := x.Add("/routing/nexthop", obj{"name": "grp", "group": []string{"n1", "n2"}, "weight": []int{3, 1}})
			bh := x.Add("/routing/nexthop", obj{"name": "bh", "blackhole": true, "family": f.name})
			dev := x.Add("/routing/nexthop", obj{"name": "dev", "interface": "wan1", "family": f.name})
			onl := x.Add("/routing/nexthop", obj{"name": "onl", "gateway": w1.gw(f), "interface": "wan1", "onlink": true})
			fdb := x.Add("/routing/nexthop", obj{"name": "fdb", "gateway": f.pick("198.51.100.20", "2001:db8:101::20"), "fdb": true})
			routes := []string{
				x.Add(f.route(), obj{"dst-address": dst, "nexthop-group": "grp"}),
				x.Add(f.route(), obj{"dst-address": f.pick("198.51.100.128/26", "2001:db8:bad::/48"), "nexthop-group": "bh"}),
				x.Add(f.route(), obj{"dst-address": f.pick("198.51.100.192/27", "2001:db8:dee::/48"), "nexthop-group": "dev"}),
			}
			x.Commit()
			id := func(sel string) int { return num(b.Status("/routing/nexthop", sel)["id"]) }
			k := nexthops(b.NS)
			check := func(what string, got, want any) {
				t.Helper()
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s: the kernel has %v, not %v", what, got, want)
				}
			}
			h1, h2, hg := k[id(n1)], k[id(n2)], k[id(grp)]
			check("n1 gateway", h1["gateway"], w1.gw(f))
			check("n1 dev", h1["dev"], "wan1")
			check("n1 protocol", h1["protocol"], "static")
			check("n2 protocol", h2["protocol"], "150")
			check("grp members", members(hg), fmt.Sprintf("%d/3 %d/1", id(n1), id(n2)))
			check("bh", hasKey(k[id(bh)], "blackhole"), true)
			check("dev", k[id(dev)]["dev"], "wan1")
			check("dev has no gateway", hasKey(k[id(dev)], "gateway"), false)
			check("onl flags", show(k[id(onl)]["flags"]), "onlink")
			check("fdb", hasKey(k[id(fdb)], "fdb"), true)
			r := b.NS.route(f, "main", dst, -1)
			check("the route's nexthop", num(r["nhid"]), id(grp))
			check("the blackhole route's type", b.NS.route(f, "main", f.pick("198.51.100.128/26", "2001:db8:bad::/48"), -1)["type"], "blackhole")
			check("the interface route's nexthop", num(b.NS.route(f, "main", f.pick("198.51.100.192/27", "2001:db8:dee::/48"), -1)["nhid"]), id(dev))
			st := b.Status("/routing/nexthop", grp)
			if st["installed"] != true || st["kind"] != "group" {
				t.Errorf("status of grp: %v", st)
			}
			// A weight over 256 needs the kernel's weight_high, since 6.12.
			y := b.Begin()
			y.Set("/routing/nexthop", grp, obj{"weight": []int{1000, 65535}})
			y.Commit()
			check("grp members, wide weights", members(nexthops(b.NS)[id(grp)]), fmt.Sprintf("%d/1000 %d/65535", id(n1), id(n2)))

			// The traffic: 3 to 1, read from the box's counters, beside 1 to 1 and 1 to 3.
			for _, c := range []struct {
				weights []int
				lo, hi  float64
			}{{[]int{3, 1}, 0.65, 0.85}, {[]int{1, 1}, 0.40, 0.60}, {[]int{1, 3}, 0.15, 0.35}} {
				y := b.Begin()
				y.Set("/routing/nexthop", grp, obj{"weight": c.weights})
				rep := y.Commit()
				if rep.Touches("routes") {
					t.Errorf("weights %v: a weight is the nexthop's, and the route was written: %s", c.weights, rep)
				}
				got, n := share(t, b, client, f)
				t.Logf("weights %v: %.1f%% of %d packets by wan1", c.weights, got*100, n)
				if got < c.lo || got > c.hi {
					t.Errorf("weights %v: %.1f%% by wan1, not between %.0f%% and %.0f%%", c.weights, got*100, c.lo*100, c.hi*100)
				}
			}
			// The kernel's own count agrees there were two members in use.
			st = b.Status("/routing/nexthop", grp)
			if !strings.Contains(show(st["member-packets"]), "n1") || !strings.Contains(show(st["member-packets"]), "n2") {
				t.Errorf("member-packets: %v", st["member-packets"])
			}

			// Resilient: made again, as the kernel can't change the type in place, and the route comes
			// back through it. The same split holds.
			y = b.Begin()
			y.Set("/routing/nexthop", grp, obj{"weight": []int{3, 1}, "group-type": "resilient", "buckets": 32, "idle-timer": "10s", "unbalanced-timer": "20s", "hw-stats": true})
			y.Commit()
			hg = nexthops(b.NS)[id(grp)]
			ra, _ := hg["resilient_args"].(map[string]any)
			check("type", hg["type"], "resilient")
			check("buckets", num(ra["buckets"]), 32)
			check("idle_timer", num(ra["idle_timer"]), 10)
			check("unbalanced_timer", num(ra["unbalanced_timer"]), 20)
			hw, _ := hg["hw_stats"].(map[string]any)
			check("hw_stats", hw["enabled"], true)
			check("the route through the group made again", num(b.NS.route(f, "main", dst, -1)["nhid"]), id(grp))
			got, n := share(t, b, client, f)
			t.Logf("resilient 3 to 1: %.1f%% of %d by wan1", got*100, n)
			if got < 0.65 || got > 0.85 {
				t.Errorf("resilient 3 to 1: %.1f%% by wan1", got*100)
			}

			// wan2 goes down from a shell: the kernel deletes n2 and takes it out of the group. Up again,
			// it's put back with no commit, as routes are.
			b.NS.IP("link", "set", "wan2", "down")
			eventually(t, 5*time.Second, "n2 gone with wan2", func() bool { _, there := nexthops(b.NS)[id(n2)]; return !there })
			if m := members(nexthops(b.NS)[id(grp)]); m != fmt.Sprintf("%d/3", id(n1)) {
				t.Errorf("with wan2 down the group is %q", m)
			}
			if st := b.Status("/routing/nexthop", n2); st["inactive-reason"] != "interface-down" {
				t.Errorf("n2's status with wan2 down: %v", st["inactive-reason"])
			}
			b.NS.IP("link", "set", "wan2", "up")
			if f.v == 6 {
				b.NS.IP("-6", "addr", "replace", w2.addr6+"/64", "dev", "wan2", "nodad")
			}
			eventually(t, 40*time.Second, "n2 back in its group", func() bool {
				return members(nexthops(b.NS)[id(grp)]) == fmt.Sprintf("%d/3 %d/1", id(n1), id(n2))
			})

			// Set back: out of the config, out of the kernel, routes first.
			z := b.Begin()
			for _, rr := range routes {
				z.Del(f.route(), rr)
			}
			for _, s := range []string{grp, n1, n2, bh, dev, onl, fdb} {
				z.Del("/routing/nexthop", s)
			}
			z.Commit()
			if got := nexthops(b.NS); len(got) != 0 {
				t.Errorf("with the rows gone, the kernel still has %v", got)
			}
		})
	}
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}
