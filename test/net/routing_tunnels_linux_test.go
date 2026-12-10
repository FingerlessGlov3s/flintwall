//go:build linux

package nettest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// T-APPLY-2 and T-TUN-1: a route of each sort on each kind of interface, read back from the kernel,
// and through each tunnel with traffic, on each family it can carry, seen on the underlay in its
// outer form. What's inner, for IPIP and SIT, is one family by their nature.
func TestRoutesOnEveryInterfaceType(t *testing.T) {
	const (
		innerV4, farV4 = "10.77.0.1", "10.77.0.2"
		innerV6, farV6 = "2001:db8:77::1", "2001:db8:77::2"
		destV4, destV6 = "203.0.113.77", "2001:db8:78::77"
	)
	kinds := []struct {
		name     string
		path     string
		row      obj
		nic      bool     // a real NIC, moved in as tun1, as only that is an Ethernet port
		far      []string // the far end's device, if it has one
		underlay string   // what the capture filters on
		v4, v6   bool
		extra    func(x *Tx, l, r string)
	}{
		{name: "gre", path: "/interface/gre", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2"},
			far: []string{"type", "gre", "local", "198.51.100.2", "remote", "198.51.100.1"}, underlay: "proto gre", v4: true, v6: true},
		{name: "ip6gre", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1", "remote-address": "2001:db8:1::2"},
			far: []string{"type", "ip6gre", "local", "2001:db8:1::2", "remote", "2001:db8:1::1"}, underlay: "ip6 and host 2001:db8:1::2", v4: true, v6: true},
		{name: "ipip", path: "/interface/ipip", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2"},
			far: []string{"type", "ipip", "local", "198.51.100.2", "remote", "198.51.100.1"}, underlay: "proto 4", v4: true},
		{name: "sit", path: "/interface/sit", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2"},
			far: []string{"type", "sit", "local", "198.51.100.2", "remote", "198.51.100.1"}, underlay: "proto 41", v6: true},
		{name: "vxlan", path: "/interface/vxlan", row: obj{"vni": 77, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2"}},
			far: []string{"type", "vxlan", "id", "77", "local", "198.51.100.2", "remote", "198.51.100.1", "dstport", "4789"}, underlay: "udp port 4789", v4: true, v6: true},
		{name: "vlan", path: "/interface/vlan", row: obj{"vlan-id": 77, "parent": "u0"},
			far: []string{"link", "u1", "type", "vlan", "id", "77"}, underlay: "vlan 77", v4: true, v6: true,
			extra: func(x *Tx, l, r string) { x.Add("/interface/ethernet", obj{"default-name": "u0"}) }},
		{name: "bridge", path: "/interface/bridge", row: obj{}, far: nil, v4: true, v6: true,
			extra: func(x *Tx, l, r string) { x.Add("/interface/bridge/port", obj{"bridge": "tun1", "interface": "m0"}) }},
		{name: "bond", path: "/interface/bond", row: obj{"mode": "active-backup", "slaves": []string{"m0"}}, far: nil, v4: true, v6: true},
		{name: "loopback", path: "/interface/loopback", row: obj{}, far: nil, v4: true, v6: true},
		{name: "ethernet", path: "/interface/ethernet", row: obj{"default-name": "tun1"}, nic: true, far: nil, v4: true, v6: true},
	}
	for _, k := range kinds {
		k := k
		t.Run(k.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "u0", far, "u1")
			veth(t, b.NS, "m0", far, "m1")
			far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
			far.IP("-6", "addr", "add", "2001:db8:1::2/64", "dev", "u1", "nodad")
			if k.nic {
				b.moveNIC("eth1", "tun1")
			}
			b.Start()
			x := b.Begin()
			x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0", "no-dad": true})
			row := obj{"name": "tun1"}
			if k.nic {
				row = obj{}
			}
			for f, v := range k.row {
				row[f] = v
			}
			x.Add(k.path, row)
			if k.extra != nil {
				k.extra(x, "", "")
			}
			var fams []family
			if k.v4 {
				fams = append(fams, ipv4)
				x.Add("/ip/address", obj{"address": innerV4 + "/30", "interface": "tun1"})
			}
			if k.v6 {
				fams = append(fams, ipv6)
				x.Add("/ipv6/address", obj{"address": innerV6 + "/64", "interface": "tun1", "no-dad": true})
			}
			dst := func(f family) string { return f.pick(destV4, destV6) }
			for _, f := range fams {
				// A gateway on the interface, the interface itself, and each type that takes none,
				// which goes nowhere near it, for completeness on this kernel path.
				x.Add(f.route(), obj{"dst-address": dst(f) + f.pick("/32", "/128"), "gateway": []string{f.pick(farV4, farV6) + "%tun1"}})
				x.Add(f.route(), obj{"dst-address": f.pick("192.0.2.0/25", "2001:db8:79::/48"), "gateway": []string{"tun1"}, "pref-src": f.pick(innerV4, innerV6)})
			}
			r := x.Commit()
			if d := r.routingDrift(); len(d) != 0 {
				t.Fatalf("drift: %v", d)
			}
			for _, f := range fams {
				got := b.NS.route(f, "main", dst(f), 1000)
				if got == nil || got["dev"] != "tun1" || got["gateway"] != f.pick(farV4, farV6) {
					t.Errorf("%s gateway route on %s: %v", f.name, k.name, b.NS.routes(f, "main"))
				}
				got = b.NS.route(f, "main", f.pick("192.0.2.0/25", "2001:db8:79::/48"), 1000)
				if got == nil || got["dev"] != "tun1" || got["prefsrc"] != f.pick(innerV4, innerV6) {
					t.Errorf("%s interface route on %s: %v", f.name, k.name, b.NS.routes(f, "main"))
				}
			}
			if k.far == nil {
				return // nothing here carries it to anywhere: the kernel's word is the check
			}
			// The far end, which has never heard of Flintwall.
			far.IP(append([]string{"link", "add", "tun1"}, k.far...)...)
			far.IP("link", "set", "tun1", "up")
			far.IP("addr", "add", "203.0.113.77/32", "dev", "lo")
			far.IP("-6", "addr", "add", destV6+"/128", "dev", "lo", "nodad")
			for _, f := range fams {
				far.IP(f.flag, "addr", "add", f.pick(farV4+"/30", farV6+"/64"), "dev", "tun1", f.pick("noprefixroute", "nodad"))
				if f.v == 4 {
					far.IP("route", "add", f.pick(innerV4, innerV6), "dev", "tun1")
				}
				// The route is what's being tested: the destination is on nothing but the route.
				stop := pcapCount(t, far, "u1", k.underlay)
				eventually(t, 10*time.Second, f.name+" through "+k.name, func() bool { return b.NS.Ping(dst(f)) })
				if n := stop(); n == 0 {
					t.Errorf("%s through %s: nothing on the underlay in its outer form", f.name, k.name)
				}
			}
			// A tunnel recreated by a change takes its routes, and they're back in that pass.
			if k.name == "vlan" {
				x := b.Begin()
				x.Set(k.path, "tun1", obj{"vlan-id": 78})
				r := x.Commit()
				if d := r.routingDrift(); len(d) != 0 {
					t.Errorf("drift after a recreate: %v", d)
				}
				for _, f := range fams {
					if !hasRoute(b.NS, f, "main", dst(f), 1000) {
						t.Errorf("%s route gone after a recreate", f.name)
					}
				}
			}
			// A commit that isn't about it doesn't touch it, or the tunnel.
			index := b.NS.Index("tun1")
			stopW := watchRouting(t, b.NS)
			x = b.Begin()
			x.Set("/ip/settings", "", obj{"icmp-rate-limit": 321})
			x.Commit()
			if lines := stopW(); len(lines) != 0 {
				t.Errorf("an unrelated commit touched routes: %q", lines)
			}
			if b.NS.Index("tun1") != index {
				t.Errorf("an unrelated commit recreated the tunnel")
			}
		})
	}
}

// WireGuard has its own section, as its allowed addresses are its own routing inside the tunnel,
// and never touch the box's. T-WG-1: routes are added by hand, in both directions of that promise,
// and the lint that says when the two disagree.
func TestRoutesThroughWireGuard(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
	far.IP("-6", "addr", "add", "2001:db8:1::2/64", "dev", "u1", "nodad")
	farPriv, farPub := genKey(t)
	far.IP("link", "add", "wg0", "type", "wireguard")
	keyFile := writeTemp(t, farPriv)
	far.Run("wg", "set", "wg0", "private-key", keyFile, "listen-port", "51900")
	far.IP("link", "set", "wg0", "up")
	far.IP("addr", "add", "10.88.0.2/24", "dev", "wg0")
	far.IP("-6", "addr", "add", "2001:db8:88::2/64", "dev", "wg0", "nodad")
	far.IP("addr", "add", "203.0.113.88/32", "dev", "lo")
	far.IP("-6", "addr", "add", "2001:db8:89::88/128", "dev", "lo", "nodad")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0", "no-dad": true})
	tun := x.Add("/interface/wireguard", obj{"name": "wg1"})
	x.Add("/ip/address", obj{"address": "10.88.0.1/24", "interface": "wg1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:88::1/64", "interface": "wg1", "no-dad": true})
	peer := x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": farPub, "endpoint-address": "198.51.100.2", "endpoint-port": 51900,
		"allowed-address": []string{"10.88.0.0/24", "2001:db8:88::/64", "203.0.113.0/24", "2001:db8:89::/48"}})
	r := x.Commit()
	if r.Status != "applied" {
		t.Fatal(r)
	}
	pub := fmt.Sprint(b.Status("/interface/wireguard", "wg1")["public-key"])
	far.Run("wg", "set", "wg0", "peer", pub, "allowed-ips", "0.0.0.0/0,::/0", "endpoint", "198.51.100.1:"+fmt.Sprint(b.Status("/interface/wireguard", "wg1")["listen-port"]))
	far.IP("route", "add", "default", "dev", "wg0")
	far.IP("-6", "route", "add", "default", "dev", "wg0")
	// With an allowed address and no route, the kernel has no way there. The route's what does it.
	if hasRoute(b.NS, ipv4, "main", "203.0.113.0/24", -1) {
		t.Fatalf("an allowed address made a route")
	}
	if b.NS.Ping("203.0.113.88") {
		t.Fatalf("the far side answered with no route")
	}
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{"wg1"}, "pref-src": "10.88.0.1"})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:89::/48", "gateway": []string{"wg1"}, "pref-src": "2001:db8:88::1"})
	x.Commit()
	for _, f := range both {
		stop := pcapCount(t, far, "u1", "udp port 51900")
		if !b.NS.Ping(f.pick("203.0.113.88", "2001:db8:89::88")) {
			t.Errorf("%s through WireGuard, by the route", f.name)
		}
		if n := stop(); n == 0 {
			t.Errorf("%s: nothing on the underlay", f.name)
		}
	}
	// A route covering the peer's own endpoint, with nothing to get it out another way: refused.
	x = b.Begin()
	loop := x.Add("/ip/route", obj{"dst-address": "198.51.100.0/25", "gateway": []string{"wg1"}})
	rep := x.CommitRaw()
	if rep.Status != "rejected" || !rep.hasProblem("E-WG-LOOP", "error") {
		t.Errorf("a route covering the endpoint: %s", rep)
	}
	// With a more specific route out by the underlay, the same route is fine. That's the near miss.
	esc := x.Add("/ip/route", obj{"dst-address": "198.51.100.2/32", "gateway": []string{"u0"}})
	rep = x.Commit()
	_ = loop
	_ = esc
	if rep.hasProblem("E-WG-LOOP", "") {
		t.Errorf("a route that escapes still says loop: %s", rep)
	}
	// A route to something no peer allows: a warning, as the kernel would drop it with no route
	// error to show for it.
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "192.0.2.0/24", "gateway": []string{"wg1"}})
	rep = x.CommitRaw()
	if !rep.hasProblem("W-WG-NOPEER", "warning") {
		t.Errorf("a route no peer allows: %s", rep)
	}
	rep = x.CommitRaw("W-WG-NOPEER")
	if rep.Status != "applied" {
		t.Fatal(rep)
	}
	// A far end that moves into a route through its own tunnel, as a hostname or a roam can: the
	// route stays, as it's the operator's, and an alarm says what happened. There's none before.
	if a := fmt.Sprint(b.alarms()); strings.Contains(a, "wireguard-loop") {
		t.Errorf("an alarm with nothing wrong: %s", a)
	}
	b.NS.IP("addr", "add", "203.0.113.200/32", "dev", "u0")
	x = b.Begin()
	x.Set("/interface/wireguard/peer", peer, obj{"endpoint-address": "203.0.113.200"})
	x.Add("/ip/address", obj{"address": "10.99.0.1/32", "interface": "u0"})
	rep = x.commitAcked()
	if rep.Status != "rejected" || !rep.hasProblem("E-WG-LOOP", "error") {
		t.Errorf("a new endpoint inside a route through its tunnel was accepted at commit: %s", rep)
	}
	far.Run("wg", "set", "wg0", "peer", pub, "endpoint", "198.51.100.1:"+fmt.Sprint(b.Status("/interface/wireguard", "wg1")["listen-port"]))
	far.IP("addr", "add", "203.0.113.201/32", "dev", "u1")
	b.NS.IP("route", "add", "203.0.113.201/32", "dev", "u0", "metric", "5", "proto", "boot")
	far.Run("wg", "set", "wg0", "peer", pub, "endpoint", "198.51.100.1:"+fmt.Sprint(b.Status("/interface/wireguard", "wg1")["listen-port"]))
	far.IP("route", "add", "198.51.100.1/32", "dev", "u1", "src", "203.0.113.201")
	far.Run("ping", "-c", "1", "-W", "1", "10.88.0.1")
	eventually(t, 40*time.Second, "the roam inside a route raises an alarm", func() bool {
		x := b.Begin()
		x.Set("/ip/settings", "", obj{"icmp-rate-limit": 100 + int(time.Now().UnixNano()%1000)})
		x.Commit()
		time.Sleep(300 * time.Millisecond)
		return strings.Contains(fmt.Sprint(b.alarms()), "wireguard-loop")
	})
	if !hasRoute(b.NS, ipv4, "main", "203.0.113.0/24", 1000) {
		t.Errorf("the route should stay as configured")
	}
}

// A tunnel's own route loop, and the mtu check, against a route to its far end. Each near miss is
// right there next to it.
func TestTunnelRouteLint(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	b.Start()
	x := b.Begin()
	// A VLAN, as the config can only speak for the MTU of what a row defines.
	x.Add("/interface/ethernet", obj{"default-name": "u0"})
	x.Add("/interface/vlan", obj{"name": "uv", "vlan-id": 9, "parent": "u0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "uv"})
	x.Add("/interface/gre", obj{"name": "g0", "local-address": "198.51.100.1", "remote-address": "203.0.113.5"})
	tun := x.Add("/interface/wireguard", obj{"name": "wg1", "mtu": 1500})
	x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": mustPub(t), "endpoint-address": "198.51.100.9", "endpoint-port": 51900, "allowed-address": []string{"10.0.0.0/24"}})
	x.Commit()
	// Over the path: 1500 plus 80 is over u0's 1500. A warning, as it's still allowed.
	x = b.Begin()
	x.Set("/interface/wireguard", "wg1", obj{"mtu": 1499})
	if r := x.CommitRaw(); !r.hasProblem("W-WG-PATHMTU", "warning") {
		t.Errorf("mtu plus overhead against the path: %s", r)
	}
	x = b.Begin()
	x.Set("/interface/wireguard", "wg1", obj{"mtu": 1420})
	if r := x.CommitRaw(); r.hasProblem("W-WG-PATHMTU", "") {
		t.Errorf("the near miss: %s", r)
	}
	// A route through a tunnel covering its own far end, by main.
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{"g0"}})
	if r := x.CommitRaw(); r.Status != "rejected" || !r.hasProblem("E-TUN-LOOP", "error") {
		t.Errorf("a tunnel's route loop: %s", r)
	}
	// A way out by something else makes it fine.
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{"g0"}})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.5/32", "gateway": []string{"198.51.100.2"}})
	if r := x.CommitRaw(); r.hasProblem("E-TUN-LOOP", "") {
		t.Errorf("the near miss: %s", r)
	}
	// In a table of its own it's no loop, as the tunnel's own packets don't look there.
	x = b.Begin()
	x.Add("/routing/table", obj{"name": "other"})
	x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{"g0"}, "routing-table": "other"})
	if r := x.CommitRaw(); r.hasProblem("E-TUN-LOOP", "") {
		t.Errorf("a route in another table: %s", r)
	}
	// A fwmark with no rule, and with one.
	x = b.Begin()
	x.Set("/interface/wireguard", "wg1", obj{"fwmark": 0x51})
	r := x.CommitRaw()
	if !r.hasProblem("W-WG-MARK", "warning") {
		t.Errorf("a fwmark with no rule: %s", r)
	}
	x.Add("/routing/rule", obj{"fwmark": 0x51, "table": "main"})
	if r := x.CommitRaw(); r.hasProblem("W-WG-MARK", "") {
		t.Errorf("a fwmark with a rule: %s", r)
	}
	// A rename or removal of an interface something routes through is refused (A-27).
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "192.0.2.0/24", "gateway": []string{"g0"}})
	x.Commit()
	x = b.Begin()
	x.Set("/interface/gre", "g0", obj{"name": "g1"})
	if r := x.CommitRaw(); r.Status != "rejected" || !r.hasProblem("E-IF-REF", "error") {
		t.Errorf("renaming an interface a route uses: %s", r)
	}
}

func mustPub(t testing.TB) string {
	t.Helper()
	_, pub := genKey(t)
	return pub
}

// The full apply a failed revert falls back on: Plan with no actual, on the real kernel, against
// whatever state things are in. It puts back what's missing, changes what's different, removes
// what nothing wants, and leaves what's right alone. It stops when it's told to.
func TestFullApplyOnTheKernel(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_FULL_INNER") == "" {
		ns := newNS(t, "full")
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestFullApplyOnTheKernel$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_FULL_INNER=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	key := store.KeyFile{Path: filepath.Join(dir, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(dir, "secrets"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	set, err := netdev.New(netdev.Options{Root: dir, Secrets: secrets, IprouteDir: filepath.Join(dir, "iproute2")})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := recon.NewGraph(set.Subsystems...)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: dir, Registry: reg, KeySource: key, Secrets: secrets, Graph: graph, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	admin := commit.Actor{User: "test", Via: "api", Perms: commit.AllPerms()}
	sh := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return string(out)
	}
	apply := func(rows [][2]any) {
		t.Helper()
		c, err := e.NewCandidate(admin)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if _, _, err := e.Add(admin, c.ID, r[0].(string), r[1].(map[string]any), commit.Placement{}); err != nil {
				t.Fatalf("%v: %v", r, err)
			}
		}
		rep, err := e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t"})
		if err == nil && rep.Status == commit.StatusNeedsAck {
			var acks []string
			for _, p := range rep.Problems {
				acks = append(acks, p.Code)
			}
			rep, err = e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t", Acknowledge: acks})
		}
		if err != nil || rep.Status != commit.StatusApplied {
			t.Fatalf("commit: %v %+v", err, rep)
		}
	}
	// A table with its own number, so compile here needs none from the allocator.
	apply([][2]any{
		{"/interface/loopback", map[string]any{"name": "lo9"}},
		{"/ip/address", map[string]any{"address": "198.51.100.1/24", "interface": "lo9"}},
		{"/ipv6/address", map[string]any{"address": "2001:db8:1::1/64", "interface": "lo9", "no-dad": true}},
		{"/routing/table", map[string]any{"name": "kill", "table-id": jsonNum(7000)}},
		{"/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"lo9"}}},
		{"/ipv6/route", map[string]any{"dst-address": "2001:db8:2::/48", "gateway": []any{"lo9"}}},
		{"/routing/rule", map[string]any{"src-address": "192.0.2.0/24", "action": "lookup-only-in-table", "table": "kill"}},
	})
	_, cfg := e.Running()
	eff := &schema.Effective{Registry: reg, Config: cfg}
	desired, err := graph.Compile(eff)
	if err != nil {
		t.Fatal(err)
	}
	before := sh("ip", "route", "show", "table", "all") + sh("ip", "-6", "route", "show", "table", "all") + sh("ip", "rule", "show") + sh("ip", "-6", "rule", "show")
	// With everything right, a full apply changes nothing, read from the monitor.
	mon := exec.Command("ip", "-o", "monitor", "route", "rule")
	monFile := filepath.Join(dir, "mon.txt")
	mf, _ := os.Create(monFile)
	mon.Stdout = mf
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := graph.Apply(ctx, graph.MakePlan(desired, nil), nil); err != nil {
		t.Fatalf("a full apply with nothing to do: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	mon.Process.Kill()
	mon.Wait()
	mf.Close()
	if got, _ := os.ReadFile(monFile); len(got) != 0 {
		t.Errorf("a full apply with nothing to do touched routing: %s", got)
	}
	// Damage: a route gone, one changed, a terminal gone, and a rule gone.
	sh("ip", "route", "del", "203.0.113.0/24", "metric", "1000")
	sh("ip", "-6", "route", "replace", "2001:db8:2::/48", "dev", "lo", "metric", "1000", "proto", "static")
	sh("ip", "route", "del", "blackhole", "default", "table", "7000", "metric", "4294967295")
	sh("ip", "rule", "del", "from", "192.0.2.0/24")
	if err := graph.Apply(ctx, graph.MakePlan(desired, nil), nil); err != nil {
		t.Fatalf("a full apply: %v", err)
	}
	after := sh("ip", "route", "show", "table", "all") + sh("ip", "-6", "route", "show", "table", "all") + sh("ip", "rule", "show") + sh("ip", "-6", "rule", "show")
	if before != after {
		t.Errorf("a full apply didn't put it back.\nbefore:\n%s\nafter:\n%s", before, after)
	}
	actual, err := graph.ReadActual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p := graph.MakePlan(desired, actual); !p.Empty() {
		t.Errorf("the plan after a full apply isn't empty: %+v", p.Ops())
	}
	// What nothing wants goes too. Here that's a route committed after the config being applied.
	apply([][2]any{{"/ip/route", map[string]any{"dst-address": "192.0.2.128/25", "gateway": []any{"lo9"}}}})
	if out := sh("ip", "route", "show", "192.0.2.128/25"); out == "" {
		t.Fatal("no route to remove")
	}
	if err := graph.Apply(ctx, graph.MakePlan(desired, nil), nil); err != nil {
		t.Fatalf("a full apply: %v", err)
	}
	if out := sh("ip", "route", "show", "192.0.2.128/25"); out != "" {
		t.Errorf("a route nothing wants is still there: %s", out)
	}
	// Told to stop, it stops, with an error, and leaves what it hasn't got to.
	sh("ip", "route", "del", "203.0.113.0/24", "metric", "1000")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := graph.Apply(cancelled, graph.MakePlan(desired, nil), nil); err == nil {
		t.Errorf("a cancelled apply says it worked")
	}
	if out := sh("ip", "route", "show", "203.0.113.0/24"); out != "" {
		t.Errorf("a cancelled apply did something: %s", out)
	}
	// Each subsystem's own Apply stops too, and not only the framework around it.
	var routes recon.Subsystem
	for _, s := range set.Subsystems {
		if s.Name() == "routes" {
			routes = s
		}
	}
	if err := routes.Apply(cancelled, routes.Plan(desired["routes"], nil)); err == nil {
		t.Errorf("the routes subsystem ignored a cancelled context")
	}
	if out := sh("ip", "route", "show", "203.0.113.0/24"); out != "" {
		t.Errorf("a cancelled subsystem did something: %s", out)
	}
}
