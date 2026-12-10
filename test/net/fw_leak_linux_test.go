//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// leakLab is a VPN-only client network: its traffic goes by a table to a tunnel, with a terminal, a
// zone pair with no way to the WAN, and established flows pinned. Another network reaches the same
// far address by the WAN, as the positive control on the same path.
type leakLab struct {
	b                  *Box
	client, other, wan *fwHost
	vpn                *fwHost
	far                map[int]string
	routes             map[int]string
	table              string
}

func newLeakLab(t *testing.T) *leakLab {
	t.Helper()
	b := newFWBox(t, "fw")
	client, other, wan, vpn := addHost(t, b, "cli0", 1), addHost(t, b, "oth0", 2), addHost(t, b, "wan0", 3), addHost(t, b, "vpn0", 4)
	far := map[int]string{4: "198.51.100.77", 6: "2001:db8:77::77"}
	for _, h := range []*fwHost{wan, vpn} {
		h.ns.IP("addr", "add", far[4]+"/32", "dev", "lo")
		h.ns.IP("-6", "addr", "add", far[6]+"/128", "dev", "lo")
		serveMany(t, h.ns, h.name, []string{far[4], far[6]}, []int{443}, []int{53})
	}
	b.Start()
	l := &leakLab{b: b, client: client, other: other, wan: wan, vpn: vpn, far: far, routes: map[int]string{}}
	x := b.Begin()
	for _, h := range []*fwHost{client, other, wan, vpn} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "VPNCLIENT", "interfaces": []string{"cli0"}})
	x.Add("/firewall/zone", obj{"name": "TRUST", "interfaces": []string{"oth0"}})
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "VPN", "interfaces": []string{"vpn0"}})
	x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "VPN", "name": "clients-vpn"})
	// A host exception in the pair that must not carry a moved flow. Without the pin, this row's
	// presence is what would let an established flow out the WAN.
	x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "INTERNET", "dst-address": []string{"192.0.2.77", "2001:db8:ffff::1"}, "name": "exception"})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "name": "trust-out"})
	tbl := x.Add("/routing/table", obj{"name": "vpn"})
	l.table = tbl
	for _, f := range fams {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{wan.addr(f)}})
		l.routes[f.v] = x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{vpn.addr(f)}, "routing-table": tbl})
		x.Add("/routing/rule", obj{"family": f.name, "interface": "cli0", "table": tbl, "action": "lookup-only-in-table"})
	}
	x.apply()
	return l
}

// leakCheck runs traffic from the client and the control, forces a failure, and reads the pcap on
// the WAN. Both families, TCP and DNS over UDP: T-LEAK-1 and T-LEAK-3.
func (l *leakLab) leakCheck(t *testing.T, f family, what string, force, undo func()) {
	t.Helper()
	far := l.far[f.v]
	onWAN := pcapCount(t, l.wan.ns, "e0", "src host "+l.client.addr(f)+" or src host "+far+" and dst host "+l.client.addr(f))
	control := pcapCount(t, l.wan.ns, "e0", "src host "+l.other.addr(f))
	stops := []func(){
		blast(t, l.client.ns, "tcp", joinPort(far, 443), 50),
		blast(t, l.client.ns, "udp", joinPort(far, 53), 20),
		blast(t, l.other.ns, "udp", joinPort(far, 53), 20),
	}
	time.Sleep(500 * time.Millisecond)
	force()
	time.Sleep(1500 * time.Millisecond)
	for _, s := range stops {
		s()
	}
	leaks := onWAN()
	ctl := control()
	t.Logf("%s, %s: %d on the WAN from the client, %d from the control", f.name, what, leaks, ctl)
	if leaks != 0 {
		t.Errorf("%s, %s: %d packets from the client on the WAN", f.name, what, leaks)
	}
	if ctl == 0 {
		t.Errorf("%s, %s: the positive control saw nothing on the WAN, so the 0 above says nothing", f.name, what)
	}
	if undo != nil {
		undo()
	}
}

// T-LEAK-1 and T-LEAK-3. Each forced failure, on both families, with TCP and DNS running.
func TestKillSwitchHolds(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newLeakLab(t)
			b := l.b
			wantAnswer(t, l.client.ns, "tcp", joinPort(l.far[f.v], 443), "vpn0", "the client's way out is the tunnel")
			wantAnswer(t, l.other.ns, "tcp", joinPort(l.far[f.v], 443), "wan0", "the control's way out is the WAN")

			// The tunnel's route is removed.
			var x *Tx
			l.leakCheck(t, f, "tunnel route removed", func() {
				x = b.Begin()
				x.Set(f.route(), l.routes[f.v], obj{"disabled": true})
				x.apply()
			}, func() {
				x = b.Begin()
				x.Set(f.route(), l.routes[f.v], obj{"disabled": false})
				x.apply()
			})

			// The terminal gone too, with nothing to restore it, so only the zone layer holds.
			terminal := ""
			if tables := blackholeTables(b.NS, f); len(tables) > 0 {
				terminal = tables[0]
			}
			l.leakCheck(t, f, "route removed and the terminal gone, the zone alone holding", func() {
				tableID := terminal
				if tableID == "" {
					t.Fatal("no terminal blackhole to remove")
				}
				x = b.Begin()
				x.Set(f.route(), l.routes[f.v], obj{"disabled": true})
				x.apply()
				b.Kill()
				b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", tableID, "metric", "4294967295")
				// With the rule falling through to main too, or the routing layer still holds.
				dropClientRules(b.NS, f)
				got := b.NS.routeGet(f, l.far[f.v], "from", l.client.addr(f), "iif", "cli0")
				if !strings.Contains(got, "wan0") {
					t.Fatalf("with the route, terminal and rule gone, the client's traffic should route to the WAN, and it says %s", got)
				}
			}, func() {
				b.Start()
				x = b.Begin()
				x.Set(f.route(), l.routes[f.v], obj{"disabled": false})
				x.apply()
				eventually(t, 10*time.Second, "the client's way out is back", func() bool {
					return probe(t, l.client.ns, "tcp", joinPort(l.far[f.v], 443)) == "vpn0"
				})
			})

			// The tunnel interface goes down.
			l.leakCheck(t, f, "tunnel interface down", func() {
				b.NS.IP("link", "set", "vpn0", "down")
			}, func() {
				b.NS.IP("link", "set", "vpn0", "up")
				eventually(t, 20*time.Second, "the tunnel's route is back", func() bool {
					return probe(t, l.client.ns, "tcp", joinPort(l.far[f.v], 443)) == "vpn0"
				})
			})

			// Commits during traffic, repeated: nothing gets out in the moment of replacing a chain.
			l.leakCheck(t, f, "commits during traffic", func() {
				for i := 0; i < 8; i++ {
					x = b.Begin()
					x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "INTERNET", "dst-address": []string{fmt.Sprintf("192.0.2.%d", 100+i)}, "name": fmt.Sprintf("churn%d", i)})
					x.apply()
				}
			}, nil)

			// An established flow loses its route. This is the case the pin exists for: the flow is
			// established, it's now routed to the WAN, and the pair there has a rule.
			stream := serveStream(t, l.vpn.ns, joinPort(l.far[f.v], 6001))
			defer stream()
			streamW := serveStream(t, l.wan.ns, joinPort(l.far[f.v], 6001))
			defer streamW()
			conn := connectAndWait(t, l.client.ns, l.client.addr(f), joinPort(l.far[f.v], 6001))
			defer conn()
			time.Sleep(300 * time.Millisecond)
			if len(ctEntries(b.NS, f, "dport=6001")) == 0 {
				t.Fatal("no established flow to test with")
			}
			before := nftCounter(t, b.NS, "p_VPNCLIENT.INTERNET.default")
			l.leakCheck(t, f, "an established flow loses its route", func() {
				// Everything that would hold is taken away, so the pin is what's left.
				b.Kill()
				for _, tbl := range blackholeTables(b.NS, f) {
					b.NS.Try("ip", f.flag, "route", "del", "default", "dev", "vpn0", "table", tbl)
					b.NS.IP(f.flag, "route", "del", "blackhole", "default", "table", tbl, "metric", "4294967295")
				}
				dropClientRules(b.NS, f)
				// The client's end keeps sending on it.
				for i := 0; i < 5; i++ {
					l.client.ns.Try("sh", "-c", fmt.Sprintf("echo x | nc -w 1 %s 6001", l.far[f.v]))
				}
			}, func() { b.Start() })
			if after := nftCounter(t, b.NS, "p_VPNCLIENT.INTERNET.default"); after == before {
				t.Error("the moved traffic never reached that pair's default row, so this didn't test the pin")
			}
		})
	}
}

// The tunnel deleted outright, and a rollback during traffic.
func TestKillSwitchThroughRollbackAndDelete(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newLeakLab(t)
			b := l.b
			rev := b.revisions()
			l.leakCheck(t, f, "a commit that opens it, then a rollback", func() {
				x := b.Begin()
				x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "VPN", "dst-address": []string{"192.0.2.200"}, "name": "extra"})
				x.apply()
				if code, data := b.do("POST", "/rest/rollback", "", obj{"to": rev}); code >= 300 {
					t.Fatalf("rollback: %d %s", code, data)
				}
			}, nil)
			l.leakCheck(t, f, "the tunnel deleted", func() {
				b.NS.IP("link", "del", "vpn0")
			}, nil)
		})
	}
}

// With the pin off, the same moved flow gets out, so the 0 above is the pin's and not a broken test.
func TestPinIsWhatHolds(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			client, wan, vpn := addHost(t, b, "cli0", 1), addHost(t, b, "wan0", 3), addHost(t, b, "vpn0", 4)
			far := f.pick("198.51.100.77", "2001:db8:77::77")
			for _, h := range []*fwHost{wan, vpn} {
				h.ns.IP(f.flag, "addr", "add", far+f.pick("/32", "/128"), "dev", "lo")
			}
			serveStream(t, vpn.ns, joinPort(far, 6001))
			serveStream(t, wan.ns, joinPort(far, 6001))
			b.Start()
			x := b.Begin()
			for _, h := range []*fwHost{client, wan, vpn} {
				h.addrRows(x)
			}
			x.Add("/firewall/zone", obj{"name": "VPNCLIENT", "interfaces": []string{"cli0"}})
			x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
			x.Add("/firewall/zone", obj{"name": "VPN", "interfaces": []string{"vpn0"}})
			x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "VPN", "name": "out"})
			x.Add("/firewall/rule", obj{"from": "VPNCLIENT", "to": "INTERNET", "dst-address": []string{f.pick("192.0.2.77", "2001:db8:ffff::1")}, "name": "exception"})
			for _, p := range [][2]string{{"VPNCLIENT", "VPN"}, {"VPNCLIENT", "INTERNET"}, {"INTERNET", "VPNCLIENT"}, {"VPN", "VPNCLIENT"}} {
				x.Add("/firewall/policy", obj{"from": p[0], "to": p[1], "established-pin": false})
			}
			r := x.Add(f.route(), obj{"dst-address": far + f.pick("/32", "/128"), "gateway": []string{vpn.addr(f)}, "distance": 1})
			x.Add(f.route(), obj{"dst-address": far + f.pick("/32", "/128"), "gateway": []string{wan.addr(f)}, "distance": 2})
			x.apply()
			conn := connectAndWait(t, client.ns, client.addr(f), joinPort(far, 6001))
			defer conn()
			time.Sleep(400 * time.Millisecond)
			count := pcapCount(t, wan.ns, "e0", "src host "+client.addr(f))
			x = b.Begin()
			x.Set(f.route(), r, obj{"disabled": true})
			x.apply()
			time.Sleep(1500 * time.Millisecond)
			n := count()
			t.Logf("%s: with the pin off, %d packets of the moved flow on the WAN", f.name, n)
			if n == 0 {
				t.Error("nothing leaked with the pin off, so a pass with it on proves nothing")
			}
		})
	}
}

// blackholeTables lists tables with a terminal blackhole, read from the kernel.
func blackholeTables(n *NS, f family) []string {
	var out []string
	for _, l := range strings.Split(n.IP(f.flag, "route", "show", "table", "all"), "\n") {
		if !strings.HasPrefix(l, "blackhole default") {
			continue
		}
		p := strings.Fields(l)
		for i := 0; i+1 < len(p); i++ {
			if p[i] == "table" {
				out = append(out, p[i+1])
			}
		}
	}
	return out
}

// dropClientRules removes what sends the client's traffic to its table.
func dropClientRules(n *NS, f family) {
	for _, l := range strings.Split(n.IP(f.flag, "rule", "show"), "\n") {
		if strings.Contains(l, "iif cli0") {
			pref := strings.TrimSuffix(strings.Fields(l)[0], ":")
			n.IP(f.flag, "rule", "del", "priority", pref)
		}
	}
}

// T-APPLY-6, no window: the client's pair to the WAN is denied (it has a way out only by the
// tunnel), probes run through changes that replace many chains and through restarts of the
// daemon, a capture on the WAN reads every packet, and the client's must be 0. The same capture
// sees the control network's traffic on the same path, so a 0 means something. Boot is watched by
// the OS tests (T-OS-*), which restart a box under the same kind of capture. The two ordinary
// forced failures are TestKillSwitchHolds; this test is the plain case, with nothing broken.
func TestNoWindowOnCommitAndRestart(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newLeakLab(t)
			b := l.b
			wantAnswer(t, l.client.ns, "tcp", joinPort(l.far[f.v], 443), "vpn0", "the client's way out is the tunnel")
			wantAnswer(t, l.other.ns, "tcp", joinPort(l.far[f.v], 443), "wan0", "the control's way out is the WAN")
			back := func() {
				eventually(t, 20*time.Second, "the client's way out is back", func() bool {
					return probe(t, l.client.ns, "tcp", joinPort(l.far[f.v], 443)) == "vpn0"
				})
			}
			// A large commit in an unrelated pair: every chain of the ruleset is replaced.
			l.leakCheck(t, f, "a large unrelated commit", func() {
				x := b.Begin()
				for i := 0; i < 120; i++ {
					x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "dst-address": []string{fmt.Sprintf("192.0.2.%d", 100+i%100)}, "name": fmt.Sprintf("bulk%d", i)})
				}
				x.apply()
			}, nil)
			// The daemon stopped and started: its load replaces the ruleset.
			l.leakCheck(t, f, "a restart", func() {
				b.Stop()
				b.Start()
			}, back)
			// And killed: it comes back with nothing in memory.
			l.leakCheck(t, f, "a kill and a start", func() {
				b.Kill()
				b.Start()
			}, back)
		})
	}
}
