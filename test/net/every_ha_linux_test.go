//go:build linux

package nettest

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The two routing fields that need an HA pair (the routing read-back debt, part B2, A-2470), which only a VM with the patched
// conntrack library can run (the HA-capable net VM, T-HA-*): /ip/route and /ipv6/route ha-role, read from each box's own kernel table before and
// after a failover, and /routing/bird graceful-shutdown-wait, read from the neighbour of an active-only BGP peer while the
// active box gives its sessions up. Both with each family and a control: a route with no role, and a failover with no wait.

func init() {
	coveredBy(map[string]string{
		"/ip/route ha-role":                    "TestEveryHARole (needs the HA lab VM): a blackhole route set active is in the active box's kernel table only, one set standby in the standby's only, and one with no role in both, before and after a failover (they swap), IPv4 and IPv6",
		"/ipv6/route ha-role":                  "TestEveryHARole (needs the HA lab VM): a blackhole route set active is in the active box's kernel table only, one set standby in the standby's only, and one with no role in both, before and after a failover (they swap), IPv4 and IPv6",
		"/routing/bird graceful-shutdown-wait": "TestEveryHAGracefulShutdownWait (needs the HA lab VM): when the active box gives its active-only BGP sessions up, the neighbour keeps the session and sees the routes with the graceful-shutdown community for the setting (8 seconds) and sees the session close at once with 0, IPv4 and IPv6",
	})
}

// kernelHas says a box's kernel table has a blackhole route for a destination.
func kernelHas(b *Box, f family, dst string) bool {
	return strings.Contains(b.NS.IP(f.flag, "route", "show", "type", "blackhole"), dst)
}

func TestEveryHARole(t *testing.T) {
	p := newHAPair(t, nil)
	dst := func(f family, kind string) string {
		return f.pick("198.18.5"+kind+".0/24", "2001:db8:5"+kind+"::/48")
	}
	x := p.a.Begin()
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": dst(f, "0"), "type": "blackhole", "ha-role": "active"})
		x.Add(f.route(), obj{"dst-address": dst(f, "1"), "type": "blackhole", "ha-role": "standby"})
		x.Add(f.route(), obj{"dst-address": dst(f, "2"), "type": "blackhole"})
	}
	applied(t, x.commitAcked())
	// who holds what: a box's routes by role, as the kernel's table shows them.
	holds := func(b *Box, f family) string {
		var s []string
		for _, k := range []string{"0", "1", "2"} {
			if kernelHas(b, f, dst(f, k)) {
				s = append(s, map[string]string{"0": "active-only", "1": "standby-only", "2": "no-role"}[k])
			}
		}
		return strings.Join(s, ",")
	}
	check := func(when, wantA, wantB string) {
		for _, f := range both {
			f := f
			eventually(t, 60*time.Second, fmt.Sprintf("%s, %s: A holds %q and B holds %q", when, f.name, wantA, wantB), func() bool {
				return holds(p.a, f) == wantA && holds(p.b, f) == wantB
			})
			if t.Failed() {
				t.Logf("%s: A holds %q, B holds %q", f.name, holds(p.a, f), holds(p.b, f))
			}
		}
	}
	check("before the failover", "active-only,no-role", "standby-only,no-role")
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	check("after the failover", "standby-only,no-role", "active-only,no-role")
}

// peerHas waits until the replicated graceful-shutdown-wait reads want on the peer itself, the
// independent condition, and then until from says the pair's shared config is in sync, which is what
// a planned failover from it checks (A-3018). The second wait is bounded tightly: once the peer has the
// config, from hears its hash within a heartbeat or two, and a pair that never says in sync is the
// failure this test then reports, with both boxes' sync status.
func peerHas(t *testing.T, from, peer *Box, want string) {
	t.Helper()
	eventually(t, 30*time.Second, peer.NS.Name+" has graceful-shutdown-wait "+want, func() bool {
		return fmt.Sprint(peer.Get("/rest/routing/bird")["graceful-shutdown-wait"]) == want
	})
	t0 := time.Now()
	for from.Status("/system/ha/status", "")["config-in-sync"] != "true" {
		if time.Since(t0) > 10*time.Second {
			for _, b := range []*Box{from, peer} {
				st := b.Status("/system/ha/status", "")
				t.Logf("%s: in-sync %v lag %v seq %v peer-seq %v blocked %v diverged %v", b.NS.Name, st["config-in-sync"], st["replication-lag"],
					st["config-sequence"], st["peer-config-sequence"], st["sync-blocked"], st["diverged"])
			}
			t.Fatalf("%s doesn't say the shared config is in sync 10s after %s had the change", from.NS.Name, peer.NS.Name)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("%s says in sync %v after %s had the change", from.NS.Name, time.Since(t0).Round(100*time.Millisecond), peer.NS.Name)
}

func TestEveryHAGracefulShutdownWait(t *testing.T) {
	requireBIRD(t)
	p := newHAPair(t, nil)
	fr := startFRR(t, p.server, map[string]string{"bgpd": `hostname srv
router bgp 64496
 bgp router-id 198.51.100.10
 no bgp ebgp-requires-policy
 neighbor 198.51.100.1 remote-as 64512
 neighbor 2001:db8:2::1 remote-as 64512
 neighbor 198.51.100.1 timers 3 9
 neighbor 2001:db8:2::1 timers 3 9
 address-family ipv4 unicast
  neighbor 198.51.100.1 activate
  no neighbor 2001:db8:2::1 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:2::1 activate
 exit-address-family
`})
	vip := func(f family) string { return f.pick("198.51.100.1", "2001:db8:2::1") }
	pfx := func(f family) string { return f.pick("192.0.2.0/24", "2001:db8:1::/64") }
	x := p.a.Begin()
	x.Add("/routing/filter", obj{"chain": "in", "match-prefix": []string{"0.0.0.0/0", "::/0"}, "action": "accept"})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	peers := map[string]string{}
	for _, f := range both {
		peers[f.name] = x.Add("/routing/bgp/peer", obj{"name": "srv" + f.pick("4", "6"), "instance": inst, "remote-address": f.pick("198.51.100.10", "2001:db8:2::10"),
			"remote-as": 64496, "in-filter": "in", "hold-time": 9, "keepalive-time": 3, "local-address": vip(f), "network": []string{pfx(f)}})
	}
	x.Set("/system/ha", "", obj{"active-only": []string{"/routing/bgp/peer:srv4", "/routing/bgp/peer:srv6"}})
	applied(t, x.commitAcked())
	eventually(t, 30*time.Second, "the peers reach B", func() bool { return len(p.b.Rows("/rest/routing/bgp/peer")) == 2 })
	y := p.b.Begin()
	for _, f := range both {
		y.Set("/routing/bgp/peer", peers[f.name], obj{"local-address": vip(f)})
	}
	applied(t, y.commitAcked())
	for _, f := range both {
		f := f
		eventually(t, 90*time.Second, f.name+": FRR's session to the VIP is up", func() bool { return remoteRID(fr, vip(f)) != "" })
	}
	// give: the failover from the box that is active now, and what the neighbour sees while the box gives its sessions up.
	// The failover action answers only once the give-up steps have run, the graceful shutdown wait among them, so it runs
	// beside the watch: watching after it answered would start when the wait was over and the peer had the session
	// already. A session is the giving box's while FRR's neighbour at the VIP has that box's BGP identifier; it ends when
	// FRR has no established session there or one with another identifier, the box that takes over. took is how long
	// that took from the failover, and marked says the giving box's routes carried the graceful shutdown community
	// while its session was still up. A session that never ended within the watch is missing from took.
	give := func(from *Box) (took map[string]time.Duration, marked map[string]bool) {
		took, marked = map[string]time.Duration{}, map[string]bool{}
		rid := map[string]string{}
		for _, f := range both {
			if rid[f.name] = remoteRID(fr, vip(f)); rid[f.name] == "" {
				t.Fatalf("%s: no session to the VIP before the failover", f.name)
			}
		}
		type answer struct {
			code int
			body string
			at   time.Duration
		}
		answered := make(chan answer, 1)
		t0 := time.Now()
		go func() {
			req, _ := http.NewRequest("POST", "http://box/rest/system/ha/action/failover", strings.NewReader("{}"))
			resp, err := from.client.Do(req)
			if err != nil {
				answered <- answer{0, err.Error(), time.Since(t0)}
				return
			}
			data, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			answered <- answer{resp.StatusCode, string(data), time.Since(t0)}
		}()
		var ans *answer
		vipLeft := map[string]time.Duration{}
		for time.Since(t0) < 45*time.Second && (len(took) < 2 || ans == nil) {
			select {
			case a := <-answered:
				ans = &a
			default:
			}
			for _, f := range both {
				if _, gone := vipLeft[f.name]; !gone && !strings.Contains(from.NS.IP(f.flag, "addr", "show", "dev", "wan0"), vip(f)+"/") {
					vipLeft[f.name] = time.Since(t0)
				}
				if _, done := took[f.name]; done {
					continue
				}
				at := time.Since(t0)
				if remoteRID(fr, vip(f)) != rid[f.name] {
					took[f.name] = at
					continue
				}
				if strings.Contains(fr.vtysh("show bgp "+f.pick("ipv4", "ipv6")+" unicast "+pfx(f)), "graceful-shutdown") && !marked[f.name] {
					marked[f.name] = true
					t.Logf("%s: the routes carry graceful-shutdown %v after the failover", f.name, at.Round(100*time.Millisecond))
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		if ans == nil {
			t.Fatalf("the failover action didn't answer within 45s")
		}
		if ans.code != 200 {
			t.Fatalf("the failover action: %d %s", ans.code, ans.body)
		}
		for _, f := range both {
			t.Logf("%s: the action answered after %v, the session closed after %v, the VIP left the giving box after %v, marked %v",
				f.name, ans.at.Round(100*time.Millisecond), took[f.name].Round(100*time.Millisecond), vipLeft[f.name].Round(100*time.Millisecond), marked[f.name])
			if _, ok := took[f.name]; !ok {
				t.Errorf("%s: the giving box's session didn't close within 45s of the failover", f.name)
			}
		}
		return
	}
	// The control: no wait. The session ends with the give-up, the routes never marked.
	z := p.a.Begin()
	z.Set("/routing/bird", "", obj{"graceful-shutdown-wait": "0s"})
	applied(t, z.commitAcked())
	// A planned failover without force waits for a peer whose shared config is this box's (A-3018), so the
	// setting has to reach B first: read on B itself, then A's own view of the pair as in sync (A-3018).
	peerHas(t, p.a, p.b, "0s")
	took, marked := give(p.a)
	p.waitRoles(t, "fault", "active")
	for _, f := range both {
		if took[f.name] > 6*time.Second || marked[f.name] {
			t.Errorf("%s, wait 0s: the session closed after %v and the routes were marked %v, want an immediate close and no mark", f.name, took[f.name], marked[f.name])
		}
		eventually(t, 90*time.Second, f.name+": FRR's session to the VIP is up again", func() bool { return remoteRID(fr, vip(f)) != "" })
	}
	// With a wait of 8 seconds, the failover back: the box keeps the sessions and marks the routes for the wait.
	z = p.a.Begin()
	z.Set("/routing/bird", "", obj{"graceful-shutdown-wait": "8s"})
	applied(t, z.commitAcked())
	// B gives the sessions up with its own copy of the setting, which replicates from A.
	peerHas(t, p.a, p.b, "8s")
	p.a.Action("/rest/system/ha/action/clear-failover", obj{})
	p.waitRoles(t, "standby", "active")
	eventually(t, 10*time.Second, "B hears A standby", func() bool { return p.b.Status("/system/ha/status", "")["peer-role"] == "standby" })
	eventually(t, 10*time.Second, "B sees the pair's shared config in sync", func() bool {
		return p.b.Status("/system/ha/status", "")["config-in-sync"] == "true"
	})
	took, marked = give(p.b)
	p.waitRoles(t, "active", "fault")
	for _, f := range both {
		if took[f.name] < 7*time.Second || !marked[f.name] {
			t.Errorf("%s, wait 8s: the session closed after %v and the routes were marked %v, want a close after the wait and a mark", f.name, took[f.name], marked[f.name])
		}
	}
}
