//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// T-HA-4: a failover read from a host on the LAN, on IPv6 and on IPv4. The host learns its default
// router from the pair's RAs (sent from the VIP's link-local address, ra-src-address), pings the
// VIPs, and is watched from its own kernel every 50 ms through each event:
//
//   - its default route stays (a zero-lifetime RA would delete it), and no RA on the wire has a
//     zero router, prefix, route or option lifetime;
//   - its neighbour entries for the link-local VIP (fe80::1), for the global one, and for the IPv4
//     VIP move to the new active's MAC;
//   - the VIP on the box taking over is never tentative or dadfailed, sampled every 20 ms from the
//     event to its end.
//
// The events are the two orders of stop: a planned failover (the control plane stops the active-only
// RA sender, then the VIPs go) and keepalived stopped under the control plane (the VIPs go first,
// the RA sender after). The bridge has MLD snooping on, read back from the kernel. The control for
// the zero-lifetime check is a rogue router on the segment that sends RAs with a zero router
// lifetime, which the same capture and parser must see.

type neighEntry struct {
	Dst    string   `json:"dst"`
	Lladdr string   `json:"lladdr"`
	State  []string `json:"state"`
}

func (n *NS) neigh(fam string, dev string) map[string]neighEntry {
	out, err := n.Try("ip", "-j", fam, "neigh", "show", "dev", dev)
	var list []neighEntry
	if err != nil || json.Unmarshal([]byte(out), &list) != nil {
		return nil
	}
	m := map[string]neighEntry{}
	for _, e := range list {
		m[e.Dst] = e
	}
	return m
}

// hostRouters is the host's default routes by RA: the next hop and the lifetime left.
func hostDefaults(n *NS) []string {
	out, _ := n.Try("ip", "-6", "route", "show", "default", "dev", "e0")
	var rs []string
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) != "" {
			rs = append(rs, strings.TrimSpace(l))
		}
	}
	return rs
}

// vipFlags is the address flags of a VIP on a box, "" when it isn't there.
func vipFlags(b *Box, dev, addr string) string {
	out, err := b.NS.Try("ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return ""
	}
	var links []struct {
		AddrInfo []struct {
			Local       string `json:"local"`
			Tentative   bool   `json:"tentative"`
			Dadfailed   bool   `json:"dadfailed"`
			Deprecated  bool   `json:"deprecated"`
			Optimistic  bool   `json:"optimistic"`
			Nodad       bool   `json:"nodad"`
			Prefixlen   int    `json:"prefixlen"`
			PreferredLT any    `json:"preferred_life_time"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return ""
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Local == addr {
				var f []string
				if a.Tentative {
					f = append(f, "tentative")
				}
				if a.Dadfailed {
					f = append(f, "dadfailed")
				}
				if a.Optimistic {
					f = append(f, "optimistic")
				}
				if a.Nodad {
					f = append(f, "nodad")
				}
				return "present " + strings.Join(f, ",")
			}
		}
	}
	return ""
}

func mac(b *Box, dev string) string {
	m, _ := b.NS.LinkJSON(dev)["address"].(string)
	return strings.ToLower(m)
}

// hostWatch samples the host and both boxes until stopped.
type hostWatch struct {
	mu      sync.Mutex
	stop    chan struct{}
	done    chan struct{}
	noRoute time.Duration // the time the host had no default route
	bad     []string      // a VIP seen tentative or dadfailed
	seen    map[string]bool
}

func (p *haPair) watchHost() *hostWatch {
	w := &hostWatch{stop: make(chan struct{}), done: make(chan struct{}), seen: map[string]bool{}}
	go func() {
		defer close(w.done)
		last := time.Now()
		for {
			select {
			case <-w.stop:
				return
			default:
			}
			now := time.Now()
			if len(hostDefaults(p.host)) == 0 {
				w.mu.Lock()
				w.noRoute += now.Sub(last)
				w.mu.Unlock()
			}
			last = now
			for _, b := range []*Box{p.a, p.b} {
				for _, v := range [][2]string{{"lan0", "fe80::1"}, {"lan0", "2001:db8:1::1"}, {"wan0", "fe80::1"}, {"wan0", "2001:db8:2::1"}} {
					f := vipFlags(b, v[0], v[1])
					if f == "" {
						continue
					}
					w.mu.Lock()
					w.seen[b.NS.Name+" "+v[1]+" "+f] = true
					if strings.Contains(f, "tentative") || strings.Contains(f, "dadfailed") {
						w.bad = append(w.bad, fmt.Sprintf("%s %s %s at %s", b.NS.Name, v[1], f, now.Format("15:04:05.000")))
					}
					w.mu.Unlock()
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return w
}

func (w *hostWatch) end() { close(w.stop); <-w.done }

func (p *haPair) activeStandby() (act, stb *Box) {
	if p.role(p.a) == "active" {
		return p.a, p.b
	}
	return p.b, p.a
}

// settled waits for one active box and one standby, whichever they are.
func (p *haPair) settled(t *testing.T, what string) (act, stb *Box) {
	t.Helper()
	eventually(t, 60*time.Second, what+": one active, one standby", func() bool {
		ra, rb := p.role(p.a), p.role(p.b)
		return (ra == "active" && rb == "standby") || (ra == "standby" && rb == "active")
	})
	return p.activeStandby()
}

func TestHAFailoverSeenFromHost(t *testing.T) {
	p := newHAPair(t, nil)
	for _, b := range []*Box{p.a, p.b} {
		os.Chmod(b.dir, 0o711) // radvd drops to its own user and reads its config as that user
	}
	// MLD snooping is on, read from the kernel: the VRRP and ND multicast must cross it.
	for _, sw := range []*NS{p.lan, p.wan} {
		if out := sw.IP("-d", "link", "show", "br0"); !strings.Contains(out, "mcast_snooping 1") {
			t.Fatalf("%s: MLD snooping isn't on:\n%s", sw.Name, out)
		}
	}
	// RAs from the VIP's link-local address, on the active only.
	x := p.a.Begin()
	// A box without an IPv6 default route advertises itself with a router lifetime of 0, so it has one.
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:2::10"}})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-src-address": []string{"fe80::1"}})
	x.Set("/system/ha", "", obj{"active-only": []string{"/ipv6/nd:lan0"}})
	applied(t, x.commitAcked())
	p.host.IP("-6", "route", "del", "default")
	p.host.Run("sysctl", "-qw", "net.ipv6.conf.e0.accept_ra=1", "net.ipv6.conf.e0.accept_ra_defrtr=1")
	defer func() {
		if t.Failed() {
			t.Logf("A's nd: %v\nB's nd: %v\nhost routes:\n%s\nhost accept_ra %s\nA lan0:\n%s\nA log tail:\n%s", p.a.Status("/ipv6/nd", "lan0"), p.b.Status("/ipv6/nd", "lan0"),
				p.host.IP("-6", "route"), p.host.Sysctl("net.ipv6.conf.e0.accept_ra"), p.a.NS.IP("-6", "addr", "show", "dev", "lan0"), haLines(p.a.Log()))
		}
	}()
	eventually(t, 30*time.Second, "the host's default route from an RA, via fe80::1", func() bool {
		d := hostDefaults(p.host)
		return len(d) == 1 && strings.Contains(d[0], "via fe80::1") && strings.Contains(d[0], "proto ra")
	})
	// The control: a rogue router that advertises a zero router lifetime is seen by the same
	// capture and parser. It's on its own port, off the pair's addresses.
	t.Run("capture sees a zero lifetime", func(t *testing.T) {
		rogue := newNS(t, "rogue")
		plug(t, p.lan, "pr", rogue, "e0")
		rogue.IP("link", "set", "e0", "up")
		dir := t.TempDir()
		os.Chmod(dir, 0o755)
		conf := filepath.Join(dir, "radvd.conf")
		os.WriteFile(conf, []byte("interface e0 {\n AdvSendAdvert on;\n MinRtrAdvInterval 3;\n MaxRtrAdvInterval 4;\n AdvDefaultLifetime 0;\n prefix 2001:db8:77::/64 { AdvOnLink on; AdvAutonomous off; };\n};\n"), 0o644)
		stop := captureRAs(t, p.host, "e0")
		cmd := rogueRadvd(t, rogue, conf, filepath.Join(dir, "radvd.pid"))
		time.Sleep(5 * time.Second)
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		zero := ""
		for _, ra := range stop() {
			if z := zeroLifetime(ra); z != "" {
				zero = z
			}
		}
		if zero == "" {
			t.Errorf("the capture saw no zero-lifetime RA from the rogue router: it can't be trusted to show their absence")
		}
		t.Logf("the rogue router's zero lifetime, seen: %s", zero)
		rogue.IP("link", "set", "e0", "down")
	})
	resolve := func() {
		// Resolve the VIPs from the host and from the server, so their tables have an entry to move.
		for _, c := range []struct {
			ns *NS
			a  string
		}{{p.host, "192.0.2.1"}, {p.host, "fe80::1%e0"}, {p.host, "2001:db8:1::1"}, {p.server, "198.51.100.1"}, {p.server, "fe80::1%e0"}, {p.server, "2001:db8:2::1"}} {
			args := []string{"-c", "1", "-W", "1", c.a}
			if strings.Contains(c.a, ":") {
				args = append([]string{"-6"}, args...)
			}
			c.ns.Try("ping", args...)
		}
	}
	// checkMAC waits for the host's and the server's entries for the VIPs, on both families, to be
	// the MAC of the box named. They are read from the kernels' neighbour tables without sending
	// anything, so an entry that moves does it on the new active's announcement (gratuitous ARP,
	// unsolicited NA), not on a probe; with probe set, the VIPs are pinged again at each look.
	checkMAC := func(t *testing.T, owner *Box, d time.Duration, what string, probe bool) {
		t.Helper()
		lan, wan := mac(owner, "lan0"), mac(owner, "wan0")
		eventually(t, d, what+": the entries for the VIPs are the active's MACs "+lan+" (LAN) and "+wan+" (WAN)", func() bool {
			if probe {
				resolve()
			}
			h4, h6 := p.host.neigh("-4", "e0"), p.host.neigh("-6", "e0")
			s4, s6 := p.server.neigh("-4", "e0"), p.server.neigh("-6", "e0")
			l := func(m map[string]neighEntry, ip string) string { return strings.ToLower(m[ip].Lladdr) }
			return l(h4, "192.0.2.1") == lan && l(h6, "fe80::1") == lan && l(h6, "2001:db8:1::1") == lan &&
				l(s4, "198.51.100.1") == wan && l(s6, "fe80::1") == wan && l(s6, "2001:db8:2::1") == wan
		})
	}
	act, stb := p.activeStandby()
	resolve()
	checkMAC(t, act, 10*time.Second, "before any event", true)
	events := []struct {
		name string
		do   func(act *Box)
	}{
		{"planned failover", func(act *Box) { act.Action("/rest/system/ha/action/failover", obj{}) }},
		{"keepalived stopped", func(act *Box) {
			pid := pidIn(t, filepath.Join(act.dir, "ha-run", "keepalived.pid"), "keepalived")
			if pid == 0 {
				t.Fatal("no keepalived pid")
			}
			syscall.Kill(pid, syscall.SIGTERM)
		}},
	}
	for _, ev := range events {
		t.Run(ev.name, func(t *testing.T) {
			act, stb = p.activeStandby()
			resolve()
			checkMAC(t, act, 10*time.Second, "before", true)
			w := p.watchHost()
			ras := captureRAs(t, p.host, "e0")
			t0 := time.Now()
			ev.do(act)
			eventually(t, 30*time.Second, "the other box active", func() bool { return p.role(stb) == "active" })
			checkMAC(t, stb, 8*time.Second, "after", false)
			t.Logf("the host's and the server's entries moved %s after the event", time.Since(t0).Round(10*time.Millisecond))
			time.Sleep(6 * time.Second)
			w.end()
			got := ras()
			var nz, fromVIP int
			for _, ra := range got {
				if z := zeroLifetime(ra); z != "" {
					t.Errorf("a zero lifetime on the wire: %s (%+v)", z, ra)
				}
				nz++
				if ra.Src == "fe80::1" {
					fromVIP++
				}
			}
			t.Logf("RAs on the host's wire through the event: %d, from fe80::1: %d", nz, fromVIP)
			if fromVIP == 0 {
				t.Errorf("no RA from the VIP's link-local in the capture: the host was never advertised to, so a pass says nothing")
			}
			if w.noRoute > 0 {
				t.Errorf("the host had no default route for %s", w.noRoute)
			}
			if d := hostDefaults(p.host); len(d) != 1 || !strings.Contains(d[0], "via fe80::1") {
				t.Errorf("the host's default route after: %v", d)
			}
			if len(w.bad) > 0 {
				t.Errorf("a VIP was not ready: %v", w.bad)
			}
			var seen []string
			for k := range w.seen {
				seen = append(seen, k)
			}
			t.Logf("VIP states seen on the boxes (kernel flags): %v", seen)
			// The data path, both families, through the new active.
			p.hostReaches(t, ev.name)
			// Back to a pair for the next event.
			if ev.name == "planned failover" {
				act.Action("/rest/system/ha/action/clear-failover", obj{})
			}
			p.settled(t, ev.name)
		})
	}
}

// rogueRadvd runs a router advertisement daemon in a namespace of its own, in the foreground.
func rogueRadvd(t *testing.T, n *NS, conf, pid string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", n.Name, "radvd", "-n", "-C", conf, "-p", pid, "-m", "stderr", "-u", "root")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	return cmd
}
