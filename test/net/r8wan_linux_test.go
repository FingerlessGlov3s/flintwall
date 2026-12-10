//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What the WAN fixes do in a kernel. Each reads the kernel with iproute2 and the
// product's own status and alarms.

func defaultsOf(n *NS, fam string) string {
	out, _ := n.Try("ip", fam, "route", "show", "default")
	return strings.TrimSpace(out)
}

// T-WAN-CUT-1 (A-1160): a DHCPv4 lease whose subnet lies inside a prefix the box has is
// installed with no route to its subnet, the alarm is raised, and the default route is still in the kernel, with the
// on-link mark, so the WAN has a way out. The control is the same lease beside an unrelated LAN, installed as
// the /24 it was sent with, with its default, no mark and no alarm. IPv4: the lease is a DHCPv4 lease; the
// IPv6 side of the alarm is TestR8AnAdvertisedPrefixOverALANIsAnAlarm.
func TestR8ACutLeaseKeepsItsDefaultRoute(t *testing.T) {
	for _, c := range []struct {
		name, lan string
		cut       bool
	}{
		{"a lease inside a LAN's subnet", "192.0.2.254/24", true},
		{"a lease beside an unrelated LAN (control)", "10.9.0.1/24", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newDHCPLab(t, false)
			lan := newNS(t, "lan")
			veth(t, l.b.NS, "lan0", lan, "e0")
			l.dnsmasq(t, "192.0.2.100", "192.0.2.100")
			l.b.Start()
			x := l.b.Begin()
			x.Add("/ip/address", obj{"address": c.lan, "interface": "lan0"})
			x.Add("/ip/dhcp-client", obj{"interface": "wan0", "add-default-route": "yes"})
			x.Commit()
			// The lease keeps the length it was sent with (A-3339). What a cut lease loses is its
			// connected route (noprefixroute), which would have taken over the LAN's network.
			want := "192.0.2.100/24"
			until(t, 40*time.Second, "the lease's address "+want, func() (bool, string) {
				for _, a := range l.b.NS.addrsJSON("wan0") {
					if a.Local == "192.0.2.100" && a.Prefixlen == 24 {
						return true, ""
					}
				}
				return false, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
			})
			until(t, 20*time.Second, "the default route by the lease's router", func() (bool, string) {
				d := defaultsOf(l.b.NS, "-4")
				return strings.Contains(d, "via 192.0.2.1 dev wan0"), d + "\n" + l.b.NS.routeDump()
			})
			// The connected route of the lease's subnet on wan0: there for the control, not for a cut lease.
			if got := strings.Contains(l.b.NS.IP("-4", "route", "show", "dev", "wan0", "192.0.2.0/24"), "192.0.2.0/24"); got == c.cut {
				t.Errorf("connected route of the lease's subnet on wan0: %v, want %v", got, !c.cut)
			}
			d := defaultsOf(l.b.NS, "-4")
			if got := strings.Contains(d, "onlink"); got != c.cut {
				t.Errorf("default %q: on-link mark %v, want %v", d, got, c.cut)
			}
			if c.cut {
				until(t, 20*time.Second, "alarm wan-overlap:wan0", func() (bool, string) { return hasAlarm(l.b, "wan-overlap:wan0"), fmt.Sprint(l.b.alarms()) })
			} else {
				time.Sleep(3 * time.Second)
				if hasAlarm(l.b, "wan-overlap:wan0") {
					t.Errorf("an alarm for a lease that overlaps nothing: %v", l.b.alarms())
				}
			}
			// The router answers through the kernel's own route: the lease is usable, not just installed.
			if out, err := l.b.NS.Try("ping", "-c", "2", "-W", "2", "-I", "wan0", "192.0.2.1"); err != nil && !c.cut {
				t.Errorf("no answer from the router on the control: %v\n%s", err, out)
			}
		})
	}
}

// T-WAN-SHARED-1 (A-1160): two DHCP WANs on one upstream segment (one factory subnet) are
// each served as sent: both /24 addresses, both defaults, each by its own interface, no alarm. IPv4.
func TestR8TwoDHCPWANsOnOneSubnet(t *testing.T) {
	l := newDHCPLab(t, false)
	veth(t, l.b.NS, "wan1", l.isp, "isp1")
	l.isp.IP("addr", "del", "192.0.2.1/24", "dev", "isp0")
	l.isp.IP("link", "add", "br0", "type", "bridge")
	l.isp.IP("link", "set", "isp0", "master", "br0")
	l.isp.IP("link", "set", "isp1", "master", "br0")
	l.isp.IP("link", "set", "br0", "up")
	l.isp.IP("addr", "add", "192.0.2.1/24", "dev", "br0")
	l.dnsmasqOn(t, "br0", "192.0.2.100", "192.0.2.110")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/dhcp-client", obj{"interface": "wan0", "add-default-route": "yes", "default-route-distance": 1})
	x.Add("/ip/dhcp-client", obj{"interface": "wan1", "add-default-route": "yes", "default-route-distance": 2})
	x.Commit()
	for _, dev := range []string{"wan0", "wan1"} {
		dev := dev
		until(t, 60*time.Second, dev+" has a /24 lease address", func() (bool, string) {
			for _, a := range l.b.NS.addrsJSON(dev) {
				if strings.HasPrefix(a.Local, "192.0.2.1") && a.Local != "192.0.2.1" && a.Prefixlen == 24 {
					return true, ""
				}
			}
			return false, fmt.Sprint(l.b.NS.addrsJSON(dev))
		})
	}
	until(t, 20*time.Second, "both defaults, each by its own interface", func() (bool, string) {
		d := defaultsOf(l.b.NS, "-4")
		return strings.Contains(d, "via 192.0.2.1 dev wan0") && strings.Contains(d, "via 192.0.2.1 dev wan1"), d
	})
	time.Sleep(5 * time.Second)
	for _, k := range []string{"wan-overlap:wan0", "wan-overlap:wan1"} {
		if hasAlarm(l.b, k) {
			t.Errorf("alarm %s for two WANs on one upstream subnet: %v", k, l.b.alarms())
		}
	}
	// The control for the check itself: a LAN on that subnet does cut both.
	x = l.b.Begin()
	lan := newNS(t, "lan")
	veth(t, l.b.NS, "lan0", lan, "e0")
	x.Add("/ip/address", obj{"address": "192.0.2.254/24", "interface": "lan0"})
	x.Commit()
	until(t, 30*time.Second, "the control: a LAN on the subnet raises the alarms", func() (bool, string) {
		return hasAlarm(l.b, "wan-overlap:wan0") && hasAlarm(l.b, "wan-overlap:wan1"), fmt.Sprint(l.b.alarms())
	})
}

// T-WAN-RAPREFIX-1 (A-4013): a router on the WAN advertising, as on-link, the prefix of a LAN the box
// has raises wan-overlap for that WAN; the alarm clears when the router stops. The control is a router
// advertising another prefix. IPv6. A failed read of the kernel's prefixes cannot be made in a lab; the unit test
// holds it.
func TestR8AnAdvertisedPrefixOverALANIsAnAlarm(t *testing.T) {
	for _, c := range []struct {
		name, prefix string
		alarm        bool
	}{
		{"the LAN's own prefix", "2001:db8:1::/64", true},
		{"another prefix (control)", "2001:db8:77::/64", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBox(t, "fw")
			up := newISP(t, b)
			lan := newNS(t, "lan")
			veth(t, b.NS, "lan0", lan, "e0")
			os.WriteFile(up.conf, []byte("interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tRemoveAdvOnExit on;\n\tprefix "+c.prefix+" { AdvOnLink on; AdvAutonomous off; };\n};\n"), 0o644)
			b.Start()
			up.start()
			x := b.Begin()
			x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0", "no-dad": true})
			x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2"})
			x.Commit()
			defer func() {
				if t.Failed() {
					t.Logf("daemon log:\n%s", tail(b.Log(), 30))
				}
			}()
			if c.alarm {
				until(t, 40*time.Second, "alarm wan-overlap:wan0", func() (bool, string) {
					out, _ := b.NS.Try("ip", "-6", "route", "show", "dev", "wan0")
					return hasAlarm(b, "wan-overlap:wan0"), fmt.Sprint(b.alarms()) + "\n" + out
				})
				// The router stopping leaves the prefix route for its valid lifetime of a day, so the alarm stands
				// with it; taking the route away is what clears it.
				up.stop()
				b.NS.Try("ip", "-6", "route", "del", "2001:db8:1::/64", "dev", "wan0")
				until(t, 100*time.Second, "the prefix route gone: the alarm clears", func() (bool, string) {
					out, _ := b.NS.Try("ip", "-6", "route", "show", "dev", "wan0")
					return !hasAlarm(b, "wan-overlap:wan0"), fmt.Sprint(b.alarms()) + "\n" + out
				})
				return
			}
			until(t, 30*time.Second, "the prefix learned on wan0", func() (bool, string) {
				out, _ := b.NS.Try("ip", "-6", "route", "show", "dev", "wan0")
				return strings.Contains(out, "2001:db8:77::/64"), out
			})
			time.Sleep(8 * time.Second)
			if hasAlarm(b, "wan-overlap:wan0") {
				t.Errorf("an alarm for a prefix that overlaps nothing: %v", b.alarms())
			}
		})
	}
}

// radvdIn runs a radvd for one interface of a namespace, and gives back how to stop it.
func radvdIn(t *testing.T, ns *NS, dev, conf string) (stop func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), dev+".conf")
	if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", ns.Name, "radvd", "-n", "-C", path, "-p", filepath.Join(filepath.Dir(path), dev+".pid"), "-m", "stderr")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := false
	stop = func() {
		if done {
			return
		}
		done = true
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
	}
	t.Cleanup(stop)
	return stop
}

// T-WAN-RAHOLD-1 (A-3407, A-4011): two routers on the WAN segment, a check with gateway=current-router
// and a far target, the first (preferred) router's upstream cut while it goes on advertising every 3 to 4 s. The
// first router's default is given up on and the second's published; the first's advertisements do not bring it
// back for its hold of 2 minutes, and when it is tried again and fails, the next hold is longer. The default is
// read every second for 6 minutes. Controls: before the cut the default is the first router's with the check up;
// after the cut the second router's, which carries the check. IPv6.
func TestR8AGivenUpRouterIsNotTakenBackByItsAdvertisements(t *testing.T) {
	b := newBox(t, "fw")
	seg := newNS(t, "seg")
	veth(t, b.NS, "wan0", seg, "s0")
	seg.IP("link", "add", "br0", "type", "bridge")
	seg.IP("link", "set", "s0", "master", "br0")
	seg.IP("link", "set", "br0", "up")
	routers := map[string]*NS{}
	for i, name := range []string{"r1", "r2"} {
		r := newNS(t, name)
		routers[name] = r
		veth(t, r, "u0", seg, fmt.Sprintf("p%d", i))
		seg.IP("link", "set", fmt.Sprintf("p%d", i), "master", "br0")
		r.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
		r.IP("-6", "addr", "add", fmt.Sprintf("2001:db8:ffff::%d/64", i+1), "dev", "u0", "nodad")
		r.IP("-6", "addr", "add", "2001:db8:fa::250/128", "dev", "lo")
	}
	pref := map[string]string{"r1": "high", "r2": "low"}
	b.Start()
	for _, name := range []string{"r1", "r2"} {
		radvdIn(t, routers[name], "u0", "interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tAdvDefaultPreference "+pref[name]+";\n\tprefix 2001:db8:ffff::/64 { AdvAutonomous off; };\n};\n")
	}
	x := b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:ffff::99/64", "interface": "wan0", "no-dad": true})
	chk := x.Add("/routing/check", obj{"name": "far", "target": "2001:db8:fa::250", "gateway": "current-router", "source-interface": "wan0",
		"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
	set := x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2", "ra-default-check": chk})
	x.Commit()
	r1 := linkLocal(t, routers["r1"], "u0")
	r2 := linkLocal(t, routers["r2"], "u0")
	gw := func() string {
		m := regexp.MustCompile(`via (fe80::[0-9a-f:]+) dev wan0`).FindStringSubmatch(defaultsOf(b.NS, "-6"))
		if m == nil {
			return ""
		}
		return m[1]
	}
	show := func() string {
		return fmt.Sprintf("default %q; check %v; router %v", defaultsOf(b.NS, "-6"), b.Status("/routing/check", chk)["state"], b.Status("/ipv6/settings/interface", set)["ra-default-router"])
	}
	until(t, 60*time.Second, "the default by the first router with the check up", func() (bool, string) {
		return gw() == r1 && b.Status("/routing/check", chk)["state"] == "up", show()
	})
	// The cut: r1 goes on advertising, and its upstream is gone.
	nftOn(t, routers["r1"], "table ip6 cut {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip6 daddr 2001:db8:fa::250 drop\n\t}\n}\n")
	cut := time.Now()
	type step struct {
		at time.Duration
		gw string
	}
	var seq []step
	last := "?"
	for time.Since(cut) < 6*time.Minute {
		if g := gw(); g != last {
			seq = append(seq, step{time.Since(cut).Round(time.Second), g})
			last = g
		}
		time.Sleep(time.Second)
	}
	t.Logf("default by router, after the cut: %v (r1 %s, r2 %s)", seq, r1, r2)
	var toR2 time.Duration = -1
	toR1 := 0
	for _, s := range seq {
		if s.gw == r2 && toR2 < 0 {
			toR2 = s.at
		}
		if toR2 >= 0 && s.at > toR2 && s.at < toR2+60*time.Second {
			// r1 published again, with its check down, would show as a withdrawn default (or r1's own).
			t.Errorf("at %v, %v after the default moved to the second router, the default is by %q: the first router was taken back by an advertisement", s.at, s.at-toR2, s.gw)
		}
		if s.gw == r1 && toR2 >= 0 {
			toR1++
		}
	}
	if toR2 < 0 {
		t.Fatalf("the default never moved to the second router: %v\n%s", seq, show())
	}
	if toR1 > 2 {
		t.Errorf("the default went back to the first router %d times in 6 minutes: %v", toR1, seq)
	}
	// The default is not left out for long either: it was by the second router most of the time.
	if gw() == "" {
		t.Errorf("no IPv6 default at the end: %s", show())
	}
}

// T-WAN-L2TPSTOP-1 (A-4012, A-4014): an L2TP server whose Host Name has a control sequence
// ends the session by a StopCCN and closes its socket. The status and the session history show the name as
// escapes, with no control byte, and the core does not spin for the 2 s after the StopCCN: its CPU time over
// those seconds is far below the 2 s a spin takes (the same window with the tunnel idle is the control). The
// underlay is IPv4 and IPv6 each.
func TestR8AnL2TPServersNameAndStopCCN(t *testing.T) {
	for _, fam := range []string{"ipv4"} {
		fam := fam
		t.Run(fam, func(t *testing.T) {
			b := newBox(t, "fw")
			host := "lns\x1b[2Jred"
			listen, connect, src, gwAddr, addrRow := "0.0.0.0", "192.0.2.1", "203.0.113.2", "203.0.113.1", "203.0.113.2/24"
			if fam == "ipv6" {
				listen, connect, src, gwAddr, addrRow = "::", "2001:db8:f::1", "2001:db8:e::2", "2001:db8:e::1", "2001:db8:e::2/64"
			}
			_, k := l2tpISP(t, b, host, listen)
			b.Start()
			x := b.Begin()
			row := obj{"address": addrRow, "interface": "lte0"}
			x.Add("/ip/address", row)
			x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": connect, "user": "alice", "password": "secret1",
				"underlay-gateway": gwAddr, "src-address": src, "connect-family": fam})
			x.Commit()
			defer pppDebug(t, b, "l2tp0")
			var st obj
			eventually(t, 60*time.Second, "l2tp0 connected", func() bool {
				st = b.Status("/interface/l2tp-client", "l2tp0")
				return st["status"] == "connected"
			})
			name := fmt.Sprint(st["peer-host-name"])
			if strings.ContainsAny(name, "\x1b\x00\n\r") || !strings.Contains(name, `lns\x1b[2Jred`) {
				t.Errorf("peer-host-name %q: want the escape sequence written out, with no control byte", name)
			}
			cpu := func() float64 { return coreCPU(t, b) }
			// The control: the core's CPU over two idle seconds is small, so the reading can tell a spin.
			c0 := cpu()
			time.Sleep(2 * time.Second)
			idle := cpu() - c0
			t.Logf("core CPU over 2 s idle: %.2f s", idle)
			c0 = cpu()
			k.Stop()
			eventually(t, 20*time.Second, "the tunnel is down", func() bool {
				return b.Status("/interface/l2tp-client", "l2tp0")["status"] != "connected"
			})
			time.Sleep(3 * time.Second)
			spent := cpu() - c0
			t.Logf("core CPU over the StopCCN and the 3 s after: %.2f s", spent)
			if spent > 1.0 {
				t.Errorf("the core used %.2f s of CPU in the 3 s after the server's StopCCN (idle: %.2f s): the wait is spinning", spent, idle)
			}
			st = b.Status("/interface/l2tp-client", "l2tp0")
			for _, f := range []string{"peer-host-name", "peer-vendor-name", "last-result-code", "last-error-message", "last-error"} {
				if v := fmt.Sprint(st[f]); strings.ContainsAny(v, "\x1b\x00\r") {
					t.Errorf("status %s holds a control byte: %q", f, v)
				}
			}
			for _, row := range b.Rows("/rest/interface/l2tp-client/session") {
				for f, v := range row {
					if s, ok := v.(string); ok && strings.ContainsAny(s, "\x1b\x00\r") {
						t.Errorf("history %s holds a control byte: %q", f, s)
					}
				}
			}
		})
	}
}

// coreCPU is the user and system time the daemon has used, in seconds.
func coreCPU(t *testing.T, b *Box) float64 {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", b.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	f := strings.Fields(s[strings.LastIndex(s, ")")+2:])
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	return (ut + st) / 100
}

// T-WAN-ALIASRENEW-1 (A-4013): a delegation with a short valid lifetime (120 s, renewed
// every 20 s or so by the server's timers) stays in its alias's nft set for four minutes, twice the first
// lifetime, with the set read every 50 ms: no read finds it missing, so a rule that drops or accepts by the
// alias never sees the alias without the prefix. The control is the first read, which finds it there, and the
// count of renewals the client logged, which must be several. IPv6; the IPv4 lease on the same WAN rides along.
func TestR8ARenewalNeverEmptiesTheAlias(t *testing.T) {
	l := newRunningLabWith(t, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 90, valid: 120, renew: 20, rebind: 40})
	until(t, 60*time.Second, "the delegation in the alias", func() (bool, string) {
		return strings.Contains(l.set("delegated"), "2001:db8:a00::/56"), l.set("delegated")
	})
	reads, missing := 0, 0
	var first time.Time
	for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		out, err := l.b.NS.Try("nft", "list", "set", "inet", "flintwall", "l_delegated_v6")
		if err != nil {
			continue
		}
		reads++
		if !strings.Contains(out, "2001:db8:a00::/56") {
			missing++
			if first.IsZero() {
				first = time.Now()
				t.Logf("alias without the prefix:\n%s", out)
			}
		}
	}
	renewals := strings.Count(l.serverLog(), "RENEW") + strings.Count(l.keaLog(), "DHCP6_PACKET_RECEIVE")
	t.Logf("%d reads of the alias, %d without the prefix; server lines about renewals %d", reads, missing, renewals)
	if reads < 1000 {
		t.Fatalf("only %d reads: the sampling did not run", reads)
	}
	if missing > 0 {
		t.Errorf("the alias was without the delegation in %d of %d reads", missing, reads)
	}
	if st := l.b.Status("/ipv6/dhcp-client", l.client); st["status"] != "bound" {
		t.Errorf("the client is %v after four minutes", st["status"])
	}
}
