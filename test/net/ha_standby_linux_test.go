//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// T-HA-5: the standby is silent. A pair runs every active-only service this lab can run: a DHCPv4
// and a DHCPv6 server and a router advertisement sender on the LAN, a WireGuard tunnel with a
// keepalive to a peer, a PPPoE client dialling a test ISP and a DHCPv4 client on a second WAN
// cable. A capture on every interface of each box, outbound only, is sorted by what each packet is.
// Dynamic DNS has no implementation yet (docs/spec/settings/services.md), so there is nothing to
// capture for it.
//
// The standby sends none of the five kinds. The control is the same capture on the active, which
// must have each kind in it, or the capture could not have seen them. Then a failover swaps the
// roles and the same is read again: the old active, now standby, goes quiet once it has settled
// (what it sends while it leaves is logged, a PPPoE terminate among it), and the new active has every
// kind. The rest of what the standby sends is logged too, so the filter cannot hide something the
// five classes do not name. The captures start before the commit that brings the active-only list,
// which reaches the standby by replication: it must not run those rows even until its HA runtime
// writes its holds (A-2170; it dialled a PPPoE session and tore it down there before).

var haKinds = []string{"dhcp4", "dhcp6", "ra", "wireguard", "pppoe"}

// haKind says what a line of tcpdump's output is.
func haKind(l string) string {
	switch {
	case strings.Contains(l, "BOOTP/DHCP"):
		return "dhcp4"
	case strings.Contains(l, "dhcp6"):
		return "dhcp6"
	case strings.Contains(l, "router advertisement"):
		return "ra"
	case strings.Contains(l, ".51821:") || strings.Contains(l, ".51820:") && strings.Contains(l, "UDP, length 148"):
		return "wireguard"
	case strings.Contains(l, "PPPoE"):
		return "pppoe"
	}
	return ""
}

// outCap is tcpdump on every listed interface of a box, outbound only.
type outCap struct {
	mu    sync.Mutex
	cmds  []*exec.Cmd
	lines []string
	done  sync.WaitGroup
}

func startOutCap(t *testing.T, b *Box, ifs []string) *outCap {
	t.Helper()
	c := &outCap{}
	for _, ifc := range ifs {
		cmd := exec.Command("ip", "netns", "exec", b.NS.Name, "tcpdump", "-n", "-l", "--immediate-mode", "-Q", "out", "-i", ifc)
		out, _ := cmd.StdoutPipe()
		errp, _ := cmd.StderrPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		go func() {
			sc := bufio.NewScanner(errp)
			for sc.Scan() {
				if strings.Contains(sc.Text(), "listening on") {
					close(started)
					break
				}
			}
			for sc.Scan() {
			}
		}()
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatalf("tcpdump on %s didn't start", ifc)
		}
		c.cmds = append(c.cmds, cmd)
		c.done.Add(1)
		go func(ifc string) {
			defer c.done.Done()
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				c.mu.Lock()
				c.lines = append(c.lines, ifc+" "+sc.Text())
				c.mu.Unlock()
			}
		}(ifc)
		t.Cleanup(func() { cmd.Process.Kill() })
	}
	return c
}

// mark is how many lines there are now, to read what comes after.
func (c *outCap) mark() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.lines) }

// since is the lines after a mark, counted by kind, with the lines of no kind.
func (c *outCap) since(m int) (kinds map[string]int, first map[string]string, other []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kinds, first = map[string]int{}, map[string]string{}
	for _, l := range c.lines[m:] {
		if k := haKind(l); k != "" {
			kinds[k]++
			if first[k] == "" {
				first[k] = l
			}
		} else {
			other = append(other, l)
		}
	}
	return
}

func (c *outCap) stop() {
	for _, cmd := range c.cmds {
		cmd.Process.Signal(syscall.SIGINT)
	}
	c.done.Wait()
}

// summary names each kind and how many.
func summary(k map[string]int) string {
	var s []string
	for _, n := range haKinds {
		s = append(s, fmt.Sprintf("%s %d", n, k[n]))
	}
	return strings.Join(s, ", ")
}

// otherSummary groups the lines of no kind by their first words, for the log.
func otherSummary(lines []string) string {
	seen := map[string]int{}
	for _, l := range lines {
		f := strings.Fields(l)
		key := l
		if len(f) > 4 {
			key = strings.Join(f[:2], " ") + " " + strings.Join(f[3:min(len(f), 6)], " ")
		}
		seen[key]++
	}
	var keys []string
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i >= 25 {
			fmt.Fprintf(&b, "\n  ... and %d more kinds", len(keys)-i)
			break
		}
		fmt.Fprintf(&b, "\n  %4d x %s", seen[k], k)
	}
	return b.String()
}

func TestHAStandbyIsSilent(t *testing.T) {
	p := newHAPair(t, nil)
	for _, b := range []*Box{p.a, p.b} {
		os.Chmod(b.dir, 0o711) // radvd and kea drop to their own users
	}
	// A test ISP for PPPoE on VLAN 7 of the WAN segment, and a DHCPv4 server for a second WAN on
	// VLAN 8. Both boxes reach them through the bridge, as two boxes on one segment would.
	isp := newNS(t, "isp")
	plug(t, p.wan, "pi", isp, "e0")
	for _, v := range []string{"7", "8"} {
		isp.IP("link", "add", "link", "e0", "name", "e0."+v, "type", "vlan", "id", v)
		isp.IP("link", "set", "e0."+v, "up")
	}
	startConcentrator(t, isp, concConf{Iface: "e0.7", Pool4: "203.0.113.70-80", Gateway4: "203.0.113.65", IPv6: "deny"})
	isp.IP("addr", "add", "203.0.113.129/26", "dev", "e0.8")
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	dm := exec.Command("ip", "netns", "exec", isp.Name, "dnsmasq", "--no-daemon", "--port=0", "--interface=e0.8", "--bind-interfaces",
		"--dhcp-range=203.0.113.140,203.0.113.150,2m", "--dhcp-option=3,203.0.113.129", "--dhcp-leasefile="+filepath.Join(dir, "leases"), "--pid-file="+filepath.Join(dir, "pid"))
	if err := dm.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dm.Process.Kill(); dm.Wait() })
	// The far end of a WireGuard tunnel, in the server's namespace.
	far := newFar(t, p.server, 51821, "10.99.0.2/30")

	// The port's row is each box's own (it does not replicate), so the standby needs it too before the
	// replicated VLANs over it can be taken (E-VLAN-NOROW would block the replication otherwise).
	y := p.b.Begin()
	y.Add("/interface/ethernet", obj{"default-name": "wan0"})
	applied(t, y.commitAcked())
	x := p.a.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	x.Add("/interface/vlan", obj{"name": "wan7", "parent": "wan0", "vlan-id": 7})
	x.Add("/interface/vlan", obj{"name": "wan8", "parent": "wan0", "vlan-id": 8})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:2::10"}})
	x.Add("/ip/pool", obj{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.109"}})
	x.Add("/ip/dhcp-server/network", obj{"address": "192.0.2.0/24", "gateway": []string{"192.0.2.1"}})
	x.Add("/ip/dhcp-server", obj{"name": "lan", "interface": "lan0", "address-pool": "lanpool"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true, "address-prefixes": "global"})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-src-address": []string{"fe80::1"}, "ra-interval": "3-4"})
	wg := x.Add("/interface/wireguard", obj{"name": "wg0", "listen-port": 51820})
	x.Add("/interface/wireguard/peer", obj{"interface": wg, "public-key": far.pub, "allowed-address": []string{"10.99.0.2/32"}, "endpoint-address": "198.51.100.10", "endpoint-port": 51821, "persistent-keepalive": 1})
	x.Add("/ip/address", obj{"address": "10.99.0.1/30", "interface": "wg0"})
	x.Add("/interface/pppoe-client", obj{"name": "ppp0", "interface": "wan7", "user": "alice", "password": "secret1"})
	x.Add("/ip/dhcp-client", obj{"interface": "wan8", "add-default-route": "no"})
	x.Set("/system/ha", "", obj{"active-only": []string{"/ip/dhcp-server:lan", "/ipv6/dhcp-server:lan6", "/ipv6/nd:lan0", "/interface/wireguard:wg0",
		"/interface/pppoe-client:ppp0", "/ip/dhcp-client:wan8"}})
	// The captures start before the commit: the standby gets the active-only rows by replication, and
	// it must not run them even for the moment between the tree arriving and its hold (a PPPoE session
	// dialled and torn down there is the standby speaking).
	ifs := []string{"lan0", "wan0", "sync0"}
	capA, capB := startOutCap(t, p.a, ifs), startOutCap(t, p.b, ifs)
	defer capA.stop()
	defer capB.stop()
	arriveA, arriveB := capA.mark(), capB.mark()
	applied(t, x.commitAcked())
	p.host.Run("sysctl", "-qw", "net.ipv6.conf.e0.accept_ra=1")

	// The pair is in sync, and the active has its services running.
	defer func() {
		if t.Failed() {
			for _, b := range []*Box{p.a, p.b} {
				st := b.Status("/system/ha/status", "")
				t.Logf("%s: in-sync %v lag %v blocked %v diverged %v seq %v", b.NS.Name, st["config-in-sync"], st["replication-lag"], st["sync-blocked"], st["diverged"], st["config-sequence"])
			}
		}
	}()
	eventually(t, 60*time.Second, "both in sync", func() bool {
		st := p.a.Status("/system/ha/status", "")
		return st["config-in-sync"] == "true" && st["replication-lag"] == "0 commits"
	})
	var pub string
	eventually(t, 30*time.Second, "the active has its tunnel", func() bool {
		out, err := p.a.NS.Try("wg", "show", "wg0", "public-key")
		pub = strings.TrimSpace(out)
		return err == nil && pub != ""
	})
	far.hub(pub, "", "10.99.0.0/30", 1)
	eventually(t, 60*time.Second, "the active's PPPoE session", func() bool { return fmt.Sprint(p.a.Status("/interface/pppoe-client", "ppp0")["status"]) == "connected" })
	eventually(t, 60*time.Second, "the active's DHCP client lease", func() bool { return fmt.Sprint(p.a.Status("/ip/dhcp-client", "wan8")["status"]) == "bound" })
	// The DHCPv6 server's counters say whether a missing answer was never asked for or asked for and not
	// sent: a server that counted Solicits and sent nothing had its replies dropped on the box (A-5651).
	diag := func(b *Box) string {
		d6 := b.Status("/ipv6/dhcp-server", "lan6")
		return fmt.Sprintf("%s: pppoe %v; dhcp client %v; dhcp server %v; dhcp6 server %v (received %v, solicits %v, sent %v); nd %v; wg0 %v", b.NS.Name,
			b.Status("/interface/pppoe-client", "ppp0")["status"], b.Status("/ip/dhcp-client", "wan8")["status"],
			b.Status("/ip/dhcp-server", "lan")["state"], d6["state"], d6["packets-received"], d6["solicits"], d6["packets-sent"], b.Status("/ipv6/nd", "lan0")["state"],
			b.NS.Has("wg0"))
	}
	t.Logf("%s\n%s", diag(p.a), diag(p.b))

	// While the active-only rows arrived: the standby sent none of the five kinds. The control is the
	// active, which dialled its PPPoE session and leased its DHCP address in the same span, and the
	// standby's own ping, which its capture must see. Then the standby's rows say they are held.
	p.b.NS.Try("ping", "-c", "1", "-W", "1", "192.0.2.10")
	time.Sleep(300 * time.Millisecond)
	{
		ka, _, _ := capA.since(arriveA)
		ks, fs, oth := capB.since(arriveB)
		t.Logf("as the list arrived: the active sent %s; the standby sent %s", summary(ka), summary(ks))
		if !strings.Contains(strings.Join(oth, " "), "ICMP echo request") {
			t.Errorf("as the list arrived: the standby's capture did not see the standby's own ping, so its silence says nothing")
		}
		for _, k := range []string{"pppoe", "dhcp4"} {
			if ka[k] == 0 {
				t.Errorf("as the list arrived: the control failed, the active sent no %s packet (%s)", k, diag(p.a))
			}
		}
		for _, k := range haKinds {
			if ks[k] != 0 {
				t.Errorf("as the list arrived: the standby sent %d %s packets, the first: %s", ks[k], k, fs[k])
			}
		}
	}
	eventually(t, 10*time.Second, "the standby's active-only rows held", func() bool {
		return fmt.Sprint(p.b.Status("/interface/pppoe-client", "ppp0")["status"]) == "disabled" &&
			fmt.Sprint(p.b.Status("/ip/dhcp-client", "wan8")["status"]) == "disabled"
	})
	// poke gives the clients something to answer: a DHCPv4 and a DHCPv6 request from the host, and a
	// router solicitation from its link coming up.
	poke := func() {
		p.host.Try("busybox", "udhcpc", "-i", "e0", "-f", "-q", "-n", "-t", "2", "-T", "1", "-s", "/bin/true")
		p.host.Try("busybox", "udhcpc6", "-i", "e0", "-f", "-q", "-n", "-t", "2", "-T", "1", "-s", "/bin/true")
		p.host.IP("link", "set", "e0", "down")
		p.host.IP("link", "set", "e0", "up")
	}
	window := func(what string, act, stb *Box, ca, cs *outCap, trigger func()) {
		t.Helper()
		ma, ms := ca.mark(), cs.mark()
		if trigger != nil {
			trigger()
		}
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(4 * time.Second) {
			poke()
		}
		// The standby's own capture is shown to be working: it sends a ping of its own, which is not one
		// of the five kinds and must be in what else it sent.
		stb.NS.Try("ping", "-c", "1", "-W", "1", "192.0.2.10")
		time.Sleep(300 * time.Millisecond)
		ka, fa, _ := ca.since(ma)
		ks, fs, oth := cs.since(ms)
		if !strings.Contains(strings.Join(oth, " "), "ICMP echo request") {
			t.Errorf("%s: the standby's capture did not see the standby's own ping, so its silence says nothing", what)
		}
		t.Logf("%s: the active %s sent %s", what, act.NS.Name, summary(ka))
		t.Logf("%s: the standby %s sent %s", what, stb.NS.Name, summary(ks))
		t.Logf("%s: what else the standby sent:%s", what, otherSummary(oth))
		for _, k := range haKinds {
			if ka[k] == 0 {
				t.Errorf("%s: the control failed, the active sent no %s packet, so the capture could not have shown a standby's (%s)", what, k, diag(act))
			}
			if ks[k] != 0 {
				t.Errorf("%s: the standby sent %d %s packets, the first: %s", what, ks[k], k, fs[k])
			}
		}
		_ = fa
	}
	// A is active, B standby, in steady state.
	window("A active", p.a, p.b, capA, capB, nil)

	// A failover: the roles swap. What A sends while it leaves is logged; once settled, A is quiet.
	ma := capA.mark()
	p.a.Action("/rest/system/ha/action/failover", obj{})
	p.waitRoles(t, "fault", "active")
	time.Sleep(8 * time.Second)
	ka, fa, _ := capA.since(ma)
	t.Logf("while A left the active role it sent %s; first of each: %v", summary(ka), fa)
	p.a.Action("/rest/system/ha/action/clear-failover", obj{})
	p.settled(t, "after the failover")
	eventually(t, 60*time.Second, "B's PPPoE session", func() bool { return fmt.Sprint(p.b.Status("/interface/pppoe-client", "ppp0")["status"]) == "connected" })
	window("B active", p.b, p.a, capB, capA, nil)
}
