//go:build linux

package nettest

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// MCP-25's second wave: one commit that removes a row and adds a row of the same name, for the objects whose
// daemon or kernel object was not yet handed over (A-5749, A-5750). Each test reads the outcome from the
// kernel or the process table, never from the commit's reply alone.

// replaceCommit commits a candidate and returns the report, acknowledging warnings, and fails unless it
// applied with nothing found wrong at verify by the subsystems named. What others found is logged: the lab's
// box has no ZFS pool, and a per-interface setting of an interface a daemon makes again is read before the
// daemon has made it.
func replaceCommit(t *testing.T, x *Tx, what string, subsystems ...string) *Report {
	t.Helper()
	r := x.commitAcked()
	if r.Status != "applied" {
		why := ""
		if r.Failed != nil {
			why = r.Failed.Step + " " + r.Failed.Subsystem + ": " + r.Failed.Error
		}
		t.Fatalf("%s: the commit was %s (%s), want applied\n%.2000s", what, r.Status, why, r.raw)
	}
	for _, d := range r.Drift {
		if slices.Contains(subsystems, d.Subsystem) {
			t.Errorf("%s: verify found %s %s %s: want %s, got %s", what, d.Subsystem, d.Object, d.Field, d.Want, d.Got)
		} else {
			t.Logf("%s: verify found, outside what this test checks: %s %s %s: want %s, got %s", what, d.Subsystem, d.Object, d.Field, d.Want, d.Got)
		}
	}
	return r
}

// pppSettings reads the four per-interface settings a PPP client's interface takes (A-5752): router
// advertisements on, as the client has them by default, as the commit returns (before verify waited for the
// interface, a restart returned with it missing or at the kernel's defaults), and arp_ignore 1 once the
// session's IPv4 address is there, which is not on the address record: it may come after the commit returns,
// and the pass the session's coming up asks for writes it.
func pppSettings(t *testing.T, b *Box, dev, what string) {
	t.Helper()
	read := func(key string) string {
		got, _ := b.NS.Try("cat", "/proc/sys/net/"+strings.Replace(key, "%s", dev, 1))
		return strings.TrimSpace(got)
	}
	for key, want := range map[string]string{"ipv6/conf/%s/accept_ra": "2", "ipv6/conf/%s/accept_ra_defrtr": "1", "ipv6/conf/%s/autoconf": "1"} {
		if got := read(key); got != want {
			t.Errorf("%s: %s of %s is %q as the commit returns, want %s", what, key, dev, got, want)
		}
	}
	eventually(t, 15*time.Second, what+": arp_ignore 1 on "+dev, func() bool { return read("ipv4/conf/%s/arp_ignore") == "1" })
}

// pppdSampler counts the pppd processes in a namespace every 50 ms until stopped, and keeps the largest count.
type pppdSampler struct {
	stop chan struct{}
	done chan struct{}
	mu   sync.Mutex
	max  int
}

func samplePppd(t *testing.T, n *NS) *pppdSampler {
	s := &pppdSampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			live, _ := pppdProcs(t, n)
			s.mu.Lock()
			s.max = max(s.max, len(live))
			s.mu.Unlock()
			select {
			case <-s.stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return s
}

func (s *pppdSampler) Stop() int {
	close(s.stop)
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.max
}

// T-MCP-14 (A-5749): a PPPoE client's row removed and a row of the same name added in one commit, with another
// user and MTU. The policy (owner, 2026-12-10): a new object, so the old pppd ends and a new one dials with the
// new row's settings only, never two at once, and the commit lands with verify clean. Read from the process
// table (the pids and the new pppd's arguments), the concentrator's log (the new user authenticated) and the
// session on both families. Controls: before, the old pppd runs with the old user; the sampler sees one pppd
// before the commit (so it can count); the old pid is gone after.
func TestPPPoEClientReplacedInOneCommitRestarts(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.1/32", "dev", "lo")
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", Users: map[string]string{"alice": "secret1", "bob": "secret2"}})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	oldRow := x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	defer func() {
		if t.Failed() {
			t.Logf("concentrator log:\n%s", k.Log())
		}
	}()
	waitConnected(t, b, "ppp0", 20*time.Second)
	first := onePppd(t, b.NS, "the first session", 3*time.Second)
	sessionCarries(t, b, "the first session")
	if args, pid := pppdArgs(t, b.NS, "ppp0"); pid != first || !strings.Contains(args, " user alice ") {
		t.Fatalf("control: the first pppd %d is not alice's: %s", pid, args)
	}

	s := samplePppd(t, b.NS)
	time.Sleep(200 * time.Millisecond)
	x = b.Begin()
	x.Del("/interface/pppoe-client", oldRow)
	newRow := x.Add("/interface/pppoe-client", pppoeClient(obj{"user": "bob", "password": "secret2", "max-mtu": 1400, "max-mru": 1400}))
	r := replaceCommit(t, x, "the client replaced", "ppp", "ipsettings")
	pppSettings(t, b, "ppp0", "the client replaced")
	var now int
	eventually(t, 30*time.Second, "a new pppd", func() bool {
		live, _ := pppdProcs(t, b.NS)
		if len(live) == 1 && live[0] != first {
			now = live[0]
			return true
		}
		return false
	})
	waitConnected(t, b, "ppp0", 30*time.Second)
	if most := s.Stop(); most != 1 {
		t.Errorf("%d pppd ran at once during the replace, want 1: the new one was started beside the old one", most)
	}
	if got := onePppd(t, b.NS, "after the replace", 4*time.Second); got != now || !pidGone(first) {
		t.Errorf("after the replace: pppd %d (want %d), the old %d gone %v", got, now, first, pidGone(first))
	}
	args, _ := pppdArgs(t, b.NS, "ppp0")
	if !strings.Contains(args, " user bob ") || strings.Contains(args, " user alice ") || !strings.Contains(args, " mtu 1400 ") {
		t.Errorf("the new pppd does not run with the new row's settings only: %s", args)
	}
	if mtu := b.NS.MTU("ppp0"); mtu != 1400 {
		t.Errorf("ppp0's MTU is %d, want the new row's 1400", mtu)
	}
	sessionCarries(t, b, "after the replace")
	restarted := false
	for _, p := range r.Plan {
		restarted = restarted || p.Subsystem == "ppp" && p.Kind == "restart" && strings.Contains(p.Detail, "new row")
	}
	if !restarted {
		t.Errorf("the preview does not say the client restarts for a new row: %+v", r.Plan)
	}
	if b.Rows("/rest/interface/pppoe-client")[0]["id"] != newRow {
		t.Error("the client's row is not the new one")
	}
}

// T-MCP-14, L2TP: the same for an L2TP client, whose dialler keeps its tunnel by the client's name. Read from
// the process table, the kernel's L2TP tunnels (one, not two) and the session on both families.
func TestL2TPClientReplacedInOneCommitRestarts(t *testing.T) {
	b := newBox(t, "fw")
	_, k := l2tpISPWith(t, b, concConf{L2TP: true, L2TPHost: "lns-test", Users: map[string]string{"alice": "secret1", "bob": "secret2"}})
	b.Start()
	client := func(user, pass string) obj {
		return obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": user, "password": pass, "underlay-gateway": "203.0.113.1", "underlay-interface": "lte0"}
	}
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:e::2/64", "interface": "lte0", "no-dad": true})
	oldRow := x.Add("/interface/l2tp-client", client("alice", "secret1"))
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	defer func() {
		if t.Failed() {
			t.Logf("server log:\n%s", k.Log())
		}
	}()
	connected := func(what string) {
		t.Helper()
		eventually(t, 40*time.Second, what, func() bool {
			st := b.Status("/interface/l2tp-client", "l2tp0")
			return st["status"] == "connected" && st["ipcp-state"] == "opened" && st["ipv6cp-state"] == "opened"
		})
	}
	connected("l2tp0 connected")
	first := onePppd(t, b.NS, "the first session", 3*time.Second)
	if args, _ := pppdArgs(t, b.NS, "l2tp0"); !strings.Contains(args, " user alice ") {
		t.Fatalf("control: the first pppd is not alice's: %s", args)
	}

	s := samplePppd(t, b.NS)
	time.Sleep(200 * time.Millisecond)
	x = b.Begin()
	x.Del("/interface/l2tp-client", oldRow)
	x.Add("/interface/l2tp-client", client("bob", "secret2"))
	replaceCommit(t, x, "the L2TP client replaced", "ppp", "ipsettings")
	pppSettings(t, b, "l2tp0", "the L2TP client replaced")
	eventually(t, 40*time.Second, "a new pppd", func() bool {
		live, _ := pppdProcs(t, b.NS)
		return len(live) == 1 && live[0] != first
	})
	connected("l2tp0 connected again")
	if most := s.Stop(); most != 1 {
		t.Errorf("%d pppd ran at once during the replace, want 1", most)
	}
	if !pidGone(first) {
		t.Errorf("the old pppd %d is still in the process table", first)
	}
	if args, _ := pppdArgs(t, b.NS, "l2tp0"); !strings.Contains(args, " user bob ") || strings.Contains(args, " user alice ") {
		t.Errorf("the new pppd does not run with the new row's settings only: %s", args)
	}
	if n := strings.Count(b.NS.Run("ip", "l2tp", "show", "tunnel"), "Tunnel "); n != 1 {
		t.Errorf("%d L2TP tunnels in the kernel after the replace, want 1:\n%s", n, b.NS.Run("ip", "l2tp", "show", "tunnel"))
	}
	if _, err := b.NS.Try("ping", "-c", "2", "-i", "0.2", "-W", "2", "-I", "l2tp0", "198.51.100.1"); err != nil {
		t.Error("no IPv4 traffic through the new session")
	}
	if !b.NS.Ping("fe80::1%l2tp0") {
		t.Error("no IPv6 traffic through the new session (the peer's link-local address)")
	}
	// An ordinary restart of the same client (another user, set on the row) verifies clean the same way (A-5752).
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"user": "alice", "password": "secret1"})
	replaceCommit(t, x, "the L2TP client restarted by a change", "ppp", "ipsettings")
	pppSettings(t, b, "l2tp0", "the L2TP client restarted by a change")
	connected("l2tp0 connected after the change")
}

// T-MCP-15 (A-5749): a DHCP relay's row removed and a row of the same name added in one commit, with another
// remote id, on IPv4 and IPv6. The policy: a new object, so the old relay stops and the new one runs with the
// new row's settings only, the commit lands with verify clean, and the new relay's counters start from nothing.
// Read from the server's own lease store (the remote id it received), and for IPv6 the delegation route in
// the kernel, which the old relay's stop takes away and the new relay puts back. Controls: before, the server
// saw the old remote id; with the relay disabled at the end, nothing relays.
func TestDHCPRelayReplacedInOneCommit(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		l := newRelayLab(t)
		l.b.Start()
		k := startTestKea(t, l.srv, 4, relayKea4)
		x := l.b.Begin()
		x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
		x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
		oldRow := x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "remote-id": "r1"})
		x.Commit()
		l.b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
		for i := 0; i < 3; i++ {
			if env := l.client(t, l.lan, "c0"); env["ip"] == "" {
				t.Fatalf("control: no lease through the first relay: %v", env)
			}
		}
		leases := strings.ToLower(fmt.Sprint(k.call(t, "lease4-get-all")))
		if !strings.Contains(leases, "02027231") || strings.Contains(leases, "02027232") {
			t.Fatalf("control: the server's lease does not show the first relay's remote id r1 alone: %s", leases)
		}
		before := num(l.b.Status("/ip/dhcp-relay", "lan")["requests"])
		x = l.b.Begin()
		x.Del("/ip/dhcp-relay", oldRow)
		x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "remote-id": "r2"})
		replaceCommit(t, x, "the relay replaced", "dhcp-relay")
		if env := l.client(t, l.lan, "c0"); env["ip"] == "" {
			t.Fatalf("no lease through the new relay: %v", env)
		}
		leases = strings.ToLower(fmt.Sprint(k.call(t, "lease4-get-all")))
		if !strings.Contains(leases, "02027232") || strings.Contains(leases, "02027231") {
			t.Errorf("the server's lease does not show the new relay's remote id r2 alone: %s", leases)
		}
		st := l.b.Status("/ip/dhcp-relay", "lan")
		if st["state"] != "running" || num(st["requests"]) < 2 || num(st["requests"]) >= before {
			t.Errorf("the new relay's status: %v (the old one had %d requests): its counters should be its own", st, before)
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		l := newRelayLab(t)
		l.b.Start()
		k := startTestKea(t, l.srv, 6, relayKea6)
		x := l.b.Begin()
		x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
		oldRow := x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "remote-id": "r6", "remote-id-enterprise": 32473})
		x.Commit()
		l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
		eventually(t, 10*time.Second, "no tentative addresses", func() bool {
			return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
		})
		get := func(what string) (string, string) {
			var env map[string]string
			eventually(t, 30*time.Second, what, func() bool {
				env = l.client6(t, l.lan, "c0", "-d")
				return env["ipv6"] != "" && env["ipv6prefix"] != ""
			})
			// udhcpc6 writes the prefix in full; the box's status writes it short.
			pfx, err := netip.ParsePrefix(env["ipv6prefix"])
			if err != nil {
				t.Fatalf("%s: the client's prefix %q: %v", what, env["ipv6prefix"], err)
			}
			return env["ipv6"], pfx.Masked().String()
		}
		_, p := get("an address and a prefix through the first relay")
		ll := ""
		for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
				ll = strings.Split(f[1], "/")[0]
			}
		}
		routed := func() bool { return strings.Contains(l.b.NS.IP("-6", "route", "show", p), "via "+ll+" dev lan0 proto dhcp") }
		eventually(t, 10*time.Second, "the first relay's route to "+p, routed)
		if leases := strings.ToLower(fmt.Sprint(k.call(t, "lease6-get-all"))); !strings.Contains(leases, "7ed97236") || strings.Contains(leases, "7ed97237") {
			t.Fatalf("control: the server's leases do not show the first relay's remote id r6 alone: %s", leases)
		}
		x = l.b.Begin()
		x.Del("/ipv6/dhcp-relay", oldRow)
		x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "remote-id": "r7", "remote-id-enterprise": 32473})
		replaceCommit(t, x, "the IPv6 relay replaced", "dhcp-relay")
		// The old relay's route went with it: what the new relay holds, it learns itself.
		if routed() {
			t.Errorf("the old relay's route to %s stayed in the kernel after the relay was replaced", p)
		}
		_, p2 := get("an address and a prefix through the new relay")
		if p2 != p {
			t.Logf("the server delegated %s the second time, %s the first", p2, p)
			p = p2
		}
		eventually(t, 10*time.Second, "the new relay's route to "+p, routed)
		if leases := strings.ToLower(fmt.Sprint(k.call(t, "lease6-get-all"))); !strings.Contains(leases, "7ed97237") {
			t.Errorf("the server's leases do not show the new relay's remote id r7: %s", leases)
		}
		if st := l.b.Status("/ipv6/dhcp-relay", "lan6"); st["state"] != "running" || !strings.Contains(fmt.Sprint(st["delegations"]), p) {
			t.Errorf("the new relay's status: %v", st)
		}
	})
}

// T-MCP-16 (A-5750): a nexthop with its number set by hand, and a route through it, removed and added again in
// one commit with the same name and number, on IPv4 and IPv6. The policy (owner, 2026-12-10): the kernel's
// nexthop is kept and the route through it untouched; the commit lands with verify clean. Read from the
// kernel: the nexthop's number and gateway, the route's nhid, and `ip monitor` over the commit, which must show
// no deletion of either. Controls: the monitor sees the nexthop's deletion when its row goes for good (so it
// can see one), and a row of another name taking the number is refused.
func TestNexthopReplacedInOneCommitKeepsTheKernelsObject(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1 := wan(t, b, 1, "isp1")
			b.Start()
			dst := f.pick("203.0.113.0/24", "2001:db8:ffff::/48")
			const nhid = 5000
			x := b.Begin()
			addWAN(x, w1)
			nh := x.Add("/routing/nexthop", obj{"name": "nh", "gateway": w1.gw(f), "interface": "wan1", "nexthop-id": nhid})
			rt := x.Add(f.route(), obj{"dst-address": dst, "nexthop-group": "nh"})
			x.Commit()
			eventually(t, 10*time.Second, "the nexthop and the route through it", func() bool {
				return nexthops(b.NS)[nhid]["gateway"] == w1.gw(f) && num(b.NS.route(f, "main", dst, -1)["nhid"]) == nhid
			})

			mon := exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "-o", "monitor", "nexthop", "route")
			var out bytes.Buffer
			mon.Stdout = &out
			if err := mon.Start(); err != nil {
				t.Fatal(err)
			}
			stopMon := func() string {
				time.Sleep(500 * time.Millisecond)
				mon.Process.Kill()
				mon.Wait()
				return out.String()
			}
			time.Sleep(300 * time.Millisecond)
			x = b.Begin()
			x.Del(f.route(), rt)
			x.Del("/routing/nexthop", nh)
			newNH := x.Add("/routing/nexthop", obj{"name": "nh", "gateway": w1.gw(f), "interface": "wan1", "nexthop-id": nhid})
			x.Add(f.route(), obj{"dst-address": dst, "nexthop-group": "nh"})
			replaceCommit(t, x, "the nexthop replaced", "nexthops", "routes")
			seen := stopMon()
			if strings.Contains(seen, "Deleted") {
				t.Errorf("the commit deleted the kernel's nexthop or the route through it:\n%s", seen)
			}
			if num(b.NS.route(f, "main", dst, -1)["nhid"]) != nhid || nexthops(b.NS)[nhid]["gateway"] != w1.gw(f) {
				t.Errorf("after the replace: the route %v, the nexthop %v", b.NS.route(f, "main", dst, -1), nexthops(b.NS)[nhid])
			}
			if st := b.Status("/routing/nexthop", newNH); st["installed"] != true || num(st["id"]) != nhid {
				t.Errorf("the new row's status: %v", st)
			}

			// Control: a row of another name taking the number is refused, and nothing changes.
			x = b.Begin()
			for _, r := range b.Rows("/rest" + f.route()) {
				if r["dst-address"] == dst {
					x.Del(f.route(), r["id"].(string))
				}
			}
			x.Del("/routing/nexthop", newNH)
			x.Add("/routing/nexthop", obj{"name": "other", "gateway": w1.gw(f), "interface": "wan1", "nexthop-id": nhid})
			if r := x.commitAcked(); r.Status == "applied" {
				t.Errorf("control: a row of another name took the nexthop's number: %s", r.raw)
			}
			x.Discard()
			if num(b.NS.route(f, "main", dst, -1)["nhid"]) != nhid {
				t.Error("control: the refused commit changed the route")
			}

			// Control: the row gone for good: the monitor sees the nexthop deleted.
			mon = exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "-o", "monitor", "nexthop", "route")
			out.Reset()
			mon.Stdout = &out
			if err := mon.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
			x = b.Begin()
			for _, r := range b.Rows("/rest" + f.route()) {
				if r["dst-address"] == dst {
					x.Del(f.route(), r["id"].(string))
				}
			}
			x.Del("/routing/nexthop", newNH)
			x.Commit()
			eventually(t, 10*time.Second, "the nexthop removed", func() bool { _, there := nexthops(b.NS)[nhid]; return !there })
			if seen := stopMon(); !strings.Contains(seen, "Deleted") {
				t.Errorf("control: the monitor did not see the nexthop's deletion, so its silence above proves nothing:\n%s", seen)
			}
		})
	}
}

// inEchos is how many echo requests a namespace has taken in, read from its own ICMP counters.
func inEchos(n *NS, f family) int {
	if f.name == "ipv6" {
		for _, line := range strings.Split(n.Run("cat", "/proc/net/snmp6"), "\n") {
			if fs := strings.Fields(line); len(fs) == 2 && fs[0] == "Icmp6InEchos" {
				return num(fs[1])
			}
		}
		return -1
	}
	var head []string
	for _, line := range strings.Split(n.Run("cat", "/proc/net/snmp"), "\n") {
		fs := strings.Fields(line)
		if len(fs) == 0 || fs[0] != "Icmp:" {
			continue
		}
		if head == nil {
			head = fs
			continue
		}
		for i, h := range head {
			if h == "InEchos" && i < len(fs) {
				v, _ := strconv.Atoi(fs[i])
				return v
			}
		}
	}
	return -1
}

// T-MCP-18 (A-5750, A-5753): a nexthop numbered by hand, removed and added in one commit with the same name and
// number but another setting, on IPv4 and IPv6. The policy (owner, 2026-12-10): the kernel's object takes the
// new row's settings, never keeps the old ones, and traffic goes by the new gateway once the commit is through.
// Read from the kernel (the nexthop's gateway, interface and members, `ip route get`) and from the far ends'
// own ICMP counters: echo requests to the far address reach the new gateway's namespace and none the old one's.
// Controls: before the change they reach the old one's, and the unchanged case is T-MCP-16.
func TestNexthopReplacedWithOtherSettingsMovesTraffic(t *testing.T) {
	for _, f := range both {
		f := f
		for _, c := range []string{"gateway", "interface", "group member"} {
			c := c
			t.Run(f.name+"/"+c, func(t *testing.T) {
				b := newBox(t, "fw")
				w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
				extra := f.pick("198.51.100.19", "2001:db8:101::3")
				if f.name == "ipv6" {
					w1.NS.IP("-6", "addr", "add", extra+"/64", "dev", w1.far, "nodad")
				} else {
					w1.NS.IP("addr", "add", extra+"/28", "dev", w1.far)
				}
				b.Start()
				dst := f.pick("203.0.113.9/32", "2001:db8:ffff::9/128")
				const id = 5000
				via := "nh"
				nh := obj{"name": "nh", "gateway": w1.gw(f), "interface": "wan1", "nexthop-id": id}
				x := b.Begin()
				addWAN(x, w1)
				addWAN(x, w2)
				if c == "group member" {
					via = "g"
					x.Add("/routing/nexthop", obj{"name": "m1", "gateway": w1.gw(f), "interface": "wan1", "nexthop-id": 5001})
					x.Add("/routing/nexthop", obj{"name": "m2", "gateway": w2.gw(f), "interface": "wan2", "nexthop-id": 5002})
					nh = obj{"name": "g", "group": []string{"m1"}, "nexthop-id": id}
				}
				nhRow := x.Add("/routing/nexthop", nh)
				rt := x.Add(f.route(), obj{"dst-address": dst, "nexthop-group": via})
				x.Commit()
				ping := func(what string) (int, int) {
					t.Helper()
					a1, a2 := inEchos(w1.NS, f), inEchos(w2.NS, f)
					var ok bool
					eventually(t, 10*time.Second, what, func() bool { ok = b.NS.Ping(farIP(f)); return ok })
					return inEchos(w1.NS, f) - a1, inEchos(w2.NS, f) - a2
				}
				if d1, d2 := ping("the far address by the first nexthop"); d1 < 1 || d2 != 0 {
					t.Fatalf("control: before the change the echo requests went %d to isp1 and %d to isp2, want isp1 only", d1, d2)
				}

				nh2 := obj{}
				for k, v := range nh {
					nh2[k] = v
				}
				switch c {
				case "gateway":
					nh2["gateway"] = extra
				case "interface":
					nh2["gateway"], nh2["interface"] = w2.gw(f), "wan2"
				case "group member":
					nh2["group"] = []string{"m2"}
				}
				x = b.Begin()
				x.Del(f.route(), rt)
				x.Del("/routing/nexthop", nhRow)
				x.Add("/routing/nexthop", nh2)
				x.Add(f.route(), obj{"dst-address": dst, "nexthop-group": via})
				replaceCommit(t, x, "the nexthop replaced with another "+c, "nexthops", "routes")

				k := nexthops(b.NS)[id]
				r := b.NS.route(f, "main", strings.Split(dst, "/")[0], -1)
				if num(r["nhid"]) != id {
					t.Errorf("the route is not by nexthop %d: %v", id, r)
				}
				got := strings.Join(strings.Fields(b.NS.IP(f.pick("-4", "-6"), "route", "get", strings.Split(dst, "/")[0])), " ")
				switch c {
				case "gateway":
					if k["gateway"] != extra || k["dev"] != "wan1" || !strings.Contains(got, "via "+extra+" dev wan1") {
						t.Errorf("the kernel's nexthop %v, the route the kernel picks %q: want by %s on wan1", k, got, extra)
					}
				case "interface":
					if k["gateway"] != w2.gw(f) || k["dev"] != "wan2" || !strings.Contains(got, "via "+w2.gw(f)+" dev wan2") {
						t.Errorf("the kernel's nexthop %v, the route the kernel picks %q: want by %s on wan2", k, got, w2.gw(f))
					}
				case "group member":
					if members(k) != "5002/1" || !strings.Contains(got, "dev wan2") {
						t.Errorf("the kernel's group %v (%s), the route the kernel picks %q: want member 5002 alone", k, members(k), got)
					}
				}
				d1, d2 := ping("the far address by the new settings")
				switch {
				case c == "gateway" && (d1 < 1 || d2 != 0):
					t.Errorf("after the change the echo requests went %d to isp1, %d to isp2: want isp1's new gateway", d1, d2)
				case c != "gateway" && (d2 < 1 || d1 != 0):
					t.Errorf("after the change the echo requests went %d to isp1 (the old gateway's) and %d to isp2: want isp2 only", d1, d2)
				}
				if c == "gateway" {
					// The old gateway is not used: the neighbour the box resolves for this traffic is the new one.
					b.NS.IP("neigh", "flush", "dev", "wan1")
					ping("the far address again")
					if n := b.NS.IP(f.pick("-4", "-6"), "neigh", "show", "dev", "wan1"); !strings.Contains(n, extra+" ") {
						t.Errorf("the box did not resolve the new gateway %s on wan1:\n%s", extra, n)
					}
				}
			})
		}
	}
}
