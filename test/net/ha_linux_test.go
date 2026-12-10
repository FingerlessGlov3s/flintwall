//go:build linux

package nettest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// M12's first lab round: keepalived and conntrackd with the files the core generates, and a pair
// of boxes failing over with flows through them, on IPv4 and IPv6, with a control. Everything is
// read with the daemons' own tools, ip and conntrack, never through the product.
//
// The topology: two boxes, A and B, each with lan0 on a bridge in namespace sw-lan with a host,
// wan0 on a bridge in sw-wan with a server, and sync0, a cable between them.
//
//	host 192.0.2.10, 2001:db8:1::10 -- sw-lan -- A lan0 .2 / B lan0 .3, VIP .1 and fe80::1
//	server 198.51.100.10, 2001:db8:2::10 -- sw-wan -- A wan0 .2 / B wan0 .3, VIP .1 and fe80::1
//	A sync0 203.0.113.1/30 -- B sync0 203.0.113.2/30

func requireHADaemons(t *testing.T) {
	t.Helper()
	for _, p := range []string{"keepalived", "conntrackd", "conntrack"} {
		if _, err := exec.LookPath(p); err != nil {
			prereq(t, "%s isn't installed (the HA tests need it on the test VM)", p)
		}
	}
}

// haPre, when set, is run in each box's mount namespace before it starts (Box.Pre): the container
// pair mounts cgroup2 there.
var haPre string

// haBoxArgs, when set, gives each box's extra core flags (0 is A, 1 is B): the container pair keeps each
// core's manager directory and datasets apart, as two machines would.
var haBoxArgs func(i int) []string

type haPair struct {
	a, b         *Box
	host, server *NS
	lan, wan     *NS
}

// bridge is a namespace with one bridge, br0, that cables join.
func bridge(t *testing.T, role string) *NS {
	n := newNS(t, role)
	n.IP("link", "add", "br0", "type", "bridge")
	// Snooping on, as T-HA-4 asks: VRRP for IPv6 goes to ff02::12, which must still reach the peer.
	n.IP("link", "set", "br0", "type", "bridge", "mcast_snooping", "1")
	n.IP("link", "set", "br0", "up")
	return n
}

func plug(t *testing.T, sw *NS, port string, n *NS, dev string) {
	veth(t, sw, port, n, dev)
	sw.IP("link", "set", port, "master", "br0")
}

// haPairHook, when a test sets it, is called for each box of a pair (0 is A) before it starts, to give it
// another daemon build or environment (T-HA-8's schema versions). Tests run one at a time.
var haPairHook func(i int, b *Box)

func newHAPair(t *testing.T, syncFields obj) *haPair {
	t.Helper()
	return newHAPairOn(t, syncFields, false)
}

// newHAPairOn is newHAPair with the sync link on IPv6 when sync6 is set: 2001:db8:ff::1 and ::2.
func newHAPairOn(t *testing.T, syncFields obj, sync6 bool) *haPair {
	t.Helper()
	requireHADaemons(t)
	p := &haPair{a: newFWBox(t, "ha-a"), b: newFWBox(t, "ha-b"), host: newNS(t, "host"), server: newNS(t, "server")}
	p.lan, p.wan = bridge(t, "sw-lan"), bridge(t, "sw-wan")
	plug(t, p.lan, "pa", p.a.NS, "lan0")
	plug(t, p.lan, "pb", p.b.NS, "lan0")
	plug(t, p.lan, "ph", p.host, "e0")
	plug(t, p.wan, "pa", p.a.NS, "wan0")
	plug(t, p.wan, "pb", p.b.NS, "wan0")
	plug(t, p.wan, "ps", p.server, "e0")
	// The sync link is a veth, or with FLINTWALL_HA_SYNC_NICS=<nic>,<nic> two of the VM's own NICs on
	// one hypervisor segment, so the pair's channel crosses real network devices (A-778's round).
	if nics := strings.Split(os.Getenv("FLINTWALL_HA_SYNC_NICS"), ","); len(nics) == 2 {
		p.a.moveNIC(nics[0], "sync0")
		p.b.moveNIC(nics[1], "sync0")
		p.a.NS.IP("link", "set", "sync0", "up")
		p.b.NS.IP("link", "set", "sync0", "up")
		t.Logf("the sync link: the VM's %s and %s", nics[0], nics[1])
	} else {
		veth(t, p.a.NS, "sync0", p.b.NS, "sync0")
	}
	p.host.IP("addr", "add", "192.0.2.10/24", "dev", "e0")
	p.host.IP("-6", "addr", "add", "2001:db8:1::10/64", "dev", "e0", "nodad")
	p.host.IP("route", "add", "default", "via", "192.0.2.1")
	p.host.IP("-6", "route", "add", "default", "via", "fe80::1", "dev", "e0")
	p.server.IP("addr", "add", "198.51.100.10/24", "dev", "e0")
	p.server.IP("-6", "addr", "add", "2001:db8:2::10/64", "dev", "e0", "nodad")
	p.server.IP("route", "add", "192.0.2.0/24", "via", "198.51.100.1")
	p.server.IP("-6", "route", "add", "2001:db8:1::/64", "via", "fe80::1", "dev", "e0")
	// Pairing: each box's own fingerprint from pair, pinned on the other.
	fps := []string{}
	for i, b := range []*Box{p.a, p.b} {
		if haBoxArgs != nil {
			b.Args = append(b.Args, haBoxArgs(i)...)
		}
		b.Args = append(b.Args, "--reconcile-interval", "2s", "--ha-run-dir", filepath.Join(b.dir, "ha-run"))
		b.Pre = haPre
		if haPairHook != nil {
			haPairHook(i, b)
		}
		b.Start()
		b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
		// The replicator starts once the engine is open, after the API answers, and it opens the
		// pair certificate's key store first (A-789): until then pair says the core is still starting.
		var fp string
		start := time.Now()
		for fp == "" {
			code, data := b.do("POST", "/rest/system/ha/action/pair", "", obj{})
			var out map[string]any
			if code == 200 && json.Unmarshal(data, &out) == nil {
				fp, _ = out["this-box"].(string)
			}
			if fp == "" && time.Since(start) > 15*time.Second {
				t.Fatalf("pair: %d %s\n%s", code, data, b.Log())
			}
			if fp == "" {
				time.Sleep(100 * time.Millisecond)
			}
		}
		t.Logf("%s's replicator answered pair after %s", b.NS.Name, time.Since(start).Round(time.Millisecond))
		fps = append(fps, fp)
	}
	for i, b := range []*Box{p.a, p.b} {
		n := i + 2
		role, prio := "primary", 150
		// B is not at the default, 100, so a priority lost to replication shows.
		if i == 1 {
			role, prio = "secondary", 90
		}
		x := b.Begin()
		x.Add("/ip/address", obj{"interface": "lan0", "address": fmt.Sprintf("192.0.2.%d/24", n)})
		x.Add("/ipv6/address", obj{"interface": "lan0", "address": fmt.Sprintf("2001:db8:1::%d/64", n), "no-dad": true})
		x.Add("/ip/address", obj{"interface": "wan0", "address": fmt.Sprintf("198.51.100.%d/24", n)})
		x.Add("/ipv6/address", obj{"interface": "wan0", "address": fmt.Sprintf("2001:db8:2::%d/64", n), "no-dad": true})
		local, peer := fmt.Sprintf("203.0.113.%d", i+1), fmt.Sprintf("203.0.113.%d", 2-i)
		if sync6 {
			local, peer = fmt.Sprintf("2001:db8:ff::%d", i+1), fmt.Sprintf("2001:db8:ff::%d", 2-i)
			x.Add("/ipv6/address", obj{"interface": "sync0", "address": local + "/64", "no-dad": true})
		} else {
			x.Add("/ip/address", obj{"interface": "sync0", "address": local + "/30"})
		}
		x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
		x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
		x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
		x.Set("/system/ha", "", obj{"disabled": false, "config-role": role, "peer-certificate": fps[1-i]})
		sync := obj{"interface": "sync0", "local-address": local, "peer-address": peer}
		for k, v := range syncFields {
			sync[k] = v
		}
		x.Set("/system/ha/sync", "", sync)
		for _, inst := range []obj{
			{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"192.0.2.1/24"}},
			{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"fe80::1/64", "2001:db8:1::1/64"}},
			{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []string{"198.51.100.1/24"}},
			{"name": "wan6", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []string{"fe80::1/64", "2001:db8:2::1/64"}},
		} {
			inst["priority"] = prio
			inst["advert-interval"] = "200ms"
			x.Add("/system/ha/vrrp", inst)
		}
		if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
			t.Fatalf("HA pair commit on box %d: %s\n%s", i, r.Status, r.raw)
		}
	}
	p.waitRoles(t, "active", "standby")
	return p
}

func (p *haPair) role(b *Box) string {
	st := b.Status("/system/ha/status", "")
	r, _ := st["role"].(string)
	return r
}

func (p *haPair) waitRoles(t *testing.T, a, b string) {
	t.Helper()
	what := fmt.Sprintf("A %s and B %s", a, b)
	start := time.Now()
	for time.Since(start) < 30*time.Second {
		if p.role(p.a) == a && p.role(p.b) == b {
			t.Logf("%s: after %s", what, time.Since(start).Round(10*time.Millisecond))
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.dump(t)
	t.Fatalf("%s: not within 30s", what)
}

// dump logs what each box says and what its keepalived reported, so a failure says which box is
// stuck where.
func (p *haPair) dump(t *testing.T) {
	t.Helper()
	for _, x := range []struct {
		name string
		b    *Box
	}{{"A", p.a}, {"B", p.b}} {
		st := x.b.Status("/system/ha/status", "")
		t.Logf("%s: role %v, peer-role %v, peer-state %v, failover-held %v, keepalived %v, steps %v\n%s\naddresses on lan0: %v",
			x.name, st["role"], st["peer-role"], st["peer-state"], st["failover-held"], st["keepalived-state"], st["takeover-steps"],
			dumpLines(x.b.Log()), x.b.NS.Addrs("lan0"))
		_, rows := x.b.do("GET", "/rest/system/ha/vrrp", "", nil)
		conf, _ := os.ReadFile(filepath.Join(x.b.dir, "root", "ha", "keepalived.conf"))
		var inst []string
		for _, l := range strings.Split(string(conf), "\n") {
			if strings.HasPrefix(l, "vrrp_instance ") || strings.HasPrefix(strings.TrimSpace(l), "fw_") {
				inst = append(inst, strings.TrimSpace(l))
			}
		}
		t.Logf("%s's vrrp rows: %s\n%s's keepalived.conf instances: %v", x.name, rows, x.name, inst)
	}
}

// dumpLines are a box's log lines about HA, commits and replication.
func dumpLines(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "ha") || strings.Contains(l, "commit") || strings.Contains(l, "replica") || strings.Contains(l, "revert") || strings.Contains(l, "apply") || strings.Contains(l, "eepalived") || strings.Contains(l, "VRRP") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// hasVIP reads the kernel: does this box hold the address?
func hasVIP(b *Box, dev, addr string) bool {
	for _, a := range b.NS.Addrs(dev) {
		if strings.HasPrefix(a, addr+"/") {
			return true
		}
	}
	return false
}

// TestHASettingsReadBack: keepalived's own parser takes the file the core wrote, conntrackd runs
// from its file and answers on its socket, and FIFO lines are captured for the parsers' fixtures.
func TestHASettingsReadBack(t *testing.T) {
	p := newHAPair(t, nil)
	t.Logf("A's HA run dir, with the FIFO: %s; B's: %s", filepath.Join(p.a.dir, "ha-run"), filepath.Join(p.b.dir, "ha-run"))
	conf := filepath.Join(p.a.dir, "root", "ha", "keepalived.conf")
	if out, err := p.a.NS.Try("keepalived", "-f", conf, "--config-test"); err != nil {
		t.Fatalf("keepalived refuses the generated config: %v\n%s", err, out)
	}
	ct := filepath.Join(p.a.dir, "root", "ha", "conntrackd.conf")
	out, err := p.a.NS.Try("conntrackd", "-C", ct, "-s", "cache")
	// conntrackd 1.4.9 heads each cache "cache:internal" and "cache:external" (the lab's own output).
	if err != nil || !strings.Contains(out, "cache:internal") || !strings.Contains(out, "cache:external") {
		t.Fatalf("conntrackd -s cache: %v\n%s", err, out)
	}
	if dir := os.Getenv("FIXTURES_OUT"); dir != "" {
		os.MkdirAll(dir, 0o755)
		for _, s := range []string{"cache", "network", "runtime", "link", "rsqueue"} {
			o, _ := p.a.NS.Try("conntrackd", "-C", ct, "-s", s)
			os.WriteFile(filepath.Join(dir, "conntrackd-s-"+s+".txt"), []byte(o), 0o644)
		}
		dump, _ := os.ReadFile("/tmp/keepalived.data")
		os.WriteFile(filepath.Join(dir, "keepalived.data"), dump, 0o644)
	}
	// The kernel's truth: the active holds every VIP, the standby none, on both families.
	for _, v := range [][2]string{{"lan0", "192.0.2.1"}, {"lan0", "fe80::1"}, {"lan0", "2001:db8:1::1"}, {"wan0", "198.51.100.1"}, {"wan0", "2001:db8:2::1"}} {
		if !hasVIP(p.a, v[0], v[1]) || hasVIP(p.b, v[0], v[1]) {
			t.Errorf("%s on %s: A has it %v, B %v", v[1], v[0], hasVIP(p.a, v[0], v[1]), hasVIP(p.b, v[0], v[1]))
		}
	}
	// No table but ours (D-78).
	if tables, _ := p.a.NS.Try("nft", "list", "tables"); strings.TrimSpace(tables) != "table inet flintwall" {
		t.Errorf("tables: %s", tables)
	}
}

// longFlow opens a TCP connection from the host to the server that sends a line a second, and
// returns how many lines the server has had. The listener is told its family: netcat-openbsd's
// nc -l with neither -4 nor -6 listens on IPv4 only (read with ss on the lab).
func longFlow(t *testing.T, p *haPair, f family, server string, port int) func() int {
	t.Helper()
	got := filepath.Join(t.TempDir(), "got")
	srv := exec.Command("ip", "netns", "exec", p.server.Name, "sh", "-c", fmt.Sprintf("nc %s -l -k -p %d > %s", f.flag, port, got))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill() })
	time.Sleep(300 * time.Millisecond)
	cli := exec.Command("ip", "netns", "exec", p.host.Name, "sh", "-c", fmt.Sprintf("while true; do echo x; sleep 1; done | nc %s %d", server, port))
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Process.Kill() })
	return func() int {
		f, err := os.Open(got)
		if err != nil {
			return 0
		}
		defer f.Close()
		n := 0
		for s := bufio.NewScanner(f); s.Scan(); {
			n++
		}
		return n
	}
}

// T-HA-1, both families: a stateful flow through the pair survives a failover, read from the
// server's side, and the new active's conntrack table has it. Both run with loose-tcp-tracking=no,
// so the new active can't pick the flow up mid-stream by itself: only the state conntrackd committed
// carries it (the lab's break check survived without that, as loose tracking carried the flow). The
// control is the same failover with conntrack-sync=no, where the flow dies.
func TestHAFailoverKeepsFlows(t *testing.T) { haFailoverKeepsFlows(t, false) }

// T-HA-12: the same with use-vmac on every instance (A-3023): the flow's packets reach the
// new active by the virtual MAC, on its macvlan, which counts as its parent in the zones and the marks,
// so the synced entry is taken up as it is without the virtual MAC. The control is the same pair with
// conntrack-sync off, where the flow dies.
func TestHAVMACFailoverKeepsFlows(t *testing.T) { haFailoverKeepsFlows(t, true) }

func haFailoverKeepsFlows(t *testing.T, vmac bool) {
	for _, f := range fams {
		for _, control := range []bool{false, true} {
			name := f.name + "/synced"
			if control {
				name = f.name + "/control"
			}
			t.Run(name, func(t *testing.T) {
				var sync obj
				if control {
					sync = obj{"conntrack-sync": false}
				}
				p := newHAPair(t, sync)
				// Shared config: committed on the primary, and replicated to B.
				x := p.a.Begin()
				x.Set("/firewall/conntrack", "", obj{"loose-tcp-tracking": false})
				if vmac {
					for _, i := range vmacInsts {
						x.Set("/system/ha/vrrp", i.name, obj{"use-vmac": true})
					}
				}
				applied(t, x.commitAcked())
				if vmac {
					for _, b := range []*Box{p.a, p.b} {
						eventually(t, 60*time.Second, b.NS.Name+" has the macvlans", func() bool {
							for _, i := range vmacInsts {
								if !b.NS.Has(i.macvlan()) {
									return false
								}
							}
							return true
						})
					}
					// The hosts learn the gateway again, now at the virtual MAC.
					for _, h := range []*NS{p.host, p.server} {
						h.Try("ip", "-4", "neigh", "flush", "dev", "e0")
						h.Try("ip", "-6", "neigh", "flush", "dev", "e0")
					}
				}
				eventually(t, 30*time.Second, "B has A's conntrack setting", func() bool {
					return strings.TrimSpace(p.b.NS.Sysctl("net.netfilter.nf_conntrack_tcp_loose")) == "0"
				})
				// The pair settled first: the replica that carried the setting renames B's instances to
				// A's ids at the first sync, which restarts B's keepalived and conntrackd (the lab).
				eventually(t, 30*time.Second, "the pair in sync, B standby", func() bool {
					st := p.a.Status("/system/ha/status", "")
					return st["config-in-sync"] == "true" && st["replication-lag"] == "0 commits" && p.role(p.b) == "standby" &&
						(control || strings.HasPrefix(fmt.Sprint(p.b.Status("/system/ha/status", "")["conntrackd-state"]), "running"))
				})
				time.Sleep(3 * time.Second)
				// Timestamps on, as the box has them by default: what an unpatched libnetfilter_conntrack
				// aborts on (A-84), so a pass here is the library's too.
				if ts := strings.TrimSpace(p.a.NS.Sysctl("net.netfilter.nf_conntrack_timestamp")); ts != "1" {
					t.Fatalf("nf_conntrack_timestamp is %q on A", ts)
				}
				server := f.pick("198.51.100.10", "2001:db8:2::10")
				lines := longFlow(t, p, f, server, 7000)
				eventually(t, 10*time.Second, "the flow starts", func() bool { return lines() >= 3 })
				// The flow is in A's table, and with sync, in B's external cache.
				if out, _ := p.a.NS.Try("conntrack", "-L", "-p", "tcp", "--dport", "7000"); !strings.Contains(out, "ESTABLISHED") {
					t.Fatalf("A's table:\n%s", out)
				}
				pre, _ := p.b.NS.Try("conntrack", "-L", "-p", "tcp", "--dport", "7000")
				t.Logf("B's kernel table before the failover:\n%s", pre)
				// No force: the replicator says the peer is there and healthy.
				plannedFailover(t, p.a)
				p.waitRoles(t, "fault", "active")
				before := lines()
				time.Sleep(5 * time.Second)
				after := lines()
				out, _ := p.b.NS.Try("conntrack", "-L", "-p", "tcp", "--dport", "7000")
				if control {
					if after > before+1 {
						t.Errorf("the control flow carried on: %d then %d lines. Nothing was synced, so it should have died", before, after)
					}
					return
				}
				if after < before+3 {
					t.Errorf("the flow stopped at failover: %d then %d lines\nA's conntrackd: %v\nB's conntrackd: %v\nB's table:\n%s\nA's log:\n%s\nB's log:\n%s", before, after,
						p.a.Status("/system/ha/status", "")["conntrackd-state"], p.b.Status("/system/ha/status", "")["conntrackd-state"], out, p.a.Log(), p.b.Log())
				}
				if !strings.Contains(out, "ESTABLISHED") {
					t.Errorf("B's table hasn't the flow:\n%s", out)
				}
				st := p.b.Status("/system/ha/status", "")
				t.Logf("B's takeover: %v, %v", st["takeover-last-commit"], st["takeover-steps"])
				// Where a slow reconcile's time went, the takeover's routes step's among them (A-777).
				for _, l := range strings.Split(p.b.Log(), "\n") {
					if strings.Contains(l, "slow pass") {
						t.Logf("B: %s", l)
					}
				}
			})
		}
	}
}

// The standby's gate drops new connections, and the active's lets them through: the gate's set
// read with nft, on both boxes.
func TestHAGate(t *testing.T) {
	p := newHAPair(t, nil)
	eventually(t, 10*time.Second, "A's gate open", func() bool {
		out, _ := p.a.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
		return strings.Contains(out, "ipv4") && strings.Contains(out, "ipv6")
	})
	out, _ := p.b.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
	if strings.Contains(out, "ipv4") {
		t.Errorf("B's gate is open on a standby:\n%s", out)
	}
}

// A reload of keepalived for a change of one instance: do the others keep their role and VIPs?
// The audit's measurement, which decides whether keepalived's settings stay previewed as flap.
func TestHAReloadKeepsRoles(t *testing.T) {
	p := newHAPair(t, nil)
	x := p.a.Begin()
	x.Set("/system/ha/vrrp", "wan4", obj{"garp-repeat": 3})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the change to wan4: %s\n%s", r.Status, r.raw)
	}
	deadline := time.Now().Add(5 * time.Second)
	lost := false
	for time.Now().Before(deadline) {
		if !hasVIP(p.a, "lan0", "192.0.2.1") || !hasVIP(p.a, "lan0", "fe80::1") {
			lost = true
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("a reload for one instance: A lost a LAN VIP at some point: %v; roles now A %s, B %s", lost, p.role(p.a), p.role(p.b))
}

// applied fails the test unless a commit applied: a refused commit would otherwise show up only as
// a later timeout, with the reason nowhere.
func applied(t *testing.T, r *Report) {
	t.Helper()
	if r.Status != "applied" && r.Status != "no-change" {
		t.Fatalf("commit: %s\n%s", r.Status, r.raw)
	}
}
