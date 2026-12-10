//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// startResolverAt runs an unbound in a namespace on the addresses given, answering the test zones
// as the DNS lab's upstream does: www.example.com is 192.0.2.80 and 2001:db8::80. It's stopped by
// its pid file.
func startResolverAt(t *testing.T, n *NS, addr4, addr6 string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fwres")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	conf := filepath.Join(dir, "up.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf(upstreamConf, dir, addr4, addr6, "", "")), 0o644)
	if out, err := n.Try("unbound", "-c", conf); err != nil {
		t.Fatalf("the ISP's resolver: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(filepath.Join(dir, "up.pid")); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
				syscall.Kill(pid, syscall.SIGTERM)
				for i := 0; i < 50 && syscall.Kill(pid, 0) == nil; i++ {
					time.Sleep(50 * time.Millisecond)
				}
			}
		}
		os.RemoveAll(dir)
	})
	for i := 0; i < 100; i++ {
		if _, err := n.Try("unbound-control", "-c", conf, "status"); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the ISP's resolver never answered its control socket")
}

// withDNS gives a box unbound for /ip/dns, as the DNS lab does, before it starts.
func withDNS(t *testing.T, b *Box) string {
	os.Chmod(b.dir, 0o755)
	dir := filepath.Join(b.dir, "dns")
	b.Args = append(b.Args, "--dns-dir", dir, "--unbound-user", "unbound")
	t.Cleanup(func() { killUnbound(dir) })
	return dir
}

func unboundControl(t *testing.T, b *Box, dir string, args ...string) (string, error) {
	t.Helper()
	return b.NS.Try("unbound-control", append([]string{"-c", dir + "/unbound.conf"}, args...)...)
}

// rootForwards is what unbound itself lists as the root's forwarders, or "" with no root forward or
// no unbound.
func rootForwards(t *testing.T, b *Box, dir string) string {
	t.Helper()
	out, err := unboundControl(t, b, dir, "list_forwards")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "." && f[2] == "forward" {
			return strings.Join(f[3:], " ")
		}
	}
	return ""
}

func dynRows(b *Box) []obj { return b.Rows("/rest/ip/dns/dynamic-server") }

// T-DNS-9 on DHCP, A-480: a WAN's DHCPv4 lease and DHCPv6 reply with use-peer-dns put their servers
// in /ip/dns as dynamic forwarders, named for the client, read back from unbound's own list_forwards
// and answered through: a LAN client asks the box over IPv4 and IPv6, and the answer comes from the
// ISP's resolver, which only a learned server reaches, as /ip/dns has no servers of its own. Each
// family's server is shown alone, the other client's use-peer-dns off. The control is
// use-dynamic-servers=no: no forward, unbound waits, and nothing answers. A lease lost takes its
// servers with it. use-peer-ntp puts option 42 and option 31 servers in chronyd's sources, read
// with chronyc, and not with use-peer-ntp=no, the control.
func TestDNSDynamicServersFromDHCP(t *testing.T) {
	l := newDHCPLab(t, false)
	b := l.b
	dir := withDNS(t, b)
	b.Args = append(b.Args, "--ntp-no-clock")
	lan := addHost(t, b, "lan0", 1)
	l.isp.IP("addr", "add", "192.0.2.53/32", "dev", "isp0")
	l.isp.IP("-6", "addr", "add", "2001:db8:ff::53/128", "dev", "isp0", "nodad")
	startResolverAt(t, l.isp, "192.0.2.53", "2001:db8:ff::53")
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110", "--dhcp-option=42,192.0.2.123")
	stop6 := l.kea(t, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480,
		options: `{"name": "sntp-servers", "data": "2001:db8:ff::123"}`})
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:ff::/64", "gateway": []string{"wan0"}})
	// The resolver here answers with 192.0.2.80 on the WAN lease's own network, which A-1356 strips by
	// default: this test is about the servers a lease gives, so the strip is off.
	x.Set("/ip/dns", "", obj{"listen-address": []string{lan.gw4, lan.gw6}, "dnssec": false, "rebind-protect-own-networks": false})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "10.1.0.0/24", "action": "allow"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:1001::/64", "action": "allow"})
	c4 := x.Add("/ip/dhcp-client", obj{"interface": "wan0", "use-peer-dns": true, "use-peer-ntp": true})
	c6 := x.Add("/ipv6/dhcp-client", obj{"interface": "wan0", "request": []string{"address"}, "use-peer-dns": false, "use-peer-ntp": true})
	x.Commit()

	answers := func(fam family) bool {
		return dig(t, lan.ns, lan.gw(fam), "www.example.com", "A").has("192.0.2.80")
	}
	// IPv4's server, from the lease.
	until(t, 40*time.Second, "the lease's servers as the root's forwarders", func() (bool, string) {
		f := rootForwards(t, b, dir)
		return f == "192.0.2.53 192.0.2.54", f + " " + fmt.Sprint(dynRows(b))
	})
	rows := dynRows(b)
	if len(rows) != 2 || rows[0]["owner"] != "/ip/dhcp-client wan0" || rows[0]["interface"] != "wan0" || rows[0]["in-use"] != true {
		t.Errorf("/ip/dns/dynamic-server: %v", rows)
	}
	for _, fam := range fams {
		if !answers(fam) {
			t.Errorf("a LAN client over %s got no answer by way of the lease's server", fam.name)
		}
	}
	if st := b.Status("/ip/dns", ""); !strings.Contains(fmt.Sprint(st["dynamic-servers"]), "192.0.2.53 from /ip/dhcp-client wan0, in use") {
		t.Errorf("status dynamic-servers: %v", st["dynamic-servers"])
	}

	// The control: use-dynamic-servers=no. No forward, unbound waits, nothing answers.
	x = b.Begin()
	x.Set("/ip/dns", "", obj{"use-dynamic-servers": false})
	x.Commit()
	if f := rootForwards(t, b, dir); f != "" {
		t.Errorf("use-dynamic-servers=no, and unbound still forwards the root to %s", f)
	}
	if answers(ipv4) {
		t.Error("use-dynamic-servers=no, and the box still answered by way of the lease's server")
	}
	if st := b.Status("/ip/dns", ""); !strings.HasPrefix(fmt.Sprint(st["state"]), "waiting") || !strings.Contains(fmt.Sprint(st["dynamic-servers"]), "use-dynamic-servers=no") {
		t.Errorf("status with use-dynamic-servers=no: %v %v", st["state"], st["dynamic-servers"])
	}
	x = b.Begin()
	x.Set("/ip/dns", "", obj{"use-dynamic-servers": nil})
	x.Commit()

	// IPv6's server alone, from the DHCPv6 reply: the IPv4 client's use-peer-dns off.
	x = b.Begin()
	x.Set("/ip/dhcp-client", c4, obj{"use-peer-dns": false})
	x.Set("/ipv6/dhcp-client", c6, obj{"use-peer-dns": true})
	x.Commit()
	until(t, 40*time.Second, "the DHCPv6 reply's server as the root's only forwarder", func() (bool, string) {
		f := rootForwards(t, b, dir)
		return f == "2001:db8:ff::53", f + " " + fmt.Sprint(dynRows(b))
	})
	if rows := dynRows(b); len(rows) != 1 || rows[0]["owner"] != "/ipv6/dhcp-client wan0" {
		t.Errorf("/ip/dns/dynamic-server with the IPv6 client alone: %v", rows)
	}
	unboundControl(t, b, dir, "flush_zone", ".")
	for _, fam := range fams {
		if !answers(fam) {
			t.Errorf("a LAN client over %s got no answer by way of the DHCPv6 server", fam.name)
		}
	}
	if infra, _ := unboundControl(t, b, dir, "dump_infra"); !strings.Contains(infra, "2001:db8:ff::53") {
		t.Errorf("unbound never asked the DHCPv6 server: %s", infra)
	}

	// NTP: both clients' servers are chronyd's sources, read from chronyc.
	until(t, 20*time.Second, "the leases' NTP servers in chronyd's sources", func() (bool, string) {
		s := b.chronyc("-n", "sources")
		return strings.Contains(s, "192.0.2.123") && strings.Contains(s, "2001:db8:ff::123"), s
	})
	x = b.Begin()
	x.Set("/ip/dhcp-client", c4, obj{"use-peer-ntp": false})
	x.Commit()
	until(t, 20*time.Second, "option 42's server gone with use-peer-ntp=no", func() (bool, string) {
		s := b.chronyc("-n", "sources")
		return !strings.Contains(s, "192.0.2.123") && strings.Contains(s, "2001:db8:ff::123"), s
	})

	// The lease lost: both servers stop, both clients release. Their rows, the forward and the NTP
	// source go, and unbound waits again.
	stop4()
	stop6()
	b.Action("/rest/ipv6/dhcp-client/"+c6+"/action/release", obj{})
	until(t, 30*time.Second, "the learned servers gone with the lease", func() (bool, string) {
		return len(dynRows(b)) == 0 && rootForwards(t, b, dir) == "", fmt.Sprint(dynRows(b))
	})
	until(t, 20*time.Second, "option 31's server gone from chronyd with the lease", func() (bool, string) {
		s := b.chronyc("-n", "sources")
		return !strings.Contains(s, "2001:db8:ff::123"), s
	})
	if answers(ipv6) {
		t.Error("the lease is gone, and the box still answered by way of its server")
	}
	if st := b.Status("/ip/dns", ""); !strings.HasPrefix(fmt.Sprint(st["state"]), "waiting") {
		t.Errorf("state with no servers left: %v", st["state"])
	}
}

// T-DNS-9 on PPP, A-480: a PPPoE session's IPCP servers, with use-peer-dns=yes, are forwarders
// while the session is up, after a configured one, and with exclusively, alone. A LAN client asks
// over IPv4 and IPv6, and the ISP's resolver, which only the learned server reaches, answers.
// IPCP carries IPv4 servers only, so the upstream is IPv4; IPv6 to the upstream is the DHCPv6 half
// above. The control is use-peer-dns=no, and the session going down takes the server with it.
func TestDNSDynamicServersFromPPP(t *testing.T) {
	b := newBox(t, "fw")
	dir := withDNS(t, b)
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	isp.IP("addr", "add", "203.0.113.53/32", "dev", "lo")
	startResolverAt(t, isp, "203.0.113.53", "::1")
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", DNS1: "203.0.113.53", DNS2: "203.0.113.54"})
	lan := addHost(t, b, "lan0", 1)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wanVLAN(x, 1508)
	// A configured server that never answers: what's learned has to come after it, not replace it.
	x.Set("/ip/dns", "", obj{"servers": []string{"198.51.100.99"}, "listen-address": []string{lan.gw4, lan.gw6}, "dnssec": false})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "10.1.0.0/24", "action": "allow"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:1001::/64", "action": "allow"})
	x.Add("/interface/pppoe-client", pppoeClient(obj{"use-peer-dns": "no"}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	st := waitConnected(t, b, "ppp0", 20*time.Second)
	if !strings.Contains(fmt.Sprint(st["dns-offered"]), "203.0.113.53") {
		t.Fatalf("the concentrator didn't offer its server: dns-offered %v", st["dns-offered"])
	}
	// The control: offered, and not used, for as long as it takes yes to be used below.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if f := rootForwards(t, b, dir); f != "198.51.100.99" || len(dynRows(b)) != 0 {
			t.Fatalf("use-peer-dns=no: forwards %q, rows %v", f, dynRows(b))
		}
	}

	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"use-peer-dns": "yes"})
	x.Commit()
	until(t, 20*time.Second, "IPCP's servers after the configured one", func() (bool, string) {
		f := rootForwards(t, b, dir)
		return f == "198.51.100.99 203.0.113.53 203.0.113.54", f
	})
	if rows := dynRows(b); len(rows) != 2 || rows[0]["owner"] != "pppoe-client:ppp0" || rows[0]["interface"] != "ppp0" {
		t.Errorf("/ip/dns/dynamic-server: %v", rows)
	}
	// unbound has the servers once list_forwards shows them, but the session's default route can
	// still be on its way back (the box logs it as drift put back just after ip-up), so a first
	// question can find no way out. The answer is waited for, and a failure prints the last dig,
	// the box's routes and unbound's view of the servers.
	for _, fam := range fams {
		until(t, 20*time.Second, "a LAN client over "+fam.name+" answered by way of IPCP's server", func() (bool, string) {
			a := dig(t, lan.ns, lan.gw(fam), "www.example.com", "A", "+time=4")
			if a.has("192.0.2.80") {
				return true, ""
			}
			infra, _ := unboundControl(t, b, dir, "dump_infra")
			return false, fmt.Sprintf("%s\nroutes:\n%s\n%s\nunbound's servers:\n%s", a.raw, b.NS.IP("route"), b.NS.IP("-6", "route"), infra)
		})
	}

	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"use-peer-dns": "exclusively"})
	x.Commit()
	until(t, 20*time.Second, "IPCP's servers alone with exclusively", func() (bool, string) {
		f := rootForwards(t, b, dir)
		return f == "203.0.113.53 203.0.113.54", f
	})

	// The session down: its servers go, and the configured one is back.
	k.Stop()
	until(t, 60*time.Second, "IPCP's servers gone with the session", func() (bool, string) {
		f := rootForwards(t, b, dir)
		return f == "198.51.100.99" && len(dynRows(b)) == 0, f + " " + fmt.Sprint(dynRows(b))
	})
}
