package netlabsmall

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWriteNetlabLines writes the lines for a lab run (test/netlab/netlab.sh configure): FLINTWALL_NETLAB_OUT is
// the file, FLINTWALL_NETLAB_PORTS the box's kernel names for Ports in order, FLINTWALL_NETLAB_PW the three users'
// passwords, and FLINTWALL_NETLAB_WEB_HOSTS the relay's address the browser uses.
func TestWriteNetlabLines(t *testing.T) {
	out := os.Getenv("FLINTWALL_NETLAB_OUT")
	if out == "" {
		t.Skip("writes the lines for a lab run with FLINTWALL_NETLAB_OUT=<file>")
	}
	pw := strings.Split(os.Getenv("FLINTWALL_NETLAB_PW"), ",")
	if len(pw) != 3 {
		t.Fatal("FLINTWALL_NETLAB_PW must hold three passwords")
	}
	o := Options{AlicePW: pw[0], BobPW: pw[1], CarolPW: pw[2]}
	if p := os.Getenv("FLINTWALL_NETLAB_PORTS"); p != "" {
		o.KernelPorts = strings.Split(p, ",")
		if len(o.KernelPorts) != len(Ports) {
			t.Fatalf("FLINTWALL_NETLAB_PORTS names %d ports, the fixture has %d", len(o.KernelPorts), len(Ports))
		}
	}
	if h := os.Getenv("FLINTWALL_NETLAB_WEB_HOSTS"); h != "" {
		o.WebAllowedHosts = strings.Split(h, ",")
	}
	if err := os.WriteFile(out, []byte(strings.Join(Lines(o), "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The ports are renamed only when the kernel's names differ, and every zone's interface is a port the lines make.
func TestNetlabLinesRenamePorts(t *testing.T) {
	plain := strings.Join(Lines(Options{}), "\n")
	if strings.Contains(plain, " name=e-lan ") {
		t.Error("with no kernel names the ports are renamed anyway")
	}
	named := strings.Join(Lines(Options{KernelPorts: []string{"eth1", "eth2", "eth3", "eth4", "eth5", "eth6"}}), "\n")
	if !strings.Contains(named, "/interface/ethernet add default-name=eth6 name=e-wan ") {
		t.Errorf("eth6 is not renamed e-wan:\n%s", named)
	}
	for _, n := range Nets {
		if !strings.Contains(named, "name="+n.Dev+" ") {
			t.Errorf("zone %s's %s is not made by the lines", n.Zone, n.Dev)
		}
	}
}

// The lab's hosts (test/netlab/hosts.conf) are written by hand: each one's static addresses must be in its
// network's prefixes and its gateways the box's own addresses there, or the lab tests a typo. The control: a host
// moved to another network's prefix is caught.
func TestNetlabHostsMatchTheFixture(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "..", "test", "netlab", "hosts.conf"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type host struct{ name, net, v4, gw4, v6, gw6 string }
	var hosts []host
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) == 0 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		if len(fs) != 8 {
			t.Fatalf("hosts.conf: %q has %d fields", sc.Text(), len(fs))
		}
		hosts = append(hosts, host{fs[0], fs[1], fs[3], fs[4], fs[5], fs[6]})
	}
	byZone := map[string]Net{}
	for _, n := range Nets {
		byZone[n.Zone] = n
	}
	check := func(h host) []string {
		n, ok := byZone[h.net]
		if !ok {
			return nil // the internet and management: not the box's zones
		}
		var bad []string
		inNet := func(addr, boxAddr string) bool {
			p := netip.MustParsePrefix(boxAddr).Masked()
			a, err := netip.ParsePrefix(addr)
			if err != nil {
				x, err := netip.ParseAddr(addr)
				if err != nil {
					return false
				}
				return p.Contains(x)
			}
			return p.Contains(a.Addr()) && a.Bits() == p.Bits()
		}
		if h.v4 != "dhcp" && !inNet(h.v4, n.V4) {
			bad = append(bad, h.name+" "+h.v4+" is not in "+n.V4)
		}
		if h.gw4 != "-" && h.gw4 != netip.MustParsePrefix(n.V4).Addr().String() {
			bad = append(bad, h.name+"'s IPv4 gateway "+h.gw4+" is not the box's "+n.V4)
		}
		if !inNet(h.v6, n.V6) {
			bad = append(bad, h.name+" "+h.v6+" is not in "+n.V6)
		}
		if h.gw6 != "-" && netip.MustParseAddr(h.gw6) != netip.MustParsePrefix(n.V6).Addr() {
			bad = append(bad, h.name+"'s IPv6 gateway "+h.gw6+" is not the box's "+n.V6)
		}
		return bad
	}
	seen := 0
	for _, h := range hosts {
		if _, ok := byZone[h.net]; ok {
			seen++
		}
		for _, b := range check(h) {
			t.Error(b)
		}
	}
	if seen < 15 {
		t.Fatalf("only %d hosts on the box's networks: hosts.conf was not read", seen)
	}
	// Control: the DMZ's web server given a LAN address is caught.
	if bad := check(host{"moved", "DMZ", "192.0.2.20/26", "192.0.2.193", "2001:db8:20::20/64", "2001:db8:20::1"}); len(bad) == 0 {
		t.Error("control: a DMZ host with a LAN address was not caught")
	}
}
