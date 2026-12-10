//go:build linux

package nettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// the findings that need a real BIRD on a cable, and for OSPF a real
// firewall and a second BIRD that speaks OSPFv3 carrying IPv4.

// TestP6PlaceholdersAreSharedByPeers: two peers of one table, each on default-originate=always and each
// announcing the same network with network-require-route=no, on a box with no default route and no route for the
// network. BIRD offers a channel one best route for a prefix, so a placeholder of each peer's own left all but one peer
// with nothing to send. Each neighbour must receive the default and the network, on IPv4 and on IPv6. The control is
// a third peer on if-installed, which must still not announce a default the box does not have.
func TestP6PlaceholdersAreSharedByPeers(t *testing.T) {
	l := newNbLab(t)
	const far4b, far6b = "203.0.113.5", "2001:db8:a::5"
	l.isp.IP("addr", "add", far4b+"/29", "dev", "isp0")
	l.isp.IP("-6", "addr", "add", far6b+"/64", "dev", "isp0", "nodad")
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }
protocol bgp c4 { local ` + far4b + ` as 64500; neighbor ` + bfdBox4b + ` external; ipv4 { import all; export none; }; }
protocol bgp c6 { local ` + far6b + ` as 64500; neighbor ` + bfdBox6b + ` external; ipv6 { import all; export none; }; }`)
	const net4, net6 = "198.18.50.0/24", "2001:db8:500::/48"
	x := l.b.Begin()
	x.Add("/routing/bgp/peer", obj{"name": "c4", "template": l.tmpl, "remote-address": far4b, "remote-as": 64500, "local-address": bfdBox4b, "default-originate": "always", "network": []string{net4}})
	x.Add("/routing/bgp/peer", obj{"name": "c6", "template": l.tmpl, "remote-address": far6b, "remote-as": 64500, "local-address": bfdBox6b, "default-originate": "always", "network": []string{net6}})
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"default-originate": "always", "network": []string{net4}})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"default-originate": "always", "network": []string{net6}})
	x.Commit()
	nb := func(cmd string) string { return bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), cmd) }
	if out, _ := l.b.NS.Try("ip", "route", "show", "default"); strings.TrimSpace(out) != "" {
		t.Fatalf("control: the box has a default route: %s", out)
	}
	if !poll(90*time.Second, func() bool { return strings.Count(nb("show protocols"), "Established") >= 4 }) {
		t.Fatalf("the sessions are not up:\n%s", nb("show protocols"))
	}
	for _, c := range []struct{ proto, def, net string }{{"b4", "0.0.0.0/0", net4}, {"c4", "0.0.0.0/0", net4}, {"b6", "::/0", net6}, {"c6", "::/0", net6}} {
		for _, p := range []string{c.def, c.net} {
			if !poll(60*time.Second, func() bool { return strings.Contains(nb("show route protocol "+c.proto), p) }) {
				t.Errorf("the neighbour of peer %s received no %s:\n%s\nbox: %s", c.proto, p, nb("show route protocol "+c.proto), l.birdc("show route"))
			}
		}
	}
	// The control: a peer on if-installed beside them, with no default on the box, still announces none.
	x = l.b.Begin()
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"default-originate": "if-installed", "network": []string{}})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"default-originate": "if-installed", "network": []string{}})
	x.Commit()
	time.Sleep(15 * time.Second)
	for _, c := range []struct{ proto, def string }{{"b4", "0.0.0.0/0"}, {"b6", "::/0"}} {
		if out := nb("show route protocol " + c.proto); strings.Contains(out, c.def) {
			t.Errorf("control: the if-installed peer %s announced a default the box does not have:\n%s", c.proto, out)
		}
	}
	for _, c := range []struct{ proto, def string }{{"c4", "0.0.0.0/0"}, {"c6", "::/0"}} {
		if out := nb("show route protocol " + c.proto); !strings.Contains(out, c.def) {
			t.Errorf("control: the peer %s still on always lost its default:\n%s", c.proto, out)
		}
	}
}

func (l *nbLab) birdc(cmd string) string { return l.env().birdc(cmd) }

// TestP6PeerAndOSPFShareTheDefault: a BGP peer and an OSPF instance of one table each on `always`, no
// default route on the box. The neighbour (one BIRD, speaking BGP and OSPF over the cable) must receive the default
// over both, on IPv4 (OSPFv2) and IPv6 (OSPFv3).
func TestP6PeerAndOSPFShareTheDefault(t *testing.T) {
	l := newNbLab(t)
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }
protocol ospf v2 o4 { ipv4 { import all; export none; }; area 0 { interface "isp0" { type broadcast; hello 2; dead 8; }; }; }
protocol ospf v3 o6 { ipv6 { import all; export none; }; area 0 { interface "isp0" { type broadcast; hello 2; dead 8; }; }; }`)
	x := l.b.Begin()
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"default-originate": "always"})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"default-originate": "always"})
	for _, v := range []struct{ ver, af string }{{"2", "ipv4"}, {"3", "ipv6"}} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v.ver, "version": v.ver, "address-family": v.af, "router-id": "192.0.2.66", "originate-default": "always"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v.ver, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"wan0"}, "hello-interval": 2, "dead-interval": 8})
	}
	x.Commit()
	nb := func(cmd string) string { return bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), cmd) }
	if out, _ := l.b.NS.Try("ip", "route", "show", "default"); strings.TrimSpace(out) != "" {
		t.Fatalf("control: the box has a default route: %s", out)
	}
	for _, c := range []struct{ proto, def string }{{"b4", "0.0.0.0/0"}, {"b6", "::/0"}, {"o4", "0.0.0.0/0"}, {"o6", "::/0"}} {
		if !poll(120*time.Second, func() bool { return strings.Contains(nb("show route protocol "+c.proto), c.def) }) {
			t.Errorf("the neighbour received no %s over %s:\n%s\n%s", c.def, c.proto, nb("show route protocol "+c.proto), nb("show protocols"))
		}
	}
}

// startBIRD runs a BIRD with conf in a namespace and returns a function that asks it things.
func startBIRD(t *testing.T, ns *NS, conf string) func(cmd string) string {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	cf := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(cf, []byte("router id 192.0.2.65;\nlog \""+filepath.Join(dir, "b.log")+"\" all;\nprotocol device {}\n"+conf), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ := os.Create(filepath.Join(dir, "b.out"))
	sock := filepath.Join(dir, "b.ctl")
	cmd := exec.Command("ip", "netns", "exec", ns.Name, "/usr/sbin/bird", "-f", "-c", cf, "-s", sock, "-P", filepath.Join(dir, "b.pid"))
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ask := func(c string) string { return bfdBirdc(ns, sock, c) }
	if !poll(10*time.Second, func() bool { return strings.Contains(ask("show status"), "Router ID") }) {
		o, _ := os.ReadFile(filepath.Join(dir, "b.out"))
		lg, _ := os.ReadFile(filepath.Join(dir, "b.log"))
		t.Fatalf("the neighbour's BIRD did not start: %s %s", o, lg)
	}
	return ask
}

// TestP6OSPFv3CarryingIPv4BehindTheFirewall: an OSPF instance of version 3 with address-family=ipv4 is carried
// over IPv6, so the firewall's rows for it must be IPv6 ones. Two boxes: the product's, with the firewall on and its
// zone's policy to the box a drop, and a BIRD neighbour that asks for BFD. The adjacency must come to Full on that link, and
// then, with use-bfd=yes there, the BFD session must come up (before it the neighbour's session is not up). The control is the same instance
// carrying IPv6 on a second link, which worked before. The rows are read from nft: IPv6 ones, and no IPv4 row for
// protocol 89 on the link.
func TestP6OSPFv3CarryingIPv4BehindTheFirewall(t *testing.T) {
	requireBIRD(t)
	b := newFWBox(t, "fw")
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "192.0.2.97/28", "dev", "n1")
	nb.IP("-6", "addr", "add", "2001:db8:41::2/64", "dev", "n1", "nodad")
	ask := startBIRD(t, nb, `protocol bfd { interface "n0" { min rx interval 200 ms; min tx interval 200 ms; }; }
protocol ospf v3 o4 { instance id 64; ipv4 { import all; export none; }; area 0 { interface "n0" { type broadcast; hello 2; dead 8; bfd on; }; }; }
protocol ospf v3 o6 { ipv6 { import all; export none; }; area 0 { interface "n1" { type broadcast; hello 2; dead 8; }; }; }`)
	b.Start()
	boxAsk := func(cmd string) string { return (&bgpEnv{b: b}).birdc(cmd) }
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.98/28", "interface": "lan1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan1"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "lan1"}})
	i4 := x.Add("/routing/ospf/instance", obj{"name": "v3on4", "version": "3", "address-family": "ipv4", "router-id": "192.0.2.66", "instance-id": 64})
	a4 := x.Add("/routing/ospf/area", obj{"name": "a4", "instance": i4, "area-id": "0"})
	f4 := x.Add("/routing/ospf/interface", obj{"area": a4, "interfaces": []string{"lan0"}, "hello-interval": 2, "dead-interval": 8})
	i6 := x.Add("/routing/ospf/instance", obj{"name": "v3on6", "version": "3", "address-family": "ipv6", "router-id": "192.0.2.67"})
	a6 := x.Add("/routing/ospf/area", obj{"name": "a6", "instance": i6, "area-id": "0"})
	x.Add("/routing/ospf/interface", obj{"area": a6, "interfaces": []string{"lan1"}, "hello-interval": 2, "dead-interval": 8})
	x.Commit()
	full := func(ask func(string) string, proto string) bool {
		return strings.Contains(ask("show ospf neighbors "+proto), "Full")
	}
	nft, _ := b.NS.Try("nft", "list", "table", "inet", "flintwall")
	// nft prints a row as it reads it, so rows are found by what they match, not by how they were written.
	rowsFor := func(nft, dev, proto string) (v4, v6 []string) {
		for _, l := range strings.Split(nft, "\n") {
			if !strings.Contains(l, `iifname "`+dev+`"`) || !strings.Contains(l, proto) {
				continue
			}
			if strings.Contains(l, "ip6 ") || strings.Contains(l, "nfproto ipv6") {
				v6 = append(v6, l)
			} else {
				v4 = append(v4, l)
			}
		}
		return
	}
	if _, v6 := rowsFor(nft, "lan1", "l4proto ospf"); len(v6) == 0 {
		t.Fatalf("control: no IPv6 OSPF row for the IPv6 link:\n%s", nft)
	}
	if !poll(120*time.Second, func() bool { return full(ask, "o6") }) {
		t.Fatalf("control: the OSPFv3 adjacency carrying IPv6 did not form behind the firewall:\n%s\n%s", ask("show ospf neighbors"), nft)
	}
	if !poll(120*time.Second, func() bool { return full(ask, "o4") }) {
		t.Errorf("the OSPFv3 adjacency carrying IPv4 did not form behind the firewall:\n%s\nbox:\n%s\n%s", ask("show ospf neighbors"), boxAsk("show ospf neighbors"), nft)
	}
	if v4, v6 := rowsFor(nft, "lan0", "l4proto ospf"); len(v4) != 0 || len(v6) == 0 {
		t.Errorf("rows for the OSPFv3 link carrying IPv4: %d IPv4 (want 0), %d IPv6 (want some):\n%s", len(v4), len(v6), nft)
	}
	// BFD on that link: asked for at the neighbour, and with use-bfd on the box.
	nbBFD := func() string { return ask("show bfd sessions") }
	if strings.Contains(nbBFD(), "Up") {
		t.Fatalf("control: a BFD session before anyone asked for it:\n%s", nbBFD())
	}
	y := b.Begin()
	y.Set("/routing/ospf/interface", f4, obj{"use-bfd": true})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("use-bfd: %s\n%s", r.Status, r.raw)
	}
	nft, _ = b.NS.Try("nft", "list", "table", "inet", "flintwall")
	if v4, v6 := rowsFor(nft, "lan0", "udp dport 3784"); len(v4) != 0 || len(v6) == 0 || !strings.Contains(v6[0], "ip6 hoplimit 255") {
		t.Errorf("no IPv6 BFD row for the link:\n%s", nft)
	}
	if !poll(60*time.Second, func() bool { return strings.Contains(boxAsk("show bfd sessions"), "Up") }) {
		t.Errorf("the box has no BFD session up on the OSPFv3 link carrying IPv4:\n%s\nneighbour:\n%s", boxAsk("show bfd sessions"), nbBFD())
	}
	if !full(ask, "o4") {
		t.Errorf("the adjacency was lost when BFD was turned on:\n%s", ask("show ospf neighbors"))
	}
}
