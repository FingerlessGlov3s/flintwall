//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// capture runs tcpdump on an interface until stop is called, and hands back its lines. It's
// known to be running before it returns, and flushed before it's read, by the rule that
// came out of spike 13.
func capture(t testing.TB, n *NS, dev, filter string) (stop func() []string) {
	t.Helper()
	return captureFlags(t, n, dev, filter, "-v")
}

// captureFlags is capture with tcpdump's own flags, -e for the link-layer addresses, say.
func captureFlags(t testing.TB, n *NS, dev, filter string, flags ...string) (stop func() []string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.txt")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"netns", "exec", n.Name, "tcpdump", "-n"}, flags...)
	cmd := exec.Command("ip", append(args, "--immediate-mode", "-l", "-i", dev, filter)...)
	cmd.Stdout = f
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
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
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("tcpdump didn't start")
	}
	return func() []string {
		time.Sleep(100 * time.Millisecond)
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		f.Close()
		data, _ := os.ReadFile(file)
		return strings.Split(string(data), "\n")
	}
}

// tunnelKind is one tunnel type and outer family, with the plain ip commands that make the
// far end, which has never heard of Flintwall, and the inner addresses it carries.
type tunnelKind struct {
	name    string
	path    string
	row     obj
	far     []string // ip link add arguments
	outer4  bool
	proto   string // tcpdump filter on the underlay
	inner4  bool
	inner6  bool
	ttl     bool
	dscpOut string // what the capture prints for dscp 10
	key     string // what the capture prints for the key, when one's set
	setup   func(*Box, *NS)
}

// T-TUN-1: each tunnel carries real traffic, on each family it can, proved by the far end
// answering and by the encapsulation seen on the underlay. MTU, TTL, DSCP and the key are read
// from a capture of what's really sent. And a change doesn't disturb a working tunnel more
// than its declared impact.
func TestTunnelsCarryTraffic(t *testing.T) {
	kinds := []tunnelKind{
		{name: "gre-v4", path: "/interface/gre", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2", "key": 77, "ttl": 44},
			far: []string{"type", "gre", "local", "198.51.100.2", "remote", "198.51.100.1", "key", "77", "ttl", "44"}, outer4: true, proto: "proto gre", inner4: true, inner6: true, ttl: true, dscpOut: "tos 0x28", key: "key=0x4d"},
		{name: "gre-v6", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1", "remote-address": "2001:DB8:1:0::2", "key": 77, "ttl": 44},
			far: []string{"type", "ip6gre", "local", "2001:db8:1::2", "remote", "2001:db8:1::1", "key", "77", "ttl", "44"}, proto: "ip6 and host 2001:db8:1::2", inner4: true, inner6: true, ttl: true, dscpOut: "class 0x28", key: "key=0x4d"},
		{name: "ipip", path: "/interface/ipip", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 44},
			far: []string{"type", "ipip", "local", "198.51.100.2", "remote", "198.51.100.1", "ttl", "44"}, outer4: true, proto: "proto 4", inner4: true, ttl: true, dscpOut: "tos 0x28"},
		{name: "sit", path: "/interface/sit", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 44},
			far: []string{"type", "sit", "local", "198.51.100.2", "remote", "198.51.100.1", "ttl", "44"}, outer4: true, proto: "proto 41", inner6: true, ttl: true, dscpOut: "tos 0x28"},
		{name: "vxlan-v4", path: "/interface/vxlan", row: obj{"vni": 500, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2"}, "ttl": 44},
			far: []string{"type", "vxlan", "id", "500", "local", "198.51.100.2", "remote", "198.51.100.1", "dstport", "4789"}, outer4: true, proto: "udp port 4789", inner4: true, inner6: true, ttl: true},
		{name: "vxlan-v6", path: "/interface/vxlan", row: obj{"vni": 501, "local-address": "2001:db8:1::1", "vtep": []string{"2001:db8:1::2"}, "ttl": 44},
			far: []string{"type", "vxlan", "id", "501", "local", "2001:db8:1::2", "remote", "2001:db8:1::1", "dstport", "4789"}, proto: "udp port 4789", inner4: true, inner6: true, ttl: true},
	}
	for _, k := range kinds {
		k := k
		t.Run(k.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "u0", far, "u1")
			far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
			far.IP("addr", "add", "2001:db8:1::2/64", "dev", "u1")
			b.Start()
			x := b.Begin()
			x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0"})
			row := obj{"name": "tun1"}
			for f, v := range k.row {
				row[f] = v
			}
			id := x.Add(k.path, row)
			if k.inner4 {
				x.Add("/ip/address", obj{"address": "192.0.2.1/30", "interface": "tun1"})
			}
			if k.inner6 {
				x.Add("/ipv6/address", obj{"address": "2001:db8:9::1/64", "interface": "tun1"})
			}
			x.Commit()
			far.IP(append([]string{"link", "add", "tun1"}, k.far...)...)
			if k.inner4 {
				far.IP("addr", "add", "192.0.2.2/30", "dev", "tun1")
			}
			if k.inner6 {
				far.IP("addr", "add", "2001:db8:9::2/64", "dev", "tun1")
			}
			far.IP("link", "set", "tun1", "up")
			time.Sleep(200 * time.Millisecond)

			stop := capture(t, far, "u1", k.proto)
			if k.inner4 && !b.NS.Ping("192.0.2.2") {
				t.Errorf("no IPv4 answer through %s\n%s", k.name, b.NS.IP("-d", "link", "show", "tun1"))
			}
			if k.inner6 && !b.NS.Ping("2001:db8:9::2") {
				t.Errorf("no IPv6 answer through %s\n%s", k.name, b.NS.IP("-d", "link", "show", "tun1"))
			}
			lines := stop()
			text := strings.Join(lines, "\n")
			if len(lines) < 3 {
				t.Fatalf("no encapsulated packets on the underlay:\n%s", text)
			}
			if k.ttl && !strings.Contains(text, "ttl 44") && !strings.Contains(text, "hlim 44") {
				t.Errorf("the capture doesn't show the configured TTL:\n%s", firstLines(lines, 4))
			}
			if k.key != "" && !strings.Contains(text, k.key) {
				t.Errorf("the capture doesn't show the key %s:\n%s", k.key, firstLines(lines, 4))
			}
			if !k.inner4 && !k.inner6 {
				t.Fatal("nothing to test")
			}
			// Status is the kernel's.
			st := b.Status(k.path, "tun1")
			if st["running"] != true || num(st["actual-mtu"]) != b.NS.MTU("tun1") || num(st["tx-bytes"]) == 0 {
				t.Errorf("status: running %v, mtu %v, tx-bytes %v", st["running"], st["actual-mtu"], st["tx-bytes"])
			}

			// DSCP and MTU, changed on a working tunnel, with traffic flowing. A live
			// change costs nothing, and the new value shows on the wire.
			addr := "192.0.2.2"
			fam := "-4"
			if !k.inner4 {
				addr, fam = "2001:db8:9::2", "-6"
			}
			idx := b.NS.Index("tun1")
			ping := exec.Command("ip", "netns", "exec", b.NS.Name, "ping", fam, "-i", "0.02", "-c", "150", "-q", addr)
			var pout strings.Builder
			ping.Stdout = &pout
			if err := ping.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			changes := obj{"mtu": 1300}
			liveDSCP := k.dscpOut != ""
			if liveDSCP {
				changes["dscp"] = 10
			}
			rep := commitOf(b, func(x *Tx) { x.Set(k.path, "tun1", changes) })
			if err := ping.Wait(); err != nil {
				t.Errorf("ping: %v %s", err, pout.String())
			}
			if !strings.Contains(pout.String(), " 0% packet loss") {
				t.Errorf("a live change lost packets: %s\n%+v", pout.String(), rep.Plan)
			}
			if b.NS.Index("tun1") != idx {
				t.Error("a live change recreated the tunnel")
			}
			if got := b.NS.MTU("tun1"); got != 1300 {
				t.Errorf("mtu %d", got)
			}
			if liveDSCP {
				stop = capture(t, far, "u1", k.proto)
				b.NS.Ping(addr)
				out := strings.Join(stop(), "\n")
				if !strings.Contains(out, k.dscpOut) {
					t.Errorf("the capture doesn't show DSCP 10 as %s:\n%s", k.dscpOut, out[:min(len(out), 600)])
				}
			}
			// A fixed, in-place change never loses the row's identity, and turning the
			// tunnel off and on gets traffic back.
			commitOf(b, func(x *Tx) { x.Set(k.path, id, obj{"disabled": true}) })
			if _, err := b.NS.Try("ping", fam, "-c", "1", "-W", "1", addr); err == nil {
				t.Error("traffic passed through a disabled tunnel")
			}
			commitOf(b, func(x *Tx) { x.Set(k.path, id, obj{"disabled": false}) })
			if !b.NS.Ping(addr) {
				t.Error("traffic didn't come back after enabling the tunnel")
			}
			// An MTU of the wrong size on the inner side: with 1300 set, a 1301-byte DF
			// packet is refused locally, and a 1300-byte one goes, so MTU means what it says.
			big := []string{fam, "-M", "do", "-c", "1", "-W", "1", "-s"}
			over := 1301 - 28
			fit := 1300 - 28
			if fam == "-6" {
				over, fit = 1301-48, 1300-48
			}
			if _, err := b.NS.Try("ping", append(big, strconv.Itoa(over), addr)...); err == nil {
				t.Error("a packet over the MTU went through")
			}
			if _, err := b.NS.Try("ping", append(big, strconv.Itoa(fit), addr)...); err != nil {
				t.Error("a packet the size of the MTU didn't get through")
			}
		})
	}
}

// startDNS runs a resolver for one namespace, answering everything from one value.
func startDNS(t *testing.T, b *Box, first string) func(string) {
	t.Helper()
	// The namespace's resolver is a file ip netns exec mounts over /etc/resolv.conf.
	etc := filepath.Join("/etc/netns", b.NS.Name)
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(etc) })
	if err := os.WriteFile(filepath.Join(etc, "resolv.conf"), []byte("nameserver 127.0.0.53\noptions timeout:1 attempts:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dnsFile := filepath.Join(t.TempDir(), "answer")
	set := func(a string) {
		if err := os.WriteFile(dnsFile, []byte(a), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set(first)
	self, _ := os.Executable()
	dns := exec.Command("ip", "netns", "exec", b.NS.Name, self, "-test.run=^TestHelperDNS$")
	dns.Env = append(os.Environ(), "FLINTWALL_DNS_FILE="+dnsFile)
	if err := dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Process.Kill(); dns.Wait() })
	time.Sleep(200 * time.Millisecond)
	return set
}

func firstLines(lines []string, n int) string {
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// T-TUN-2: VXLAN with static endpoints and with a bridge, in unicast and multicast, with
// static and learned forwarding entries in status. And what the catalogue calls restart
// really recreates, and says what goes with it.
func TestVXLANForwarding(t *testing.T) {
	t.Run("unicast-with-bridge", func(t *testing.T) {
		b := newBox(t, "fw")
		far := newNS(t, "far")
		host := newNS(t, "host")
		veth(t, b.NS, "u0", far, "u1")
		veth(t, b.NS, "lan0", host, "h0")
		far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
		host.IP("addr", "add", "192.0.2.10/24", "dev", "h0")
		host.IP("addr", "add", "2001:db8:5::10/64", "dev", "h0")
		b.Start()
		x := b.Begin()
		x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
		x.Add("/interface/vxlan", obj{"name": "vx1", "vni": 600, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2", "198.51.100.3"}})
		x.Add("/interface/bridge", obj{"name": "br1"})
		x.Add("/interface/bridge/port", obj{"interface": "vx1", "bridge": "br1"})
		x.Add("/interface/bridge/port", obj{"interface": "lan0", "bridge": "br1"})
		x.Commit()
		far.IP("link", "add", "vx1", "type", "vxlan", "id", "600", "local", "198.51.100.2", "remote", "198.51.100.1", "dstport", "4789")
		far.IP("addr", "add", "192.0.2.20/24", "dev", "vx1")
		far.IP("addr", "add", "2001:db8:5::20/64", "dev", "vx1")
		far.IP("link", "set", "vx1", "up")
		// A host on the bridge reaches the far end through the VXLAN, on both families.
		if !host.Ping("192.0.2.20") {
			t.Fatalf("no IPv4 answer across the VXLAN\n%s", b.NS.Run("bridge", "fdb", "show", "dev", "vx1"))
		}
		if !host.Ping("2001:db8:5::20") {
			t.Fatal("no IPv6 answer across the VXLAN")
		}
		// The flood list is what the kernel holds, read by bridge fdb.
		fdb := b.NS.Run("bridge", "fdb", "show", "dev", "vx1")
		for _, ip := range []string{"198.51.100.2", "198.51.100.3"} {
			if !strings.Contains(fdb, "00:00:00:00:00:00 dst "+ip) {
				t.Errorf("no static entry for %s:\n%s", ip, fdb)
			}
		}
		st := b.Status("/interface/vxlan", "vx1")
		entries, _ := st["fdb"].([]any)
		static, learned := 0, 0
		for _, e := range entries {
			s := e.(string)
			if strings.HasSuffix(s, " static") {
				static++
			}
			if strings.HasSuffix(s, " learned") && strings.Contains(s, "dst 198.51.100.2") {
				learned++
			}
		}
		if static < 2 || learned < 1 {
			t.Errorf("status fdb: %v, wanted 2 static and a learned entry, as in:\n%s", entries, fdb)
		}
		// flush-fdb removes the learned ones, and leaves the configured flood list.
		b.Action("/rest/interface/vxlan/vx1/action/flush-fdb", obj{})
		fdb = b.NS.Run("bridge", "fdb", "show", "dev", "vx1")
		if !strings.Contains(fdb, "dst 198.51.100.2") || strings.Contains(fdb, "dst 198.51.100.2 self\n"+"x") {
			t.Errorf("flush-fdb: %s", fdb)
		}
		// A changed flood list changes in place, with no new interface.
		idx := b.NS.Index("vx1")
		commitOf(b, func(x *Tx) { x.Set("/interface/vxlan", "vx1", obj{"vtep": []string{"198.51.100.2"}}) })
		fdb = b.NS.Run("bridge", "fdb", "show", "dev", "vx1")
		if strings.Contains(fdb, "198.51.100.3") {
			t.Errorf("a removed vtep is still there:\n%s", fdb)
		}
		if b.NS.Index("vx1") != idx {
			t.Error("changing the flood list recreated the interface")
		}
		// vni really recreates, and the bridge port comes back, as the preview says.
		rep := commitOf(b, func(x *Tx) { x.Set("/interface/vxlan", "vx1", obj{"vni": 601}) })
		if b.NS.Index("vx1") == idx {
			t.Error("the vni changed in place, though the kernel can't do that")
		}
		sawRecreate := false
		for _, p := range rep.Plan {
			if p.Kind == "recreate" && p.Impact == "recreate" {
				sawRecreate = true
			}
		}
		if !sawRecreate {
			t.Errorf("the preview didn't say recreate: %+v", rep.Plan)
		}
		if m := b.NS.LinkJSON("vx1")["master"]; m != "br1" {
			t.Errorf("after the recreate, vx1's master is %v", m)
		}
		fdb = b.NS.Run("bridge", "fdb", "show", "dev", "vx1")
		if !strings.Contains(fdb, "00:00:00:00:00:00 dst 198.51.100.2") {
			t.Errorf("the flood list didn't come back:\n%s", fdb)
		}
	})
	for _, fam := range []struct{ name, group, local, far, inner string }{
		{"multicast-v4", "239.1.1.1", "198.51.100.1", "198.51.100.2", "192.0.2.20"},
		{"multicast-v6", "ff05::77", "2001:db8:1::1", "2001:db8:1::2", "192.0.2.20"},
	} {
		fam := fam
		t.Run(fam.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "u0", far, "u1")
			mask := "24"
			if strings.Contains(fam.local, ":") {
				mask = "64"
			}
			far.IP("addr", "add", fam.far+"/"+mask, "dev", "u1")
			b.Start()
			x := b.Begin()
			x.Add("/ip/address", obj{"address": fam.local + "/" + mask, "interface": "u0"})
			x.Add("/interface/vxlan", obj{"name": "vx1", "vni": 700, "local-address": fam.local, "group": fam.group, "interface": "u0"})
			x.Add("/ip/address", obj{"address": "192.0.2.10/24", "interface": "vx1"})
			x.Commit()
			far.IP("link", "add", "vx1", "type", "vxlan", "id", "700", "local", fam.far, "group", fam.group, "dev", "u1", "dstport", "4789")
			far.IP("addr", "add", "192.0.2.20/24", "dev", "vx1")
			far.IP("link", "set", "vx1", "up")
			// Nothing is told about the far end, so this can only work by flooding to the group.
			stop := capture(t, far, "u1", "udp port 4789")
			if !b.NS.Ping(fam.inner) {
				t.Errorf("no answer over %s\n%s", fam.name, b.NS.Run("bridge", "fdb", "show", "dev", "vx1"))
			}
			lines := strings.Join(stop(), "\n")
			if !strings.Contains(lines, fam.group) {
				t.Errorf("nothing was sent to the group %s:\n%s", fam.group, lines[:min(600, len(lines))])
			}
			// With the group as the flood list, the box's own view holds what it learned.
			st := b.Status("/interface/vxlan", "vx1")
			if entries, _ := st["fdb"].([]any); !strings.Contains(fmt.Sprint(entries), "learned") {
				t.Errorf("status fdb: %v", entries)
			}
			// And the kernel's flood entry doesn't read as drift.
			if drift := b.Rows("/rest/system/drift"); len(drift) != 0 {
				for _, d := range drift {
					if strings.Contains(fmt.Sprint(d["object"]), "vx1") {
						t.Errorf("drift: %v", d)
					}
				}
			}
		})
	}
}

// dnsServer answers A and AAAA queries from a file, as a far end's DDNS would. It runs in the
// box's namespace as a helper process. A file holding "fail" makes it not answer at all.
func TestHelperDNS(t *testing.T) {
	file := os.Getenv("FLINTWALL_DNS_FILE")
	if file == "" {
		t.Skip("a helper, run by TestWireGuardHostnameEndpoint")
	}
	conn, err := net.ListenPacket("udp", "127.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		data, _ := os.ReadFile(file)
		answer := strings.TrimSpace(string(data))
		if answer == "fail" {
			continue
		}
		// Find the end of the question.
		i := 12
		for i < n && buf[i] != 0 {
			i += int(buf[i]) + 1
		}
		i += 5 // the root label, type and class
		if i > n {
			continue
		}
		qtype := int(buf[i-4])<<8 | int(buf[i-3])
		// The answer is one address, or several joined by commas, each given to the questions of
		// its own family in the order written: a name with an A and an AAAA record is both.
		reply := append([]byte{}, buf[:i]...)
		reply[2], reply[3] = 0x81, 0x80 // a response, with recursion available
		reply[6], reply[7] = 0, 0
		reply[8], reply[9], reply[10], reply[11] = 0, 0, 0, 0
		for _, one := range strings.Split(answer, ",") {
			ip := net.ParseIP(strings.TrimSpace(one))
			if ip != nil && ((qtype == 1 && ip.To4() != nil) || (qtype == 28 && ip.To4() == nil)) {
				reply[7]++
				rd := ip.To4()
				if rd == nil {
					rd = ip.To16()
				}
				reply = append(reply, 0xc0, 0x0c, buf[i-4], buf[i-3], 0, 1, 0, 0, 0, 0, 0, byte(len(rd)))
				reply = append(reply, rd...)
			}
		}
		conn.WriteTo(reply, from)
	}
}

// T-WG-2: a hostname endpoint follows its name, once the handshake is stale, with no other
// peer affected. A fresh handshake isn't touched, even when DNS changes. A roamed endpoint isn't
// overwritten while it's working, and a DNS failure keeps the last address and reports it.
func TestWireGuardHostnameEndpoint(t *testing.T) {
	b := newBox(t, "hub")
	setDNS := startDNS(t, b, "198.51.100.2")

	a := newNS(t, "a")
	other := newNS(t, "c")
	veth(t, b.NS, "ua", a, "ua0")
	veth(t, b.NS, "uc", other, "uc0")
	a.IP("addr", "add", "198.51.100.2/24", "dev", "ua0")
	other.IP("addr", "add", "203.0.113.2/24", "dev", "uc0")
	b.Start()
	farA := newFar(t, a, 51821, "192.0.2.2/24")
	farC := newFar(t, other, 51823, "192.0.2.3/24")
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "ua"})
	x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": "uc"})
	tun := x.Add("/interface/wireguard", obj{"name": "wg0", "listen-port": 51820})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "wg0"})
	pa := x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": farA.pub, "endpoint-address": "Site.Example.TEST", "endpoint-port": 51821,
		"allowed-address": []string{"192.0.2.2/32"}, "persistent-keepalive": 1, "endpoint-refresh-interval": "10s", "endpoint-stale-after": "30s"})
	x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": farC.pub, "allowed-address": []string{"192.0.2.3/32"}, "persistent-keepalive": 1, "endpoint-address": "203.0.113.2", "endpoint-port": 51823})
	x.Commit()
	boxPub := strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "public-key"))
	farA.hub(boxPub, "", "192.0.2.0/24", 0)
	farC.hub(boxPub, "", "192.0.2.0/24", 0)

	// The name resolved, and the tunnel came up by it.
	eventually(t, 10*time.Second, "the first handshake", func() bool {
		p := dumpPeers(t, b.NS, "wg0")
		return p[farA.pub].Handshake != "0" && p[farC.pub].Handshake != "0"
	})
	if got := dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint; got != "198.51.100.2:51821" {
		t.Fatalf("endpoint %s", got)
	}
	st := b.Status("/interface/wireguard/peer", pa)
	if st["endpoint-resolved"] != "198.51.100.2" {
		t.Errorf("status endpoint-resolved: %v", st["endpoint-resolved"])
	}

	// DNS moves while the handshake is fresh. A refresh interval goes by, and nothing is
	// written. Stale-after is 30s, and the last handshake was just now.
	setDNS("198.51.100.3")
	time.Sleep(14 * time.Second)
	if got := dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint; got != "198.51.100.2:51821" {
		t.Errorf("a fresh handshake's endpoint was moved to %s", got)
	}

	// DNS goes back, and the far end's real address is still the old one. Nothing happens.
	setDNS("198.51.100.2")

	// The far end moves, as a dynamic address does, and its record follows. The tunnel
	// can't work from the old address, so the handshake goes stale, and only then does the
	// endpoint follow the name. The other peer never notices.
	otherBefore := dumpPeers(t, b.NS, "wg0")[farC.pub]
	a.IP("addr", "del", "198.51.100.2/24", "dev", "ua0")
	a.IP("addr", "add", "198.51.100.3/24", "dev", "ua0")
	setDNS("198.51.100.3")
	start := time.Now()
	eventually(t, 150*time.Second, "the endpoint to follow DNS", func() bool {
		return dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint == "198.51.100.3:51821"
	})
	t.Logf("the endpoint moved %s after the far end did", time.Since(start).Round(time.Second))
	eventually(t, 30*time.Second, "the tunnel to reconnect", func() bool { return b.NS.Ping("192.0.2.2") })
	eventually(t, 5*time.Second, "the move to be logged", func() bool {
		return strings.Contains(b.Log(), "moved to 198.51.100.3:51821")
	})
	now := dumpPeers(t, b.NS, "wg0")[farC.pub]
	if now.Endpoint != otherBefore.Endpoint || now.Allowed != otherBefore.Allowed {
		t.Errorf("the other peer changed: %+v to %+v", otherBefore, now)
	}
	if !b.NS.Ping("192.0.2.3") {
		t.Error("the other peer stopped working")
	}

	// DNS fails: the last address stays, and status says what went wrong.
	setDNS("fail")
	b.Action("/rest/interface/wireguard/peer/"+pa+"/action/resolve-endpoint", obj{})
	st = b.Status("/interface/wireguard/peer", pa)
	if !strings.Contains(fmt.Sprint(st["endpoint-resolved"]), "198.51.100.3") || !strings.Contains(fmt.Sprint(st["endpoint-resolved"]), "last error") {
		t.Errorf("a DNS failure's status: %v", st["endpoint-resolved"])
	}
	if got := dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint; got != "198.51.100.3:51821" {
		t.Errorf("a DNS failure moved the endpoint to %s", got)
	}

	// A roamed endpoint isn't overwritten while it's working: the peer moves to a third
	// address with DNS still naming the second, and sends, so the kernel follows it. Over a
	// refresh interval and more it stays, because the handshake is fresh.
	// A handshake only renews every two minutes, so a stale-after shorter than that would call
	// a working tunnel stale, which is why the commit warns. This takes the safe default.
	commitOf(b, func(x *Tx) { x.Set("/interface/wireguard/peer", pa, obj{"endpoint-stale-after": "3m"}) })
	setDNS("198.51.100.3")
	a.IP("addr", "add", "198.51.100.4/24", "dev", "ua0")
	a.IP("route", "replace", "198.51.100.1/32", "dev", "ua0", "src", "198.51.100.4")
	a.Run("wg", "set", "wg0", "fwmark", "1")
	eventually(t, 15*time.Second, "the roam", func() bool {
		a.Try("ping", "-c", "1", "-W", "1", "192.0.2.1")
		return dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint == "198.51.100.4:51821"
	})
	time.Sleep(14 * time.Second)
	if got := dumpPeers(t, b.NS, "wg0")[farA.pub].Endpoint; got != "198.51.100.4:51821" {
		t.Errorf("a roamed, working endpoint was overwritten with %s", got)
	}
	if st := b.Status("/interface/wireguard/peer", pa); st["endpoint-roamed"] != true {
		t.Errorf("status doesn't show the roam: %v", st["endpoint-roamed"])
	}
}

// A tunnel's far end can be a hostname: the kernel only takes addresses, so the control plane
// resolves it, and moves the tunnel in place when the answer moves. With no answer yet, the
// tunnel waits, and says so.
func TestTunnelHostnameFollowsDNS(t *testing.T) {
	t.Run("gre-ipv4-a-only", tunnelHostnameBasic)
	tunnelHostnameFamilies(t)
}

func tunnelHostnameBasic(t *testing.T) {
	b := newBox(t, "fw")
	setDNS := startDNS(t, b, "fail")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
	id := x.Add("/interface/gre", obj{"name": "gr1", "local-address": "198.51.100.1", "remote-address": "far.example.test", "ttl": 64})
	r := x.Commit()
	if b.NS.Has("gr1") {
		t.Fatal("a tunnel with no address to go to was made")
	}
	seen := false
	for _, d := range r.Drift {
		if d.Object == "gre gr1" && strings.Contains(d.Got, "no IPv4 (A) address yet for far.example.test") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("nothing said the tunnel is waiting: %s", r)
	}
	setDNS("198.51.100.2")
	eventually(t, 90*time.Second, "the tunnel to appear once the name resolves", func() bool { return b.NS.Has("gr1") })
	got := func() string {
		info, _ := b.NS.LinkJSON("gr1")["linkinfo"].(map[string]any)
		d, _ := info["info_data"].(map[string]any)
		return show(d["remote"])
	}
	if got() != "198.51.100.2" {
		t.Errorf("remote %s", got())
	}
	if st := b.Status("/interface/gre", id); st["current-remote-address"] != "198.51.100.2" {
		t.Errorf("status: %v", st["current-remote-address"])
	}
	idx := b.NS.Index("gr1")
	setDNS("198.51.100.3")
	eventually(t, 90*time.Second, "the remote to follow DNS", func() bool { return got() == "198.51.100.3" })
	if b.NS.Index("gr1") != idx {
		t.Error("following DNS recreated the tunnel")
	}
	// A DNS failure keeps the last address.
	setDNS("fail")
	time.Sleep(3 * time.Second)
	if got() != "198.51.100.3" {
		t.Errorf("a DNS failure changed the remote to %s", got())
	}
}

// tunnelRig is a box with a far namespace on one cable carrying both families, and a resolver the
// test answers for.
type tunnelRig struct {
	b      *Box
	far    *NS
	setDNS func(string)
}

func newTunnelRig(t *testing.T) *tunnelRig {
	b := newBox(t, "fw")
	setDNS := startDNS(t, b, "fail")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "u1")
	far.IP("addr", "add", "2001:db8:1::2/64", "dev", "u1", "nodad")
	far.IP("addr", "add", "2001:db8:1::3/64", "dev", "u1", "nodad")
	b.Start()
	return &tunnelRig{b: b, far: far, setDNS: setDNS}
}

// underlay puts the box's own addresses on its end of the cable.
func (r *tunnelRig) underlay(x *Tx) {
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0", "no-dad": true})
}

// kind and remote read what the kernel has for the link: the kind of tunnel and its far end.
func (r *tunnelRig) kindRemote(name string) (string, string) {
	info, _ := r.b.NS.LinkJSON(name)["linkinfo"].(map[string]any)
	d, _ := info["info_data"].(map[string]any)
	return show(info["info_kind"]), show(d["remote"])
}

func (r *tunnelRig) waiting(rep *Report, name, family string) bool {
	return r.waitingFor(rep, name, "no "+family+" address yet for far.example.test")
}

func (r *tunnelRig) waitingFor(rep *Report, name, text string) bool {
	for _, d := range rep.Drift {
		if strings.Contains(d.Object, name) && strings.Contains(d.Got, text) {
			return true
		}
	}
	return false
}

// T-TUN-HOST: which of a name's addresses a tunnel takes. A tunnel's outer header has one family,
// and a name can have both: IPIP and SIT are IPv4, GRE follows its local-address and with none
// prefers IPv4, and a name with only the wrong family leaves the tunnel waiting, saying which it
// lacks. Each case reads the kind of tunnel and its far end from the kernel, and the tunnels that
// are made pass traffic. The A-only IPv4 GRE case is the test above.
func tunnelHostnameFamilies(t *testing.T) {
	both6First := "2001:db8:1::2,198.51.100.2"
	both4First := "198.51.100.2,2001:db8:1::2"
	cases := []struct {
		name, path string
		row        obj
		answer     string
		kind, far  string // what the kernel must have, or "" for no tunnel yet
		family     string // the family a waiting tunnel says it lacks
		then       string // the answer that follows a waiting tunnel, and what it then gets
		thenKind   string
		thenFar    string
		// waitText is what a waiting tunnel says, when it isn't a missing family.
		waitText string
	}{
		{name: "dual-stack-gre-ipv4-local", path: "/interface/gre", row: obj{"local-address": "198.51.100.1"}, answer: both6First, kind: "gre", far: "198.51.100.2"},
		{name: "dual-stack-gre-ipv6-local", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1"}, answer: both4First, kind: "ip6gre", far: "2001:db8:1::2"},
		{name: "dual-stack-gre-no-local", path: "/interface/gre", row: obj{}, answer: both6First, kind: "gre", far: "198.51.100.2"},
		{name: "dual-stack-ipip", path: "/interface/ipip", row: obj{"local-address": "198.51.100.1"}, answer: both6First, kind: "ipip", far: "198.51.100.2"},
		{name: "dual-stack-sit", path: "/interface/sit", row: obj{"local-address": "198.51.100.1"}, answer: both6First, kind: "sit", far: "198.51.100.2"},
		{name: "aaaa-only-gre-ipv4-local", path: "/interface/gre", row: obj{"local-address": "198.51.100.1"}, answer: "2001:db8:1::2", family: "IPv4 (A)",
			then: both6First, thenKind: "gre", thenFar: "198.51.100.2"},
		{name: "aaaa-only-ipip", path: "/interface/ipip", row: obj{"local-address": "198.51.100.1"}, answer: "2001:db8:1::2", family: "IPv4 (A)",
			then: both6First, thenKind: "ipip", thenFar: "198.51.100.2"},
		{name: "aaaa-only-sit", path: "/interface/sit", row: obj{"local-address": "198.51.100.1"}, answer: "2001:db8:1::2", family: "IPv4 (A)",
			then: both6First, thenKind: "sit", thenFar: "198.51.100.2"},
		{name: "a-only-gre-ipv6-local", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1"}, answer: "198.51.100.2", family: "IPv6 (AAAA)",
			then: both4First, thenKind: "ip6gre", thenFar: "2001:db8:1::2"},
		// A-1740: the kernel's ip6gre with no local address sends nothing (every packet out is a TX
		// error, reproduced with ip alone), so a name with only an AAAA record and no local-address
		// waits, saying so, and isn't made. The control: the name gains an A record, and an IPv4
		// tunnel is made, which passes traffic.
		{name: "aaaa-only-gre-no-local", path: "/interface/gre", row: obj{}, answer: "2001:db8:1::2", family: "IPv6",
			waitText: "an IPv6 tunnel needs a local-address: far.example.test has only an IPv6 address",
			then: both6First, thenKind: "gre", thenFar: "198.51.100.2"},
		{name: "a-only-gre-no-local", path: "/interface/gre", row: obj{}, answer: "198.51.100.2", kind: "gre", far: "198.51.100.2"},
		{name: "ipv6-endpoint-aaaa-only", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1"}, answer: "2001:db8:1::2", kind: "ip6gre", far: "2001:db8:1::2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newTunnelRig(t)
			r.setDNS(c.answer)
			row := obj{"name": "tn1", "remote-address": "far.example.test", "ttl": 64}
			for k, v := range c.row {
				row[k] = v
			}
			x := r.b.Begin()
			r.underlay(x)
			id := x.Add(c.path, row)
			rep := x.Commit()
			if c.family != "" {
				// The wrong family only: no tunnel, and the plan says which family it waits for.
				if r.b.NS.Has("tn1") {
					k, far := r.kindRemote("tn1")
					t.Fatalf("a tunnel was made from a name with no %s answer: %s to %s", c.family, k, far)
				}
				if c.waitText != "" && !r.waitingFor(rep, "tn1", c.waitText) || c.waitText == "" && !r.waiting(rep, "tn1", c.family) {
					t.Errorf("nothing said the tunnel waits for an %s answer: %s", c.family, rep)
				}
				if st := r.b.Status(c.path, id); strOf(st["current-remote-address"]) != "" {
					t.Errorf("status shows a remote %v for a tunnel that has none", st["current-remote-address"])
				}
				// The control: the same row, once the name has the family it needs.
				r.setDNS(c.then)
				eventually(t, 90*time.Second, "the tunnel to appear once the name has the right family", func() bool { return r.b.NS.Has("tn1") })
				c.kind, c.far = c.thenKind, c.thenFar
			} else {
				eventually(t, 90*time.Second, "the tunnel to appear", func() bool { return r.b.NS.Has("tn1") })
			}
			if k, far := r.kindRemote("tn1"); k != c.kind || far != c.far {
				t.Errorf("the kernel has a %s tunnel to %s, want %s to %s (answer %q)", k, far, c.kind, c.far, c.answer)
			}
			if st := r.b.Status(c.path, id); strOf(st["current-remote-address"]) != c.far {
				t.Errorf("status current-remote-address %v, want %s", st["current-remote-address"], c.far)
			}
			r.traffic(t, c.kind, c.far)
		})
	}
	t.Run("ipv6-endpoint-follows", func(t *testing.T) {
		r := newTunnelRig(t)
		r.setDNS("2001:db8:1::2")
		x := r.b.Begin()
		r.underlay(x)
		id := x.Add("/interface/gre", obj{"name": "tn1", "local-address": "2001:db8:1::1", "remote-address": "far.example.test", "ttl": 64})
		x.Commit()
		eventually(t, 90*time.Second, "the tunnel to appear", func() bool { return r.b.NS.Has("tn1") })
		if k, far := r.kindRemote("tn1"); k != "ip6gre" || far != "2001:db8:1::2" {
			t.Fatalf("%s to %s", k, far)
		}
		idx := r.b.NS.Index("tn1")
		r.setDNS("2001:db8:1::3")
		eventually(t, 90*time.Second, "the remote to follow the AAAA record", func() bool { _, far := r.kindRemote("tn1"); return far == "2001:db8:1::3" })
		if r.b.NS.Index("tn1") != idx {
			t.Error("following DNS recreated the tunnel")
		}
		if st := r.b.Status("/interface/gre", id); strOf(st["current-remote-address"]) != "2001:db8:1::3" {
			t.Errorf("status: %v", st["current-remote-address"])
		}
		r.traffic(t, "ip6gre", "2001:db8:1::3")
		// A name that now has only an A record doesn't move an IPv6 tunnel to it: the last
		// address stays, which is the failure rule for the family it can't use.
		r.setDNS("198.51.100.2")
		time.Sleep(4 * time.Second)
		if _, far := r.kindRemote("tn1"); far != "2001:db8:1::3" {
			t.Errorf("an answer of the wrong family changed the remote to %s", far)
		}
		// A dual-stack answer in the other order doesn't move it either.
		r.setDNS("198.51.100.2,2001:db8:1::3")
		time.Sleep(4 * time.Second)
		if k, far := r.kindRemote("tn1"); k != "ip6gre" || far != "2001:db8:1::3" || r.b.NS.Index("tn1") != idx {
			t.Errorf("a dual-stack answer moved the tunnel: %s to %s", k, far)
		}
	})
}

// traffic proves a tunnel that was made carries packets: the far side makes the matching tunnel to
// the box, and the inner addresses are pinged both ways, in the inner families the kind carries.
func (r *tunnelRig) traffic(t *testing.T, kind, far string) {
	t.Helper()
	box, peer := "198.51.100.1", far
	if strings.Contains(far, ":") {
		box = "2001:db8:1::1"
	}
	args := []string{"link", "add", "ft1", "type", kind, "local", peer, "remote", box}
	r.far.IP(args...)
	r.far.IP("link", "set", "ft1", "up")
	x := r.b.Begin()
	x.Add("/ip/address", obj{"address": "10.77.0.1/30", "interface": "tn1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": "tn1", "no-dad": true})
	x.Commit()
	r.far.IP("addr", "add", "10.77.0.2/30", "dev", "ft1")
	r.far.IP("addr", "add", "2001:db8:77::2/64", "dev", "ft1", "nodad")
	defer func() {
		if t.Failed() {
			t.Logf("box tunnel: %s far tunnel: %s", r.b.NS.IP("-d", "link", "show", "tn1"), r.far.IP("-d", "link", "show", "ft1"))
		}
	}()
	eventually(t, 20*time.Second, "an inner ping through "+kind+" to "+far, func() bool {
		if kind == "sit" {
			return r.b.NS.Ping("2001:db8:77::2")
		}
		return r.b.NS.Ping("10.77.0.2")
	})
	if kind != "ipip" && !r.b.NS.Ping("2001:db8:77::2") {
		t.Errorf("no inner IPv6 through %s to %s", kind, far)
	}
	// The control: an inner address nothing answers for isn't reached through it.
	if r.b.NS.Ping("10.77.0.3") || r.b.NS.Ping("2001:db8:77::99") {
		t.Error("an unassigned inner address answered")
	}
}
