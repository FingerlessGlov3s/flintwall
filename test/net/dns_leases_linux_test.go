//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Names from leases (A-421, A-305), T-DNS-13 to T-DNS-15. The clients are busybox's udhcpc and
// udhcpc6 in a namespace, the questions are dig's, and the expected names come from the test's own
// table of who has which address, never from the product's lease table.

const (
	leaseDomain = "lan.example.net"
	leaseBox4   = "192.0.2.1"
	leaseBox6   = "2001:db8:0:100::1"
	leaseAsk6   = "2001:db8:0:100::250"
)

type leaseLab struct {
	*dhcpLAN
	dnsDir string
	mac    string
	netID  string
	// resolv is the box's own resolv.conf, which the core writes.
	resolv string
}

// newLeaseLab is a box with both DHCP servers and the resolver on the LAN cable, and one client
// namespace. hold is neighbour-aaaa-hold.
func newLeaseLab(t *testing.T, hold string, v4 obj, more func(l *leaseLab, x *Tx)) *leaseLab {
	t.Helper()
	return newLeaseLabWith(t, hold, v4, nil, more)
}

// newLeaseLabWith is newLeaseLab with pre run before the box starts, for more cables.
func newLeaseLabWith(t *testing.T, hold string, v4 obj, pre func(l *leaseLab), more func(l *leaseLab, x *Tx)) *leaseLab {
	t.Helper()
	l := &leaseLab{dhcpLAN: newDHCPLAN(t, false)}
	l.dnsDir = withDNS(t, l.b)
	l.resolv = filepath.Join(l.b.dir, "resolv.conf")
	l.b.Args = append(l.b.Args, "--resolv-conf", l.resolv)
	if _, err := exec.LookPath("python3"); err != nil && os.Getenv("FLINTWALL_NETTEST") == "1" {
		t.Fatal("python3 isn't installed, and the registration client is written in it")
	}
	if pre != nil {
		pre(l)
	}
	l.b.Start()
	l.mac = strings.ToLower(l.lan.LinkJSON("c0")["address"].(string))
	// The questions come from a macvlan on the client's cable: another MAC, so another host, with
	// addresses of its own while c0 has only what DHCP gives it.
	l.lan.IP("link", "add", "q0", "link", "c0", "type", "macvlan", "mode", "bridge")
	l.lan.IP("link", "set", "q0", "up")
	l.lan.IP("addr", "add", "192.0.2.250/24", "dev", "q0")
	l.lan.IP("-6", "addr", "add", leaseAsk6+"/64", "dev", "q0", "nodad")
	l.lan.IP("link", "set", "c0", "up")
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": leaseBox4 + "/24", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": leaseBox6 + "/64", "interface": "lan0", "no-dad": true})
	x.Add("/ip/pool", obj{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.149"}})
	net := obj{"address": "192.0.2.0/24", "domain": leaseDomain, "dns-server": []any{"self"}}
	for k, v := range v4 {
		net[k] = v
	}
	l.netID = x.Add("/ip/dhcp-server/network", net)
	x.Add("/ip/dhcp-server", obj{"name": "lan", "interface": "lan0", "address-pool": "lanpool", "lease-time": "10m"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true, "address-prefixes": "global",
		"domain-search": []any{leaseDomain}, "address-range": "::1000-::1fff"})
	x.Set("/ip/dns", "", obj{"servers": []any{"198.51.100.53"}, "listen-address": []any{leaseBox4, leaseBox6}, "dnssec": false,
		"neighbour-aaaa-hold": hold})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "192.0.2.0/24", "action": "allow"})
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:0:100::/64", "action": "allow"})
	if more != nil {
		more(l, x)
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s\n%s", r, l.b.Log())
	}
	l.lan.Run("sysctl", "-w", "net.ipv6.conf.c0.accept_dad=0")
	return l
}

// ask is dig at the box over a family, from the client namespace.
func (l *leaseLab) ask(t *testing.T, v int, name, qtype string) answer {
	t.Helper()
	server, src := leaseBox4, "192.0.2.250"
	if v == 6 {
		server, src = leaseBox6, leaseAsk6
	}
	return dig(t, l.lan, server, name, qtype, "-b", src)
}

// wantA waits for an answer, and fails with what dig said.
func (l *leaseLab) eventuallyAnswers(t *testing.T, v int, name, qtype, want string) {
	t.Helper()
	var got answer
	eventually(t, 15*time.Second, name+" "+qtype+" to be "+want, func() bool {
		got = l.ask(t, v, name, qtype)
		return got.status == "NOERROR" && got.has(want)
	})
}

// eventuallyGone waits for the name to stop answering: NXDOMAIN from the static zone, or no data.
func (l *leaseLab) eventuallyGone(t *testing.T, v int, name, qtype string) {
	t.Helper()
	var got answer
	eventually(t, 15*time.Second, name+" "+qtype+" to be gone", func() bool {
		got = l.ask(t, v, name, qtype)
		return got.status == "NXDOMAIN" || got.status == "NOERROR" && len(got.records) == 0
	})
}

// ttlOf is the TTL dig printed for a name's first record of a type, from its raw output.
func ttlOf(a answer, name, qtype string) int {
	for _, line := range strings.Split(a.raw, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && strings.EqualFold(strings.TrimSuffix(f[0], "."), strings.TrimSuffix(name, ".")) && f[2] == "IN" && f[3] == qtype {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return -1
}

// neighbourTable is the box's own IPv6 neighbour table for the LAN cable, read with ip.
func (l *leaseLab) neighbourTable() string { return l.b.NS.IP("-6", "neigh", "show", "dev", "lan0") }

// eventuallyAAAA waits for the AAAA records of a name to be exactly want.
// On failure it prints what the name answered last and the box's neighbour table.
func (l *leaseLab) eventuallyAAAA(t *testing.T, name string, want ...string) {
	t.Helper()
	var got answer
	until(t, 40*time.Second, name+" AAAA to be "+strings.Join(want, ","), func() (bool, string) {
		got = l.ask(t, 6, name, "AAAA")
		ok := got.status == "NOERROR" && len(got.records) == len(want)
		for _, w := range want {
			ok = ok && got.has(w)
		}
		return ok, fmt.Sprintf("answered %s %v; the box's table:\n%s", got.status, got.records, l.neighbourTable())
	})
}

// step logs the box's neighbour table and what a name answers, at a step of a test.
func (l *leaseLab) step(t *testing.T, what, name string) {
	t.Helper()
	got := l.ask(t, 6, name, "AAAA")
	t.Logf("%s: %s AAAA %s %v; the box's table:\n%s", what, name, got.status, got.records, l.neighbourTable())
}

// eventuallyNot waits until an answer no longer holds a record. For a reverse name the status may
// be anything: the reverse zone is transparent, so what the box doesn't hold goes upstream.
func (l *leaseLab) eventuallyNot(t *testing.T, v int, name, qtype, record string) {
	t.Helper()
	eventually(t, 20*time.Second, name+" "+qtype+" to lose "+record, func() bool {
		return !l.ask(t, v, name, qtype).has(record)
	})
}

// commit commits and stops the test if the change wasn't applied.
func (l *leaseLab) commit(t *testing.T, x *Tx) {
	t.Helper()
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s\n%s", r, l.b.Log())
	}
}

// active is a lease's row in a family's active view, or nil.
func (l *leaseLab) active(v int, addr string) obj {
	path := "/rest/ip/dhcp-server/active"
	if v == 6 {
		path = "/rest/ipv6/dhcp-server/active"
	}
	for _, r := range l.b.Rows(path) {
		if r["address"] == addr {
			return r
		}
	}
	return nil
}

// fileID is a file's inode and modification time, read from the kernel: a rewrite (a new file
// renamed over it) changes the inode.
type fileID struct {
	ino   uint64
	mtime int64
}

func (l *leaseLab) leaseFileID(t *testing.T) fileID {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(l.dnsDir, "leases.conf"), &st); err != nil {
		t.Fatalf("leases.conf: %v", err)
	}
	return fileID{uint64(st.Ino), st.Mtim.Nano()}
}

// reverse4 and reverse6 are written here, not taken from the product.
func reverse4(a string) string {
	p := strings.Split(a, ".")
	return fmt.Sprintf("%s.%s.%s.%s.in-addr.arpa", p[3], p[2], p[1], p[0])
}

func reverse6(a string) string {
	addr := netip.MustParseAddr(a).As16()
	var n []string
	for i := 15; i >= 0; i-- {
		n = append(n, fmt.Sprintf("%x", addr[i]&0xf), fmt.Sprintf("%x", addr[i]>>4))
	}
	return strings.Join(n, ".") + ".ip6.arpa"
}

// dhcpClient is udhcpc kept running, so that ending it releases the lease: a real client's ending.
type dhcpClient struct {
	cmd *exec.Cmd
	env string
	t   *testing.T
}

func (l *leaseLab) startClient4(t *testing.T, name string) (*dhcpClient, string) {
	t.Helper()
	return l.startClientOn(t, "c0", name)
}

func (l *leaseLab) startClientOn(t *testing.T, dev, name string) (*dhcpClient, string) {
	t.Helper()
	return l.startClientIn(t, l.lan, dev, name)
}

// startClientIn is udhcpc in any namespace on the box's cables, with more of udhcpc's flags.
func (l *leaseLab) startClientIn(t *testing.T, ns *NS, dev, name string, extra ...string) (*dhcpClient, string) {
	t.Helper()
	out := filepath.Join(l.dir, fmt.Sprintf("client4-%d.env", time.Now().UnixNano()))
	script := filepath.Join(l.dir, "keep.sh")
	// The address is put on the interface, as a real client's script does: busybox sends its release
	// from that address, and cannot without it.
	os.WriteFile(script, []byte("#!/bin/sh\n[ \"$1\" = bound ] || exit 0\nip addr add $ip/$mask dev $interface\nenv > "+out+".tmp\nmv "+out+".tmp "+out+"\n"), 0o755)
	args := []string{"netns", "exec", ns.Name, "busybox", "udhcpc", "-i", dev, "-f", "-R", "-s", script}
	if name != "" {
		args = append(args, "-x", "hostname:"+name)
	}
	args = append(args, extra...)
	c := exec.Command("ip", args...)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	cl := &dhcpClient{cmd: c, env: out, t: t}
	t.Cleanup(func() { cl.release() })
	var ip string
	eventually(t, 15*time.Second, "the client to be bound", func() bool {
		b, err := os.ReadFile(out)
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				ip = v
			}
		}
		return ip != ""
	})
	return cl, ip
}

// release ends the client, which sends its DHCPRELEASE as it goes.
func (c *dhcpClient) release() {
	if c.cmd.Process != nil && c.cmd.ProcessState == nil {
		c.cmd.Process.Signal(syscall.SIGTERM)
		c.cmd.Wait()
	}
}

// registerAddress sends RFC 9686's ADDR-REG-INFORM from addr, with a DUID-LL for mac, as a host that
// made an address for itself does.
func (l *leaseLab) registerAddress(t *testing.T, addr string) {
	t.Helper()
	l.registerAddressFrom(t, "c0", l.mac, addr)
}

// registerAddressFrom is registerAddress from another interface of the client namespace, as the
// host with that MAC.
func (l *leaseLab) registerAddressFrom(t *testing.T, dev, mac, addr string) {
	t.Helper()
	l.registerIn(t, l.lan, dev, mac, addr)
}

// registerIn sends the registration from any namespace on the box's cables, with a DUID-LL for mac,
// which need not be the interface's own: a host can claim any.
func (l *leaseLab) registerIn(t *testing.T, ns *NS, dev, mac, addr string) {
	t.Helper()
	ns.IP("-6", "addr", "add", addr+"/64", "dev", dev, "nodad")
	py := fmt.Sprintf(`
import socket, struct
addr = %q
mac = bytes.fromhex(%q.replace(":", ""))
duid = b"\x00\x03\x00\x01" + mac
a = socket.inet_pton(socket.AF_INET6, addr)
cid = struct.pack("!HH", 1, len(duid)) + duid
ia = struct.pack("!HH", 5, 24) + a + struct.pack("!II", 3600, 7200)
msg = bytes([36]) + b"\x01\x02\x03" + cid + ia
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, 546))
idx = socket.if_nametoindex(%q)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
s.sendto(msg, ("ff02::1:2", 547, 0, idx))
s.settimeout(3)
try:
    d = s.recvfrom(2048)[0]
    print("reply", d[0])
except Exception as e:
    print("noreply", e)
`, addr, mac, dev)
	out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", py).CombinedOutput()
	if err != nil {
		t.Fatalf("registering %s: %v\n%s", addr, err, out)
	}
	t.Logf("registering %s: %s", addr, strings.TrimSpace(string(out)))
}

// T-DNS-13: a lease gives its name. A client's DHCPv4 lease puts its name under the network's
// domain as an A record and a PTR, read with dig over IPv4 and over IPv6 (the resolver listens on
// both), and the name is gone once the client has released the lease. The controls: the name
// answers nothing before the lease, another name in the zone answers NXDOMAIN while this one
// answers, and a network with dns-register=none registers nothing for the same client. A static
// lease's host-name beats the client's own. The box's own name is registered (register-self).
func TestDNSLeaseNamesV4(t *testing.T) {
	l := newLeaseLab(t, "1h", nil, nil)
	name := "laptop1." + leaseDomain
	for _, v := range []int{4, 6} {
		if got := l.ask(t, v, name, "A"); got.status != "NXDOMAIN" {
			t.Fatalf("before any lease, over IPv%d: %s %v\n%s", v, got.status, got.records, got.raw)
		}
	}
	cl, ip := l.startClient4(t, "Laptop1")
	for _, v := range []int{4, 6} {
		l.eventuallyAnswers(t, v, name, "A", ip)
		if got := l.ask(t, v, "nobody."+leaseDomain, "A"); got.status != "NXDOMAIN" {
			t.Errorf("over IPv%d another name in the zone: %s %v", v, got.status, got.records)
		}
	}
	l.eventuallyAnswers(t, 4, reverse4(ip), "PTR", name+".")
	// A-530: the reverse zone is private space (the documentation range, which unbound keeps local
	// as it does RFC 1918's), so an address the box holds no name for is NXDOMAIN from the box, not
	// sent upstream, where it would be SERVFAIL here. The lease's PTR beside it is the control.
	for _, v := range []int{4, 6} {
		if got := l.ask(t, v, reverse4("192.0.2.149"), "PTR"); got.status != "NXDOMAIN" {
			t.Errorf("over IPv%d, a private address with no lease: %s %v", v, got.status, got.records)
		}
	}
	// The box's own name, at its address on the network.
	l.eventuallyAnswers(t, 4, "flintwall."+leaseDomain, "A", leaseBox4)
	// Status names the record.
	var row obj
	eventually(t, 10*time.Second, "dns-name on the active lease", func() bool {
		for _, r := range l.b.Rows("/rest/ip/dhcp-server/active") {
			if r["address"] == ip {
				row = r
			}
		}
		return row != nil && row["dns-name"] == name
	})
	if row["dns-state"] != "registered" {
		t.Errorf("dns-state is %v", row["dns-state"])
	}
	if st := l.b.Status("/ip/dhcp-server/network", l.netID); num(st["registered-names"]) != 2 || num(st["name-conflicts"]) != 0 {
		t.Errorf("network status: %v", st)
	}
	// With nothing changing, nothing is rewritten: over several of the registrar's two-second
	// passes leases.conf keeps its inode and time, so unbound isn't reloaded for nothing. The
	// release below, which must rewrite it, is the control.
	before := l.leaseFileID(t)
	time.Sleep(7 * time.Second)
	if after := l.leaseFileID(t); after != before {
		t.Errorf("leases.conf was rewritten with no lease changing: %+v, then %+v", before, after)
	}
	// The lease ends: the client releases it.
	cl.release()
	l.eventuallyGone(t, 4, name, "A")
	if after := l.leaseFileID(t); after == before {
		t.Errorf("the release took the name and leases.conf is as it was: %+v", after)
	}
	l.eventuallyNot(t, 4, reverse4(ip), "PTR", name+".")
	if got := l.ask(t, 4, "flintwall."+leaseDomain, "A"); !got.has(leaseBox4) {
		t.Errorf("the box's own name went with the lease: %s %v", got.status, got.records)
	}

	// dns-ptr=no keeps the A and drops the PTR; dns-register=none drops everything.
	x := l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"dns-ptr": false})
	x.commitAcked()
	cl, ip = l.startClient4(t, "Laptop1")
	l.eventuallyAnswers(t, 4, name, "A", ip)
	if got := l.ask(t, 4, reverse4(ip), "PTR"); got.has(name + ".") {
		t.Errorf("dns-ptr=no and still a PTR: %v", got.records)
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"dns-register": "none"})
	x.commitAcked()
	l.eventuallyNot(t, 4, name, "A", ip)
	cl.release()

	// A static lease's host-name beats the name the client sent. Kea gives a reservation's
	// host-name to a lease it makes, so the lease table holds the client's own name against a
	// static lease's only when the host-name is set after the lease is bound: first the static
	// lease has none and the client's name is registered, the control, then it gets one while the
	// client keeps its lease.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"dns-register": "all", "dns-ptr": true})
	static := x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": l.mac, "address": "192.0.2.50"})
	l.commit(t, x)
	cl, ip = l.startClient4(t, "Laptop1")
	if ip != "192.0.2.50" {
		t.Fatalf("the static lease gave %s", ip)
	}
	l.eventuallyAnswers(t, 4, name, "A", ip)
	if r := l.active(4, ip); r != nil {
		t.Logf("the lease's host-name in the table before the static lease has one: %q", fmt.Sprint(r["host-name"]))
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/lease", static, obj{"host-name": "printer"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 4, "printer."+leaseDomain, "A", ip)
	l.eventuallyGone(t, 4, name, "A")
	// The lease table still has the client's name, so the two names really differed.
	row = l.active(4, ip)
	t.Logf("the lease's host-name in the table after: %q", fmt.Sprint(row["host-name"]))
	sent, _, _ := strings.Cut(fmt.Sprint(row["host-name"]), ".")
	if !strings.EqualFold(sent, "laptop1") {
		t.Errorf("the lease's host-name is %v, not the client's: this step can't tell the two names apart", row["host-name"])
	}
	if row["dns-name"] != "printer."+leaseDomain {
		t.Errorf("dns-name is %v", row["dns-name"])
	}
	// The static lease's dns-register=no takes its name out, and back in is the control.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/lease", static, obj{"dns-register": false})
	x.commitAcked()
	l.eventuallyNot(t, 4, "printer."+leaseDomain, "A", ip)
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/lease", static, obj{"dns-register": true})
	x.commitAcked()
	l.eventuallyAnswers(t, 4, "printer."+leaseDomain, "A", ip)
	// register-self=no takes the box's own name out and leaves the lease's.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"register-self": false})
	x.commitAcked()
	l.eventuallyNot(t, 4, "flintwall."+leaseDomain, "A", leaseBox4)
	l.eventuallyAnswers(t, 4, "printer."+leaseDomain, "A", ip)
	// transparent lets a name the box doesn't hold go upstream; static answers it NXDOMAIN.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"dns-zone-type": "transparent"})
	x.commitAcked()
	eventually(t, 15*time.Second, "an unknown name to leave the box", func() bool {
		return l.ask(t, 4, "nobody."+leaseDomain, "A").status != "NXDOMAIN"
	})
	l.eventuallyAnswers(t, 4, "printer."+leaseDomain, "A", ip)
	cl.release()
	l.eventuallyNot(t, 4, "printer."+leaseDomain, "A", ip)
}

// T-DNS-14: DHCPv6 and RFC 9686. A DHCPv6 lease for a host with a static lease gives an AAAA and a
// PTR in the server's first domain-search, under the static lease's host-name, not the name the
// client sent, and a host-name changed while the lease is held renames it at once; an address the
// host made for itself and registered with ADDR-REG-INFORM gives one too, under the same host's
// name. Neither is there before it happened, and with address-registration off a registration is
// not taken. IPv6 only: T-DNS-13 is IPv4.
func TestDNSLeaseNamesV6(t *testing.T) {
	var static6 string
	l := newLeaseLab(t, "1h", nil, func(l *leaseLab, x *Tx) {
		static6 = x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "mac-address": l.mac, "host-name": "v6host"})
	})
	name := "v6host." + leaseDomain
	for _, v := range []int{4, 6} {
		if got := l.ask(t, v, name, "AAAA"); got.status != "NXDOMAIN" {
			t.Fatalf("before any lease, over IPv%d: %s %v", v, got.status, got.records)
		}
	}
	// The client sends a name of its own, laptop6, in option 39 (client FQDN: no flags, one label).
	// If this udhcpc6 can't send it, the client sends none, which the log says; the rename below
	// tells the two names apart either way.
	var env map[string]string
	fqdn := []string{"-x", "0x27:00076c6170746f7036"}
	eventually(t, 30*time.Second, "an address from DHCPv6", func() bool {
		env = l.client6(t, l.lan, "c0", fqdn...)
		if env["ipv6"] == "" && fqdn != nil {
			t.Logf("udhcpc6 sending option 39 got no address (%s): asking without it", env["error"])
			fqdn = nil
		}
		return env["ipv6"] != ""
	})
	addr := netip.MustParseAddr(env["ipv6"]).String()
	for _, v := range []int{4, 6} {
		l.eventuallyAnswers(t, v, name, "AAAA", addr)
	}
	l.eventuallyAnswers(t, 6, reverse6(addr), "PTR", name+".")
	// A-530: the /64's reverse zone is the box's, so an address in it with no lease is NXDOMAIN
	// from the box over both families, beside the lease's PTR.
	for _, v := range []int{4, 6} {
		if got := l.ask(t, v, reverse6("2001:db8:0:100::dead"), "PTR"); got.status != "NXDOMAIN" {
			t.Errorf("over IPv%d, an address with no lease: %s %v", v, got.status, got.records)
		}
	}
	var row obj
	eventually(t, 10*time.Second, "dns-name on the active DHCPv6 lease", func() bool {
		row = l.active(6, addr)
		return row != nil && row["dns-name"] == name
	})
	t.Logf("the DHCPv6 lease's host-name in the table: %q, option 39 sent: %v", row["host-name"], fqdn != nil)
	if got := l.ask(t, 6, "laptop6."+leaseDomain, "AAAA"); got.has(addr) {
		t.Errorf("the client's own name is registered over the static lease's: %v", got.records)
	}

	// The static lease's host-name changes while the lease is held. Kea's lease keeps what it had
	// (the client's name, the old host-name or none), so the table's name is not the static
	// lease's: the new name answers at once and the old one goes. Then back, the control.
	x := l.b.Begin()
	x.Set("/ipv6/dhcp-server/lease", static6, obj{"host-name": "v6renamed"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, "v6renamed."+leaseDomain, "AAAA", addr)
	l.eventuallyNot(t, 6, name, "AAAA", addr)
	row = l.active(6, addr)
	t.Logf("the DHCPv6 lease's host-name in the table after the rename: %q (before it: v6host)", fmt.Sprint(row["host-name"]))
	if row == nil || strings.HasPrefix(fmt.Sprint(row["host-name"]), "v6renamed") {
		t.Errorf("the lease table took the new host-name (%v): this step can't tell the names apart", row)
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server/lease", static6, obj{"host-name": "v6host"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, name, "AAAA", addr)
	l.eventuallyNot(t, 6, "v6renamed."+leaseDomain, "AAAA", addr)

	// dns-register=no on the static lease takes its name out, and back in is the control.
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server/lease", static6, obj{"dns-register": false})
	x.commitAcked()
	l.eventuallyNot(t, 6, name, "AAAA", addr)
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server/lease", static6, obj{"dns-register": true})
	x.commitAcked()
	l.eventuallyAnswers(t, 6, name, "AAAA", addr)

	// An address the host made for itself, registered: its AAAA and PTR, under the host's name.
	own := "2001:db8:0:100::beef"
	if got := l.ask(t, 6, name, "AAAA"); got.has(own) {
		t.Fatalf("the address is in DNS before it was registered: %v", got.records)
	}
	l.registerAddress(t, own)
	l.eventuallyAnswers(t, 6, name, "AAAA", own)
	l.eventuallyAnswers(t, 6, reverse6(own), "PTR", name+".")
	if got := l.ask(t, 6, name, "AAAA"); !got.has(addr) {
		t.Errorf("the leased address went when the registered one arrived: %v", got.records)
	}
	var reg obj
	for _, r := range l.b.Rows("/rest/ipv6/dhcp-server/active") {
		if r["address"] == own {
			reg = r
		}
	}
	if reg == nil || reg["dns-name"] != name || reg["dns-state"] != "registered" {
		t.Errorf("the registered address's status: %v", reg)
	}

	// With address-registration off no registration is taken, so no name appears for a second one.
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server", "lan6", obj{"address-registration": false})
	x.commitAcked()
	second := "2001:db8:0:100::cafe"
	l.registerAddress(t, second)
	time.Sleep(3 * time.Second)
	// The leased address is the control: it still answers, and the registered ones don't.
	got := l.ask(t, 6, name, "AAAA")
	if !got.has(addr) {
		t.Errorf("the leased address went with address-registration off: %v", got.records)
	}
	if got.has(second) || got.has(own) {
		t.Errorf("a registered address is named with address-registration off: %v", got.records)
	}
}

// T-DNS-17: a registered address takes its host's name (A-485). The host has no static DHCPv6
// lease, so the name comes from its other leases, by the MAC in the registration's DUID-LL: first
// the name its DHCPv4 client sent, then its static IPv4 lease's host-name. ignore-client-names on
// the IPv4 network holds for the registration too, and the static IPv4 lease's dns-register=no
// keeps it out; each is undone or followed by its control. A second host on the cable registering
// an address, with no lease, gets no name. AAAA and PTR from IPv4 names; the questions go over IPv6.
func TestDNSLeaseNamesRegisteredHost(t *testing.T) {
	l := newLeaseLab(t, "1h", nil, nil)
	name := "laptop1." + leaseDomain
	own, other := "2001:db8:0:100::beef", "2001:db8:0:100::b0b"
	netPath := "/ip/dhcp-server/network"
	cl, ip := l.startClient4(t, "Laptop1")
	l.eventuallyAnswers(t, 4, name, "A", ip)
	if got := l.ask(t, 6, name, "AAAA"); got.has(own) {
		t.Fatalf("the address is named before it was registered: %v", got.records)
	}
	l.registerAddress(t, own)
	l.eventuallyAnswers(t, 6, name, "AAAA", own)
	l.eventuallyAnswers(t, 6, reverse6(own), "PTR", name+".")
	var reg obj
	eventually(t, 10*time.Second, "the registration's row", func() bool {
		reg = l.active(6, own)
		return reg != nil && fmt.Sprint(reg["dns-state"]) != "" && reg["dns-state"] != nil
	})
	if reg["dns-name"] != name || reg["dns-state"] != "registered" || reg["type"] != "registered" {
		// How Kea reported it: the box logs each lease hook for a registration, with its point,
		// query type and state.
		var hooks []string
		for _, line := range strings.Split(l.b.Log(), "\n") {
			if strings.Contains(line, "lease hook") || strings.Contains(line, own) {
				hooks = append(hooks, line)
			}
		}
		t.Errorf("the registered address's row: want dns-name %s, dns-state registered and type registered, got %v, %v and %v: %v\nthe box's log for it:\n%s",
			name, reg["dns-name"], reg["dns-state"], reg["type"], reg, strings.Join(hooks, "\n"))
	}

	// A-531: another host (the macvlan's MAC) registers an address of its own claiming this host's
	// DUID-LL. Its source isn't the host's MAC, so it is named nothing, and the log says so; the
	// honest registration beside it keeps the name.
	spoof := "2001:db8:0:100::bad"
	l.registerAddressFrom(t, "q0", l.mac, spoof)
	var sp obj
	eventually(t, 15*time.Second, "the claimed registration's row", func() bool {
		sp = l.active(6, spoof)
		// A state not yet known is left out of the row, which is not a state.
		st, _ := sp["dns-state"].(string)
		return sp != nil && st != "" && st != "mac-unknown"
	})
	if sp["dns-state"] != "mac-mismatch" || sp["dns-name"] != "" {
		t.Errorf("a registration claiming another host's DUID: %v %v", sp["dns-name"], sp["dns-state"])
	}
	if got := l.ask(t, 6, name, "AAAA"); got.has(spoof) || !got.has(own) {
		t.Errorf("the host's name with a claimed registration: %v", got.records)
	}
	eventually(t, 10*time.Second, "the refusal in the log", func() bool { return strings.Contains(l.b.Log(), spoof+": not named") })

	// Another host, the macvlan's MAC, registers an address of its own: it has no lease, so no name.
	qmac := strings.ToLower(l.lan.LinkJSON("q0")["address"].(string))
	l.registerAddressFrom(t, "q0", qmac, other)
	var o obj
	eventually(t, 10*time.Second, "the other host's registration", func() bool {
		o = l.active(6, other)
		st, _ := o["dns-state"].(string)
		return o != nil && st != ""
	})
	if o["dns-state"] != "no-name" || o["dns-name"] != "" {
		t.Errorf("another host's registration: %v %v", o["dns-name"], o["dns-state"])
	}
	if got := l.ask(t, 6, name, "AAAA"); got.has(other) || !got.has(own) {
		t.Errorf("the host's name: %v", got.records)
	}

	// ignore-client-names on the IPv4 network: the name the client sent is no name for its
	// registration either. Undone, it comes back.
	x := l.b.Begin()
	x.Set(netPath, l.netID, obj{"ignore-client-names": true})
	l.commit(t, x)
	l.eventuallyNot(t, 6, name, "AAAA", own)
	eventually(t, 10*time.Second, "the registration to have no name", func() bool {
		r := l.active(6, own)
		return r != nil && r["dns-state"] == "no-name"
	})
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"ignore-client-names": false})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, name, "AAAA", own)

	// A static IPv4 lease for the host, with a host-name: the registration follows it.
	x = l.b.Begin()
	static := x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": l.mac, "address": "192.0.2.50", "host-name": "nas"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, "nas."+leaseDomain, "AAAA", own)
	l.eventuallyNot(t, 6, name, "AAAA", own)
	// It holds with the host's IPv4 lease gone: the name is the static lease's, not the lease's.
	l.eventuallyAnswers(t, 4, "nas."+leaseDomain, "A", ip)
	cl.release()
	l.eventuallyNot(t, 4, "nas."+leaseDomain, "A", ip)
	if got := l.ask(t, 6, "nas."+leaseDomain, "AAAA"); !got.has(own) {
		t.Errorf("the registration lost the static lease's name with the IPv4 lease: %s %v", got.status, got.records)
	}
	// Its dns-register=no keeps the host's registration out.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/lease", static, obj{"dns-register": false})
	l.commit(t, x)
	l.eventuallyNot(t, 6, "nas."+leaseDomain, "AAAA", own)
	if got := l.ask(t, 6, name, "AAAA"); got.has(own) {
		t.Errorf("with the static lease's dns-register=no the registration took the client's name: %v", got.records)
	}
	eventually(t, 10*time.Second, "the registration to be off", func() bool {
		r := l.active(6, own)
		return r != nil && r["dns-state"] == "off"
	})
}

// T-DNS-15: A-305's second half. For a host with a static IPv4 lease, the global IPv6 addresses the
// neighbour table shows for its MAC are registered under its name, but only once an address has
// been there for neighbour-aaaa-hold, and no more than neighbour-aaaa-max of them. The table is read
// with ip, so the test knows the addresses are there when the box doesn't name them yet; a host on
// another MAC (the macvlan the questions come from) and an address on the same cable with no static
// lease get no name; raising the cap names the next one, an address that leaves the table loses
// its record inside the hold while the others keep theirs, and neighbour-aaaa=no names none. IPv6
// only.
func TestDNSLeaseNamesFromNeighbours(t *testing.T) {
	l := newLeaseLab(t, "8s", nil, func(l *leaseLab, x *Tx) {
		x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": l.mac, "address": "192.0.2.50", "host-name": "nas"})
		x.Set("/ip/dns", "", obj{"neighbour-aaaa-max": 2})
		// Entries stay REACHABLE for an hour after the kernel confirms them, so only the test makes
		// one stale (A-532). It is the product's setting: a sysctl written by hand is put back.
		x.Add("/ip/settings/interface", obj{"interface": "lan0", "arp-timeout": "1h"})
		x.Add("/ipv6/settings/interface", obj{"interface": "lan0", "neighbor-timeout": "1h"})
	})
	name := "nas." + leaseDomain
	g := []string{"2001:db8:0:100::5001", "2001:db8:0:100::5002", "2001:db8:0:100::5003"}
	// The first address, seen by the box now.
	// touch puts an address on the host and has the box confirm it: the hold counts from when the
	// kernel shows it REACHABLE (A-532), so each step waits for that.
	touch := func(a string) {
		t.Helper()
		l.lan.IP("-6", "addr", "replace", a+"/64", "dev", "c0", "nodad")
		until(t, 15*time.Second, a+" REACHABLE in the box's table", func() (bool, string) {
			l.lan.Try("ping", "-6", "-c", "1", "-W", "1", "-I", a, leaseBox6)
			tab := l.neighbourTable()
			for _, line := range strings.Split(tab, "\n") {
				if strings.HasPrefix(line, a+" ") && strings.Contains(line, "REACHABLE") {
					return true, ""
				}
			}
			return false, "the box's table:\n" + tab
		})
	}
	if v := strings.TrimSpace(l.b.NS.Run("sysctl", "-n", "net.ipv6.neigh.lan0.base_reachable_time_ms")); v != "3600000" {
		t.Fatalf("lan0's base_reachable_time_ms is %s, not neighbor-timeout's hour", v)
	}
	touch(g[0])
	l.step(t, "the first address touched", name)
	if !strings.Contains(l.neighbourTable(), g[0]) || !strings.Contains(l.neighbourTable(), l.mac) {
		t.Fatalf("the box's neighbour table doesn't show %s for %s:\n%s", g[0], l.mac, l.neighbourTable())
	}
	if got := l.ask(t, 6, name, "AAAA"); got.has(g[0]) {
		t.Fatalf("named before the hold time: %v", got.records)
	}
	// Each step waits for the table's state, not for a time (DNS-NEIGHBOURS-FLAKE-1): the answer is exactly
	// the addresses past their hold, so a slow poll cannot miss the window in which only the first is named.
	// The first is past its hold, and the others are not touched yet.
	l.eventuallyAAAA(t, name, g[0])
	l.eventuallyNot(t, 6, reverse6(g[0]), "PTR", "never")
	l.eventuallyAnswers(t, 6, reverse6(g[0]), "PTR", name+".")
	// The second is touched now and is not named until its own hold is up (the control), then it is.
	touch(g[1])
	if got := l.ask(t, 6, name, "AAAA"); got.has(g[1]) {
		t.Fatalf("%s named before its hold time: %v", g[1], got.records)
	}
	l.eventuallyAAAA(t, name, g[0], g[1])
	// The third is touched, and past its hold too the cap keeps it out.
	touch(g[2])
	l.step(t, "all three touched", name)
	time.Sleep(12 * time.Second)
	if got := l.ask(t, 6, name, "AAAA"); got.has(g[2]) || len(got.records) != 2 {
		t.Errorf("past the cap: %v; the box's table:\n%s", got.records, l.neighbourTable())
	}
	l.step(t, "past the cap", name)
	// The host on another MAC, with an address in the table, is not named.
	if !strings.Contains(l.neighbourTable(), leaseAsk6) {
		t.Errorf("the other host isn't in the table:\n%s", l.neighbourTable())
	}
	if got := l.ask(t, 6, name, "AAAA"); got.has(leaseAsk6) {
		t.Errorf("a host with no static lease is named: %v", got.records)
	}
	// The control: raise the cap and the third is named.
	x := l.b.Begin()
	x.Set("/ip/dns", "", obj{"neighbour-aaaa-max": 3})
	x.commitAcked()
	l.eventuallyAAAA(t, name, g[0], g[1], g[2])
	// The host drops the third and the box's table loses it: its record goes at the next pass, well
	// inside the 8-second hold for which the address is remembered, and the other two stay.
	l.lan.IP("-6", "addr", "del", g[2]+"/64", "dev", "c0")
	if out, err := l.b.NS.Try("ip", "-6", "neigh", "del", g[2], "dev", "lan0"); err != nil {
		t.Fatalf("taking %s out of the box's table: %v %s", g[2], err, out)
	}
	t.Logf("the box's table now:\n%s", l.neighbourTable())
	dropped := time.Now()
	l.eventuallyAAAA(t, name, g[0], g[1])
	if d := time.Since(dropped); d > 5*time.Second {
		t.Errorf("%s was named for %s after it left the table: it waited for the hold, not the table", g[2], d.Round(time.Second))
	}
	// A-532: the second goes STALE, last confirmed longer ago than the 8-second hold. The table
	// still shows it, but it isn't in use, so it loses its name; the first, REACHABLE, keeps its own.
	// Confirmed again, it is named again.
	l.b.NS.Run("ip", "-6", "neigh", "change", g[1], "lladdr", l.mac, "nud", "stale", "dev", "lan0")
	if tab := l.neighbourTable(); !strings.Contains(tab, g[1]) || !strings.Contains(tab, "STALE") {
		t.Fatalf("%s isn't stale in the box's table:\n%s", g[1], tab)
	}
	t.Logf("the box's table with %s stale:\n%s", g[1], l.neighbourTable())
	l.eventuallyAAAA(t, name, g[0])
	touch(g[1])
	l.eventuallyAAAA(t, name, g[0], g[1])
	// And off names none.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"neighbour-aaaa": false})
	x.commitAcked()
	l.eventuallyNot(t, 6, name, "AAAA", g[0])
	for _, a := range g {
		if got := l.ask(t, 6, name, "AAAA"); got.has(a) {
			t.Errorf("%s is named with neighbour-aaaa off", a)
		}
	}
}

// T-DNS-16: conflicts and the knobs on the network, IPv4. A static record at a lease's name wins and
// the lease says so; the same record with the lease's own address is shadowed and still resolves; a
// static lease's name is not taken by another client; the first client to bind a name keeps it; a
// client's name is made safe (a dot and a space), and a refused one (wpad) is not registered;
// static-only leaves a dynamic lease out, generate-names names a client that sent none,
// ignore-client-names drops what it sent, and dns-ttl-max caps the TTL. Each has its control.
func TestDNSLeaseNamesConflicts(t *testing.T) {
	l := newLeaseLab(t, "1h", nil, nil)
	name := "laptop1." + leaseDomain
	netPath := "/ip/dhcp-server/network"
	state := func(ip string) obj {
		for _, r := range l.b.Rows("/rest/ip/dhcp-server/active") {
			if r["address"] == ip {
				return r
			}
		}
		return nil
	}
	// wait is the first state the lease's row shows. The box shows a state only for the binding it
	// was decided for, so this is never the previous client's at the same address. The row is logged.
	// dump is the lease table as the box shows it and the bindings it kept, for a failure: a lease
	// missing from the table, or one bound later than it was, shows here.
	dump := func() {
		for _, r := range l.b.Rows("/rest/ip/dhcp-server/active") {
			t.Logf("  lease row: %v mac %v age %v last-seen %v dns-state %v status %v", r["address"], r["active-mac-address"], r["age"], r["last-seen"], r["dns-state"], r["status"])
		}
		for _, r := range l.b.Rows("/rest/ip/dhcp-server/lease-history") {
			t.Logf("  history: %v mac %v host %v start %v end %v %v", r["address"], r["mac-address"], r["host-name"], r["start"], r["end"], r["end-reason"])
		}
	}
	wait := func(ip, what string) obj {
		var r obj
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && (r == nil || r["dns-state"] == nil || r["dns-state"] == "") {
			r = state(ip)
			time.Sleep(25 * time.Millisecond)
		}
		if r == nil || r["dns-state"] == nil || r["dns-state"] == "" {
			dump()
			t.Fatalf("%s: no state for %s within 10s: %v", what, ip, r)
		}
		t.Logf("%s: the row: dns-name %v, dns-state %v, host-name %v, mac %v", what, r["dns-name"], r["dns-state"], r["host-name"], r["active-mac-address"])
		return r
	}

	// A static record with another address holds the name: the control is the name resolving without it.
	cl, ip := l.startClient4(t, "laptop1")
	l.eventuallyAnswers(t, 4, name, "A", ip)
	x := l.b.Begin()
	rec := x.Add("/ip/dns/static", obj{"name": name, "type": "A", "address": "198.51.100.77"})
	x.commitAcked()
	l.eventuallyAnswers(t, 4, name, "A", "198.51.100.77")
	if got := l.ask(t, 4, name, "A"); got.has(ip) || len(got.records) != 1 {
		t.Errorf("the lease took the name from a static record: %v", got.records)
	}
	if r := wait(ip, "conflict-static"); r["dns-state"] != "conflict-static" {
		t.Errorf("the lease says %v", r["dns-state"])
	}
	eventually(t, 15*time.Second, "the conflict alarm", func() bool {
		for _, a := range l.b.alarms() {
			if strings.HasPrefix(a, "dns.lease-name.conflict:") { // one for the network, with the names in its detail
				return true
			}
		}
		return false
	})
	if st := l.b.Status("/ip/dns/static", rec); !strings.Contains(fmt.Sprint(st["shadows-leases"]), ip) {
		t.Errorf("the static record's shadows-leases: %v", st["shadows-leases"])
	}
	l.eventuallyAnswers(t, 4, name, "A", "198.51.100.77")
	// The record says the lease's own address: shadowed, and the name resolves to it.
	x = l.b.Begin()
	x.Set("/ip/dns/static", rec, obj{"address": ip})
	x.commitAcked()
	l.eventuallyAnswers(t, 4, name, "A", ip)
	if r := wait(ip, "shadowed"); r["dns-state"] != "shadowed" {
		t.Errorf("the lease says %v", r["dns-state"])
	}
	// The record gone: the lease has the name again.
	x = l.b.Begin()
	x.Del("/ip/dns/static", rec)
	x.commitAcked()
	eventually(t, 15*time.Second, "registered again", func() bool { r := state(ip); return r != nil && r["dns-state"] == "registered" })
	l.eventuallyAnswers(t, 4, name, "A", ip)

	// The TTL is capped by dns-ttl-max, and is the lease time (600s) without it.
	if got := l.ask(t, 4, name, "A"); ttlOf(got, name, "A") < 0 || ttlOf(got, name, "A") > 600 {
		t.Errorf("TTL without a cap: %d\n%s", ttlOf(got, name, "A"), got.raw)
	}
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"dns-ttl-max": "30s"})
	x.commitAcked()
	eventually(t, 15*time.Second, "the capped TTL", func() bool {
		got := l.ask(t, 4, name, "A")
		return got.has(ip) && ttlOf(got, name, "A") >= 0 && ttlOf(got, name, "A") <= 30
	})
	cl.release()

	// A name made safe, and one that is refused.
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"dns-ttl-max": "unlimited"})
	x.commitAcked()
	cl, ip = l.startClient4(t, "Guest-PHONE.local")
	l.eventuallyAnswers(t, 4, "guest-phone."+leaseDomain, "A", ip)
	cl.release()
	cl, ip = l.startClient4(t, "wpad")
	if r := wait(ip, "invalid-name"); r["dns-state"] != "invalid-name" || r["dns-name"] != "" {
		t.Errorf("wpad: %v %v", r["dns-state"], r["dns-name"])
	}
	if got := l.ask(t, 4, "wpad."+leaseDomain, "A"); got.has(ip) {
		t.Errorf("wpad is registered: %v", got.records)
	}
	cl.release()

	// No name from the client: nothing, then generate-names makes one from the MAC.
	cl, ip = l.startClient4(t, "")
	if r := wait(ip, "no-name"); r["dns-state"] != "no-name" {
		t.Errorf("a client with no name: %v", r["dns-state"])
	}
	generated := "host-" + strings.ReplaceAll(l.mac, ":", "") + "." + leaseDomain
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"generate-names": true})
	x.commitAcked()
	l.eventuallyAnswers(t, 4, generated, "A", ip)
	cl.release()

	// ignore-client-names drops the client's own name and falls to the generated one.
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"ignore-client-names": true})
	x.commitAcked()
	cl, ip = l.startClient4(t, "laptop1")
	l.eventuallyAnswers(t, 4, generated, "A", ip)
	if got := l.ask(t, 4, name, "A"); got.has(ip) {
		t.Errorf("the client's name is used with ignore-client-names: %v", got.records)
	}
	// static-only leaves a dynamic lease out.
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"ignore-client-names": false, "dns-register": "static-only"})
	x.commitAcked()
	l.eventuallyNot(t, 4, generated, "A", ip)
	if r := wait(ip, "off"); r["dns-state"] != "off" {
		t.Errorf("static-only and a dynamic lease: %v", r["dns-state"])
	}
	cl.release()

	// Two clients, one name: the first keeps it. A second MAC is a second namespace on the cable.
	x = l.b.Begin()
	x.Set(netPath, l.netID, obj{"dns-register": "all"})
	x.commitAcked()
	cl, ip = l.startClient4(t, "twin")
	l.eventuallyAnswers(t, 4, "twin."+leaseDomain, "A", ip)
	l.lan.IP("link", "add", "q1", "link", "c0", "type", "macvlan", "mode", "bridge")
	l.lan.IP("link", "set", "q1", "up")
	cl2, ip2 := l.startClientOn(t, "q1", "twin")
	if r := wait(ip2, "conflict-lease"); r["dns-state"] != "conflict-lease" {
		t.Errorf("the second claimant: %v", r["dns-state"])
		dump()
	}
	// The control for the count below: while both hold the name, one conflict is counted.
	if st := l.b.Status("/ip/dhcp-server/network", l.netID); num(st["name-conflicts"]) != 1 {
		t.Errorf("the conflict is not counted while two claim the name: %v", st)
	}
	if got := l.ask(t, 4, "twin."+leaseDomain, "A"); !got.has(ip) || got.has(ip2) {
		t.Errorf("the second client took the name: %v", got.records)
	}
	// The first ends: the second is promoted.
	cl.release()
	l.eventuallyAnswers(t, 4, "twin."+leaseDomain, "A", ip2)
	// The counts are set after the answer changes (the records reload first, then the states are
	// kept), so the count is waited for, not read at once; it must reach exactly 0.
	var st obj
	eventually(t, 15*time.Second, "no conflict counted after the first claimant left", func() bool {
		st = l.b.Status("/ip/dhcp-server/network", l.netID)
		return num(st["name-conflicts"]) == 0
	})
	if num(st["registered-names"]) < 1 {
		t.Errorf("the promoted name is not counted as registered: %v", st)
	}
	cl2.release()
	// The active-leases count is from the lease set: never below zero, and 0 with every client gone
	// (it was Kea's own counter once, which showed -3 after its config was read again).
	eventually(t, 15*time.Second, "no active leases with every client released", func() bool {
		st = l.b.Status("/ip/dhcp-server/network", l.netID)
		if num(st["active-leases"]) < 0 {
			t.Fatalf("a negative lease count: %v", st)
		}
		return num(st["active-leases"]) == 0
	})

	// A static lease holds its name for its host: another client sending it doesn't get it.
	x = l.b.Begin()
	x.Add("/ip/dhcp-server/lease", obj{"server": "lan", "mac-address": "02:00:00:00:99:01", "address": "192.0.2.60", "host-name": "printer"})
	x.commitAcked()
	cl, ip = l.startClient4(t, "printer")
	if r := wait(ip, "conflict-lease with a static lease"); r["dns-state"] != "conflict-lease" {
		t.Errorf("a client sending a static lease's name: %v", r["dns-state"])
	}
	if got := l.ask(t, 4, "printer."+leaseDomain, "A"); got.has(ip) {
		t.Errorf("a client took a static lease's name: %v", got.records)
	}
	cl.release()
}
