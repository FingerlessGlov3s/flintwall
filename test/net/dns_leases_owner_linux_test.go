//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The owner's answers to the lease-names review (A-530 to A-533), T-DNS-18 to T-DNS-20. A-531's
// lab case is in T-DNS-17 and A-532's in T-DNS-15.

func init() {
	coveredBy(map[string]string{
		"/ipv6/nd dns-register": "TestDNSRegisterPerNetwork: none keeps a neighbour-table address out past the hold while the host's A is there, all names it",
	})
}

// startUnboundIn runs an unbound in a namespace on the addresses given, with more lines in its
// server clause: a server of the network's own, such as an internal DNS server.
func startUnboundIn(t *testing.T, n *NS, addr4, addr6, server string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fwint")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	conf := filepath.Join(dir, "up.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf(upstreamConf, dir, addr4, addr6, server, "")), 0o644)
	if out, err := n.Try("unbound", "-c", conf); err != nil {
		t.Fatalf("the internal DNS server: %v\n%s", err, out)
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
	t.Fatal("the internal DNS server never answered its control socket")
}

// T-DNS-18: private reverse zones are answered by the box (A-530). An address in the LAN's private
// reverse space with no lease is NXDOMAIN from the box, over both families and for both address
// families, while the lease's PTR answers. /ip/dns/forward rows for the two prefixes send what the
// box doesn't hold to an internal DNS server on the LAN, which answers its own PTRs, and the lease's
// PTR stays the box's; with the rows removed it is NXDOMAIN again. The documentation ranges are
// among unbound's own local zones, as RFC 1918's are, so the lab's addresses stand for them.
func TestDNSPrivateReverseAndForward(t *testing.T) {
	l := newLeaseLab(t, "1h", nil, nil)
	other4, other6 := "192.0.2.149", "2001:db8:0:100::149"
	inside := "internal.corp.test."
	startUnboundIn(t, l.lan, "192.0.2.250", leaseAsk6, fmt.Sprintf("local-data-ptr: %q\n\tlocal-data-ptr: %q",
		other4+" "+inside, other6+" "+inside))
	name := "laptop1." + leaseDomain + "."
	cl, ip := l.startClient4(t, "Laptop1")
	l.eventuallyAnswers(t, 4, reverse4(ip), "PTR", name)
	local := func(what string) {
		t.Helper()
		for _, v := range []int{4, 6} {
			for _, q := range []string{reverse4(other4), reverse6(other6)} {
				if got := l.ask(t, v, q, "PTR"); got.status != "NXDOMAIN" || got.has(inside) {
					t.Errorf("%s, over IPv%d, %s: %s %v", what, v, q, got.status, got.records)
				}
			}
		}
	}
	local("kept on the box")

	x := l.b.Begin()
	f4 := x.Add("/ip/dns/forward", obj{"zone": "192.0.2.0/24", "servers": []any{"192.0.2.250"}})
	f6 := x.Add("/ip/dns/forward", obj{"zone": "2001:db8:0:100::/64", "servers": []any{leaseAsk6}})
	l.commit(t, x)
	for _, v := range []int{4, 6} {
		l.eventuallyAnswers(t, v, reverse4(other4), "PTR", inside)
		l.eventuallyAnswers(t, v, reverse6(other6), "PTR", inside)
	}
	if got := l.ask(t, 4, reverse4(ip), "PTR"); !got.has(name) || got.has(inside) {
		t.Errorf("the lease's PTR with the zone forwarded: %s %v", got.status, got.records)
	}

	x = l.b.Begin()
	x.Del("/ip/dns/forward", f4)
	x.Del("/ip/dns/forward", f6)
	l.commit(t, x)
	eventually(t, 15*time.Second, "the forwards to go", func() bool {
		return l.ask(t, 4, reverse4(other4), "PTR").status == "NXDOMAIN" && l.ask(t, 6, reverse6(other6), "PTR").status == "NXDOMAIN"
	})
	local("the forwards removed")
	cl.release()
}

// T-DNS-19: /ip/dns enabled=no turns the DNS server off (A-530). With a lease's name answering and
// the box's resolv.conf at unbound on loopback, the control, enabled=no stops unbound: nothing
// listens on port 53, read with ss, no answer over either family, every lease says off and the
// network counts no names, and resolv.conf names the configured server and follows a change of it.
// DHCP still gives leases. enabled=yes brings it all back.
func TestDNSOffLeavesTheBoxAClient(t *testing.T) {
	l := newLeaseLab(t, "1h", nil, nil)
	name := "laptop1." + leaseDomain
	resolv := func() string { b, _ := os.ReadFile(l.resolv); return string(b) }
	cl, ip := l.startClient4(t, "Laptop1")
	for _, v := range []int{4, 6} {
		l.eventuallyAnswers(t, v, name, "A", ip)
	}
	eventually(t, 10*time.Second, "resolv.conf at unbound", func() bool { return strings.Contains(resolv(), "nameserver 127.0.0.1") })

	x := l.b.Begin()
	x.Set("/ip/dns", "", obj{"disabled": true})
	l.commit(t, x)
	eventually(t, 10*time.Second, "unbound to stop", func() bool {
		_, err := unboundControl(t, l.b, l.dnsDir, "status")
		return err != nil
	})
	if out := strings.TrimSpace(l.b.NS.Run("ss", "-Hlnu", "sport", "=", ":53")); out != "" {
		t.Errorf("something listens on port 53 with the DNS server off:\n%s", out)
	}
	if out := strings.TrimSpace(l.b.NS.Run("ss", "-Hlnt", "sport", "=", ":53")); out != "" {
		t.Errorf("something listens on TCP port 53 with the DNS server off:\n%s", out)
	}
	for _, v := range []int{4, 6} {
		if got := l.ask(t, v, name, "A"); got.status != "" || got.has(ip) {
			t.Errorf("over IPv%d with the DNS server off: %s %v", v, got.status, got.records)
		}
	}
	if r := resolv(); !strings.Contains(r, "nameserver 198.51.100.53") || strings.Contains(r, "127.0.0.1") {
		t.Errorf("resolv.conf with the DNS server off:\n%s", r)
	}
	if row := l.active(4, ip); row == nil || row["dns-state"] != "off" || row["dns-name"] != "" {
		t.Errorf("the lease with the DNS server off: %v", row)
	}
	if st := l.b.Status("/ip/dhcp-server/network", l.netID); num(st["registered-names"]) != 0 {
		t.Errorf("network status with the DNS server off: %v", st)
	}
	// The server changes while off: the box's lookups follow it.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"servers": []any{"198.51.100.54"}})
	l.commit(t, x)
	eventually(t, 10*time.Second, "resolv.conf to follow the server", func() bool {
		r := resolv()
		return strings.Contains(r, "nameserver 198.51.100.54") && !strings.Contains(r, "198.51.100.53")
	})
	// DHCP still works: a new lease, named nothing.
	cl.release()
	cl, ip = l.startClient4(t, "Laptop1")
	eventually(t, 10*time.Second, "the new lease's row", func() bool {
		row := l.active(4, ip)
		return row != nil && row["dns-state"] == "off"
	})

	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"disabled": false})
	l.commit(t, x)
	for _, v := range []int{4, 6} {
		l.eventuallyAnswers(t, v, name, "A", ip)
	}
	eventually(t, 10*time.Second, "resolv.conf back at unbound", func() bool { return strings.Contains(resolv(), "nameserver 127.0.0.1") })
	cl.release()
}

// T-DNS-20: dns-register per network (A-533), on one box with a LAN and a DMZ, both giving leases.
// The DMZ has dns-register=none on its IPv4 network, its DHCPv6 server and its /ipv6/nd row: its
// host's DHCPv4 lease, DHCPv6 lease and RFC 9686 registration get addresses and no names, while the
// LAN host's three, the control, are named. The DMZ's settings switched to all name the same
// host, so none was the cause, and back to none take the names away. With the DMZ's IPv4 network
// at all and a static lease for its host, /ipv6/nd's none keeps the host's neighbour-table address
// out while its A record is there, and all names it. AAAA and A, asked over IPv6 and IPv4.
func TestDNSRegisterPerNetwork(t *testing.T) {
	const dmzDomain = "dmz.example.net"
	var dmz *NS
	var dmac, dmzNet, dmzND string
	l := newLeaseLabWith(t, "8s", nil, func(l *leaseLab) {
		dmz = newNS(t, "dmz")
		veth(t, l.b.NS, "dmz0", dmz, "d0")
	}, func(l *leaseLab, x *Tx) {
		dmac = strings.ToLower(dmz.LinkJSON("d0")["address"].(string))
		x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": "dmz0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:0:200::1/64", "interface": "dmz0", "no-dad": true})
		x.Add("/ip/pool", obj{"name": "dmzpool", "ranges": []any{"203.0.113.100-203.0.113.149"}})
		dmzNet = x.Add("/ip/dhcp-server/network", obj{"address": "203.0.113.0/24", "domain": dmzDomain, "dns-register": "none"})
		x.Add("/ip/dhcp-server", obj{"name": "dmz", "interface": "dmz0", "address-pool": "dmzpool", "lease-time": "10m"})
		x.Add("/ipv6/dhcp-server", obj{"name": "dmz6", "interface": "dmz0", "addresses": true, "address-prefixes": "global",
			"domain-search": []any{dmzDomain}, "address-range": "::1000-::1fff", "dns-register": "none"})
		x.Add("/ipv6/dhcp-server/lease", obj{"server": "lan6", "mac-address": l.mac, "host-name": "v6host"})
		x.Add("/ipv6/dhcp-server/lease", obj{"server": "dmz6", "mac-address": dmac, "host-name": "server6"})
		dmzND = x.Add("/ipv6/nd", obj{"interface": "dmz0", "advertise": false, "dns-register": "none"})
		// Neighbours stay REACHABLE an hour once confirmed (A-532), by the product's own setting.
		x.Add("/ip/settings/interface", obj{"interface": "dmz0", "arp-timeout": "1h"})
	})
	dmz.IP("link", "set", "d0", "up")
	dmz.Run("sysctl", "-w", "net.ipv6.conf.d0.accept_dad=0")

	// DHCPv4 on both.
	_, lip := l.startClient4(t, "Laptop1")
	_, dip := l.startClientIn(t, dmz, "d0", "server1")
	if !strings.HasPrefix(dip, "203.0.113.") {
		t.Fatalf("the DMZ host's lease: %q", dip)
	}
	l.eventuallyAnswers(t, 4, "laptop1."+leaseDomain, "A", lip)
	off := func(v int, addr string) {
		t.Helper()
		eventually(t, 10*time.Second, addr+" to be off", func() bool {
			r := l.active(v, addr)
			return r != nil && r["dns-state"] == "off" && r["dns-name"] == ""
		})
	}
	off(4, dip)
	if got := l.ask(t, 4, "server1."+dmzDomain, "A"); got.has(dip) {
		t.Errorf("the DMZ host's IPv4 name: %v", got.records)
	}
	if got := l.ask(t, 4, reverse4(dip), "PTR"); got.has("server1." + dmzDomain + ".") {
		t.Errorf("the DMZ host's PTR: %v", got.records)
	}

	// DHCPv6 on both.
	addr6 := func(ns *NS, dev string) string {
		var env map[string]string
		eventually(t, 30*time.Second, "an address from DHCPv6 on "+dev, func() bool {
			env = l.client6(t, ns, dev)
			return env["ipv6"] != ""
		})
		return strings.ToLower(env["ipv6"])
	}
	l6, d6 := canon6(addr6(l.lan, "c0")), canon6(addr6(dmz, "d0"))
	l.eventuallyAnswers(t, 6, "v6host."+leaseDomain, "AAAA", l6)
	off(6, d6)
	if got := l.ask(t, 6, "server6."+dmzDomain, "AAAA"); got.has(d6) {
		t.Errorf("the DMZ host's DHCPv6 name: %v", got.records)
	}

	// RFC 9686 registrations on both.
	lown, down := "2001:db8:0:100::beef", "2001:db8:0:200::beef"
	l.registerAddress(t, lown)
	l.registerIn(t, dmz, "d0", dmac, down)
	l.eventuallyAnswers(t, 6, "v6host."+leaseDomain, "AAAA", lown)
	off(6, down)
	if got := l.ask(t, 6, "server6."+dmzDomain, "AAAA"); got.has(down) {
		t.Errorf("the DMZ host's registration: %v", got.records)
	}

	// none was the cause: all names the same DMZ host, and none again takes the names away.
	x := l.b.Begin()
	x.Set("/ipv6/dhcp-server", "dmz6", obj{"dns-register": "all"})
	x.Set("/ip/dhcp-server/network", dmzNet, obj{"dns-register": "all"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, "server6."+dmzDomain, "AAAA", d6)
	l.eventuallyAnswers(t, 6, "server6."+dmzDomain, "AAAA", down)
	l.eventuallyAnswers(t, 4, "server1."+dmzDomain, "A", dip)
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server", "dmz6", obj{"dns-register": "none"})
	l.commit(t, x)
	l.eventuallyNot(t, 6, "server6."+dmzDomain, "AAAA", d6)
	l.eventuallyNot(t, 6, "server6."+dmzDomain, "AAAA", down)
	off(6, d6)
	if got := l.ask(t, 6, "v6host."+leaseDomain, "AAAA"); !got.has(l6) || !got.has(lown) {
		t.Errorf("the LAN host's names with the DMZ's off: %v", got.records)
	}

	// The neighbour-table method on the DMZ: a static lease for the host, with its IPv4 network at
	// all, names its A; /ipv6/nd's none keeps its address from the table out past the hold, and all
	// names it.
	x = l.b.Begin()
	x.Add("/ip/dhcp-server/lease", obj{"server": "dmz", "mac-address": dmac, "address": "203.0.113.50", "host-name": "server4"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 4, "server4."+dmzDomain, "A", dip)
	slaac := "2001:db8:0:200::5001"
	dmz.IP("-6", "addr", "replace", slaac+"/64", "dev", "d0", "nodad")
	// The box's entry for it starts STALE, from the host's own solicitation, and is in use (A-532)
	// once the kernel has confirmed it REACHABLE: the hold counts from then.
	eventually(t, 20*time.Second, slaac+" REACHABLE in the box's table", func() bool {
		dmz.Try("ping", "-6", "-c", "1", "-W", "1", "-I", slaac, "2001:db8:0:200::1")
		for _, line := range strings.Split(l.b.NS.IP("-6", "neigh", "show", "dev", "dmz0"), "\n") {
			if strings.HasPrefix(line, slaac+" ") && strings.Contains(line, "REACHABLE") {
				return true
			}
		}
		return false
	})
	t.Logf("the box's table on dmz0:\n%s", l.b.NS.IP("-6", "neigh", "show", "dev", "dmz0"))
	time.Sleep(12 * time.Second)
	if got := l.ask(t, 6, "server4."+dmzDomain, "AAAA"); got.has(slaac) {
		t.Errorf("named from the neighbour table with /ipv6/nd dns-register=none: %v", got.records)
	}
	x = l.b.Begin()
	x.Set("/ipv6/nd", dmzND, obj{"dns-register": "all"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 6, "server4."+dmzDomain, "AAAA", slaac)
}

// canon6 is an IPv6 address as Go writes it, as udhcpc6 writes them in full.
func canon6(a string) string {
	p := strings.Split(a, "/")[0]
	if ad, err := netip.ParseAddr(p); err == nil {
		return ad.String()
	}
	return p
}
