//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The network-services fixes: allow-local on webhooks and mail, SNMP on a leased address, a
// removed DHCP client's lease, the stale-literals view, connection counters with accounting off, and
// E-IF-REF for zones and QoS. What the box did is read from the kernel and from the sockets, not from
// the product's own account of it.

// notifyHelperArgs copies fw-notify where the notify user can run it, and points the box at it.
func notifyHelperArgs(t *testing.T, b *Box) {
	t.Helper()
	if _, err := try("id", "-u", "flintwall-notify"); err != nil {
		prereq(t, "no flintwall-notify user on this VM")
	}
	dir, err := os.MkdirTemp("", "fwnotify")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	data, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "fw-notify"))
	if err != nil {
		t.Fatalf("this needs fw-notify in FLINTWALL_BIN: %v", err)
	}
	helper := filepath.Join(dir, "fw-notify")
	if err := os.WriteFile(helper, data, 0o755); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--notify-helper", helper)
}

// A webhook and a mail to the box itself are refused unless the row says allow-local, on both families and
// for a name that resolves to the box (localhost, whose addresses are both loopbacks) and for the address
// of the box's own interface, which is the half of the guard that reads the kernel; the same
// receivers are reached with it. The positive control is a mail server and a receiver off the box, which are
// reached with allow-local off. Read from the receivers: each one counts what reaches it, a refused delivery
// adds none, and an allowed one adds one.
func TestAllowLocalWebhookAndMail(t *testing.T) {
	b := newBox(t, "fw")
	notifyHelperArgs(t, b)
	w := wan(t, b, 1, "isp1")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Commit()

	type target struct{ tag, host string } // host as a URL and a mail server name it
	var targets []target
	for _, f := range both {
		targets = append(targets, target{"loop-" + f.name, f.pick("127.0.0.1", "::1")})
	}
	targets = append(targets, target{"localhost", "localhost"})
	// The box's own address on its WAN link: not a loopback, so only the kernel's list of its addresses tells.
	for _, f := range both {
		targets = append(targets, target{"own-" + f.name, f.pick(w.addr4, w.addr6)})
	}
	// rx holds the counters of the receivers a host name reaches.
	rx := map[string][]func() int{}
	listen := func(ns *NS, kind, host string, port int, word string, names ...string) {
		_, h := serveHits(t, ns, kind, joinPort(host, port), word)
		for _, n := range append(names, host) {
			rx[kind+"|"+n] = append(rx[kind+"|"+n], h)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		listen(b.NS, "smtp", host, 25, "", "localhost")
		listen(b.NS, "http", host, 8080, "204", "localhost")
	}
	for _, host := range []string{w.addr4, w.addr6} {
		listen(b.NS, "smtp", host, 25, "")
		listen(b.NS, "http", host, 8080, "204")
	}
	for _, f := range both {
		listen(w.NS, "smtp", w.gw(f), 25, "")
		listen(w.NS, "http", w.gw(f), 8080, "204")
	}
	hits := func(kind, host string) int {
		n := 0
		for _, h := range rx[kind+"|"+host] {
			n += h()
		}
		return n
	}
	// reached checks one delivery against its receiver: an allowed one reaches it, a refused one never does.
	reached := func(what, kind, host string, before int, want bool) {
		t.Helper()
		if want {
			eventually(t, 10*time.Second, what+" reaches its receiver", func() bool { return hits(kind, host) > before })
			return
		}
		time.Sleep(500 * time.Millisecond)
		if n := hits(kind, host); n != before {
			t.Errorf("%s was refused, but its receiver was reached (%d before, %d after)", what, before, n)
		}
	}

	// Mail.
	x = b.Begin()
	mail := map[string]string{}
	for _, tg := range targets {
		for _, allow := range []bool{false, true} {
			name := fmt.Sprintf("%s-%v", tg.tag, allow)
			mail[name] = x.Add("/system/notification", obj{"name": name, "server": tg.host, "port": 25, "security": "none", "allow-local": allow,
				"from": "fw@example.net", "to": []string{"ops@example.net"}})
		}
	}
	for _, f := range both {
		name := "far-" + f.name
		mail[name] = x.Add("/system/notification", obj{"name": name, "server": w.gw(f), "port": 25, "security": "none",
			"from": "fw@example.net", "to": []string{"ops@example.net"}})
	}
	x.Commit()
	mailHost := map[string]string{}
	for _, tg := range targets {
		for _, allow := range []bool{false, true} {
			mailHost[fmt.Sprintf("%s-%v", tg.tag, allow)] = tg.host
		}
	}
	for _, f := range both {
		mailHost["far-"+f.name] = w.gw(f)
	}
	for name, id := range mail {
		before := hits("smtp", mailHost[name])
		got := fmt.Sprint(b.Action("/rest/system/notification/"+id+"/action/test", obj{})[name])
		switch {
		case strings.HasPrefix(name, "far-"), strings.HasSuffix(name, "-true"):
			if got != "sent" {
				t.Errorf("mail %s: %q, want sent\n%s", name, got, b.Log())
			}
			reached("mail "+name, "smtp", mailHost[name], before, true)
		default:
			if got == "sent" || !strings.Contains(got, "allow-local") {
				t.Errorf("mail %s: %q, want a refusal that names allow-local", name, got)
			}
			reached("mail "+name, "smtp", mailHost[name], before, false)
		}
	}

	// Webhooks: one trigger per target and flag, fired by hand, the result read from the action.
	x = b.Begin()
	x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{w.gw(ipv4)}})
	hooks := map[string][2]string{} // name to trigger and action ids
	hookHost := map[string]string{}
	add := func(name, url string, allow bool) {
		tid := x.Add("/system/trigger", obj{"name": name, "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
		x.Add("/system/trigger/condition", obj{"trigger": tid, "object": "/ip/route", "dst-address": "0.0.0.0/0", "via-interface": "wan1"})
		aid := x.Add("/system/trigger/action", obj{"trigger": tid, "when": "on-activate", "type": "webhook", "url": url, "allow-http": true,
			"allow-local": allow, "retry-for": "0s", "timeout": "3s"})
		hooks[name] = [2]string{tid, aid}
	}
	for _, tg := range targets {
		host := tg.host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		for _, allow := range []bool{false, true} {
			n := fmt.Sprintf("%s-%v", strings.ReplaceAll(tg.tag, "localhost", "name"), allow)
			hookHost[n] = tg.host
			add(n, "http://"+host+":8080/", allow)
		}
	}
	for _, f := range both {
		hookHost["far-"+f.name] = w.gw(f)
		add("far-"+f.name, "http://"+joinPort(w.gw(f), 8080)+"/", false)
	}
	x.Commit()
	for name, ids := range hooks {
		before := hits("http", hookHost[name])
		b.Action("/rest/system/trigger/"+ids[0]+"/action/fire", obj{"action": ids[1]})
		var res string
		eventually(t, 20*time.Second, "webhook "+name+" has a result", func() bool {
			res = fmt.Sprint(b.Status("/system/trigger/action", ids[1])["last-result"])
			return strings.Contains(res, "HTTP") || strings.Contains(res, "allow-local") || strings.Contains(res, "refused") || strings.Contains(res, "gave up")
		})
		switch {
		case strings.HasPrefix(name, "far-"), strings.HasSuffix(name, "-true"):
			if !strings.Contains(res, "HTTP 204") {
				t.Errorf("webhook %s: %q, want HTTP 204\n%s", name, res, b.Log())
			}
			reached("webhook "+name, "http", hookHost[name], before, true)
		default:
			if strings.Contains(res, "HTTP 2") || !strings.Contains(res, "allow-local") {
				t.Errorf("webhook %s: %q, want a refusal that names allow-local", name, res)
			}
			reached("webhook "+name, "http", hookHost[name], before, false)
		}
	}
}

// SNMP's listen-address by interface name takes the address a DHCP client holds, IPv4 and IPv6: an
// interface with no client and no address is refused (the control), the same name with a client commits,
// and snmpd's own socket is on the leased address, read with ss.
func TestSNMPListensOnALeasedAddress(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	defer stop4()
	x := l.b.Begin()
	x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Commit()
	var v4 kaddr
	until(t, 30*time.Second, "a DHCPv4 lease on wan0", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		v4 = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	var v6 kaddr
	until(t, 30*time.Second, "a DHCPv6 address on wan0", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "2001:db8:ff::1")
		v6 = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	user := obj{"name": "alice", "authentication-password": snmpAuth, "encryption-password": snmpPriv, "allowed-from": []string{"192.0.2.0/24", "2001:db8:ff::/64"}}

	// The control: wan1 has no address and no client.
	x = l.b.Begin()
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"wan0"}, "management": []string{"snmp"}})
	x.Commit()
	x = l.b.Begin()
	x.Set("/system/snmp", "", obj{"disabled": false, "listen-address": []string{"wan1"}})
	x.Add("/system/snmp/user", user)
	if r := x.CommitRaw(); !r.hasProblem("E-SNMP-9", "error") {
		t.Errorf("an interface with no address and no client: %s", r)
	}
	x = l.b.Begin()
	x.Set("/system/snmp", "", obj{"disabled": false, "listen-address": []string{"wan0"}})
	x.Add("/system/snmp/user", user)
	x.Commit()
	re := regexp.MustCompile(`snmpd`)
	until(t, 20*time.Second, "snmpd on both leased addresses", func() (bool, string) {
		out4, _ := l.b.NS.Try("ss", "-4", "-ulnpH", "sport", "=", ":161")
		out6, _ := l.b.NS.Try("ss", "-6", "-ulnpH", "sport", "=", ":161")
		ok4 := strings.Contains(out4, v4.Local+":161") && re.MatchString(out4)
		ok6 := strings.Contains(out6, "["+v6.Local+"]:161") && re.MatchString(out6)
		return ok4 && ok6, out4 + out6
	})
	// And not on anything else: no wildcard.
	for _, fl := range []string{"-4", "-6"} {
		out, _ := l.b.NS.Try("ss", fl, "-ulnpH", "sport", "=", ":161")
		if strings.Contains(out, "0.0.0.0:161") || strings.Contains(out, "[::]:161") || strings.Contains(out, "*:161") {
			t.Errorf("snmpd is on a wildcard address (%s):\n%s", fl, out)
		}
	}
}

// A removed or disabled client's lease is dropped at the next pass and its history row ends, IPv4 (disabled)
// and IPv6 (removed), and what the kernel holds follows: the lease's address and default route on wan0, and
// the delegation's null route and the LAN's piece of it. The control is the client that stays,
// in each order: with only one client gone, the other's row is still open and its kernel state still there.
func TestARemovedClientsLeaseIsDropped(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	defer stop4()
	x := l.b.Begin()
	id4 := x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Commit()
	until(t, 30*time.Second, "a DHCPv4 lease", func() (bool, string) {
		_, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return ok, ""
	})
	l.waitPrefix(t, "2001:db8:a00:", 40*time.Second)
	const null6, lan6 = "2001:db8:a00::/56", "2001:db8:a00:1::1/64"
	open := func(path, iface string) (n int, reasons []string) {
		for _, r := range l.b.Rows("/rest" + path) {
			if r["interface"] != iface {
				continue
			}
			if r["ended"] == "" || r["ended"] == nil {
				n++
			} else {
				reasons = append(reasons, fmt.Sprint(r["end-reason"]))
			}
		}
		return
	}
	// kernel4 and kernel6 are what the kernel holds of each lease, read from it.
	kernel4 := func() bool {
		_, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return ok && dhcpDefaultVia(l.b.NS) == "192.0.2.1"
	}
	kernel6 := func() bool {
		_, ok := l.lanAddrs()[lan6]
		return ok && l.b.NS.hasUnreachable(null6)
	}
	if n, _ := open("/ip/dhcp-client/lease-history", "wan0"); n != 1 {
		t.Fatalf("setup: %d open IPv4 history rows", n)
	}
	if n, _ := open("/ipv6/dhcp-client/prefix-history", "wan0"); n != 1 {
		t.Fatalf("setup: %d open IPv6 history rows", n)
	}
	if !kernel4() || !kernel6() {
		t.Fatalf("setup: the kernel holds IPv4 %v, IPv6 %v\n%s", kernel4(), kernel6(), l.b.NS.routeDump())
	}
	ended := func(path string) {
		t.Helper()
		until(t, 20*time.Second, path+" row ended", func() (bool, string) {
			n, reasons := open(path, "wan0")
			return n == 0 && len(reasons) > 0 && strings.Contains(strings.Join(reasons, ";"), "removed or disabled"), fmt.Sprint(n, reasons)
		})
	}

	// Only the IPv4 client is disabled: its lease goes, from the status and from the kernel, and the IPv6
	// client's row, status and kernel state stay (the control).
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id4, obj{"disabled": true})
	x.Commit()
	ended("/ip/dhcp-client/lease-history")
	until(t, 20*time.Second, "the IPv4 lease gone from the kernel", func() (bool, string) {
		return !kernel4(), l.b.NS.routeDump()
	})
	if st := l.b.Status("/ip/dhcp-client", id4); st["address"] != nil && st["address"] != "" {
		t.Errorf("the disabled client still shows an address: %v", st["address"])
	}
	if n, _ := open("/ipv6/dhcp-client/prefix-history", "wan0"); n != 1 || !kernel6() {
		t.Errorf("control: the IPv6 client stays, but it has %d open rows and the kernel holds it: %v", n, kernel6())
	}
	if !strings.HasPrefix(fmt.Sprint(l.status(t)["prefix"]), "2001:db8:a00:") {
		t.Errorf("control: the staying client lost its prefix: %v", l.status(t))
	}

	// Then the IPv6 client is removed, not disabled: the history row ends, and the null route and the LAN's piece go from the kernel.
	x = l.b.Begin()
	x.Del("/ipv6/dhcp-client", l.client)
	x.Commit()
	ended("/ipv6/dhcp-client/prefix-history")
	until(t, 20*time.Second, "the delegation gone from the kernel", func() (bool, string) {
		_, lan := l.lanAddrs()[lan6]
		return !l.b.NS.hasUnreachable(null6) && !lan, l.b.NS.routeDump()
	})
}

// The stale-literals view lists a literal that equals a held address (DHCPv4) and one inside a delegated
// prefix (DHCPv6), and not the literals beside them that are neither; and it lists them after the commit
// warning has been acknowledged, which is what it is for.
func TestStaleLiteralsViewOnALeaseAndADelegation(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	defer stop4()
	x := l.b.Begin()
	x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Commit()
	var v4 kaddr
	until(t, 30*time.Second, "a DHCPv4 lease", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		v4 = a
		return ok, ""
	})
	l.waitPrefix(t, "2001:db8:a00:", 40*time.Second)
	rows := func() []string {
		var out []string
		for _, r := range l.b.Rows("/rest/system/addresses/stale-literals") {
			out = append(out, fmt.Sprint(r["value"]))
			if r["advice"] == "" || r["advice"] == nil || r["field"] != "address" {
				t.Errorf("a row without its parts: %v", r)
			}
		}
		return out
	}
	if got := rows(); len(got) != 0 {
		t.Fatalf("no literals yet, the view lists %v", got)
	}
	x = l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "a", "type": "host"})
	for _, ad := range []string{v4.Local, "192.0.2.77", "2001:db8:a00:1::77", "2001:db8:5::77"} {
		x.Add("/firewall/alias-list/entry", obj{"alias": "a", "address": ad})
	}
	x.Commit()
	got := rows()
	want := map[string]bool{v4.Local: true, "2001:db8:a00:1::77": true}
	if len(got) != len(want) {
		t.Errorf("the view lists %v, want exactly %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("the view lists %s, which is neither a held address nor inside the delegation", g)
		}
	}
}

// With accounting off a connection has no counters, with it on (the control) it has them, read for a
// connection each family makes from the box, and the switch is read from the kernel independently.
func TestConnectionCountersAreAbsentWithAccountingOff(t *testing.T) {
	b := newFWBox(t, "fw")
	w := wan(t, b, 1, "isp1")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan1"}})
	x.Commit()
	for _, f := range both {
		serve(t, w.NS, "tcp", joinPort(w.gw(f), 9090), "hello")
	}
	for _, acct := range []bool{true, false} {
		x = b.Begin()
		x.Set("/firewall/conntrack", "", obj{"acct": acct})
		x.Commit()
		want := map[bool]string{true: "1", false: "0"}[acct]
		until(t, 15*time.Second, "the kernel's switch", func() (bool, string) {
			v := strings.TrimSpace(b.NS.Sysctl("net.netfilter.nf_conntrack_acct"))
			return v == want, v
		})
		for _, f := range both {
			if got := ask(t, b.NS, "tcp", joinPort(w.gw(f), 9090), "", 0); got != "hello" {
				t.Fatalf("%s: the probe was answered by %q", f.name, got)
			}
			var rows []obj
			until(t, 10*time.Second, f.name+": the connection in the table", func() (bool, string) {
				rows = b.Rows("/rest/firewall/connection?dst-address=" + w.gw(f) + "&dst-port=9090")
				return len(rows) > 0, ""
			})
			for _, r := range rows {
				for _, k := range []string{"orig-bytes", "orig-packets", "repl-bytes", "repl-packets", "total-bytes"} {
					if _, has := r[k]; has != acct {
						t.Errorf("%s with acct=%v: %s present=%v in %v", f.name, acct, k, has, r)
					}
				}
			}
		}
	}
}

// E-IF-REF for zones and QoS: removing an interface a zone and a queue still name is refused, on a real
// engine, and removing the references with it commits (the control).
func TestRemovingAnInterfaceAZoneAndAQueueNameIsRefused(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "q0"})
	z := x.Add("/firewall/zone", obj{"name": "Z", "interfaces": []string{"q0"}})
	q := x.Add("/queue/interface", obj{"interface": "q0", "type": "fq_codel", "multiqueue": false})
	x.Commit()
	x = b.Begin()
	x.Del("/interface/loopback", "q0")
	r := x.CommitRaw()
	if r.Status != "rejected" || !r.hasProblem("E-IF-REF", "error") || !strings.Contains(r.raw, "/firewall/zone") || !strings.Contains(r.raw, "/queue/interface") {
		t.Errorf("removing an interface a zone and a queue name: %s", r)
	}
	x = b.Begin()
	x.Del("/interface/loopback", "q0")
	x.Del("/firewall/zone", z)
	x.Del("/queue/interface", q)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("removing the interface with its references: %s", r)
	}
}

// SNMP listening by interface name when the interface's address arrives after the commit: the
// commit is accepted because a DHCP client is there, the box raises snmp-listen-waiting and snmpd has no socket
// on the interface, and when the lease arrives the alarm clears and snmpd's own socket is on the leased address,
// read with ss. The control is the same box with the lease held: no alarm. IPv4 first, then IPv6 with the IPv4
// client off.
func TestSNMPListenWaitsForALeaseThatArrivesAfterTheCommit(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	user := obj{"name": "alice", "authentication-password": snmpAuth, "encryption-password": snmpPriv, "allowed-from": []string{"192.0.2.0/24", "2001:db8:ff::/64"}}
	snmpd := func(fl string) string {
		out, _ := l.b.NS.Try("ss", fl, "-ulnpH", "sport", "=", ":161")
		return out
	}
	// The IPv6 client is off to begin with, so wan0 has nothing until the IPv4 lease comes.
	x := l.b.Begin()
	x.Set("/ipv6/dhcp-client", l.client, obj{"disabled": true})
	id4 := x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"wan0"}, "management": []string{"snmp"}})
	x.Commit()
	x = l.b.Begin()
	x.Set("/system/snmp", "", obj{"disabled": false, "listen-address": []string{"wan0"}})
	x.Add("/system/snmp/user", user)
	x.Commit()
	eventually(t, 20*time.Second, "snmp-listen-waiting while no lease is held", func() bool { return contains(l.b.alarms(), "snmp-listen-waiting") })
	if _, ok := l.b.NS.addrStarting("wan0", "192.0.2."); ok {
		t.Fatal("setup: a lease is held already")
	}
	if out := snmpd("-4") + snmpd("-6"); strings.Contains(out, "snmpd") {
		t.Errorf("snmpd has a socket while its interface has no address:\n%s", out)
	}
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	defer stop4()
	var v4 kaddr
	until(t, 30*time.Second, "the DHCPv4 lease", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		v4 = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	until(t, 30*time.Second, "snmpd on the leased IPv4 address and the alarm gone", func() (bool, string) {
		out := snmpd("-4")
		return strings.Contains(out, v4.Local+":161") && !contains(l.b.alarms(), "snmp-listen-waiting"), out + fmt.Sprint(l.b.alarms())
	})

	// IPv6: the IPv4 client goes off and the IPv6 client on, in one commit: wan0 has the DHCPv6 address after it.
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id4, obj{"disabled": true})
	x.Set("/ipv6/dhcp-client", l.client, obj{"disabled": false})
	x.Commit()
	var v6 kaddr
	until(t, 40*time.Second, "a DHCPv6 address on wan0", func() (bool, string) {
		a, ok := l.b.NS.addrStarting("wan0", "2001:db8:ff::1")
		v6 = a
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	until(t, 30*time.Second, "snmpd on the leased IPv6 address", func() (bool, string) {
		out := snmpd("-6")
		return strings.Contains(out, "["+v6.Local+"]:161") && !contains(l.b.alarms(), "snmp-listen-waiting"), out + fmt.Sprint(l.b.alarms())
	})
	if strings.Contains(snmpd("-4"), v4.Local+":161") {
		t.Errorf("snmpd is still on the IPv4 lease after its client went off:\n%s", snmpd("-4"))
	}
}
