//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// runningLab is a box with a DHCPv4 client (dnsmasq, a 2-minute lease, so T1 is 60 s away) and a
// DHCPv6 client with a delegation in the alias "delegated" (Kea, a 20-minute lease), the firewall on,
// and a reconcile pass every 3 s, so a lease the core forgot leaves the kernel within seconds.
type runningLab struct {
	*pdLab
	v4 string // the /ip/dhcp-client row
}

func newRunningLab(t *testing.T) *runningLab {
	t.Helper()
	return newRunningLabWith(t, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
}

// newRunningLabWith is newRunningLab with the DHCPv6 server's lifetimes given.
func newRunningLabWith(t *testing.T, kopts keaOpts) *runningLab {
	t.Helper()
	l := &runningLab{pdLab: &pdLab{dhcpLab: newDHCPLab(t, true), kopts: kopts}}
	l.b.Args = append(l.b.Args, "--reconcile-interval", "3s")
	l.lan = newNS(t, "lan")
	veth(t, l.b.NS, "lan0", l.lan, "e0")
	l.b.NS.IP("-6", "route", "add", "default", "via", "2001:db8:ff::1", "dev", "wan0", "onlink")
	stop4 := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	t.Cleanup(stop4)
	l.stopK = l.kea(t, l.kopts)
	t.Cleanup(func() { l.stopK() })
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/pool", obj{"name": "isp"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1", "no-dad": true})
	x.Add("/firewall/alias-list", obj{"name": "delegated", "type": "network"})
	x.Add("/firewall/alias-list", obj{"name": "other", "type": "network"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-alias": "delegated", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-alias": "other", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}})
	l.v4 = x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	l.client = x.Add("/ipv6/dhcp-client", obj{"interface": "wan0", "pool-name": "isp", "prefix-length": 56, "prefix-aliases": []string{"delegated"}})
	x.Commit()
	return l
}

// held is what the kernel holds of the two leases now, and why not when it falls short.
func (l *runningLab) held() (bool, string) {
	var why []string
	if _, ok := l.b.NS.addrStarting("wan0", "192.0.2.1"); !ok {
		why = append(why, "no IPv4 lease address on wan0")
	}
	if dhcpDefaultVia(l.b.NS) != "192.0.2.1" {
		why = append(why, "no IPv4 default via 192.0.2.1")
	}
	if _, ok := l.lanAddrs()["2001:db8:a00:1::1/64"]; !ok {
		why = append(why, "no LAN address from the delegation")
	}
	if !l.b.NS.hasUnreachable("2001:db8:a00::/56") {
		why = append(why, "no null route for the delegation")
	}
	if len(why) == 0 {
		return true, ""
	}
	return false, strings.Join(why, "; ") + "\n" + l.b.NS.routeDump()
}

func (l *runningLab) set(name string) string {
	out, _ := l.b.NS.Try("nft", "list", "set", "inet", "flintwall", "l_"+name+"_v6")
	return out
}

// stays checks for d, every second, that the kernel keeps both leases and the delegation stays in
// "delegated" and out of "other".
func (l *runningLab) stays(t *testing.T, what string, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(time.Second) {
		if ok, why := l.held(); !ok {
			t.Fatalf("%s: a running lease left the kernel: %s", what, why)
		}
		if !strings.Contains(l.set("delegated"), "2001:db8:a00::/56") || strings.Contains(l.set("other"), "2001:db8:a00::/56") {
			t.Fatalf("%s: the delegation moved between aliases:\ndelegated: %s\nother: %s", what, l.set("delegated"), l.set("other"))
		}
	}
	for _, p := range []struct{ path, id string }{{"/ip/dhcp-client", l.v4}, {"/ipv6/dhcp-client", l.client}} {
		if st := l.b.Status(p.path, p.id); st["status"] != "bound" {
			t.Errorf("%s: %s says %v", what, p.path, st["status"])
		}
	}
}

func (l *runningLab) commit(t *testing.T, x *Tx, body obj) string {
	t.Helper()
	code, data := l.b.do("POST", "/rest/commit", x.id, body)
	var r struct {
		Status string `json:"status"`
	}
	json.Unmarshal(data, &r)
	if code >= 500 {
		t.Fatalf("commit: %d %s", code, data)
	}
	return r.Status
}

// A-3612, A-4002, on a real dhcpcd, both families: a dry run that disables both
// clients, a dry run that moves the delegation to another alias, and a commit that disables both and
// is refused for an unacknowledged warning (built for its lockout and stale-address checks) each leave
// the IPv4 lease's address and default route, the delegation's LAN address and null route, and the
// delegation in its alias, for 15 s of passes every 3 s. Before the fix the first and third took the
// leases out of the kernel at the next pass, and the second moved the prefix. The controls: the same
// alias change committed moves the delegation to "other", and the same disable committed takes both
// leases out of the kernel, the IPv4 one's history row ended with the reason.
func TestABuildForACandidateLeavesARunningDHCPClient(t *testing.T) {
	l := newRunningLab(t)
	l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	until(t, 30*time.Second, "both leases in the kernel and the delegation in its alias", func() (bool, string) {
		ok, why := l.held()
		return ok && strings.Contains(l.set("delegated"), "2001:db8:a00::/56"), why + "\n" + l.set("delegated")
	})

	disable := func() *Tx {
		x := l.b.Begin()
		x.Set("/ip/dhcp-client", l.v4, obj{"disabled": true})
		x.Set("/ipv6/dhcp-client", l.client, obj{"disabled": true})
		return x
	}
	if s := l.commit(t, disable(), obj{"dry-run": true}); s == "applied" {
		t.Fatalf("the dry run applied")
	}
	l.stays(t, "after a dry run disabling both clients", 15*time.Second)

	move := l.b.Begin()
	move.Set("/ipv6/dhcp-client", l.client, obj{"prefix-aliases": []string{"other"}})
	if s := l.commit(t, move, obj{"dry-run": true}); s == "applied" {
		t.Fatalf("the dry run applied")
	}
	l.stays(t, "after a dry run moving the delegation to another alias", 15*time.Second)

	// A static address inside the delegation is a W-ADDR-1 warning the commit asks to have acknowledged.
	refused := disable()
	refused.Add("/ipv6/address", obj{"address": "2001:db8:a00:7::1/64", "interface": "lan0", "no-dad": true})
	if s := l.commit(t, refused, obj{}); s == "applied" {
		t.Fatalf("the commit with an unacknowledged warning applied")
	}
	l.stays(t, "after a commit refused for a warning", 15*time.Second)

	// The controls.
	move = l.b.Begin()
	move.Set("/ipv6/dhcp-client", l.client, obj{"prefix-aliases": []string{"other"}})
	move.Commit()
	until(t, 20*time.Second, "the committed alias change moving the delegation", func() (bool, string) {
		return strings.Contains(l.set("other"), "2001:db8:a00::/56") && !strings.Contains(l.set("delegated"), "2001:db8:a00::/56"), l.set("delegated") + l.set("other")
	})
	if s := l.commit(t, disable(), obj{}); s != "applied" {
		t.Fatalf("the control commit: %s", s)
	}
	until(t, 20*time.Second, "the leases gone from the kernel after the committed disable", func() (bool, string) {
		_, v4 := l.b.NS.addrStarting("wan0", "192.0.2.1")
		_, v6 := l.lanAddrs()["2001:db8:a00:1::1/64"]
		return !v4 && !v6 && dhcpDefaultVia(l.b.NS) == "", fmt.Sprint(l.b.NS.addrsJSON("wan0"), l.lanAddrs())
	})
	hist := fmt.Sprint(l.b.Rows("/rest/ip/dhcp-client/lease-history"))
	if !strings.Contains(hist, "the client was removed or disabled") {
		t.Errorf("the IPv4 lease history row did not end with the reason: %s", hist)
	}
}
