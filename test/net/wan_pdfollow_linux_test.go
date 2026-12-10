//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What follows a delegated pool with no commit, on IPv6, with the firewall on: a route's
// pref-src of lo@isp (A-106), NPTv6 from the LAN's ULA to its piece of the delegation (A-108,
// T-NAT-2's pool half), and RFC 7084 L-14's reject for the old prefix once the ISP has replaced it.
// Each is read from the kernel and from captures on both sides, before and after the change, and
// each has its control: a route that waits while there's no prefix, a host's GUA left as it is
// beside the translated ULA, and the new prefix getting through where the old one is refused.
func TestDHCPv6PoolsFollow(t *testing.T) {
	l := &pdLab{dhcpLab: newDHCPLab(t, true), kopts: keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480}}
	l.lan = newNS(t, "lan")
	veth(t, l.b.NS, "lan0", l.lan, "e0")
	l.b.NS.IP("-6", "route", "add", "default", "via", "2001:db8:ff::1", "dev", "wan0", "onlink")
	l.lan.IP("-6", "addr", "add", "fd00:db8:9:1::2/64", "dev", "e0", "nodad")
	l.lan.IP("-6", "route", "add", "default", "via", "fd00:db8:9:1::1")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/pool", obj{"name": "isp"})
	x.Add("/ipv6/pool", obj{"name": "ula", "prefix": "fd00:db8:9::/48"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "ula", "subnet-id": "1", "no-dad": true})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lo", "from-pool": "isp", "subnet-id": "2"})
	route := x.Add("/ipv6/route", obj{"dst-address": "2001:db8:ee::/48", "gateway": []string{"2001:db8:ff::1%wan0"}, "onlink": true, "pref-src": "lo@isp"})
	l.client = x.Add("/ipv6/dhcp-client", obj{"interface": "wan0", "pool-name": "isp", "prefix-length": 56, "prefix-aliases": []string{"delegated"}})
	x.Add("/firewall/alias-list", obj{"name": "delegated", "type": "network"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-alias": "delegated", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}})
	x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-pool": "lan0@ula", "outside-pool": "lan0@isp", "out-interface": "wan0", "name": "npt"})
	x.Commit()

	// No delegation yet: the route waits, and says why.
	if st := l.b.Status("/ipv6/route", route); st["inactive-reason"] != "pref-src-waiting-for-pool" {
		t.Errorf("before a delegation the route should wait for its pool: %v", st)
	}
	l.stopK = l.kea(t, l.kopts)
	first := l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	na := fmt.Sprint(l.status(t)["address"])
	l.isp.IP("-6", "route", "add", "2001:db8:a00::/40", "via", na)
	l.isp.IP("-6", "route", "add", "2001:db8:b00::/40", "via", na)
	srcOf := func(want string) {
		t.Helper()
		until(t, 15*time.Second, "the route's source "+want, func() (bool, string) {
			r := l.b.NS.route(ipv6, "main", "2001:db8:ee::/48", 1000)
			return fmt.Sprint(r["prefsrc"]) == want, fmt.Sprint(r, l.b.Status("/ipv6/route", route))
		})
	}
	srcOf("2001:db8:a00:2::1")
	// prefix-aliases: the delegation is in the alias's set, read from nft.
	until(t, 45*time.Second, "the delegation in its alias", func() (bool, string) {
		list, _ := l.b.NS.Try("nft", "list", "set", "inet", "flintwall", "l_delegated_v6")
		return strings.Contains(list, "2001:db8:a00::/56"), list
	})

	// NPTv6 out, from the ULA to the LAN's piece of the delegation.
	pingSeen := func(src, want string) string {
		t.Helper()
		stop := capText(t, l.isp, "isp0", "icmp6 and ip6[40] == 128")
		args := []string{"-6", "-c", "1", "-W", "2"}
		if src != "" {
			args = append(args, "-I", src)
		}
		l.lan.Try("ping", append(args, "2001:db8:ff::1")...)
		text := stop()
		if want != "" && !strings.Contains(text, want+" > 2001:db8:ff::1") {
			t.Errorf("from %s, the ISP should see %s:\n%s", src, want, text)
		}
		return text
	}
	until(t, 15*time.Second, "NPTv6 compiled", func() (bool, string) {
		return strings.Contains(nftList(t, l.b.NS), "fd00:db8:9:1::/64 : 2001:db8:a00:1::/64"), nftList(t, l.b.NS)
	})
	pingSeen("fd00:db8:9:1::2", "2001:db8:a00:1::2")

	// The ISP replaces the prefix.
	l.lan.IP("-6", "addr", "add", "2001:db8:a00:1::2/64", "dev", "e0", "nodad")
	l.stopK()
	os.Remove(filepath.Join(l.dir, "srv", "kea", "leases6.csv"))
	k := l.kopts
	k.pdPrefix = "2001:db8:b00::"
	l.stopK = l.kea(t, k)
	time.Sleep(2 * time.Second)
	l.b.Action("/rest/ipv6/dhcp-client/"+l.client+"/action/renew", obj{})
	second := l.waitPrefix(t, "2001:db8:b00:", 40*time.Second)
	srcOf("2001:db8:b00:2::1")
	until(t, 45*time.Second, "the new delegation in its alias, and not the old", func() (bool, string) {
		list, _ := l.b.NS.Try("nft", "list", "set", "inet", "flintwall", "l_delegated_v6")
		return strings.Contains(list, "2001:db8:b00::/56") && !strings.Contains(list, "2001:db8:a00::/56"), list
	})
	until(t, 15*time.Second, "NPTv6 following the pool", func() (bool, string) {
		return strings.Contains(nftList(t, l.b.NS), "fd00:db8:9:1::/64 : 2001:db8:b00:1::/64"), ""
	})
	if text := pingSeen("fd00:db8:9:1::2", "2001:db8:b00:1::2"); strings.Contains(text, "2001:db8:a00:") {
		t.Errorf("the old prefix is still used by NPTv6:\n%s", text)
	}

	// L-14: from the old prefix, an unreachable with code 5 back at the host, and nothing out.
	l.lan.IP("-6", "addr", "add", "2001:db8:b00:1::2/64", "dev", "e0", "nodad")
	before := nftCounter(t, l.b.NS, "dhcp6-stale-source")
	back := capText(t, l.lan, "e0", "icmp6 and ip6[40] == 1")
	if text := pingSeen("2001:db8:a00:1::2", ""); strings.Contains(text, "2001:db8:a00:1::2 >") {
		t.Errorf("traffic from the deprecated %s got out:\n%s", first, text)
	}
	// Type 1, code 5, read from the ICMPv6 header's first two bytes.
	if text := back(); !strings.Contains(text, "destination unreachable") || !strings.Contains(text, "0x0000:  0105 ") {
		t.Errorf("the host should be told code 5 for its old prefix:\n%s", text)
	}
	if after := nftCounter(t, l.b.NS, "dhcp6-stale-source"); after <= before {
		t.Errorf("dhcp6-stale-source didn't count it: %d then %d", before, after)
	}
	// The control: the new prefix's address gets out as it is.
	pingSeen("2001:db8:b00:1::2", "2001:db8:b00:1::2")
	_ = second
}
