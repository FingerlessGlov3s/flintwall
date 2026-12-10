//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The NTP server's allowed-zones expands a zone numbered from a pool to the prefix the pool
// gave it, not to the row's host part. Before the prefix there is no IPv6 prefix for the zone (not
// ::/64), and a client in the delegated /64 is answered once it arrives. IPv4 (a static row on the same
// interface) is the control, answered throughout; a client in the neighbouring /64 of the same cable
// is not answered (the deny, with the allowed client as its positive control).
func TestNTPAllowedZoneFollowsAPoolsPrefix(t *testing.T) {
	b := ntpBox(t, "fw")
	lan := addHost(t, b, "lan", 93)
	x := b.Begin()
	x.Add("/ip/address", obj{"address": lan.gw4 + "/24", "interface": lan.boxDev})
	x.Add("/ipv6/pool", obj{"name": "ula"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": lan.boxDev, "from-pool": "ula", "subnet-id": "3", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{lan.boxDev}})
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-zones": []string{"LAN"}, "local-clock": true, "local-stratum": 7})
	x.apply()
	expanded := func() string { return fmt.Sprint(b.Status("/system/ntp/server", "")["expanded-prefixes"]) }
	if e := expanded(); !strings.Contains(e, "10.93.0.0/24") || strings.Contains(e, "::/64") {
		t.Errorf("before the delegation: expanded-prefixes %s", e)
	}
	if a := ntpQuery(t, lan.ns, lan.gw4, 1); a.n != 1 {
		t.Errorf("the IPv4 control: %+v", a)
	}
	x = b.Begin()
	x.Set("/ipv6/pool", "ula", obj{"prefix": "fd00:db8:9::/48"})
	x.apply()
	eventually(t, 30*time.Second, "the zone's expansion holds the delegated /64", func() bool {
		return strings.Contains(expanded(), "fd00:db8:9:3::/64")
	})
	lan.ns.IP("-6", "addr", "add", "fd00:db8:9:3::50/64", "dev", "e0", "nodad")
	lan.ns.IP("-6", "addr", "add", "fd00:db8:9:4::50/64", "dev", "e0", "nodad")
	b.NS.IP("-6", "route", "add", "fd00:db8:9:4::/64", "dev", lan.boxDev)
	if !eventually2(20*time.Second, func() bool {
		return ntpQueryFrom(t, lan.ns, "fd00:db8:9:3::1", "fd00:db8:9:3::50", 1).n == 1
	}) {
		t.Error("a client in the delegated /64, over IPv6, was not answered")
	}
	if a := ntpQueryFrom(t, lan.ns, "fd00:db8:9:3::1", "fd00:db8:9:4::50", 1); a.n != 0 {
		t.Errorf("a client in a /64 nobody allowed was answered: %+v", a)
	}
}
