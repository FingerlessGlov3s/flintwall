package kea

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// A-3952: gateway=self on a network none of the interface's addresses is in (clients behind
// a relay) sends no routers option, where it used to write the box's address outside the clients'
// subnet. Controls: the same network with an address of the interface in it sends it, a literal
// gateway behind the relay is still sent, and dns-server=self is still sent (the box's address is
// reachable from there).
func TestGatewaySelfBehindRelaySendsNoRouter(t *testing.T) {
	compile := func(netAddr, rng, gateway, ifaceAddr string) string {
		e := build(t,
			rowSpec{dhcpsrv.PoolPath, map[string]any{"name": "p", "ranges": []any{rng}}},
			rowSpec{dhcpsrv.NetworkPath, map[string]any{"address": netAddr, "gateway": []any{gateway}, "dns-server": []any{"self"}}},
			rowSpec{dhcpsrv.ServerPath, map[string]any{"name": "s", "interface": "lan0", "address-pool": "p", "relay": []any{"198.51.100.1"}}},
			rowSpec{"/ip/address", map[string]any{"address": ifaceAddr, "interface": "lan0"}},
		)
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix(ifaceAddr), Static: true, Valid: time.Hour}}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(out.Config4)
	}
	off := compile("198.51.100.0/24", "198.51.100.100-198.51.100.199", "self", "192.0.2.1/24")
	if strings.Contains(off, `"name": "routers"`) {
		t.Errorf("a router outside the clients' subnet was sent:\n%s", off)
	}
	if !strings.Contains(off, `"name": "domain-name-servers"`) || !strings.Contains(off, `"data": "192.0.2.1"`) {
		t.Errorf("control: dns-server=self is no longer sent:\n%s", off)
	}
	if on := compile("192.0.2.0/24", "192.0.2.100-192.0.2.199", "self", "192.0.2.1/24"); !strings.Contains(on, `"name": "routers"`) {
		t.Errorf("control: self in the network sends no router:\n%s", on)
	}
	if lit := compile("198.51.100.0/24", "198.51.100.100-198.51.100.199", "198.51.100.1", "192.0.2.1/24"); !strings.Contains(lit, `"name": "routers"`) || !strings.Contains(lit, `"data": "198.51.100.1"`) {
		t.Errorf("control: a literal gateway behind the relay is not sent:\n%s", lit)
	}
}
