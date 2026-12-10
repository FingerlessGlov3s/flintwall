//go:build linux

package nettest

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestP7DNSAccessByNetwork: an /ip/dns/access entry naming a /ip/dhcp-server/network allows that
// network's IPv4 prefix. Read with dig at the client on both families: the IPv4 query is answered, and
// the IPv6 query, which the network does not cover, is REFUSED until a prefix entry allows it (the
// control for each). Turning the entry to refuse refuses the IPv4 query, and a network an entry names
// can't be deleted.
func TestP7DNSAccessByNetwork(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	net := x.Add("/ip/dhcp-server/network", obj{"address": "10.1.0.0/24"})
	other := x.Add("/ip/dhcp-server/network", obj{"address": "10.77.0.0/24"})
	entry := x.Add("/ip/dns/access", obj{"src-type": "network", "network": net, "action": "allow"})
	x.Commit()
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); !got.has("192.0.2.80") {
		t.Errorf("IPv4 from the named network: %s %v", got.status, got.records)
	}
	if got := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A"); got.status != "REFUSED" {
		t.Errorf("IPv6, which the network does not cover: %q, want REFUSED", got.status)
	}
	if st := l.b.Status("/ip/dns/access", entry); fmt.Sprint(st["expanded-prefixes"]) != "[10.1.0.0/24]" {
		t.Errorf("expanded-prefixes: %v", st["expanded-prefixes"])
	}
	// An access entry never appears in unbound's list of local zones, so the check reads the config
	// unbound runs from. The control is the named network, whose access-control line is
	// there; the other network no entry names has none, and nor does its prefix appear anywhere.
	conf, err := os.ReadFile(l.dir + "/unbound.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "access-control: 10.1.0.0/24 allow") {
		t.Errorf("control: the named network's prefix is not in the access list:\n%s", conf)
	}
	if strings.Contains(string(conf), "10.77.") {
		t.Errorf("a network no entry names reached unbound's config (%s):\n%s", other, conf)
	}
	x = l.b.Begin()
	x.Add("/ip/dns/access", obj{"src-type": "prefix", "prefix": "2001:db8:1001::/64", "action": "allow"})
	x.Commit()
	if got := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A"); !got.has("192.0.2.80") {
		t.Errorf("IPv6 allowed by a prefix: %s %v", got.status, got.records)
	}
	x = l.b.Begin()
	x.Set("/ip/dns/access", entry, obj{"action": "refuse"})
	x.Commit()
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); got.status != "REFUSED" {
		t.Errorf("IPv4 with the entry refusing: %q, want REFUSED", got.status)
	}
	x = l.b.Begin()
	if code, data := x.b.do("DELETE", "/rest/ip/dhcp-server/network/"+net, x.id, nil); code != 409 || !strings.Contains(string(data), "E-REFERENCED") {
		t.Errorf("deleting a network an access entry names: HTTP %d: %s", code, data)
	}
}

// TestP7DNSStaticAddressAlias: an AAAA record that names a dynamic-ipv6-host alias answers one record
// for each host part of the alias on each global prefix of its interface, on both families of client,
// and a PTR each with add-ptr. A second prefix on the interface adds its addresses, and taking it away
// takes them away (the box's addresses changing under the record, read from the answers). A record with
// its own address is the control, and a link-local address on the interface is never an answer.
func TestP7DNSStaticAddressAlias(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.Add("/firewall/alias-list", obj{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10", "::20"}})
	rec := x.Add("/ip/dns/static", obj{"name": "srv.lan.test", "type": "AAAA", "address-alias": "hosts", "add-ptr": true, "ttl": "30s"})
	x.Add("/ip/dns/static", obj{"name": "fixed.lan.test", "type": "AAAA", "address": "2001:db8:ffff::7"})
	x.Add("/ipv6/address", obj{"address": "fe80::1234/64", "interface": "lan0", "no-dad": true})
	x.Commit()
	for _, f := range fams {
		got := dig(t, l.lan.ns, l.lan.gw(f), "srv.lan.test", "AAAA")
		if !got.has("2001:db8:1001::10") || !got.has("2001:db8:1001::20") || len(got.records) != 2 {
			t.Errorf("%s: the alias's addresses: %s %v", f.name, got.status, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "fixed.lan.test", "AAAA"); !got.has("2001:db8:ffff::7") {
			t.Errorf("%s: the record with its own address: %s %v", f.name, got.status, got.records)
		}
	}
	ptr := dig(t, l.lan.ns, l.lan.gw4, reverse6("2001:db8:1001::20"), "PTR")
	if !ptr.has("srv.lan.test.") {
		t.Errorf("the PTR of an alias address: %s %v", ptr.status, ptr.records)
	}
	// A second prefix on the interface: its addresses join the answer.
	x = l.b.Begin()
	second := x.Add("/ipv6/address", obj{"address": "2001:db8:2002::1/64", "interface": "lan0", "no-dad": true})
	x.Commit()
	eventually(t, 20*time.Second, "the second prefix's addresses", func() bool {
		return dig(t, l.lan.ns, l.lan.gw4, "srv.lan.test", "AAAA").has("2001:db8:2002::10")
	})
	if got := dig(t, l.lan.ns, l.lan.gw6, "srv.lan.test", "AAAA"); len(got.records) != 4 || !got.has("2001:db8:2002::20") || !got.has("2001:db8:1001::10") {
		t.Errorf("both prefixes, over IPv6: %v", got.records)
	}
	st := l.b.Status("/ip/dns/static", rec)
	if !strings.Contains(fmt.Sprint(st["lines"]), "2001:db8:2002::10") {
		t.Errorf("status lines: %v", st["lines"])
	}
	x = l.b.Begin()
	x.Del("/ip/address", second)
	x.Commit()
	eventually(t, 20*time.Second, "the second prefix's addresses to go", func() bool {
		got := dig(t, l.lan.ns, l.lan.gw4, "srv.lan.test", "AAAA")
		return len(got.records) == 2 && !got.has("2001:db8:2002::10")
	})
}

// TestP7NTPAllowedNetworks: allowed-networks serves a /ip/dhcp-server/network's IPv4 prefix. The
// client in that network is answered, and so is nobody on the IPv6 prefix of the same cable (the
// network is IPv4) until an allowed prefix lets it in, and another host on a network no entry names is
// not answered (each the control for the other).
func TestP7NTPAllowedNetworks(t *testing.T) {
	b := ntpBox(t, "fw")
	x := b.Begin()
	lan := addHost(t, b, "lan", 91)
	other := addHost(t, b, "other", 92)
	lan.addrRows(x)
	other.addrRows(x)
	n1 := x.Add("/ip/dhcp-server/network", obj{"address": "10.91.0.0/24"})
	x.Add("/ip/dhcp-server/network", obj{"address": "10.92.0.0/24"})
	x.Set("/system/ntp/server", "", obj{"disabled": false, "allowed-networks": []string{n1}, "local-clock": true, "local-stratum": 7})
	x.Commit()
	if st := b.Status("/system/ntp/server", ""); fmt.Sprint(st["expanded-prefixes"]) != "[10.91.0.0/24]" {
		t.Errorf("expanded-prefixes: %v", st["expanded-prefixes"])
	}
	if a := ntpQuery(t, lan.ns, lan.gw4, 1); a.n != 1 || a.stratum != 7 {
		t.Errorf("IPv4 from the named network: %+v", a)
	}
	if a := ntpQuery(t, lan.ns, lan.gw6, 1); a.n != 0 {
		t.Errorf("IPv6 from the same cable, which no network covers: %+v", a)
	}
	if a := ntpQuery(t, other.ns, other.gw4, 1); a.n != 0 {
		t.Errorf("IPv4 from a network no entry names: %+v", a)
	}
	pid := b.chronydPID()
	x = b.Begin()
	x.Set("/system/ntp/server", "", obj{"allowed-prefixes": []string{"2001:db8:105b::/64"}})
	x.Commit()
	if a := ntpQuery(t, lan.ns, lan.gw6, 1); a.n != 1 {
		t.Errorf("IPv6 allowed by a prefix beside the network: %+v", a)
	}
	if b.chronydPID() != pid {
		t.Error("allowing a prefix restarted chronyd")
	}
}
