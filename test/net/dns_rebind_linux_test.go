//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// rebindZone is the upstream's data for TestDNSRebindProtection: names a public upstream could be made
// to answer with an address on a private network, one for each range the box strips, beside a name
// with a public answer and a name whose answer is mixed.
const rebindZone = `local-data: "p10.example.com. 300 IN A 10.9.9.9"
	local-data: "p172.example.com. 300 IN A 172.16.9.9"
	local-data: "p192.example.com. 300 IN A 192.168.9.9"
	local-data: "p169.example.com. 300 IN A 169.254.9.9"
	local-data: "p127.example.com. 300 IN A 127.0.0.1"
	local-data: "p100.example.com. 300 IN A 100.64.9.9"
	local-data: "p0.example.com. 300 IN A 0.0.0.0"
	local-data: "ula.example.com. 300 IN AAAA fd00:9::9"
	local-data: "ula2.example.com. 300 IN AAAA fc00:9::9"
	local-data: "ll6.example.com. 300 IN AAAA fe80::9"
	local-data: "lo6.example.com. 300 IN AAAA ::1"
	local-data: "any6.example.com. 300 IN AAAA ::"
	local-data: "mapped.example.com. 300 IN AAAA ::ffff:10.9.9.9"
	local-data: "mixed.example.com. 300 IN A 10.9.9.9"
	local-data: "mixed.example.com. 300 IN A 198.51.100.9"
	local-data: "internal.example.com. 300 IN A 10.9.9.10"
	local-data: "internal.example.com. 300 IN AAAA fd00:9::10"
	local-data: "sub.internal.example.com. 300 IN A 10.9.9.11"
	local-data: "internal2.example.com. 300 IN A 10.9.9.12"`

// rebindPrivate is each name with a private answer, the type that asks for it and an address that
// name must not carry back (the mapped form is told apart by its absence alone, as unbound prints it
// in hex).
var rebindPrivate = []struct{ name, qtype, addr string }{
	{"p10.example.com", "A", "10.9.9.9"}, {"p172.example.com", "A", "172.16.9.9"}, {"p192.example.com", "A", "192.168.9.9"},
	{"p169.example.com", "A", "169.254.9.9"}, {"p127.example.com", "A", "127.0.0.1"}, {"p100.example.com", "A", "100.64.9.9"},
	{"p0.example.com", "A", "0.0.0.0"},
	{"ula.example.com", "AAAA", "fd00:9::9"}, {"ula2.example.com", "AAAA", "fc00:9::9"}, {"ll6.example.com", "AAAA", "fe80::9"},
	{"lo6.example.com", "AAAA", "::1"}, {"any6.example.com", "AAAA", "::"}, {"mapped.example.com", "AAAA", ""},
}

// TestDNSRebindProtection is T-DNS-22: an upstream's answer that holds a private, loopback,
// link-local, unique-local or IPv4-mapped address is stripped by default, asked over IPv4 and over
// IPv6, and each is read with dig at the client. The controls: a public name answers, a mixed answer
// keeps its public record and loses its private one, a name under rebind-allow-domains answers with
// its private address while its neighbour (internal2, not under internal) is still stripped, a forward
// with allow-private is excepted while one without is not, and with the setting off or the prefix not
// in the list the same name answers. The unbound config is read back with get_option, not from the
// product's config.
func TestDNSRebindProtection(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, rebindZone, "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	flush := func() {
		l.control(t, "flush_zone", ".")
		l.control(t, "flush_infra", "all")
	}
	gone := func(step, name, qtype string) {
		t.Helper()
		for _, f := range fams {
			got := dig(t, l.lan.ns, l.lan.gw(f), name, qtype)
			t.Logf("%s: %s %s over %s: %s %v", step, name, qtype, f.name, got.status, got.records)
			if got.status == "" || len(got.records) != 0 {
				t.Errorf("%s: %s %s over %s was not stripped: %q %v\n%s", step, name, qtype, f.name, got.status, got.records, got.raw)
			}
		}
	}
	answers := func(step, name, qtype, addr string) {
		t.Helper()
		for _, f := range fams {
			if got := dig(t, l.lan.ns, l.lan.gw(f), name, qtype); got.status != "NOERROR" || !got.has(addr) {
				t.Errorf("%s: %s %s over %s: %q %v, want %s\n%s", step, name, qtype, f.name, got.status, got.records, addr, got.raw)
			}
		}
	}
	flush()

	// On by default: every private range is gone, and the public name is the positive control.
	answers("control", "www.example.com", "A", "192.0.2.80")
	answers("control", "www.example.com", "AAAA", "2001:db8::80")
	for _, p := range rebindPrivate {
		gone("default", p.name, p.qtype)
	}
	answers("mixed", "mixed.example.com", "A", "198.51.100.9")
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "mixed.example.com", "A"); got.has("10.9.9.9") {
			t.Errorf("mixed answer over %s kept its private record: %v", f.name, got.records)
		}
	}
	if got := strings.Join(strings.Fields(l.control(t, "get_option", "private-address")), " "); !strings.Contains(got, "fc00::/7") || !strings.Contains(got, "10.0.0.0/8") || !strings.Contains(got, "::ffff:0:0/96") {
		t.Errorf("unbound's private-address is %q", got)
	}

	// An exception by domain: the name and what is under it, and not the neighbour that only shares a
	// suffix of the label.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-allow-domains": []string{"internal.example.com"}})
	x.apply()
	flush()
	answers("allow-domains", "internal.example.com", "A", "10.9.9.10")
	answers("allow-domains", "internal.example.com", "AAAA", "fd00:9::10")
	answers("allow-domains", "sub.internal.example.com", "A", "10.9.9.11")
	gone("allow-domains neighbour", "internal2.example.com", "A")
	gone("allow-domains others", "p10.example.com", "A")
	gone("allow-domains others", "ula.example.com", "AAAA")

	// Back to no exception: the name is stripped again.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-allow-domains": []string{}})
	x.apply()
	flush()
	gone("exception removed", "internal.example.com", "A")
	gone("exception removed", "internal.example.com", "AAAA")

	// A forward row's allow-private (the default) is an exception for its zone, and allow-private=no
	// is not.
	x = l.b.Begin()
	fw := x.Add("/ip/dns/forward", obj{"zone": "internal.example.com", "servers": []string{l.up.addr6}})
	x.apply()
	flush()
	answers("forward allow-private", "internal.example.com", "A", "10.9.9.10")
	gone("forward allow-private neighbour", "internal2.example.com", "A")
	x = l.b.Begin()
	x.Set("/ip/dns/forward", fw, obj{"allow-private": false})
	x.apply()
	flush()
	gone("forward allow-private=no", "internal.example.com", "A")
	x = l.b.Begin()
	x.Del("/ip/dns/forward", fw)
	x.apply()

	// Extra prefixes: a public answer is stripped once its prefix is listed (the control that the list
	// is read, on both families), and answers again when it isn't.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-extra-prefixes": []string{"192.0.2.0/24", "2001:db8::/32"}})
	x.apply()
	flush()
	gone("extra prefixes", "www.example.com", "A")
	gone("extra prefixes", "www.example.com", "AAAA")
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-extra-prefixes": []string{}})
	x.apply()
	flush()
	answers("extra prefixes removed", "www.example.com", "A", "192.0.2.80")
	answers("extra prefixes removed", "www.example.com", "AAAA", "2001:db8::80")

	// Off: the same names answer with their private addresses, so what stripped them was the setting.
	before := pidRE2.FindString(l.control(t, "status"))
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-protection": false})
	x.apply()
	flush()
	if after := pidRE2.FindString(l.control(t, "status")); after != before {
		t.Errorf("rebind-protection restarted unbound (%s then %s)", before, after)
	}
	for _, p := range rebindPrivate {
		if p.addr == "" {
			continue
		}
		answers("off", p.name, p.qtype, p.addr)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "mapped.example.com", "AAAA"); len(got.records) != 1 {
			t.Errorf("off: the mapped address over %s: %v", f.name, got.records)
		}
	}
	if got := l.control(t, "get_option", "private-address"); strings.Contains(got, "10.0.0.0/8") {
		t.Errorf("off: unbound still has private-address %q", got)
	}
}

// ownZone is the upstream's data for TestDNSRebindOwnNetworks: public-range answers that sit inside
// the networks the box will have on its LAN (203.0.113.0/24, the LAN's IPv6 /64, 198.51.100.0/24 and
// 2001:db8:77::/64 added later), and one outside every one of them.
const ownZone = `local-data: "own4.example.com. 300 IN A 203.0.113.50"
	local-data: "own6.example.com. 300 IN AAAA 2001:db8:1001::50"
	local-data: "mixed4.example.com. 300 IN A 203.0.113.51"
	local-data: "mixed4.example.com. 300 IN A 192.0.2.99"
	local-data: "internal.example.com. 300 IN A 203.0.113.60"
	local-data: "internal.example.com. 300 IN AAAA 2001:db8:1001::60"
	local-data: "internal2.example.com. 300 IN A 203.0.113.61"
	local-data: "late4.example.com. 300 IN A 198.51.100.50"
	local-data: "late6.example.com. 300 IN AAAA 2001:db8:77::50"
	local-data: "far.example.com. 300 IN A 192.0.2.98"
	local-data: "far.example.com. 300 IN AAAA 2001:db8:9::98"`

// TestDNSRebindOwnNetworks is A-1356: the box's own networks are protected from rebinding by default,
// on both families. A LAN numbered from public and documentation blocks (203.0.113.0/24 added to the
// LAN cable, and its IPv6 /64) has its names stripped from an upstream's answer with no
// rebind-extra-prefixes; a name outside every own network, and a mixed answer's outside record,
// answer (the controls). A domain in rebind-allow-domains and a forward with allow-private still
// answer into the own network, with their neighbour stripped. A later address (IPv4 and IPv6) joins the
// list with a live reload (unbound's pid unchanged) and leaves it when deleted. With the setting off
// everything answers again, and on again it is stripped again: the setting was the cause. The running
// unbound is read with get_option.
// T-DNS-23.
func TestDNSRebindOwnNetworks(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, ownZone, "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	pub4 := x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": l.lan.boxDev})
	x.apply()
	flush := func() {
		l.control(t, "flush_zone", ".")
		l.control(t, "flush_infra", "all")
	}
	gone := func(step, name, qtype string) {
		t.Helper()
		for _, f := range fams {
			got := dig(t, l.lan.ns, l.lan.gw(f), name, qtype)
			t.Logf("%s: %s %s over %s: %s %v", step, name, qtype, f.name, got.status, got.records)
			if got.status == "" || len(got.records) != 0 {
				t.Errorf("%s: %s %s over %s was not stripped: %q %v\n%s", step, name, qtype, f.name, got.status, got.records, got.raw)
			}
		}
	}
	answers := func(step, name, qtype, addr string) {
		t.Helper()
		for _, f := range fams {
			if got := dig(t, l.lan.ns, l.lan.gw(f), name, qtype); got.status != "NOERROR" || !got.has(addr) {
				t.Errorf("%s: %s %s over %s: %q %v, want %s\n%s", step, name, qtype, f.name, got.status, got.records, addr, got.raw)
			}
		}
	}
	pid := func() string { return pidRE2.FindString(l.control(t, "status")) }
	flush()
	start := pid()

	// Default: the own networks are stripped, the outside answers.
	answers("control", "far.example.com", "A", "192.0.2.98")
	answers("control", "far.example.com", "AAAA", "2001:db8:9::98")
	gone("default", "own4.example.com", "A")
	gone("default", "own6.example.com", "AAAA")
	answers("mixed", "mixed4.example.com", "A", "192.0.2.99")
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "mixed4.example.com", "A"); got.has("203.0.113.51") {
			t.Errorf("mixed answer over %s kept its own-network record: %v", f.name, got.records)
		}
	}
	opt := func() string { return strings.Join(strings.Fields(l.control(t, "get_option", "private-address")), " ") }
	if got := opt(); !strings.Contains(got, "203.0.113.0/24") || !strings.Contains(got, "2001:db8:1001::/64") || !strings.Contains(got, "10.0.0.0/8") {
		t.Errorf("private-address is %q", got)
	}

	// An allowed domain and a forward with allow-private answer into the own network.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-allow-domains": []string{"internal.example.com"}})
	x.apply()
	flush()
	answers("allow-domains", "internal.example.com", "A", "203.0.113.60")
	answers("allow-domains", "internal.example.com", "AAAA", "2001:db8:1001::60")
	gone("allow-domains neighbour", "internal2.example.com", "A")
	gone("allow-domains others", "own4.example.com", "A")
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-allow-domains": []string{}})
	x.apply()
	flush()
	gone("exception removed", "internal.example.com", "A")
	x = l.b.Begin()
	fw := x.Add("/ip/dns/forward", obj{"zone": "internal.example.com", "servers": []string{l.up.addr6}})
	x.apply()
	flush()
	answers("forward allow-private", "internal.example.com", "A", "203.0.113.60")
	gone("forward allow-private neighbour", "internal2.example.com", "A")
	x = l.b.Begin()
	x.Set("/ip/dns/forward", fw, obj{"allow-private": false})
	x.apply()
	flush()
	gone("forward allow-private=no", "internal.example.com", "A")
	x = l.b.Begin()
	x.Del("/ip/dns/forward", fw)
	x.apply()

	// Addresses added later join the list live, one for each family, and leave it when deleted.
	answers("before late", "late4.example.com", "A", "198.51.100.50")
	answers("before late", "late6.example.com", "AAAA", "2001:db8:77::50")
	x = l.b.Begin()
	late4 := x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": l.lan.boxDev})
	late6 := x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": l.lan.boxDev, "no-dad": true})
	x.apply()
	flush()
	gone("late address", "late4.example.com", "A")
	gone("late address", "late6.example.com", "AAAA")
	if got := opt(); !strings.Contains(got, "198.51.100.0/24") || !strings.Contains(got, "2001:db8:77::/64") {
		t.Errorf("private-address after the addresses came: %q", got)
	}
	if now := pid(); now != start {
		t.Errorf("an address change restarted unbound (%s then %s)", start, now)
	}
	x = l.b.Begin()
	x.Del("/ip/address", late4)
	x.Del("/ipv6/address", late6)
	x.apply()
	flush()
	answers("late address deleted", "late4.example.com", "A", "198.51.100.50")
	answers("late address deleted", "late6.example.com", "AAAA", "2001:db8:77::50")
	if got := opt(); strings.Contains(got, "198.51.100.0/24") || strings.Contains(got, "2001:db8:77::/64") {
		t.Errorf("private-address after the addresses went: %q", got)
	}
	gone("still own", "own4.example.com", "A")

	// Off restores the old behaviour, on strips again.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-protect-own-networks": false})
	x.apply()
	flush()
	answers("off", "own4.example.com", "A", "203.0.113.50")
	answers("off", "own6.example.com", "AAAA", "2001:db8:1001::50")
	if got := opt(); strings.Contains(got, "203.0.113.0/24") || strings.Contains(got, "2001:db8:1001::/64") || !strings.Contains(got, "10.0.0.0/8") {
		t.Errorf("off: private-address is %q", got)
	}
	if now := pid(); now != start {
		t.Errorf("the setting restarted unbound (%s then %s)", start, now)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-protect-own-networks": true})
	x.apply()
	flush()
	gone("on again", "own4.example.com", "A")
	gone("on again", "own6.example.com", "AAAA")

	// An address row disabled leaves the list; enabled it is back.
	x = l.b.Begin()
	x.Set("/ip/address", pub4, obj{"disabled": true})
	x.apply()
	flush()
	answers("address disabled", "own4.example.com", "A", "203.0.113.50")
	x = l.b.Begin()
	x.Set("/ip/address", pub4, obj{"disabled": false})
	x.apply()
	flush()
	gone("address enabled", "own4.example.com", "A")
}
