package dhcp

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func adr(s string) netip.Addr   { return netip.MustParseAddr(s) }

// TestClasslessRoutesAreChecked holds option 121 to the policy in A-1160. Each refusal has an
// accepted route beside it in the same lease as its control, so a policy that refused everything
// fails.
func TestClasslessRoutesAreChecked(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// The lease is 192.0.2.100/24 with the router 192.0.2.1. The box also owns 198.51.100.1/24 (a LAN).
	own := []netip.Prefix{pfx("198.51.100.1/24")}
	cases := []struct {
		name, route, mode string
		ok                bool
	}{
		{"an ordinary route", "203.0.113.0/24 192.0.2.1", "yes", true},
		{"a host route elsewhere", "203.0.113.7/32 192.0.2.1", "yes", true},
		{"a block that holds the LAN", "198.51.0.0/16 192.0.2.1", "yes", true},
		{"the LAN itself", "198.51.100.0/24 192.0.2.1", "yes", false},
		{"part of the LAN", "198.51.100.0/25 192.0.2.1", "yes", false},
		{"the LAN's own address", "198.51.100.1/32 192.0.2.1", "yes", false},
		{"the lease's own subnet", "192.0.2.0/25 192.0.2.1", "yes", false},
		{"loopback", "127.0.0.0/8 192.0.2.1", "yes", false},
		{"multicast", "224.0.0.0/4 192.0.2.1", "yes", false},
		{"link-local", "169.254.0.0/16 192.0.2.1", "yes", false},
		{"this-network", "0.0.0.0/8 192.0.2.1", "yes", false},
		{"a loopback next hop", "203.0.113.0/24 127.0.0.1", "yes", false},
		{"a multicast next hop", "203.0.113.0/24 224.0.0.1", "yes", false},
		{"a link-local next hop", "203.0.113.0/24 169.254.1.1", "yes", false},
		{"an unspecified next hop", "203.0.113.0/24 0.0.0.0", "yes", false},
		{"a broadcast next hop", "203.0.113.0/24 255.255.255.255", "yes", false},
		{"the lease address as next hop", "203.0.113.0/24 192.0.2.100", "yes", false},
		{"an off-link next hop", "203.0.113.0/24 203.0.113.9", "yes", false},
		{"a default, allowed", "0.0.0.0/0 192.0.2.1", "yes", true},
		{"a default, classless-only", "0.0.0.0/0 192.0.2.1", "special-classless", true},
		{"a default, refused", "0.0.0.0/0 192.0.2.1", "no", false},
		{"half a default, allowed", "0.0.0.0/1 192.0.2.1", "yes", true},
		{"half a default, refused", "128.0.0.0/1 192.0.2.1", "no", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := map[string]string{"new_ip_address": "192.0.2.100", "new_subnet_cidr": "24", "new_routers": "192.0.2.1", "new_dhcp_lease_time": "3600",
				"new_classless_static_routes": c.route}
			l, err := ParseLease4(env, now)
			if err != nil {
				t.Fatal(err)
			}
			e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0", "add-default-route": c.mode}}})
			rows, refused := Rows4(e.Rows("/ip/dhcp-client")[0], l, now, own, nil, nil)
			routes := 0
			for _, r := range rows {
				if r.Path == "/ip/route" {
					routes++
				}
			}
			if c.ok && (routes != 1 || len(refused) != 0) {
				t.Errorf("should be installed: routes=%d refused=%v", routes, refused)
			}
			if !c.ok && (routes != 0 || len(refused) != 1) {
				t.Errorf("should be refused and said: routes=%d refused=%v", routes, refused)
			}
		})
	}
}

func TestClasslessCountAndShape(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	var pairs []string
	for i := 0; i < MaxClasslessRoutes+10; i++ {
		pairs = append(pairs, fmt.Sprintf("203.0.113.%d/32 192.0.2.1", i))
	}
	env := map[string]string{"new_ip_address": "192.0.2.100", "new_subnet_cidr": "24", "new_dhcp_lease_time": "3600",
		"new_classless_static_routes": strings.Join(pairs, " ")}
	l, err := ParseLease4(env, now)
	if err != nil {
		t.Fatal(err)
	}
	e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0"}}})
	rows, refused := Rows4(e.Rows("/ip/dhcp-client")[0], l, now, nil, nil, nil)
	n := 0
	for _, r := range rows {
		if r.Path == "/ip/route" {
			n++
		}
	}
	if n != MaxClasslessRoutes {
		t.Errorf("%d routes installed, want the cap %d", n, MaxClasslessRoutes)
	}
	if len(refused) == 0 || !strings.Contains(strings.Join(refused, "\n"), "more than") {
		t.Errorf("the routes over the cap should be counted in what's refused: %v", refused)
	}

	// An IPv6 destination, a bad length, a gateway that isn't an address and an odd field are all
	// said, and the one good route beside them stays.
	env["new_classless_static_routes"] = "2001:db8::/32 192.0.2.1 203.0.113.0/33 192.0.2.1 203.0.113.0/24 notanaddr 203.0.113.0/24 192.0.2.1 203.0.113.128/25"
	l, err = ParseLease4(env, now)
	if err != nil {
		t.Fatal(err)
	}
	rows, refused = Rows4(e.Rows("/ip/dhcp-client")[0], l, now, nil, nil, nil)
	n = 0
	for _, r := range rows {
		if r.Path == "/ip/route" {
			n++
		}
	}
	if n != 1 || len(refused) != 4 {
		t.Errorf("one good route and four said: routes=%d refused=%v", n, refused)
	}
}

func TestLeaseAddressIsChecked(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	good := map[string]string{"new_ip_address": "192.0.2.100", "new_subnet_cidr": "24", "new_dhcp_lease_time": "3600"}
	if l, err := ParseLease4(good, now); err != nil || l.Address.String() != "192.0.2.100/24" {
		t.Fatalf("control: %v %v", l, err)
	}
	for _, c := range []struct{ name, ip, bits string }{
		{"a prefix length over 32", "192.0.2.100", "33"},
		{"a prefix length that isn't a number", "192.0.2.100", "abc"},
		{"a negative prefix length", "192.0.2.100", "-1"},
		{"a zero prefix length", "192.0.2.100", "0"},
		{"the unspecified address", "0.0.0.0", "24"},
		{"loopback", "127.0.0.9", "24"},
		{"multicast", "224.0.0.5", "24"},
		{"link-local", "169.254.7.7", "24"},
		{"broadcast", "255.255.255.255", "24"},
		{"an IPv6 address", "2001:db8::1", "24"},
	} {
		env := map[string]string{"new_ip_address": c.ip, "new_subnet_cidr": c.bits, "new_dhcp_lease_time": "3600"}
		if l, err := ParseLease4(env, now); err == nil {
			t.Errorf("%s: taken: %v", c.name, l.Address)
		}
	}
}

func TestPeerServersAreChecked(t *testing.T) {
	e := effective(t, map[string][]map[string]any{
		"/ip/dhcp-client":   {{"interface": "wan0", "use-peer-dns": true, "use-peer-ntp": true}},
		"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp", "use-peer-dns": true, "use-peer-ntp": true}},
		"/ipv6/pool":        {{"name": "isp"}},
	})
	own := []netip.Prefix{pfx("198.51.100.1/24"), pfx("2001:db8:1::1/64")}
	bad4 := []string{"127.0.0.1", "224.0.0.251", "0.0.0.0", "255.255.255.255", "169.254.1.1", "198.51.100.1", "::ffff:192.0.2.53", "::1", "ff02::fb", "2001:db8:1::1"}
	good4 := "192.0.2.53"
	rows, refused := PeerRows(e.Rows("/ip/dhcp-client")[0], 4, append(append([]string{}, bad4...), good4), append(append([]string{}, bad4...), "ntp.example.com"), own)
	var got []string
	for _, r := range rows {
		got = append(got, fmt.Sprint(r.Fields["address"]))
	}
	if strings.Join(got, ",") != "192.0.2.53,ntp.example.com" {
		t.Errorf("only the good server and the name should stay: %v", got)
	}
	if len(refused) != 2*len(bad4) {
		t.Errorf("each refusal is said once for DNS and once for NTP: %d %v", len(refused), refused)
	}
	// IPv6 client: the same policy, with an IPv6 control.
	bad6 := []string{"::1", "ff02::1", "fe80::1", "::", "::ffff:192.0.2.53", "2001:db8:1::1"}
	rows, refused = PeerRows(e.Rows("/ipv6/dhcp-client")[0], 6, append(append([]string{}, bad6...), "2001:db8::53"), nil, own)
	if len(rows) != 1 || rows[0].Fields["address"] != "2001:db8::53" {
		t.Errorf("v6: %v", rows)
	}
	if len(refused) == 0 {
		t.Errorf("v6: nothing said for %v", bad6)
	}
	// The count is bounded.
	var many []string
	for i := 1; i <= MaxPeerServers+5; i++ {
		many = append(many, fmt.Sprintf("192.0.2.%d", i))
	}
	rows, refused = PeerRows(e.Rows("/ip/dhcp-client")[0], 4, many, nil, own)
	if len(rows) != MaxPeerServers || len(refused) != 1 {
		t.Errorf("cap: %d rows, said %v", len(rows), refused)
	}
}
