package fw

import (
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/listeners"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

func listenWorld() World {
	ip := func(s string, bits int) IfAddr { return IfAddr{Addr: netip.MustParseAddr(s), Bits: bits, Global: true} }
	return World{
		MTU: map[string]int{"lan0": 1500, "wan0": 1500, "mgmt0": 1500},
		Addrs: map[string][]IfAddr{
			"lan0":  {ip("192.0.2.1", 24), ip("2001:db8:1::1", 64)},
			"wan0":  {ip("198.51.100.1", 24), ip("2001:db8:2::1", 64)},
			"mgmt0": {ip("203.0.113.1", 24), ip("2001:db8:3::1", 64)},
		},
	}
}

// T-LISTEN-1: which zones reach a listening socket. The expectations are written from the
// policy below by hand: LAN may reach the router on tcp 8080 and, over IPv4 only, tcp 8081; the
// management zone reaches ssh, web and api by its role; nothing else is open.
func TestListenerExposure(t *testing.T) {
	c := mustConfig(t, map[string][]map[string]any{
		fwschema.ZonePath: {
			{"name": "LAN", "interfaces": []string{"lan0"}},
			{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"},
			{"name": "MGMT", "interfaces": []string{"mgmt0"}, "role": "management"},
		},
		fwschema.RulePath: {
			{"name": "lan-8080", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}},
			{"name": "lan-8081-v4", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8081"}, "family": "ipv4"},
		},
	})
	lk := Lookup{Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} }}
	w := listenWorld()
	sock := func(proto, addr string, port uint16, dual bool) listeners.Socket {
		return listeners.Socket{Proto: proto, Addr: netip.MustParseAddr(addr), Port: port, Dual: dual}
	}
	tests := []struct {
		name     string
		s        listeners.Socket
		exposed  []string
		mgmt     []string
		exposure string
	}{
		{"v4 wildcard on an allowed port", sock("tcp", "0.0.0.0", 8080, false), []string{"LAN"}, nil, "exposed"},
		{"v6 wildcard (dual) on an allowed port", sock("tcp", "::", 8080, true), []string{"LAN"}, nil, "exposed"},
		{"v6-only wildcard on an allowed port", sock("tcp", "::", 8080, false), []string{"LAN"}, nil, "exposed"},
		{"dual wildcard, port allowed over IPv4 only: the v4-mapped side is reached", sock("tcp", "::", 8081, true), []string{"LAN"}, nil, "exposed"},
		{"v6-only wildcard, port allowed over IPv4 only", sock("tcp", "::", 8081, false), nil, nil, "none"},
		{"one v6 address of WAN, the port LAN is allowed", sock("tcp", "2001:db8:2::1", 8080, false), []string{"LAN"}, nil, "exposed"},
		{"a port nothing allows", sock("tcp", "0.0.0.0", 9999, false), nil, nil, "none"},
		{"the allowed port, over UDP", sock("udp", "0.0.0.0", 8080, false), nil, nil, "none"},
		{"loopback v4", sock("tcp", "127.0.0.1", 8080, false), nil, nil, "none"},
		{"loopback v6", sock("tcp", "::1", 8080, false), nil, nil, "none"},
		{"ssh is management", sock("tcp", "0.0.0.0", 22, false), nil, []string{"MGMT"}, "management"},
		{"ssh over IPv6", sock("tcp", "::", 22, true), nil, []string{"MGMT"}, "management"},
		{"web on the management address", sock("tcp", "203.0.113.1", 443, false), nil, []string{"MGMT"}, "management"},
	}
	for _, tc := range tests {
		got := ExposureOf(c, nil, tc.s, w, lk)
		if !slices.Equal(got.Exposed, tc.exposed) || !slices.Equal(got.Management, tc.mgmt) || got.Kind() != tc.exposure {
			t.Errorf("%s: %s exposed %v management %v (%s), want %v %v (%s); %v", tc.name, tc.s.ID(), got.Exposed, got.Management, got.Kind(), tc.exposed, tc.mgmt, tc.exposure, got.Detail)
		}
	}
	rows := ListenerRows(c, nil, []listeners.Socket{sock("tcp", "::", 8080, true)}, w, lk, [2]uint16{32768, 60999})
	if len(rows) != 1 || rows[0]["name"] != "tcp [::]:8080" || rows[0]["family"] != "both" || rows[0]["scope"] != "wildcard" || rows[0]["exposure"] != "exposed" {
		t.Errorf("row %v", rows)
	}
}

// A wildcard socket takes a packet for any address of the box, so a rule that lets a zone
// reach the box on an address that is not the first on the interface it arrived on is a way in. The
// controls: the first address of the interface, and an address no rule names.
func TestWildcardExposureTriesEveryAddressOfTheBox(t *testing.T) {
	ip := func(s string, bits int) IfAddr { return IfAddr{Addr: netip.MustParseAddr(s), Bits: bits, Global: true} }
	w := World{
		MTU: map[string]int{"lan0": 1500, "wan0": 1500},
		Addrs: map[string][]IfAddr{
			"lan0": {ip("192.0.2.1", 24), ip("192.0.2.2", 24), ip("2001:db8:1::1", 64), ip("2001:db8:1::2", 64)},
			"wan0": {ip("198.51.100.1", 24), ip("2001:db8:2::1", 64)},
		},
	}
	lk := Lookup{Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} }}
	for _, tc := range []struct {
		name, dst, wild string
		dual            bool
		want            string
	}{
		{"the interface's first IPv4 address (control)", "192.0.2.1", "0.0.0.0", false, "exposed"},
		{"its second IPv4 address", "192.0.2.2", "0.0.0.0", false, "exposed"},
		{"the other interface's IPv4 address", "198.51.100.1", "0.0.0.0", false, "exposed"},
		{"the first IPv6 address (control)", "2001:db8:1::1", "::", false, "exposed"},
		{"its second IPv6 address", "2001:db8:1::2", "::", false, "exposed"},
		{"the other interface's IPv6 address", "2001:db8:2::1", "::", false, "exposed"},
		{"an address no rule names (control)", "192.0.2.99", "0.0.0.0", false, "none"},
		{"an IPv6 address no rule names (control)", "2001:db8:1::99", "::", false, "none"},
	} {
		c := mustConfig(t, map[string][]map[string]any{
			fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
			fwschema.RulePath: {{"name": "one", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "dst-address": []string{tc.dst}}},
		})
		got := ExposureOf(c, nil, listeners.Socket{Proto: "tcp", Addr: netip.MustParseAddr(tc.wild), Port: 8080, Dual: tc.dual}, w, lk)
		if got.Kind() != tc.want {
			t.Errorf("%s: %s, want %s: %v", tc.name, got.Kind(), tc.want, got.Detail)
		}
	}
}
