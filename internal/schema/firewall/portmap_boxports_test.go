package firewall_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

const wgAutoID = "01JWGAUTO0000000000000000"

// A port-map entry on a port the box itself listens on is E-FW-56, whichever service it is and
// whatever its setting: SSH moved to 2222, a WireGuard tunnel on listen-port auto with the number the
// allocator gave it. Each case has its control, one thing changed: another port, the other protocol, a
// service bound to loopback alone, a tunnel the allocator has given nothing yet, a disabled tunnel. Both
// families, as an IPv6 entry is a pinhole and takes a different path.
func TestPortMapRefusesTheBoxsOwnListeners(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	ssh := func(more m) cfgRow {
		f := m{"disabled": false, "port": []any{2222}}
		for k, v := range more {
			f[k] = v
		}
		return row("/system/service/ssh", f)
	}
	autoWG := func(more m) cfgRow {
		f := m{"name": "wg9", "listen-port": "auto"}
		for k, v := range more {
			f[k] = v
		}
		return cfgRow{path: "/interface/wireguard", id: wgAutoID, fields: f}
	}
	given := map[schema.PoolName]map[string]uint32{schema.PoolWGPort: {wgAutoID: 51822}}
	for _, a := range []struct{ fam, to string }{{"ipv4", "192.0.2.10"}, {"ipv6", "2001:db8::10"}} {
		for _, c := range []struct {
			name  string
			rows  []cfgRow
			proto string
			port  int
			ids   map[schema.PoolName]map[string]uint32
			fires bool
		}{
			{"ssh on 2222", []cfgRow{ssh(nil)}, "tcp", 2222, nil, true},
			{"ssh on 2222, another port", []cfgRow{ssh(nil)}, "tcp", 2223, nil, false},
			{"ssh on 2222, the other protocol", []cfgRow{ssh(nil)}, "udp", 2222, nil, false},
			{"ssh on 2222 turned off", []cfgRow{ssh(m{"disabled": true})}, "tcp", 2222, nil, false},
			{"ssh on 2222 bound to loopback only", []cfgRow{ssh(m{"listen-address": []string{"127.0.0.1"}})}, "tcp", 2222, nil, false},
			{"a tunnel on auto, its number", []cfgRow{autoWG(nil)}, "udp", 51822, given, true},
			{"a tunnel on auto, another number", []cfgRow{autoWG(nil)}, "udp", 51823, given, false},
			{"a tunnel on auto, tcp", []cfgRow{autoWG(nil)}, "tcp", 51822, given, false},
			{"a tunnel on auto, no number yet", []cfgRow{autoWG(nil)}, "udp", 51822, nil, false},
			{"a tunnel on auto, disabled", []cfgRow{autoWG(m{"disabled": true})}, "udp", 51822, given, false},
			{"a tunnel set by hand", []cfgRow{wg(m{"listen-port": 51900})}, "udp", 51900, nil, true},
		} {
			rows := append(append(wr(pmap), c.rows...), pmEntry(c.proto, c.port, a.to, nil))
			if got := has(schema.ValidateRowsIDs(reg, build(t, rows), c.ids), "E-FW-56"); got != c.fires {
				t.Errorf("%s, %s: E-FW-56 = %v, want %v", a.fam, c.name, got, c.fires)
			}
		}
	}
}
