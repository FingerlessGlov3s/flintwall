package all

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// dhcpProblems validates a config of rows and returns the codes raised, by severity prefix.
func dhcpProblems(t *testing.T, rows [][2]any) []string {
	t.Helper()
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, pr := range rows {
		path := pr[0].(string)
		r := schema.NewRow(fmt.Sprintf("01HZZZZZZZZZZZZZZZZZZZ%04d", i+1), "")
		if reg.Object(path).Kind == schema.Singleton {
			r = schema.NewRow(schema.SingletonID, "")
		}
		for k, v := range pr[1].(map[string]any) {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, x := range ss {
					as[i] = x
				}
				v = as
			}
			nv, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, nv)
		}
		b.Put(path, r)
	}
	var out []string
	for _, p := range schema.ValidateRows(reg, b.Done()) {
		out = append(out, p.Code)
	}
	return out
}

func has(codes []string, c string) bool {
	for _, x := range codes {
		if x == c {
			return true
		}
	}
	return false
}

// Gateway=self behind a relay (no address of the box's interface is in the network) warns,
// and the same network on a direct server, or with the gateway named, does not.
func TestDHCPGatewaySelfBehindARelayWarns(t *testing.T) {
	base := func(srv map[string]any, nw map[string]any) [][2]any {
		return [][2]any{
			{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}},
			{dhcpsrv.ServerPath, srv},
			{dhcpsrv.NetworkPath, nw},
		}
	}
	relayed := map[string]any{"name": "lan", "interface": "lan0", "relay": []string{"198.51.100.1"}}
	if c := dhcpProblems(t, base(relayed, map[string]any{"address": "198.51.100.0/24"})); !has(c, "W-DHCP-10") {
		t.Errorf("no warning for self behind a relay: %v", c)
	}
	if c := dhcpProblems(t, base(relayed, map[string]any{"address": "198.51.100.0/24", "gateway": []string{"198.51.100.1"}})); has(c, "W-DHCP-10") {
		t.Errorf("control, the gateway named: %v", c)
	}
	direct := map[string]any{"name": "lan", "interface": "lan0"}
	if c := dhcpProblems(t, base(direct, map[string]any{"address": "192.0.2.0/24"})); has(c, "W-DHCP-10") {
		t.Errorf("control, a direct server: %v", c)
	}
}

// A DHCPv6 address-range that holds the box's own host part warns, and a static lease on
// the box's own address (both families) is an error. A range and a lease one address away are the
// controls.
func TestDHCPOwnAddressChecksOnBothFamilies(t *testing.T) {
	v6 := func(rng string, lease string) [][2]any {
		rows := [][2]any{
			{"/ipv6/address", map[string]any{"address": "2001:db8:0:1::1/64", "interface": "lan0"}},
			{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "address-range": rng}},
		}
		if lease != "" {
			rows = append(rows, [2]any{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "address": lease, "duid": "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01"}})
		}
		return rows
	}
	if c := dhcpProblems(t, v6("::1-::ffff", "")); !has(c, "W-DHCP-7") {
		t.Errorf("v6 range with the box's host part: %v", c)
	}
	if c := dhcpProblems(t, v6("::2-::ffff", "")); has(c, "W-DHCP-7") {
		t.Errorf("control, a range one past: %v", c)
	}
	if c := dhcpProblems(t, v6("::1000-::ffff", "::1")); !has(c, "E-DHCP-30") {
		t.Errorf("v6 lease on the box's address: %v", c)
	}
	if c := dhcpProblems(t, v6("::1000-::ffff", "::2")); has(c, "E-DHCP-30") {
		t.Errorf("control, a lease one away: %v", c)
	}
	v4 := func(lease string) [][2]any {
		return [][2]any{
			{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}},
			{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0"}},
			{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24"}},
			{dhcpsrv.LeasePath, map[string]any{"server": "lan", "address": lease, "mac-address": "02:00:00:00:00:01"}},
		}
	}
	if c := dhcpProblems(t, v4("192.0.2.1")); !has(c, "E-DHCP-30") {
		t.Errorf("v4 lease on the box's address: %v", c)
	}
	if c := dhcpProblems(t, v4("192.0.2.2")); has(c, "E-DHCP-30") {
		t.Errorf("control, a lease one away: %v", c)
	}
}
