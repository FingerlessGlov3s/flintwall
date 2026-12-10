package fw

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// T-SAFE-8, the firewall's kind: a commit that would drop the session's own connection warns, and
// a near miss that changes the same zone without cutting it doesn't, on both families.
func TestLockoutByTheFirewall(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mgmt := map[string]any{"name": "MGMT", "interfaces": []any{"eth0"}, "management": []any{"ssh"}}
	wan := map[string]any{"name": "WAN", "interfaces": []any{"eth1"}}
	running := failsafeConfig(t, nil, mgmt, wan).Config
	sessions := []recon.SessionPath{
		{Source: netip.MustParseAddrPort("192.0.2.10:50000"), Local: netip.MustParseAddrPort("192.0.2.1:22")},
		{Source: netip.MustParseAddrPort("[2001:db8:1::10]:50000"), Local: netip.MustParseAddrPort("[2001:db8:1::1]:22")},
	}
	for _, c := range []struct {
		name  string
		zones []map[string]any
		ssh   map[string]any
		warns bool
	}{
		{"nothing changed", []map[string]any{mgmt, wan}, nil, false},
		{"the port moved out of the management zone", []map[string]any{{"name": "MGMT", "interfaces": []any{"eth9"}, "management": []any{"ssh"}}, wan}, nil, true},
		{"the port moved into the WAN zone", []map[string]any{{"name": "MGMT", "interfaces": []any{"eth9"}, "management": []any{"ssh"}}, {"name": "WAN", "interfaces": []any{"eth0", "eth1"}}}, nil, true},
		{"management no longer names ssh", []map[string]any{{"name": "MGMT", "interfaces": []any{"eth0"}, "management": []any{"web"}}, wan}, nil, true},
		{"the zone disabled", []map[string]any{{"name": "MGMT", "interfaces": []any{"eth0"}, "management": []any{"ssh"}, "disabled": true}, wan}, nil, true},
		{"another port added to the zone, the near miss", []map[string]any{{"name": "MGMT", "interfaces": []any{"eth0", "eth2"}, "management": []any{"ssh"}}, wan}, nil, false},
		{"ssh's port changed, which sshd's half says, the firewall's row following it", []map[string]any{mgmt, wan}, map[string]any{"port": []any{2222}}, true},
	} {
		next := failsafeConfig(t, c.ssh, c.zones...).Config
		for _, s := range sessions {
			got := f.lockoutOn(running, next, s, "eth0")
			if (got != "") != c.warns {
				t.Errorf("%s, from %s: %q", c.name, s.Source.Addr(), got)
			}
		}
	}
}
