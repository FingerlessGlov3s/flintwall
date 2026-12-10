package fw

import (
	"flintwall.org/flintwall/internal/schema"
	"net/netip"
	"slices"
	"testing"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// A virtual-MAC macvlan stands for its parent: it is not "in no zone", and a listener bound to a virtual
// address is in the parent's zone . IPv4 and IPv6 macvlans. Control: the same kernel with the
// instances' use-vmac off, where the macvlans are nobody's and are listed.
func TestVMACInterfacesAreInTheirParentsZone(t *testing.T) {
	rows := func(vmac bool) *schema.Effective {
		return effectiveOf(t, map[string][]map[string]any{
			fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}},
			"/system/ha":      {{"disabled": false, "config-role": "primary"}},
			"/system/ha/sync": {{"interface": "sync0", "local-address": "198.51.100.1", "peer-address": "198.51.100.2"}},
			"/system/ha/vrrp": {
				{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"192.0.2.1/24"}, "use-vmac": vmac},
				{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"fe80::1/64", "2001:db8:1::1/64"}, "use-vmac": vmac},
			},
		})
	}
	ip := func(s string) IfAddr { return IfAddr{Addr: netip.MustParseAddr(s), Bits: 64, Global: true} }
	w := World{
		MTU:   map[string]int{"lo": 65536, "lan0": 1500, "fwv1-4": 1500, "fwv1-6": 1500},
		Addrs: map[string][]IfAddr{"fwv1-4": {ip("192.0.2.1")}, "fwv1-6": {ip("2001:db8:1::1")}},
	}
	for _, c := range []struct {
		vmac bool
		want []string
	}{{true, nil}, {false, []string{"fwv1-4", "fwv1-6"}}} {
		e := rows(c.vmac)
		f, err := New(Options{Root: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		f.world = w
		parents := schemaha.VMACParents(schemaha.VMACs(e))
		if got := f.unzoned(e.Config, parents); !slices.Equal(got, c.want) {
			t.Errorf("use-vmac=%v: unzoned %v, want %v", c.vmac, got, c.want)
		}
		w2 := w
		w2.VMACParent = parents
		for _, a := range []string{"192.0.2.1", "2001:db8:1::1"} {
			want := ""
			if c.vmac {
				want = "LAN"
			}
			if got := addressZone(e.Config, w2, netip.MustParseAddr(a)); got != want {
				t.Errorf("use-vmac=%v: the zone of %s is %q, want %q", c.vmac, a, got, want)
			}
		}
	}
}
