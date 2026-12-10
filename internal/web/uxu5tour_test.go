package web_test

import (
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

// This part of the tour box (ui/e2e/uxu5.mjs, A-5160): two routes nobody configured, one of each
// family, as an addon publishes them, so the list shows them with the dynamic flag and their windows are opened from
// the list. The addresses are of the documentation's ranges.
const (
	uxu5V4 = "dyn-route-v4"
	uxu5V6 = "dyn-route-v6"
)

func uxu5Dynamic(c *schema.Config, _ map[schema.PoolName]map[string]uint32, _ bool) schema.Layer {
	l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	via := ""
	for _, r := range c.Rows(fake.Tunnel.Path) {
		if r.Get("name").Str() == "tun0" {
			via = r.ID
		}
	}
	for id, dst := range map[string]string{uxu5V4: "198.51.100.64/26", uxu5V6: "2001:db8:77::/48"} {
		k := schema.RowKey{Path: fake.Route.Path, ID: id}
		v, err := schema.Prefix.Normalize(dst)
		if err != nil {
			panic(err)
		}
		row := schema.NewRow(id, "").With("dst", v)
		if via != "" {
			if t, err := fake.Route.Field("via").Type.Normalize(via); err == nil {
				row = row.With("via", t)
			}
		}
		l.Rows[k] = row
		l.RowOwners[k] = "addon:vpn-manager"
	}
	// A lease's address, as the DHCP client names its row and its owner (uxm3tour_test.go, A-5260).
	ak := schema.RowKey{Path: ipcfg.Address.Path, ID: uxm3LeaseID}
	addr, err := schema.HostAddress.Normalize("192.0.2.110/24")
	if err != nil {
		panic(err)
	}
	ifn, err := schema.IfName.Normalize("eth1")
	if err != nil {
		panic(err)
	}
	l.Rows[ak] = schema.NewRow(uxm3LeaseID, "").With("address", addr).With("interface", ifn)
	l.RowOwners[ak] = uxm3LeaseOwner
	return l
}
