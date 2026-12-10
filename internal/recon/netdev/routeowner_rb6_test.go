package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/routing"
)

// A-5440: a route row's owner in its status is words a reader can place, not
// the row's own id: static for a row of the configuration, and the publisher's name for a published row
// (the control, which was already right). Both families' tables.
func TestARouteOwnerIsWords(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, dst string }{{routing.Route4.Path, "198.51.100.0/24"}, {routing.Route6.Path, "2001:db8:5::/48"}} {
		v, err := schema.Prefix.Normalize(c.dst)
		if err != nil {
			t.Fatal(err)
		}
		const mine, theirs = "01J00000000000000000000R01", "01J00000000000000000000R02"
		b := schema.EmptyConfig().Edit()
		b.Put(c.path, schema.NewRow(mine, "").With("dst-address", v))
		l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
		k := schema.RowKey{Path: c.path, ID: theirs}
		l.Rows[k] = schema.NewRow(theirs, "").With("dst-address", v)
		l.RowOwners[k] = "/ip/dhcp-client eth1"
		e := &schema.Effective{Registry: reg, Config: b.Done(), Managed: l}
		r, ok := e.Row(c.path, mine)
		if !ok {
			t.Fatalf("%s: no config row", c.path)
		}
		if got := routeOwner(r); got != "static" {
			t.Errorf("%s: a config row's owner is %q, want static", c.path, got)
		}
		p, ok := e.Row(c.path, theirs)
		if !ok {
			t.Fatalf("%s: no published row", c.path)
		}
		if got := routeOwner(p); got != "/ip/dhcp-client eth1" {
			t.Errorf("%s: a published row's owner is %q", c.path, got)
		}
	}
}
