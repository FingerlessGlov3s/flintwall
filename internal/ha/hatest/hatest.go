// Package hatest builds configs for HA's tests: a valid box of a pair on both families, and ways
// to change it, as an effective config the generators and the subsystem take.
package hatest

import (
	"fmt"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// M is a row's fields.
type M = map[string]any

// Row is one row of config.
type Row struct {
	Path   string
	ID     string
	Fields M
}

// Rows is a config being built.
type Rows []Row

// IDs of the pair's instances, fixed so golden files don't move.
const (
	LAN4 = "01J0000000000000000000VR01"
	LAN6 = "01J0000000000000000000VR02"
	WAN4 = "01J0000000000000000000VR03"
)

// Pair is a valid primary of a pair: a LAN with an IPv4 and an IPv6 instance, a WAN with an IPv4
// instance, each interface in a zone, and a direct sync link on IPv4.
func Pair() Rows {
	return Rows{
		{Path: "/system/ha", Fields: M{"disabled": false, "config-role": "primary"}},
		{Path: "/system/ha/sync", Fields: M{"interface": "sync0", "local-address": "198.51.100.1", "peer-address": "198.51.100.2"}},
		{Path: "/ip/address", Fields: M{"interface": "sync0", "address": "198.51.100.1/30"}},
		{Path: "/ip/address", Fields: M{"interface": "lan0", "address": "192.0.2.2/24"}},
		{Path: "/ipv6/address", Fields: M{"interface": "lan0", "address": "2001:db8:1::2/64"}},
		{Path: "/ip/address", Fields: M{"interface": "wan0", "address": "203.0.113.2/29"}},
		{Path: "/system/ha/vrrp", ID: LAN4, Fields: M{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.1/24"}}},
		{Path: "/system/ha/vrrp", ID: LAN6, Fields: M{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:1::1/64"}}},
		{Path: "/system/ha/vrrp", ID: WAN4, Fields: M{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}}},
		{Path: "/system/ntp/client", Fields: M{"disabled": false}},
		// The instances' interfaces are in zones: their adverts' firewall rows are a zone's (W-HA-43).
		{Path: "/firewall/zone", Fields: M{"name": "LAN", "interfaces": []any{"lan0"}}},
		{Path: "/firewall/zone", Fields: M{"name": "WAN", "interfaces": []any{"wan0"}}},
	}
}

// With adds rows.
func (rs Rows) With(extra ...Row) Rows { return append(slices.Clone(rs), extra...) }

// Set changes fields of the first row of a path, or of the row with that id, adding it if there's
// none. A nil value removes the field.
func (rs Rows) Set(pathOrID string, fields M) Rows {
	out := slices.Clone(rs)
	for i, r := range out {
		if r.Path == pathOrID || r.ID == pathOrID {
			nf := M{}
			for k, v := range r.Fields {
				nf[k] = v
			}
			for k, v := range fields {
				if v == nil {
					delete(nf, k)
				} else {
					nf[k] = v
				}
			}
			out[i].Fields = nf
			return out
		}
	}
	return append(out, Row{Path: pathOrID, Fields: fields})
}

// Without drops rows of a path or id.
func (rs Rows) Without(pathOrID string) Rows {
	return slices.DeleteFunc(slices.Clone(rs), func(r Row) bool { return r.Path == pathOrID || r.ID == pathOrID })
}

// Shuffled reverses the rows, to show order doesn't matter.
func (rs Rows) Shuffled() Rows {
	out := slices.Clone(rs)
	slices.Reverse(out)
	return out
}

// Config builds the config.
func (rs Rows) Config(t testing.TB) (*schema.Registry, *schema.Config) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rs {
		o := reg.Object(c.Path)
		if o == nil {
			t.Fatalf("no object %s", c.Path)
		}
		id := c.ID
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			rw = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range c.Fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.Path, name)
			}
			nv, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", c.Path, name, err)
			}
			rw = rw.With(name, nv)
		}
		b.Put(c.Path, rw)
	}
	return reg, b.Done()
}

// Effective builds the effective config.
func (rs Rows) Effective(t testing.TB) *schema.Effective {
	reg, cfg := rs.Config(t)
	return &schema.Effective{Registry: reg, Config: cfg}
}

// Problems validates, keeping HA's own codes.
func (rs Rows) Problems(t testing.TB) []schema.Problem {
	reg, cfg := rs.Config(t)
	var out []schema.Problem
	for _, p := range append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "test")...) {
		if len(p.Code) > 5 && (p.Code[:5] == "E-HA-" || p.Code[:5] == "W-HA-") {
			out = append(out, p)
		}
	}
	return out
}
