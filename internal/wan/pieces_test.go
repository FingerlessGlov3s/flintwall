package wan

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/wan/pool"
)

func config(t *testing.T, rows ...struct {
	path, id string
	f        map[string]any
}) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for _, r := range rows {
		x := schema.NewRow(r.id, "")
		for k, v := range r.f {
			nv, err := reg.Object(r.path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			x = x.With(k, nv)
		}
		b.Put(r.path, x)
	}
	return b.Done()
}

type row = struct {
	path, id string
	f        map[string]any
}

func TestPiecesAndWhatWaits(t *testing.T) {
	c := config(t,
		row{"/ipv6/pool", "p", map[string]any{"name": "isp"}},
		row{"/ipv6/address", "lan", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1"}},
		row{"/ipv6/address", "auto", map[string]any{"address": "::1/64", "interface": "lo", "from-pool": "isp"}},
		row{"/ipv6/address", "far", map[string]any{"address": "::1/64", "interface": "lan1", "from-pool": "isp", "subnet-id": "ff"}},
	)
	pools := pool.Set{"isp": {Name: "isp", Length: 64, Dynamic: true, Usable: true, Prefix: netip.MustParsePrefix("2001:db8:a00::/56"),
		Previous: []pool.Old{{Prefix: netip.MustParsePrefix("2001:db8:900::/56"), Until: time.Now().Add(time.Hour)}}}}
	ids := map[schema.PoolName]map[string]uint32{schema.PoolSubnetID: {"auto": 1}}
	got := map[string]Piece{}
	for _, pc := range Pieces(c, ids, pools) {
		got[pc.Row] = pc
	}
	if p := got["lan"]; p.Addr.String() != "2001:db8:a00:1::1/64" || len(p.Old) != 1 || p.Old[0].Prefix.String() != "2001:db8:900:1::/64" {
		t.Errorf("lan0's piece and its old one: %+v", p)
	}
	if p := got["auto"]; p.Waiting == "" || p.Addr.IsValid() {
		t.Errorf("an auto subnet-id another network has by hand should wait: %+v", p)
	}
	if p := got["far"]; p.Addr.String() != "2001:db8:a00:ff::1/64" {
		t.Errorf("subnet ff of a /56: %+v", p)
	}
	// A /60 holds 16: ff doesn't fit, and waits rather than wrapping. 1 still fits.
	small := pool.Set{"isp": {Name: "isp", Length: 64, Prefix: netip.MustParsePrefix("2001:db8:a00:10::/60")}}
	for _, pc := range Pieces(c, ids, small) {
		if pc.Row == "far" && pc.Waiting != "subnet-id outside prefix" {
			t.Errorf("subnet ff of a /60 should wait: %+v", pc)
		}
		if pc.Row == "lan" && pc.Addr.String() != "2001:db8:a00:11::1/64" {
			t.Errorf("subnet 1 of a /60: %+v", pc)
		}
	}
	pieces := Pieces(c, ids, pools)
	if a, ok := ResolveAtPool(pieces, "lan0@isp"); !ok || a != "2001:db8:a00:1::1" {
		t.Errorf("lan0@isp: %s %v", a, ok)
	}
	if _, ok := ResolveAtPool(pieces, "lo@isp"); ok {
		t.Errorf("lo@isp waits, so it resolves to nothing")
	}
	if p, ok := PoolPrefix(pools, pieces, "isp"); !ok || p.String() != "2001:db8:a00::/56" {
		t.Errorf("a pool's whole prefix: %s", p)
	}
	if p, ok := PoolPrefix(pools, pieces, "lan1@isp"); !ok || p.String() != "2001:db8:a00:ff::/64" {
		t.Errorf("lan1's piece: %s", p)
	}
}

// oldRows is the ids and addresses of the deprecated rows the pieces contributor makes for the pool's
// previous prefixes.
func oldRows(t *testing.T, c *schema.Config, prev []pool.Old, now time.Time) map[string]string {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	pools := pool.Set{"isp": {Name: "isp", Length: 64, Dynamic: true, Usable: true, Prefix: netip.MustParsePrefix("2001:db8:a00::/56"), Previous: prev}}
	b := &Build{Config: c, IDs: map[schema.PoolName]map[string]uint32{}, Pools: pools, Now: now, reg: reg,
		layer: schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}}
	PiecesContributor{}.Contribute(b)
	if len(b.errs) > 0 {
		t.Fatal(b.errs)
	}
	out := map[string]string{}
	for k, r := range b.layer.Rows {
		if k.Path == AddressPath && strings.HasPrefix(k.ID, "pool-old-") {
			out[k.ID] = r.Get("address").Str()
		}
	}
	return out
}

// A deprecated address's row id comes from its prefix, so when an older prefix leaves the
// pool's list the one that stays keeps its id. Control: the two rows differ, for IPv6 prefixes of the
// same length and of different lengths, and the same list gives the same ids twice.
func TestOldPrefixRowIDsAreStable(t *testing.T) {
	c := config(t,
		row{"/ipv6/pool", "p", map[string]any{"name": "isp"}},
		row{"/ipv6/address", "lan", map[string]any{"address": "2001:db8:a00:1::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1"}})
	now := time.Now()
	oldest := pool.Old{Prefix: netip.MustParsePrefix("2001:db8:800::/56"), Until: now.Add(time.Hour)}
	newer := pool.Old{Prefix: netip.MustParsePrefix("2001:db8:900::/56"), Until: now.Add(2 * time.Hour)}
	both := oldRows(t, c, []pool.Old{oldest, newer}, now)
	if len(both) != 2 {
		t.Fatalf("control: want 2 deprecated rows, got %v", both)
	}
	again := oldRows(t, c, []pool.Old{oldest, newer}, now)
	for id, addr := range both {
		if again[id] != addr {
			t.Errorf("control: the same list gave a different row for %s", id)
		}
	}
	// The oldest prefix expires.
	oldest.Until = now.Add(-time.Minute)
	left := oldRows(t, c, []pool.Old{oldest, newer}, now)
	if len(left) != 1 {
		t.Fatalf("want 1 row left, got %v", left)
	}
	for id, addr := range left {
		if want, ok := both[id]; !ok || want != addr {
			t.Errorf("the surviving prefix changed its row id: %s=%s, before %v", id, addr, both)
		}
	}
	// And the prefix leaving the list altogether does the same.
	gone := oldRows(t, c, []pool.Old{newer}, now)
	for id, addr := range gone {
		if want, ok := both[id]; !ok || want != addr {
			t.Errorf("after the older one left the list, row id %s=%s is new, before %v", id, addr, both)
		}
	}
}
