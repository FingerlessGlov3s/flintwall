package fw

import (
	"flintwall.org/flintwall/internal/schema"
	"slices"
	"strings"
	"testing"
	"time"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Purge-connections on a NAT row ends that row's connections and its hairpin's, and refuses
// a row whose name another NAT row has, as the join holds names and would end both rows' connections.
// The controls: a connection of a differently named row stays, and a row whose name is its own is
// purged. Both families, the connection ids standing for one each.
func TestPurgeNATByRowName(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	// 1 and 2 are the row's own (IPv4, IPv6), 3 and 4 its hairpin's, 5 another row's.
	f := &fakeJoins{h: c.helper, table: map[uint32][5]string{
		1: {"r", "", "web", "wan0", "lan0"}, 2: {"r", "", "web", "wan0", "lan0"},
		3: {"r", "", "web:hairpin", "lan0", "lan0"}, 4: {"r", "web:hairpin", "", "lan0", "lan0"},
		5: {"r", "", "dns", "wan0", "lan0"}}}
	c.helper.conn = f
	rows := func(names ...string) []map[string]any {
		var out []map[string]any
		for _, n := range names {
			out = append(out, map[string]any{"action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "to-addresses": "192.0.2.5", "name": n})
		}
		return out
	}
	e := effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}}, fwschema.NATPath: rows("web", "dns")})
	nat := e.Rows(fwschema.NATPath)
	var web = nat[0]
	if web.Get("name").Str() != "web" {
		web = nat[1]
	}
	ids, err := natPurgeIDs(c, nat, &web)
	slices.Sort(ids)
	if err != nil || !slices.Equal(ids, []uint32{1, 2, 3, 4}) {
		t.Errorf("the purge of web: %v, %v; want the row's connections and its hairpin's, and not dns's", ids, err)
	}
	// Two rows called web: refused, and nothing is named.
	dup := effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}}, fwschema.NATPath: rows("web", "web")})
	d := dup.Rows(fwschema.NATPath)
	if ids, err := natPurgeIDs(c, d, &d[0]); err == nil || ids != nil || !strings.Contains(err.Error(), "also called web") {
		t.Errorf("two rows called web: %v, %v; want a refusal", ids, err)
	}
}

// An nptv6 row on an outside-pool lists the addresses it answers neighbour discovery for, from
// the prefix the pool gave it at run time, which only the effective row has. Both ways round: a row
// with its prefix written in config answers as before (the control), and an address outside the prefix,
// or on another interface, is not the row's.
func TestProxyEntriesReadTheEffectivePrefix(t *testing.T) {
	rows := func(extra map[string]any) *schema.Effective {
		f := map[string]any{"action": "nptv6", "family": "ipv6", "out-interface": "wan0", "inside-prefix": "fd00:1:2::/48", "proxy-ndp": true, "name": "npt"}
		for k, v := range extra {
			f[k] = v
		}
		return effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: {{"name": "WAN", "interfaces": []string{"wan0"}}}, fwschema.NATPath: {f}})
	}
	entries := []string{"2001:db8:7700::5 on wan0", "2001:db8:7700::6 on wan1", "2001:db8:9::7 on wan0"}
	// Written in config.
	e := rows(map[string]any{"outside-prefix": "2001:db8:7700::/48"})
	if got := proxyEntries(e.Rows(fwschema.NATPath)[0], entries); !slices.Equal(got, []string{"2001:db8:7700::5"}) {
		t.Errorf("a prefix in config: %v", got)
	}
	// From the pool, in the dynamic layer only: the row's config has none.
	e = rows(map[string]any{"outside-pool": "isp"})
	row := e.Rows(fwschema.NATPath)[0]
	if got := proxyEntries(row, entries); len(got) != 0 {
		t.Errorf("before the pool has a prefix: %v", got)
	}
	v, err := e.Registry.Object(fwschema.NATPath).Field("outside-prefix").Type.Normalize("2001:db8:7700::/48")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic.Fields = map[schema.RowKey]map[string]schema.LayerValue{{Path: fwschema.NATPath, ID: row.ID}: {"outside-prefix": {Value: v, Owner: "pool"}}}
	if got := proxyEntries(e.Rows(fwschema.NATPath)[0], entries); !slices.Equal(got, []string{"2001:db8:7700::5"}) {
		t.Errorf("a prefix from the pool: %v", got)
	}
}
