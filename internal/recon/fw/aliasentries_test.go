package fw

import (
	"testing"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A route filter's prefix list takes an alias's entries as written. Contents merges them for a firewall
// set (two adjacent /25s are a /24); Entries does not. The control is Contents, which does merge.
func TestAliasEntriesAreNotMerged(t *testing.T) {
	e := effectiveOf(t, map[string][]map[string]any{
		fwschema.ZonePath:  {{"name": "LAN", "interfaces": []string{"lan0"}}},
		fwschema.AliasPath: {{"name": "cust", "type": "network", "entries": []string{"198.51.100.0/25", "198.51.100.128/25", "203.0.113.0/24", "203.0.113.0/26", "203.0.113.0/24", "2001:db8::/33", "2001:db8:8000::/33"}}},
	})
	l := newAliasLab(t)
	f := l.open()
	merged4, merged6 := f.Aliases.Contents(e.Config, "cust")
	if len(merged4) != 2 || len(merged6) != 1 {
		t.Fatalf("control: Contents gave %v and %v, want the merged 2 and 1", merged4, merged6)
	}
	v4, v6 := f.Aliases.Entries(e.Config, "cust")
	if len(v4) != 4 || len(v6) != 2 {
		t.Fatalf("Entries gave %v and %v, want the 4 IPv4 and 2 IPv6 entries, the repeat taken out", v4, v6)
	}
}
