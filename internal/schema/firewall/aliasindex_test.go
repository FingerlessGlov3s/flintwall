package firewall_test

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-2932: the alias index says what uses each alias, and holds each alias's entries,
// exactly as the scan of the config for that one alias did. The oracle is the old scan, kept in
// export_test.go. The config has every kind of user: rules enabled and disabled, negated, naming
// one alias twice, adding to one; NAT; nested aliases, one inside another; zones enabled and
// disabled; entries of both families, one disabled.
func TestAliasIndexMatchesTheScan(t *testing.T) {
	cfg := build(t, []cfgRow{
		zone("LAN", "lan0"), zone("WAN", "wan0"),
		row(fw.ZonePath, m{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management-src-alias": "admins"}),
		row(fw.ZonePath, m{"name": "OLD", "interfaces": []string{"old0"}, "management-src-alias": "admins", "disabled": true}),
		row(fw.AliasPath, m{"name": "admins", "type": "host", "entries": []string{"192.0.2.10", "2001:db8::10"}}),
		row(fw.AliasPath, m{"name": "nets", "type": "network", "entries": []string{"198.51.100.0/24"}}),
		row(fw.AliasPath, m{"name": "seen", "type": "host"}),
		row(fw.AliasPath, m{"name": "both", "type": "nested", "members": []string{"admins", "nets"}}),
		row(fw.AliasPath, m{"name": "outer", "type": "nested", "members": []string{"both"}}),
		row(fw.AliasPath, m{"name": "unused", "type": "network", "entries": []string{"2001:db8:5::/48"}}),
		row(fw.EntryPath, m{"alias": "nets", "address": "203.0.113.0/24"}),
		row(fw.EntryPath, m{"alias": "nets", "address": "2001:db8:7::/48", "disabled": true}),
		row(fw.EntryPath, m{"alias": "admins", "address": "2001:db8::11"}),
		rule("LAN", "WAN", m{"src-alias": "admins", "dst-alias": "!admins", "action": "drop", "comment": "twice"}),
		rule("LAN", "WAN", m{"src-alias": "!nets", "action": "accept"}),
		rule("LAN", "WAN", m{"dst-alias": "nets", "action": "accept", "disabled": true}),
		rule("WAN", "LAN", m{"dst-alias": "both", "add-src-to-alias": "seen", "action": "drop"}),
		row(fw.NATPath, m{"action": "masquerade", "out-interface": "wan0", "src-alias": "nets"}),
	})
	for _, name := range []string{"admins", "nets", "seen", "both", "outer", "unused", "nosuch", ""} {
		got, want := fw.AliasReferrersBoth(cfg, name)
		if !slices.Equal(got, want) {
			t.Errorf("%q used by %q, the scan says %q", name, got, want)
		}
		ge, we := fw.AliasEntriesBoth(cfg, name)
		if !slices.Equal(ge, we) {
			t.Errorf("%q entries %q, the scan says %q", name, ge, we)
		}
	}
	// The control: the config does name these, so an index that answered nothing would fail.
	if got, _ := fw.AliasReferrersBoth(cfg, "admins"); len(got) < 3 {
		t.Errorf("admins: %q, want a rule, a nested alias and a zone", got)
	}
	if got, _ := fw.AliasEntriesBoth(cfg, "nets"); len(got) != 2 {
		t.Errorf("nets: %d entries, want 2", len(got))
	}
}

// The lint's cost grows with the aliases, not their square. Allocations are counted (a time on a
// shared box is noise): four times the aliases cost about four times as much, where each alias
// read every alias and rule before (sixteen times). Rules are left out, as their own shadow check
// grows with the rules in a pair. The control is that the lint still reads the aliases: an empty
// alias that a rule uses is warned about at both sizes.
func TestAliasLintGrowsWithTheAliases(t *testing.T) {
	allocs := func(n int) float64 {
		cfg := aliasConfig(t, n, false)
		warned := false
		a := testing.AllocsPerRun(1, func() {
			warned = slices.ContainsFunc(fw.Check(cfg, cfg, "", nil), func(p schema.Problem) bool { return p.Code == "W-FW-28" })
		})
		if !warned {
			t.Errorf("control, %d aliases: no warning for the empty alias a rule uses", n)
		}
		return a
	}
	small, large := allocs(500), allocs(2000)
	t.Logf("%.0f allocations at 500 aliases, %.0f at 2,000: %.1f times", small, large, large/small)
	if large/small > 8 {
		t.Errorf("four times the aliases cost %.1f times the allocations: it grows with their square", large/small)
	}
}
