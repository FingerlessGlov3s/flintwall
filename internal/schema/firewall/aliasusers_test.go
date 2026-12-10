package firewall_test

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The index for a whole listing answers as the index for each name did, and the member lists
// are the aliases that name it, once each, in Rows order. The control: a name used nowhere.
func TestAliasUsersAnswerAsOneAtATimeDid(t *testing.T) {
	cfg := build(t, []cfgRow{
		zone("LAN", "lan0"), zone("WAN", "wan0"),
		row(fw.AliasPath, m{"name": "admins", "type": "host", "entries": []string{"192.0.2.10"}}),
		row(fw.AliasPath, m{"name": "nets", "type": "network", "entries": []string{"198.51.100.0/24"}}),
		row(fw.AliasPath, m{"name": "both", "type": "nested", "members": []string{"admins", "nets"}}),
		row(fw.AliasPath, m{"name": "outer", "type": "nested", "members": []string{"both", "admins"}}),
		rule("LAN", "WAN", m{"src-alias": "admins", "action": "drop"}),
	})
	u := fw.NewAliasUsers(cfg)
	for _, name := range []string{"admins", "nets", "both", "outer", "unused", ""} {
		if got, want := u.Referrers(name), fw.AliasReferrers(cfg, name); !slices.Equal(got, want) {
			t.Errorf("%q used by %q, one at a time says %q", name, got, want)
		}
	}
	if got := u.MemberOf("admins"); !slices.Equal(got, []string{"both", "outer"}) {
		t.Errorf("admins is a member of %q", got)
	}
	if got := u.MemberOf("outer"); len(got) != 0 {
		t.Errorf("outer is a member of %q", got)
	}
}

// NAT and mangle rows have no limit-when-full, so the help of the two limits there must not
// send the reader to it. The control: a rule's help does.
func TestLimitHelpPointsOnlyAtWhatTheRowHas(t *testing.T) {
	for _, f := range []string{"dst-limit", "connection-limit"} {
		if h := fw.Rule.Field(f).Help; !strings.Contains(h, "limit-when-full") {
			t.Errorf("rule %s: help does not point at limit-when-full: %s", f, h)
		}
		for name, obj := range map[string]*schema.Object{"NAT": &fw.NAT, "mangle": &fw.Mangle} {
			h := obj.Field(f).Help
			if strings.Contains(h, "limit-when-full") || !strings.Contains(h, "limit-untracked") {
				t.Errorf("%s %s: help is %s", name, f, h)
			}
		}
	}
}
