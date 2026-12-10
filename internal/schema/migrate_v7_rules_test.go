package schema_test

import (
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
)

func group(rules []string) auth.Group {
	var g auth.Group
	for _, s := range rules {
		if r, ok := auth.ParseRule(s); ok {
			g.Rules = append(g.Rules, r)
		}
	}
	return g
}

// T-IPSPLIT-RULES: a group's rules after the move decide, on each twin, what the old rules decided on the path the
// rows came from, by auth's own check; nothing else changes, and no rule names a whole new area.
func TestMovedRulesKeepEveryDecision(t *testing.T) {
	cases := [][]string{
		{"/ip:read,write"},
		{"/:read", "/ip:write"},
		{"/:read,write", "/ip/address:!write"},
		{"/ip:read", "/ip/settings:!read"},
		{"/ip/settings:read,write", "/ip/settings/interface:!write"},
		{"/firewall:read,write"},
		{"/:read,write", "/ip:!write", "/ipv6:!read"},
		{"/ipv6:read,write", "/ip:!write"},
	}
	paths := []string{"/ip/address", "/ip/neighbor", "/ip/settings", "/ip/settings/interface", "/ipv6/pool", "/ipv6/nd", "/ip/dns", "/firewall/rule"}
	for _, rules := range cases {
		after := schema.MovedRules(rules, schema.V7Moved)
		before, now := group(rules), group(after)
		for _, m := range schema.V7Moved {
			for _, verb := range []string{auth.Read, auth.Write} {
				if was, is := before.CheckRules(m[0], verb).Allowed, now.CheckRules(m[1], verb).Allowed; was != is {
					t.Errorf("%v -> %v: %s on %s was %v, on %s is %v", rules, after, verb, m[0], was, m[1], is)
				}
			}
		}
		for _, p := range paths {
			for _, verb := range []string{auth.Read, auth.Write} {
				if was, is := before.CheckRules(p, verb).Allowed, now.CheckRules(p, verb).Allowed; was != is {
					t.Errorf("%v -> %v: %s on %s changed from %v to %v", rules, after, verb, p, was, is)
				}
			}
		}
		for _, r := range after[len(rules):] {
			if p, _ := auth.ParseRule(r); p.Prefix == "/ipv6" {
				t.Errorf("%v: a whole new area was granted: %s", rules, r)
			}
		}
	}
	// The control: rules that already decide the twins as the old paths add nothing.
	if got := schema.MovedRules([]string{"/:read"}, schema.V7Moved); len(got) != 1 {
		t.Errorf("rules that need nothing gained %v", got)
	}
	// And the detector can fail: rules that are not brought along would differ.
	if before, now := group([]string{"/ip:write"}), group([]string{"/ip:write"}); before.CheckRules("/ip/address", auth.Write).Allowed == now.CheckRules("/ipv6/address", auth.Write).Allowed {
		t.Errorf("the twin is decided the same without a new rule, so the test proves nothing")
	}
}
