package auth

import (
	"strings"
	"testing"
)

func TestBuiltinGroups(t *testing.T) {
	full, _ := Builtin("full")
	read, _ := Builtin("read")
	for _, c := range []struct {
		g          Group
		path, verb string
		want       bool
	}{
		{full, "/firewall/rule", Write, true},
		{full, "/system/user", Write, true},
		{read, "/firewall/rule", Read, true},
		{read, "/firewall/rule", Write, false},
		{read, "/system/user/ssh-key", Write, false},
		{read, "/", Read, true},
	} {
		if got := c.g.Check(c.path, c.verb).Allowed; got != c.want {
			t.Errorf("%s %s %s: %v, want %v", c.g.Name, c.verb, c.path, got, c.want)
		}
	}
	if read.Perms[PermShell] || read.Perms[PermCommit] || !full.Perms[PermShell] {
		t.Error("permissions")
	}
	if read.CanLogIn("console") || !read.CanLogIn("ssh") || !full.CanLogIn("console") {
		t.Error("channels")
	}
	if _, ok := Builtin("admin"); ok {
		t.Error("a group that isn't built in")
	}
}

func TestRules(t *testing.T) {
	var rules []Rule
	for _, s := range []string{"/:read", "/firewall:read,write", "/firewall/zone:!write", "/system/user:write"} {
		r, ok := ParseRule(s)
		if !ok {
			t.Fatalf("%s didn't parse", s)
		}
		rules = append(rules, r)
	}
	g := Group{Name: "ops", Rules: rules, Perms: map[string]bool{}}
	for _, c := range []struct {
		path, verb string
		want       bool
		rule       string
	}{
		{"/firewall/rule", Write, true, "/firewall:write"},
		{"/firewall/zone", Write, false, "/firewall/zone:!write"},
		{"/firewall/zone", Read, true, "/firewall:read"},
		{"/firewallx", Write, false, ""}, // whole segments only
		{"/interface/ethernet", Write, false, ""},
		{"/interface/ethernet", Read, true, "/:read"},
		{"/system/user", Write, false, "user-admin"}, // a path rule alone can't grant it
	} {
		d := g.Check(c.path, c.verb)
		if d.Allowed != c.want || d.Rule != c.rule {
			t.Errorf("%s %s: %+v, want %v by %q", c.verb, c.path, d, c.want, c.rule)
		}
	}
	g.Perms[PermUserAdmin] = true
	if !g.Check("/system/user", Write).Allowed {
		t.Error("user-admin with the path rule should write users")
	}
	for _, bad := range []string{"firewall:read", "/firewall:exec", "/firewall", "/firewall:"} {
		if _, ok := ParseRule(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func mustRule(t *testing.T, s string) Rule {
	t.Helper()
	r, ok := ParseRule(s)
	if !ok {
		t.Fatalf("rule %q doesn't parse", s)
	}
	return r
}

// Covers is what the no-escalation rule stands on: a holder covers a rule only if every verb is
// allowed at its prefix and none of the holder's own deeper rules takes it away.
func TestCoversChecksRevocations(t *testing.T) {
	holder := Group{Name: "h", Perms: map[string]bool{}, Rules: []Rule{mustRule(t, "/firewall:read,write"), mustRule(t, "/firewall/nat:!write")}}
	for _, c := range []struct {
		rule string
		want bool
	}{
		{"/firewall/filter:read,write", true}, // control: inside what the holder holds
		{"/firewall:read", true},
		{"/firewall:write", false}, // the holder can't write /firewall/nat
		{"/firewall/nat:read", true},
		{"/firewall/nat:write", false},
		{"/interface:read", false}, // nothing covers it
		{"/:read", false},
		{"/firewall:!write", true}, // a revocation grants nothing
	} {
		if got := holder.Covers(mustRule(t, c.rule)); got != c.want {
			t.Errorf("Covers(%s) = %v, want %v", c.rule, got, c.want)
		}
	}
	full, _ := Builtin("full")
	if !full.Covers(mustRule(t, "/anything:read,write")) {
		t.Error("control: full doesn't cover a rule")
	}
}

func TestEscalationNamesWhatIsMissing(t *testing.T) {
	full, _ := Builtin("full")
	read, _ := Builtin("read")
	g := Group{Perms: map[string]bool{PermShell: true}, Rules: []Rule{mustRule(t, "/x:read")}}
	if w := read.Escalation(g); w == "" || !strings.Contains(w, "shell") {
		t.Errorf("read holds no shell, but: %q", w)
	}
	if w := full.Escalation(g); w != "" {
		t.Errorf("full holds everything, but: %q", w)
	}
	admin := Group{Perms: map[string]bool{PermUserAdmin: true}}
	if w := (Group{Perms: map[string]bool{PermUserAdmin: true, PermCommit: true}}).Escalation(admin); !strings.Contains(w, "every permission") {
		t.Errorf("user-admin without everything: %q", w)
	}
}

// A-3041: a group that lets its members in on a channel the holder's group lacks, or without the code the
// holder's requires, gives more than the holder has. Controls: a subset of the channels, the same second
// factor, and a group that requires one where the holder's does not.
func TestEscalationComparesChannels(t *testing.T) {
	holder := Group{Channels: []string{"ssh", "api"}, TOTPRequired: true, Perms: map[string]bool{}}
	for _, c := range []struct {
		name string
		g    Group
		want string
	}{
		{"a channel the holder lacks", Group{Channels: []string{"ssh", "web"}, TOTPRequired: true}, "web login channel"},
		{"every channel", Group{Channels: Channels, TOTPRequired: true}, "login channel"},
		{"no second factor", Group{Channels: []string{"ssh"}}, "second factor"},
		{"control: a subset", Group{Channels: []string{"api"}, TOTPRequired: true}, ""},
		{"control: the same", Group{Channels: []string{"ssh", "api"}, TOTPRequired: true}, ""},
		{"control: no channel at all", Group{TOTPRequired: true}, ""},
	} {
		got := holder.Escalation(c.g)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	lax := Group{Channels: []string{"ssh"}}
	if w := lax.Escalation(Group{Channels: []string{"ssh"}, TOTPRequired: true}); w != "" {
		t.Errorf("control: a stricter group under a lax holder: %q", w)
	}
}
