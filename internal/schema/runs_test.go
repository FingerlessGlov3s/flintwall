package schema

import (
	"strings"
	"testing"
)

// A menu whose path runs an action is a command (A-5500): one row, no settings, and an action on the object as a
// whole that never disrupts or destroys, so a path typed alone can never do harm. An argument a bare word fills
// is one an action, never a row's, a yes-or-no or a secret, and never a config field. Each refusal has its near
// miss, which is accepted, and the surfaces read both marks.
func TestRunsAndPositionalChecks(t *testing.T) {
	run := func(args ...Field) Action {
		return Action{Name: "run", Needs: "tools", Scope: ScopeObject, Run: RunStream, Help: "Runs it.", Args: args}
	}
	addr := Field{Name: "address", Type: HostOrIP, Required: true, Positional: true, Help: "An address."}
	count := Field{Name: "count", Type: Int(0, 10), Help: "How many."}
	obj := func(runs string, acts ...Action) *Object {
		return &Object{Path: "/x/ping", Title: "Ping", Help: "Pings.", Kind: Singleton, Runs: runs, Actions: acts}
	}
	refused := []struct {
		name string
		o    *Object
		want string
	}{
		{"no such action", obj("go", run(addr)), "no such action"},
		{"a command with settings", func() *Object {
			o := obj("run", run(addr))
			o.Fields = []Field{{Name: "mtu", Type: Int(1, 9000), Help: "The MTU."}}
			return o
		}(), "no settings"},
		{"a collection", func() *Object { o := obj("run", run(addr)); o.Kind = Collection; return o }(), "no settings"},
		{"a run that disrupts", obj("run", func() Action { a := run(addr); a.Impact = ImpactDisrupts; a.Needs = ""; return a }()), "never run by the path"},
		{"a run on a row", obj("run", func() Action { a := run(); a.Scope = ScopeRow; return a }()), "as a whole"},
		{"two positionals", obj("", run(addr, Field{Name: "name", Type: String(9), Positional: true, Help: "A name."})), "two positional"},
		{"a positional on a row's action", obj("", func() Action { a := run(addr); a.Scope = ScopeEither; return a }()), "could be a row"},
		{"a positional yes-or-no", obj("", run(Field{Name: "ipv6", Type: Bool, Positional: true, Help: "IPv6."})), "yes or no"},
		{"a positional secret", obj("", run(Field{Name: "key", Type: String(9), Positional: true, SecretText: true, Help: "A key."})), "a secret"},
		{"a positional config field", func() *Object {
			o := obj("")
			o.Fields = []Field{{Name: "mtu", Type: Int(1, 9000), Positional: true, Help: "The MTU."}}
			return o
		}(), "positional is for an action's argument"},
	}
	for _, c := range refused {
		_, err := NewRegistry([]*Object{c.o})
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %q, want %q", c.name, err, c.want)
		}
	}
	// The near misses: a command with its positional and a stop that disrupts beside it; a command with no
	// positional; a positional on an action of a menu that runs nothing.
	stop := Action{Name: "stop", Needs: "tools", Scope: ScopeObject, Impact: ImpactDisrupts, Help: "Stops it."}
	for name, o := range map[string]*Object{
		"a command":                obj("run", run(addr, count), stop),
		"a command with no target": obj("run", run(count)),
		"a positional alone":       obj("", run(addr)),
	} {
		if _, err := NewRegistry([]*Object{o}); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	r, err := NewRegistry([]*Object{obj("run", run(addr, count), stop)})
	if err != nil {
		t.Fatal(err)
	}
	m := r.Meta()[0]
	if m.Runs != "run" || !m.Actions[0].Args[0].Positional || m.Actions[0].Args[1].Positional {
		t.Errorf("the surfaces lose runs or positional: runs %q, args %+v", m.Runs, m.Actions[0].Args)
	}
}
