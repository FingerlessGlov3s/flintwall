package schema

import (
	"strings"
	"testing"
)

// T-UI-39: an object's primary action (A-5250) is at most one and never one that disrupts or destroys, and it and
// its plain title reach the surfaces.
func TestCheckActionsPrimary(t *testing.T) {
	obj := func(as ...Action) *Object {
		for i := range as {
			as[i].Needs, as[i].ReadOnly, as[i].Scope = "read", true, ScopeObject
			if as[i].Impact != "" {
				as[i].ReadOnly = false
				as[i].Needs = ""
			}
		}
		return &Object{Path: "/x/primary", Actions: as}
	}
	refused := []struct {
		name string
		o    *Object
		want string
	}{
		{"a primary that destroys", obj(Action{Name: "wipe", Primary: true, Impact: ImpactDestroys}), "cannot disrupt or destroy"},
		{"a primary that disrupts", obj(Action{Name: "restart", Primary: true, Impact: ImpactDisrupts}), "cannot disrupt or destroy"},
		{"two primaries", obj(Action{Name: "a", Primary: true}, Action{Name: "b", Primary: true}), "more than one primary"},
	}
	for _, c := range refused {
		err := checkActions(c.o)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %q, want %q", c.name, err, c.want)
		}
	}
	// The near-misses: one primary, none, and a destructive action beside a primary.
	for name, o := range map[string]*Object{
		"one primary":             obj(Action{Name: "a"}, Action{Name: "b", Primary: true}),
		"none":                    obj(Action{Name: "a"}, Action{Name: "b"}),
		"a destructive beside it": obj(Action{Name: "a", Primary: true}, Action{Name: "wipe", Impact: ImpactDestroys}),
	} {
		if err := checkActions(o); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	ms := actionMetas(obj(Action{Name: "reset-counters", Title: "Reset the counters", Primary: true}))
	if len(ms) != 1 || ms[0].Title != "Reset the counters" || !ms[0].Primary {
		t.Errorf("the surfaces lose the title or the primary flag: %+v", ms)
	}
}
