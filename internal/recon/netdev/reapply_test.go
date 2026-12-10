package netdev

import "testing"

// Reapply leaves a route of another writer alone, as a commit does. Controls: a route on record,
// the same route, and no route at the key are not conflicts.
func TestReapplyLeavesAnotherWritersRoute(t *testing.T) {
	spec := &RouteSpec{Key: "k", NHID: 1002, Proto: protoStatic}
	res := &Resolved{}
	other := KernelRoute{Key: "k", NHID: 1000, Proto: protoStatic}
	same := KernelRoute{Key: "k", NHID: 1002, Proto: protoStatic}
	act := func(r *KernelRoute, owned bool) *RoutesActual {
		a := &RoutesActual{Routes: map[string]KernelRoute{}, Owned: map[string]bool{}}
		if r != nil {
			a.Routes["k"] = *r
		}
		a.Owned["k"] = owned
		return a
	}
	if !reapplyConflicts(spec, res, act(&other, false)) {
		t.Error("another writer's different route is replaced")
	}
	if reapplyConflicts(spec, res, act(&other, true)) {
		t.Error("a route on record is a conflict")
	}
	if reapplyConflicts(spec, res, act(&same, false)) {
		t.Error("the same route is a conflict")
	}
	if reapplyConflicts(spec, res, act(nil, false)) {
		t.Error("no route is a conflict")
	}
}
