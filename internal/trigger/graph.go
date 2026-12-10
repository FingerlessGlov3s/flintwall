package trigger

import (
	"fmt"
	"slices"
	"strings"
)

// Hold is a while-active action: an object held enabled or disabled.
type Hold struct {
	Trigger string
	Object  string // path and name
	Enable  bool
}

// Watch is a condition's object, as the cycle check sees it.
type Watch struct {
	Trigger string
	Object  string
}

// Cycle finds a trigger whose actions reach its own conditions, directly or through other
// triggers, and names the loop (15-triggers.md, "Safety"). An object held by T and watched by U
// is an edge T -> U. Empty means none.
func Cycle(holds []Hold, watches []Watch) string {
	edges := map[string][]string{}
	for _, h := range holds {
		for _, w := range watches {
			if sameObject(h.Object, w.Object) {
				edges[h.Trigger] = append(edges[h.Trigger], w.Trigger)
			}
		}
	}
	var names []string
	for k := range edges {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, start := range names {
		if path := find(edges, start, start, nil, map[string]bool{}); path != nil {
			return strings.Join(path, " -> ")
		}
	}
	return ""
}

func find(edges map[string][]string, at, goal string, path []string, seen map[string]bool) []string {
	path = append(path, at)
	nexts := slices.Clone(edges[at])
	slices.Sort(nexts)
	for _, n := range nexts {
		if n == goal {
			return append(path, n)
		}
		if !seen[n] {
			seen[n] = true
			if p := find(edges, n, goal, path, seen); p != nil {
				return p
			}
		}
	}
	return nil
}

// sameObject compares paths and names, a watched object also matching a field of it.
func sameObject(a, b string) bool { return strings.EqualFold(a, b) }

// Opposed finds two triggers that hold one object in opposite states, which is a commit error
// where it can be seen in advance (15-triggers.md).
func Opposed(holds []Hold) []string {
	var out []string
	for i, a := range holds {
		for _, b := range holds[i+1:] {
			if a.Trigger != b.Trigger && sameObject(a.Object, b.Object) && a.Enable != b.Enable {
				out = append(out, fmt.Sprintf("%s and %s hold %s in opposite states", a.Trigger, b.Trigger, a.Object))
			}
		}
	}
	return out
}

// Effective resolves the holds of the active triggers into each object's held value: disabled
// is true or false. Where active triggers disagree, disable wins and the object is flagged
// (15-triggers.md, "Two triggers holding one object").
func Effective(holds []Hold, active func(trigger string) bool) (disabled map[string]bool, conflicts []string) {
	disabled = map[string]bool{}
	by := map[string][]Hold{}
	for _, h := range holds {
		if active(h.Trigger) {
			by[h.Object] = append(by[h.Object], h)
		}
	}
	for obj, hs := range by {
		dis, en := false, false
		for _, h := range hs {
			if h.Enable {
				en = true
			} else {
				dis = true
			}
		}
		disabled[obj] = dis
		if dis && en {
			conflicts = append(conflicts, obj)
		}
	}
	slices.Sort(conflicts)
	return disabled, conflicts
}
