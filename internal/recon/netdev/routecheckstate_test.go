package netdev

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// A-5434, lab 10 finding 2. A route's check-state is the state of its check, and a check that has not yet
// answered or failed enough is "unknown": the declared type has it, so the view does not log a value that does
// not fit while a check settles. Both families' route objects. The control: a word the check never reports is
// still refused, so the declared type is checked and not open.
func TestRouteCheckStateEveryStateTheCheckReportsFitsItsType(t *testing.T) {
	mk := func(state string) *checkManager {
		return &checkManager{runs: map[string]*checkRun{"c": {spec: CheckSpec{Fail: 3, Recover: 2, Window: 4}, state: state}}, now: time.Now}
	}
	var seen []string
	for _, st := range []string{"unknown", "up", "down"} {
		seen = append(seen, mk(st).statusOf("c")["state"].(string))
	}
	seen = append(seen, newCheckManager(time.Now).statusOf("no-such-check")["state"].(string), "none")
	for _, o := range []schema.Object{routing.Route4, routing.Route6} {
		var typ schema.Type
		for _, f := range o.Status {
			if f.Name == "check-state" {
				typ = f.Type
			}
		}
		if typ == nil {
			t.Fatalf("%s has no check-state", o.Path)
		}
		for _, w := range seen {
			n, keep := schema.NormalizeStatusValue(typ, w)
			if !keep {
				continue
			}
			if err := schema.CheckStatusValue(typ, n); err != nil {
				t.Errorf("%s check-state %q does not fit: %v", o.Path, w, err)
			}
		}
		n, _ := schema.NormalizeStatusValue(typ, "settling")
		if schema.CheckStatusValue(typ, n) == nil {
			t.Errorf("%s: control, a word no check reports was accepted", o.Path)
		}
	}
}
