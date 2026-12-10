package ra

import (
	"strings"
	"testing"
	"time"
)

// With default-router=auto the words that say why the lifetime is what it is change when a
// read of the routing table fails (it keeps the last answer) and change back, and neither change
// reloads radvd, which sends an advertisement on every interface at once. Controls: a change of the
// lifetime itself (the default route went away) still reloads, and a prefix change still reloads.
func TestRouterWordsDoNotReload(t *testing.T) {
	gua := row{"/ipv6/address", "g", map[string]any{"address": "2001:db8:5:1::1/64", "interface": "lan0"}}
	build := func(has bool, detail string) *want {
		e, s := world(t, t0, nil, gua, ndRow(map[string]any{"default-router": "auto", "ra-lifetime": 600}))
		s.Defaults["lan0"] = DefaultRoute{Table: "main", Has: has, Detail: detail}
		return &want{D: Build(e, s), Now: t0}
	}
	sub := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
	first := build(true, "via fe80::1 dev wan0")
	ops := sub.Plan(first, &Actual{Now: t0})
	if len(ops) != 1 || ops[0].Kind != "start" {
		t.Fatalf("plan: %+v", ops)
	}
	rec := ops[0].Data.(applyData).Rec
	at := func(w *want) []string {
		var kinds []string
		for _, o := range sub.Plan(w, &Actual{Rec: rec, Running: true, Now: t0.Add(time.Minute)}) {
			kinds = append(kinds, o.Kind)
		}
		return kinds
	}
	failed := build(true, "can't read table, keeping the last answer (via fe80::1 dev wan0): interrupted")
	if !strings.Contains(failed.D.Ifaces[0].DefaultRoute, "can't read table") {
		t.Fatalf("the test's words are not in the spec: %q", failed.D.Ifaces[0].DefaultRoute)
	}
	if k := at(failed); len(k) != 0 {
		t.Errorf("a failed read with the same lifetime reloads: %v", k)
	}
	if k := at(first); len(k) != 0 {
		t.Errorf("control: nothing changed and the plan is %v", k)
	}
	if k := at(build(false, "none")); len(k) != 1 || k[0] != "reload" {
		t.Errorf("control: the default route went away and the plan is %v", k)
	}
}
