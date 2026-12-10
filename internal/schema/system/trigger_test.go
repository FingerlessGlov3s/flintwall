package system_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

type row struct {
	path, id string
	f        map[string]any
}

func lint(t *testing.T, rows ...row) []schema.Problem {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for _, r := range rows {
		o := reg.Object(r.path)
		nr := schema.NewRow(r.id, "")
		if o.Kind == schema.Ordered {
			nr = schema.NewRow(r.id, "a"+r.id)
		}
		for k, v := range r.f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			nr = nr.With(k, val)
		}
		b.Put(r.path, nr)
	}
	cfg := b.Done()
	return append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...)
}

func has(ps []schema.Problem, code string) bool {
	for _, p := range ps {
		if p.Code == code {
			return true
		}
	}
	return false
}

const (
	tA, tB = "01J0000000000000000000TA01", "01J0000000000000000000TB01"
)

var checks = []row{
	{"/routing/check", "01J0000000000000000000CK01", map[string]any{"name": "c1"}},
	{"/routing/check", "01J0000000000000000000CK02", map[string]any{"name": "c2"}},
}

func trig(id, name string) row { return row{system.TriggerPath, id, map[string]any{"name": name}} }

func cond(id, t, object string, f map[string]any) row {
	m := map[string]any{"trigger": t, "object": object}
	for k, v := range f {
		m[k] = v
	}
	return row{system.TriggerConditionPath, id, m}
}

func act(id, t string, f map[string]any) row {
	m := map[string]any{"trigger": t}
	for k, v := range f {
		m[k] = v
	}
	return row{system.TriggerActionPath, id, m}
}

func with(rows ...row) []row { return append(append([]row{}, checks...), rows...) }

var logOnce = map[string]any{"when": "on-activate", "type": "log"}

func TestTriggerNeedsConditionsAndActions(t *testing.T) {
	if !has(lint(t, with(trig(tA, "a"), act("01J0000000000000000000AC01", tA, logOnce))...), "E-TRIG-EMPTY") {
		t.Fatal("a trigger with no condition was accepted")
	}
	ok := lint(t, with(trig(tA, "a"), act("01J0000000000000000000AC01", tA, logOnce),
		cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}))...)
	if has(ok, "E-TRIG-EMPTY") || has(ok, "E-TRIG-WATCH") {
		t.Fatalf("a whole trigger was refused: %v", ok)
	}
}

func TestTriggerWatchesOnlyWatchableFields(t *testing.T) {
	base := with(trig(tA, "a"), act("01J0000000000000000000AC01", tA, logOnce))
	if !has(lint(t, append(base, cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"field": "latency-min", "above": "50"}))...), "E-TRIG-WATCH") {
		t.Fatal("a field that isn't watchable was accepted")
	}
	if !has(lint(t, append(base, cond("01J0000000000000000000CD01", tA, "/routing/check/nope", map[string]any{"state": "down"}))...), "E-TRIG-WATCH") {
		t.Fatal("a row that doesn't exist was accepted")
	}
	if has(lint(t, append(base, cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"field": "latency", "above": "50ms"}))...), "E-TRIG-WATCH") {
		t.Fatal("a watchable field was refused")
	}
}

func TestTriggerCycleAndOpposedHolds(t *testing.T) {
	hold := func(id, tr, typ, obj string) row {
		return act(id, tr, map[string]any{"when": "while-active", "type": typ, "object": obj})
	}
	cyc := lint(t, with(trig(tA, "a"), cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}),
		hold("01J0000000000000000000AC01", tA, "disable", "/routing/check/c1"))...)
	if !has(cyc, "E-TRIG-CYCLE") {
		t.Fatal("a trigger holding what it watches was accepted")
	}
	// Through another trigger: a holds what b watches, b holds what a watches.
	cyc2 := lint(t, with(trig(tA, "a"), trig(tB, "b"),
		cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}),
		cond("01J0000000000000000000CD02", tB, "/routing/check/c2", map[string]any{"state": "down"}),
		hold("01J0000000000000000000AC01", tA, "disable", "/routing/check/c2"),
		hold("01J0000000000000000000AC02", tB, "disable", "/routing/check/c1"))...)
	if !has(cyc2, "E-TRIG-CYCLE") {
		t.Fatal("a cycle through two triggers was accepted")
	}
	ok := lint(t, with(trig(tA, "a"), cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}),
		hold("01J0000000000000000000AC01", tA, "disable", "/routing/check/c2"))...)
	if has(ok, "E-TRIG-CYCLE") || has(ok, "E-TRIG-OBJECT") {
		t.Fatalf("no cycle, refused: %v", ok)
	}
	opp := lint(t, with(trig(tA, "a"), trig(tB, "b"),
		cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}),
		cond("01J0000000000000000000CD02", tB, "/routing/check/c1", map[string]any{"state": "up"}),
		hold("01J0000000000000000000AC01", tA, "disable", "/routing/check/c2"),
		hold("01J0000000000000000000AC02", tB, "enable", "/routing/check/c2"))...)
	if !has(opp, "E-TRIG-OPPOSED") {
		t.Fatal("two triggers holding one object both ways were accepted")
	}
}

func TestTriggerActionRules(t *testing.T) {
	base := with(trig(tA, "a"), cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}))
	if !has(lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "on-activate", "type": "disable", "object": "/routing/check/c2"}))...), "E-TRIG-WHEN") {
		t.Fatal("a hold on one edge was accepted")
	}
	if !has(lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "while-active", "type": "log"}))...), "E-TRIG-WHEN") {
		t.Fatal("a one-shot action while-active was accepted")
	}
	if !has(lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "on-activate", "type": "webhook", "url": "http://198.51.100.9/x"}))...), "E-TRIG-HTTP") {
		t.Fatal("an http webhook without allow-http was accepted")
	}
	if has(lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "on-activate", "type": "webhook", "url": "http://198.51.100.9/x", "allow-http": true}))...), "E-TRIG-HTTP") {
		t.Fatal("an http webhook with allow-http was refused")
	}
	kill := func(m string) []schema.Problem {
		return lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "on-activate", "type": "kill-connections", "connection-match": []any{m}}))...)
	}
	if !has(kill("nonsense=1"), "E-TRIG-MATCH") || !has(kill("dst-port=not-a-port"), "E-TRIG-MATCH") {
		t.Fatal("a kill match the connection table doesn't take was accepted")
	}
	if ps := kill("src-address=192.0.2.10"); has(ps, "E-TRIG-MATCH") {
		t.Fatalf("a good kill match was refused: %v", ps)
	}
	if ps := kill("src-address=2001:db8::10"); has(ps, "E-TRIG-MATCH") {
		t.Fatalf("a good IPv6 kill match was refused: %v", ps)
	}
	if !has(lint(t, append(base, act("01J0000000000000000000AC01", tA, map[string]any{"when": "while-active", "type": "disable", "object": "/system/identity/x"}))...), "E-TRIG-OBJECT") {
		t.Fatal("a hold on an object triggers can't hold was accepted")
	}
}

func TestTriggerOpeningTheFirewallWarns(t *testing.T) {
	rule := func(action string) row {
		return row{"/firewall/rule", "01J0000000000000000000RU01", map[string]any{"name": "r1", "action": action}}
	}
	base := with(trig(tA, "a"), cond("01J0000000000000000000CD01", tA, "/routing/check/c1", map[string]any{"state": "down"}),
		act("01J0000000000000000000AC01", tA, map[string]any{"when": "while-active", "type": "enable", "object": "/firewall/rule/r1"}))
	if !has(lint(t, append(base, rule("accept"))...), "W-TRIG-OPEN") {
		t.Fatal("enabling an accept rule didn't warn")
	}
	if has(lint(t, append(base, rule("drop"))...), "W-TRIG-OPEN") {
		t.Fatal("enabling a drop rule warned")
	}
}

// A-4071: a trigger can watch an addon. A condition on an addon row with no field watches its
// state, as it did before the typed status; the control is the same row's signer, which is not watchable.
func TestTriggerWatchesAnAddonsState(t *testing.T) {
	addon := row{system.AddonPath, "01J0000000000000000000AD01", map[string]any{"name": "ddns"}}
	base := with(trig(tA, "a"), act("01J0000000000000000000AC01", tA, logOnce), addon)
	ok := lint(t, append(base, cond("01J0000000000000000000CD01", tA, "/system/addon/ddns", map[string]any{"state": "crash-looping"}))...)
	if has(ok, "E-TRIG-WATCH") {
		t.Fatalf("a condition on an addon's state was refused: %v", ok)
	}
	if !has(lint(t, append(base, cond("01J0000000000000000000CD01", tA, "/system/addon/ddns", map[string]any{"field": "signer", "state": "x"}))...), "E-TRIG-WATCH") {
		t.Fatal("control: a field of the addon that is not watchable was accepted")
	}
}
