package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// Found by OS test 77: a trigger's enable action on a disabled route said "held enabled" and the route
// stayed out of the kernel. The hold, written as the trigger writes it, must make the row enabled in the
// effective view, which is what the route reconciler reads; on each family's table. The control: with
// the hold taken away the row is disabled again, as configured.
func TestATriggerEnablesADisabledRoute(t *testing.T) {
	ctx := context.Background()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	a := testbox.Admin("alice")
	c, err := e.NewCandidate(a)
	if err != nil {
		t.Fatal(err)
	}
	add := func(path string, f map[string]any) string {
		t.Helper()
		id, _, err := e.Add(a, c.ID, path, f, commit.Placement{})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return id
	}
	ids := map[string]string{
		"/ip/route":   add("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "type": "blackhole", "disabled": true}),
		"/ipv6/route": add("/ipv6/route", map[string]any{"dst-address": "2001:db8:200::/48", "type": "blackhole", "disabled": true}),
	}
	add("/ip/route", map[string]any{"dst-address": "198.51.100.0/24", "type": "blackhole"})
	add(system.TriggerPath, map[string]any{"name": "t1", "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
	add(system.TriggerConditionPath, map[string]any{"trigger": "t1", "object": "/ip/route", "dst-address": "198.51.100.0/24", "via-interface": "!lo"})
	for path, id := range ids {
		add(system.TriggerActionPath, map[string]any{"trigger": "t1", "when": "while-active", "type": "enable", "object": path + "/" + id})
	}
	var ack []string
	for range 3 {
		rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "test", Acknowledge: ack})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Status == commit.StatusApplied {
			break
		}
		if rep.Status != commit.StatusNeedsAck {
			t.Fatalf("the config: %s %+v %+v", rep.Status, rep.Problems, rep.Failed)
		}
		for _, p := range rep.Problems {
			ack = append(ack, p.Code)
		}
	}
	enabled := func(path, id string) (bool, string) {
		t.Helper()
		_, running := e.Running()
		r, ok := e.EffectiveView(running).Row(path, id)
		if !ok {
			t.Fatalf("no row %s/%s", path, id)
		}
		_, prov := r.Lookup("disabled")
		return r.Enabled(), string(prov)
	}
	tr := commit.Actor{User: system.TriggerOwner("t1"), Via: "trigger", Owner: system.TriggerOwner("t1")}
	for path, id := range ids {
		if on, _ := enabled(path, id); on {
			t.Fatalf("%s: enabled before the hold, as configured disabled", path)
		}
		if _, err := e.ManagedWrite(ctx, tr, path, id, map[string]any{"disabled": false}); err != nil {
			t.Fatalf("%s: the trigger's hold was refused: %v", path, err)
		}
		if on, prov := enabled(path, id); !on {
			t.Errorf("%s: held enabled by the trigger, and the effective row is disabled (%s)", path, prov)
		}
		if _, err := e.ManagedWrite(ctx, tr, path, id, map[string]any{"disabled": nil}); err != nil {
			t.Fatalf("%s: the trigger's release was refused: %v", path, err)
		}
		if on, _ := enabled(path, id); on {
			t.Errorf("%s: released, and still enabled (control)", path)
		}
	}
}
