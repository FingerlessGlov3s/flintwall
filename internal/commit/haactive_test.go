package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// Found on the lab (T-CT-9): the config secondary refused the HA subsystem's hold of an active-only
// row's disabled with E-HA-50, as the row is shared config, so the standby ran it too. Managed state
// never replicates, so the hold goes in; the control is a commit changing the same row, still refused.
func TestTheSecondaryHoldsAnActiveOnlyRow(t *testing.T) {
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
	commitAll := func(edit func(cand string)) *commit.Report {
		t.Helper()
		c, err := e.NewCandidate(a)
		if err != nil {
			t.Fatal(err)
		}
		edit(c.ID)
		var ack []string
		for range 3 {
			rep, err := e.Commit(ctx, commit.Request{Actor: a, Candidate: c.ID, Message: "test", Acknowledge: ack})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Status != commit.StatusNeedsAck {
				return rep
			}
			for _, p := range rep.Problems {
				ack = append(ack, p.Code)
			}
		}
		t.Fatal("warnings never acknowledged")
		return nil
	}
	add := func(cand, path string, f map[string]any) {
		t.Helper()
		if _, _, err := e.Add(a, cand, path, f, commit.Placement{}); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	set := func(cand, path, sel string, f map[string]any) {
		t.Helper()
		if _, _, err := e.Set(a, cand, path, sel, f, false); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	rep := commitAll(func(c string) {
		add(c, "/interface/ethernet", map[string]any{"default-name": "sync0"})
		add(c, "/interface/ethernet", map[string]any{"default-name": "wan0"})
		add(c, "/firewall/zone", map[string]any{"name": "WAN", "interfaces": []any{"wan0"}})
		add(c, "/ip/address", map[string]any{"interface": "sync0", "address": "198.51.100.2/30"})
		add(c, "/ip/address", map[string]any{"interface": "wan0", "address": "203.0.113.3/29"})
		add(c, "/interface/pppoe-client", map[string]any{"name": "wan", "interface": "wan0", "user": "u"})
		set(c, "/system/ha", "", map[string]any{"disabled": false, "config-role": "secondary", "peer-certificate": strings.Repeat("ab", 32),
			"active-only": []any{"/interface/pppoe-client:wan"}})
		set(c, "/system/ha/sync", "", map[string]any{"interface": "sync0", "local-address": "198.51.100.2", "peer-address": "198.51.100.1"})
		add(c, "/system/ha/vrrp", map[string]any{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}})
		set(c, "/system/ntp/client", "", map[string]any{"disabled": false})
	})
	if rep.Status != commit.StatusApplied {
		t.Fatalf("the secondary's first config: %s %+v %+v", rep.Status, rep.Problems, rep.Failed)
	}
	ha := commit.Actor{User: "root", Via: "system", Owner: "ha"}
	if _, err := e.ManagedWrite(ctx, ha, "/interface/pppoe-client", "wan", map[string]any{"disabled": true}); err != nil {
		t.Fatalf("the standby's hold was refused: %v", err)
	}
	if _, err := e.ManagedWrite(ctx, ha, "/interface/pppoe-client", "wan", map[string]any{"disabled": nil}); err != nil {
		t.Fatalf("letting go was refused: %v", err)
	}
	rep = commitAll(func(c string) { set(c, "/interface/pppoe-client", "wan", map[string]any{"user": "v"}) })
	found := false
	for _, p := range rep.Problems {
		found = found || p.Code == "E-HA-50"
	}
	if !found {
		t.Errorf("a shared commit on the secondary wasn't refused: %s %+v", rep.Status, rep.Problems)
	}
}

// Found on the lab (T-HA-5): a replicated commit that brought an active-only PPPoE client started it
// on the standby, which dialled a session and tore it down a poll later, when the HA runtime wrote
// its hold. The engine holds an active-only row the runtime has not written for while the box is not
// the active one, in the same pass that brings the row (A-2170). Controls: the active box holds
// nothing, a row off the list is never held, and the runtime's own record wins over the fill-in.
func TestAnActiveOnlyRowIsHeldBeforeTheRuntimeWrites(t *testing.T) {
	ctx := context.Background()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	held, asked := true, 0
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g, ActiveOnlyHeld: func() bool { asked++; return held }})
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
	for _, r := range []struct {
		path string
		f    map[string]any
	}{
		{"/interface/ethernet", map[string]any{"default-name": "sync0"}},
		{"/interface/ethernet", map[string]any{"default-name": "wan0"}},
		{"/firewall/zone", map[string]any{"name": "WAN", "interfaces": []any{"wan0"}}},
		{"/ip/address", map[string]any{"interface": "sync0", "address": "198.51.100.2/30"}},
		{"/ip/address", map[string]any{"interface": "wan0", "address": "203.0.113.3/29"}},
		{"/interface/pppoe-client", map[string]any{"name": "wan", "interface": "wan0", "user": "u"}},
		{"/ipv6/nd", map[string]any{"interface": "sync0", "dns": []any{"2001:db8::53"}}},
		{"/system/ha/vrrp", map[string]any{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}}},
	} {
		if _, _, err := e.Add(a, c.ID, r.path, r.f, commit.Placement{}); err != nil {
			t.Fatalf("%s: %v", r.path, err)
		}
	}
	for _, s := range []struct {
		path string
		f    map[string]any
	}{
		{"/system/ha", map[string]any{"disabled": false, "config-role": "primary", "peer-certificate": strings.Repeat("ab", 32),
			"active-only": []any{"/interface/pppoe-client:wan"}}},
		{"/system/ha/sync", map[string]any{"interface": "sync0", "local-address": "198.51.100.2", "peer-address": "198.51.100.1"}},
	} {
		if _, _, err := e.Set(a, c.ID, s.path, "", s.f, false); err != nil {
			t.Fatalf("%s: %v", s.path, err)
		}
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
			t.Fatalf("commit: %s %+v %+v", rep.Status, rep.Problems, rep.Failed)
		}
		for _, p := range rep.Problems {
			ack = append(ack, p.Code)
		}
	}
	look := func(name string) (bool, string) {
		t.Helper()
		_, running := e.Running()
		for _, r := range e.EffectiveView(running).Rows("/interface/pppoe-client") {
			if r.Get("name").Str() == name {
				v, prov := r.Lookup("disabled")
				return v.Bool(), string(prov)
			}
		}
		t.Fatalf("no client %s", name)
		return false, ""
	}
	if d, prov := look("wan"); !d || prov != "managed:ha" {
		t.Errorf("not the active box, nothing written by the runtime: the listed client is disabled %v (%s), want held by ha", d, prov)
	}
	for _, r := range e.EffectiveView(func() *schema.Config { _, c := e.Running(); return c }()).Rows("/ipv6/nd") {
		if r.Get("disabled").Bool() {
			t.Error("a row off the active-only list was held")
		}
	}
	if asked == 0 {
		t.Error("the engine never asked whether this box holds its active-only rows")
	}
	held = false
	if d, prov := look("wan"); d {
		t.Errorf("the active box: the listed client is held (%s)", prov)
	}
	// The runtime's own record wins: held while the box is active stays held, as written.
	ha := commit.Actor{User: "root", Via: "system", Owner: "ha"}
	if _, err := e.ManagedWrite(ctx, ha, "/interface/pppoe-client", "wan", map[string]any{"disabled": true}); err != nil {
		t.Fatal(err)
	}
	if d, _ := look("wan"); !d {
		t.Error("the runtime's hold was not kept on the active box")
	}
}
