package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// HA-HOLD-1: before A-2170 the standby's active-only rows sometimes read as not held about 10 s after
// a replicated commit, as if the HA runtime's record were missing from the managed layer. The question
// left open was whether a replicated commit can drop or re-key the record. Here, with the engine's
// fill-in off (no ActiveOnlyHeld, so only the runtime's own record can hold the row), a secondary
// that holds an active-only row takes two replicated commits, with the primary's identity numbers
// adopted before each, as the replicator does; the record must still hold the row, by the same id,
// after each. The control is the same box with the hold let go: the row then reads not held, so the
// check reads the layer and not a default.
func TestAReplicatedCommitKeepsTheActiveOnlyHold(t *testing.T) {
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
	add := func(path string, f map[string]any) {
		t.Helper()
		if _, _, err := e.Add(a, c.ID, path, f, commit.Placement{}); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	set := func(path, sel string, f map[string]any) {
		t.Helper()
		if _, _, err := e.Set(a, c.ID, path, sel, f, false); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	add("/interface/ethernet", map[string]any{"default-name": "sync0"})
	add("/interface/ethernet", map[string]any{"default-name": "wan0"})
	add("/firewall/zone", map[string]any{"name": "WAN", "interfaces": []any{"wan0"}})
	add("/ip/address", map[string]any{"interface": "sync0", "address": "198.51.100.2/30"})
	add("/ip/address", map[string]any{"interface": "wan0", "address": "203.0.113.3/29"})
	add("/interface/pppoe-client", map[string]any{"name": "wan", "interface": "wan0", "user": "u"})
	set("/system/ha", "", map[string]any{"disabled": false, "config-role": "secondary", "peer-certificate": strings.Repeat("ab", 32),
		"active-only": []any{"/interface/pppoe-client:wan"}})
	set("/system/ha/sync", "", map[string]any{"interface": "sync0", "local-address": "198.51.100.2", "peer-address": "198.51.100.1"})
	add("/system/ha/vrrp", map[string]any{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}})
	set("/system/ntp/client", "", map[string]any{"disabled": false})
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
			t.Fatalf("the secondary's first config: %s %+v %+v", rep.Status, rep.Problems, rep.Failed)
		}
		for _, p := range rep.Problems {
			ack = append(ack, p.Code)
		}
	}
	_, running := e.Running()
	pppID := ""
	for _, r := range running.Rows("/interface/pppoe-client") {
		pppID = r.ID
	}
	hold := commit.Actor{User: "root", Via: "system", Owner: schemaha.ActiveOnlyOwner}
	if _, err := e.ManagedWrite(ctx, hold, "/interface/pppoe-client", "wan", map[string]any{"disabled": true}); err != nil {
		t.Fatalf("the standby's hold: %v", err)
	}
	held := func() (bool, string) {
		_, running := e.Running()
		for _, r := range e.EffectiveView(running).Rows("/interface/pppoe-client") {
			v, prov := r.Lookup("disabled")
			return v.Bool() && prov == schema.FromManaged(schemaha.ActiveOnlyOwner), r.ID
		}
		return false, ""
	}
	if ok, id := held(); !ok || id != pppID {
		t.Fatalf("the hold isn't in the layer before any replicated commit: held %v, id %s (was %s)", ok, id, pppID)
	}
	for i, note := range []string{"first replicated commit", "second replicated commit"} {
		_, running := e.Running()
		shared, _ := schemaha.Split(reg, running)
		b := shared.Edit()
		v, err := reg.Object(system.NotePath).Field("note").Type.Normalize(note)
		if err != nil {
			t.Fatal(err)
		}
		b.Put(system.NotePath, schema.NewRow(schema.SingletonID, "").With("note", v))
		if err := e.AdoptIDs(ctx, nil); err != nil {
			t.Fatalf("adopting the primary's numbers: %v", err)
		}
		if _, err := e.ApplyReplica(ctx, commit.Actor{User: "alice"}, b.Done(), note); err != nil {
			t.Fatalf("%s: %v", note, err)
		}
		if _, now := e.Running(); func() string { r, _ := now.Row(system.NotePath, schema.SingletonID); return r.Get("note").Str() }() != note {
			t.Fatalf("the %s was not applied", note)
		}
		if ok, id := held(); !ok || id != pppID {
			t.Errorf("after the %s (%d): the active-only row is not held by the runtime's record: held %v, id %s, was %s", note, i+1, ok, id, pppID)
		}
	}
	// Control: the hold let go, the row reads not held.
	if _, err := e.ManagedWrite(ctx, hold, "/interface/pppoe-client", "wan", map[string]any{"disabled": nil}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := held(); ok {
		t.Error("control: the row reads held with the hold let go")
	}
}
