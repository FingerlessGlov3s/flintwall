package commit_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// leaseKey is the dynamic layer's row for the lease's address in these tests.
var leaseKey = schema.RowKey{Path: "/ip/address", ID: "lease-eth1"}

// leaseHolder is a subsystem that wants the lease's address while the build it is given carries the
// dynamic layer's row for it, as the address reconciler does: a build without it plans the address
// away. It records every build and every op it applies.
type leaseHolder struct {
	mu      sync.Mutex
	held    bool // the kernel's address
	builds  []string
	removed int
}

func (*leaseHolder) Name() string        { return "lease-holder" }
func (*leaseHolder) DependsOn() []string { return nil }
func (l *leaseHolder) Desired(e *schema.Effective) (recon.State, error) {
	_, want := e.Dynamic.Rows[leaseKey]
	l.mu.Lock()
	defer l.mu.Unlock()
	l.builds = append(l.builds, fmt.Sprintf("lease=%v running=%v", want, e.Running))
	return want, nil
}
func (l *leaseHolder) Actual(context.Context) (recon.State, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held, nil
}
func (*leaseHolder) Plan(d, a recon.State) []recon.Op {
	if d == a {
		return nil
	}
	kind := "create"
	if !d.(bool) {
		kind = "remove"
	}
	return []recon.Op{{Kind: kind, Object: leaseKey.ID, Impact: schema.Live, Remove: kind == "remove", Data: d}}
}
func (*leaseHolder) Check(context.Context, []recon.Op) error { return nil }
func (l *leaseHolder) Apply(_ context.Context, ops []recon.Op) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, op := range ops {
		if op.Kind == "remove" {
			l.removed++
		}
		l.held = op.Data.(bool)
	}
	return nil
}
func (*leaseHolder) Verify(context.Context, recon.State) []recon.Drift { return nil }

func (l *leaseHolder) take() ([]string, int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, r := l.builds, l.removed
	l.builds, l.removed = nil, 0
	return b, r, l.held
}

// A-5426: a commit that added a trigger whose condition was already true took
// the DHCP lease's address off its interface, and dhcpcd ended the lease. The trigger's hold is a
// managed write, and the managed write built its desired state without the dynamic layer, so the
// lease's address (and routes, and the issued certificate) were planned away. A managed write must
// build as every running build does: with the dynamic layer, marked running. Controls: the commit that
// makes the lease holds it (the dynamic layer reaches the subsystem), and a build with the dynamic
// layer taken away does plan the address away (the subsystem can fail).
func TestAManagedWriteKeepsTheDynamicLayer(t *testing.T) {
	ctx := context.Background()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	l := &leaseHolder{}
	g, err := recon.NewGraph(l)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	leased := true
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g,
		Dynamic: func(*schema.Config, map[schema.PoolName]map[string]uint32, bool) schema.Layer {
			mu.Lock()
			defer mu.Unlock()
			if !leased {
				return schema.Layer{}
			}
			return schema.Layer{Rows: map[schema.RowKey]schema.Row{leaseKey: schema.NewRow(leaseKey.ID, "")},
				RowOwners: map[schema.RowKey]string{leaseKey: "/ip/dhcp-client eth1"}}
		}})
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
	v4 := add("/ip/route", map[string]any{"dst-address": "203.0.113.0/24", "type": "blackhole", "disabled": true})
	v6 := add("/ipv6/route", map[string]any{"dst-address": "2001:db8:200::/48", "type": "blackhole", "disabled": true})
	add(system.TriggerPath, map[string]any{"name": "t1", "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
	add(system.TriggerConditionPath, map[string]any{"trigger": "t1", "object": "/ip/route", "dst-address": "198.51.100.0/24", "via-interface": "!lo"})
	add(system.TriggerActionPath, map[string]any{"trigger": "t1", "when": "while-active", "type": "enable", "object": "/ip/route/" + v4})
	add(system.TriggerActionPath, map[string]any{"trigger": "t1", "when": "while-active", "type": "enable", "object": "/ipv6/route/" + v6})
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
	if _, _, held := l.take(); !held {
		t.Fatal("the control: the commit did not put the lease's address in (the dynamic layer never reached the subsystem)")
	}

	tr := commit.Actor{User: system.TriggerOwner("t1"), Via: "trigger", Owner: system.TriggerOwner("t1")}
	for _, h := range []struct{ path, id string }{{"/ip/route", v4}, {"/ipv6/route", v6}} {
		for _, v := range []any{false, nil} {
			res, err := e.ManagedWrite(ctx, tr, h.path, h.id, map[string]any{"disabled": v})
			if err != nil {
				t.Fatalf("%s disabled=%v: the trigger's write was refused: %v", h.path, v, err)
			}
			builds, removed, held := l.take()
			if removed != 0 || !held {
				t.Errorf("%s disabled=%v: the managed write took the lease's address away (removed %d, held %v, builds %v)", h.path, v, removed, held, builds)
			}
			for _, op := range res.Ops {
				if op.Object == leaseKey.ID {
					t.Errorf("%s disabled=%v: the managed write planned %s %s", h.path, v, op.Kind, op.Object)
				}
			}
			if len(builds) == 0 || builds[0] != "lease=true running=true" {
				t.Errorf("%s disabled=%v: the managed write's build was %v, want the dynamic layer and running first", h.path, v, builds)
			}
		}
	}

	// The control the other way: with the lease gone from the dynamic layer, the next managed write
	// does take the address away, so the subsystem can see a build without it.
	mu.Lock()
	leased = false
	mu.Unlock()
	if _, err := e.ManagedWrite(ctx, tr, "/ip/route", v4, map[string]any{"disabled": false}); err != nil {
		t.Fatal(err)
	}
	if _, removed, held := l.take(); removed != 1 || held {
		t.Errorf("the control: with no lease in the dynamic layer the address stayed (removed %d, held %v)", removed, held)
	}
}
