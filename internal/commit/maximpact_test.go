package commit_test

import (
	"reflect"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// over is the E-COMMIT-1 problem of a report, if it has one (the test box's other notices come with it).
func over(rep *commit.Report) *schema.Problem {
	for i, p := range rep.Problems {
		if p.Code == "E-COMMIT-1" {
			return &rep.Problems[i]
		}
	}
	return nil
}

func holdTo(c schema.Impact) func(*commit.Request) {
	return func(r *commit.Request) { r.MaxImpact = &c }
}

// A commit held to a class is refused, with nothing applied, when its plan goes above it (A-4420). Each class is a
// change whose impact the preview test above proves by hand; the control is the same change held to its own class,
// or to none, which applies. Nothing applied is read from the kernel's log, the running revision and the object.
func TestMaxImpactRefusesAPlanAboveIt(t *testing.T) {
	cases := []struct {
		class schema.Impact
		path  string
		sel   string
		f     F
		key   string
	}{
		{schema.Live, fake.Link.Path, "wan0", F{"mtu": num(1400)}, "link/wan0"},
		{schema.Peer, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "[2001:db8::99]:51820"}, "tunnel/tun0"},
		{schema.Peer, fake.Tunnel.Path, "tun0", F{"peer-endpoint": "192.0.2.99:51820"}, "tunnel/tun0"},
		{schema.Flap, fake.Link.Path, "wan0", F{"speed": "1g"}, "link/wan0"},
		{schema.Restart, fake.Daemon.Path, "", F{"log-level": "debug"}, "daemon/main"},
		{schema.Recreate, fake.Link.Path, "wan0", F{"vlan-id": num(7)}, "link/wan0"},
	}
	for _, c := range cases {
		name := c.class.String()
		if v, _ := c.f["peer-endpoint"].(string); strings.HasPrefix(v, "192.") {
			name += "-v4"
		}
		t.Run(name, func(t *testing.T) {
			b := testbox.New(t)
			a := b.Session("alice")
			b.Base(a)
			was, _ := b.Kernel.Object(c.key)
			cand := b.Candidate(a)
			b.Set(a, cand, c.path, c.sel, c.f)
			rev0, cfg0 := b.Engine.Running()
			log0 := b.Kernel.LogLen()

			// Held to live: refused above live, applied at live.
			rep := b.Commit(a, cand, holdTo(schema.Live))
			if c.class == schema.Live {
				if rep.Status != commit.StatusApplied {
					t.Fatalf("a live plan held to live must apply (control): %s %+v", rep.Status, rep.Problems)
				}
				return
			}
			if rep.Status != commit.StatusRefused || over(rep) == nil {
				t.Fatalf("a %s plan held to live must be refused with E-COMMIT-1: %s %+v", c.class, rep.Status, rep.Problems)
			}
			if m := over(rep).Message; !strings.Contains(m, c.class.String()) || !strings.Contains(m, "nothing was applied") || !strings.Contains(m, "review") {
				t.Errorf("the message must say what was over, that nothing was applied and to review: %q", m)
			}
			if rep.Impact.Max != c.class || len(rep.Plan) == 0 {
				t.Errorf("the refusal carries the plan it refused: %+v %+v", rep.Impact, rep.Plan)
			}
			rev1, cfg1 := b.Engine.Running()
			if rev1 != rev0 || !cfg1.Equal(cfg0) || b.Kernel.LogLen() != log0 {
				t.Fatalf("nothing may be applied: rev %d->%d, kernel log %d->%d", rev0, rev1, log0, b.Kernel.LogLen())
			}
			if now, _ := b.Kernel.Object(c.key); !reflect.DeepEqual(now, was) {
				t.Errorf("the kernel's object moved: %+v -> %+v", was, now)
			}

			// A dry run held to live says the same, applying nothing.
			if d := b.Commit(a, cand, holdTo(schema.Live), func(r *commit.Request) { r.DryRun = true }); d.Status != commit.StatusRefused {
				t.Errorf("a held dry run says %s", d.Status)
			}
			// Held to its own class, and held to none, the candidate (still the session's) applies.
			if r := b.Commit(a, cand, holdTo(c.class), func(r *commit.Request) { r.DryRun = true }); r.Status != commit.StatusOK {
				t.Errorf("held to its own class it passes: %s %+v", r.Status, r.Problems)
			}
			rep = b.MustApply(a, cand)
			if rep.Impact.Max != c.class {
				t.Errorf("unheld, the commit applies its %s plan: %+v", c.class, rep.Impact)
			}
			if b.Kernel.LogLen() == log0 {
				t.Errorf("the unheld commit should have changed the kernel")
			}
		})
	}
}

// The race itself: another session's commit lands between a dry run and the commit, and the merged plan is not
// the one the dry run showed. Here the route is inert while its tunnel is disabled, so removing it is a live plan
// with nothing in it; the other session enables the tunnel, the route comes up, and the first session's commit
// would now delete a route the kernel holds (Recreate). Held to live, the core refuses it with nothing applied.
func TestMaxImpactHoldsAgainstACommitLandingBetweenDryRunAndCommit(t *testing.T) {
	for _, dst := range []string{"2001:db8:2::/48", "198.51.100.0/24"} {
		t.Run(dst, func(t *testing.T) {
			b := testbox.New(t)
			alice, bob := b.Session("alice"), b.Session("bob")
			ids := b.Base(alice)
			c0 := b.Candidate(alice)
			routeID := b.Add(alice, c0, fake.Route.Path, F{"dst": dst, "via": "tun0"})
			b.Set(alice, c0, fake.Tunnel.Path, "tun0", F{"disabled": true})
			b.MustApply(alice, c0)
			if _, ok := b.Kernel.Object("route/" + dst); ok {
				t.Fatalf("route %s must be inert while its tunnel is disabled", dst)
			}

			ca, cb := b.Candidate(alice), b.Candidate(bob)
			if _, err := b.Engine.Remove(alice, ca, fake.Route.Path, routeID); err != nil {
				t.Fatal(err)
			}
			dry := b.Commit(alice, ca, func(r *commit.Request) { r.DryRun = true })
			if dry.Status != commit.StatusOK || dry.Impact.Max != schema.Live || len(dry.Plan) != 0 {
				t.Fatalf("the dry run must show nothing disturbed: %s %+v %+v", dry.Status, dry.Impact, dry.Plan)
			}

			b.Set(bob, cb, fake.Tunnel.Path, "tun0", F{"disabled": false})
			b.MustApply(bob, cb)
			if _, ok := b.Kernel.Object("route/" + dst); !ok {
				t.Fatalf("the other session's commit should have brought route %s up", dst)
			}
			rev0, cfg0 := b.Engine.Running()
			log0 := b.Kernel.LogLen()

			rep := b.Commit(alice, ca, holdTo(schema.Live))
			if rep.Status != commit.StatusRefused || over(rep) == nil || rep.Impact.Max != schema.Recreate {
				t.Fatalf("the held commit must be refused: %s %+v %+v", rep.Status, rep.Problems, rep.Impact)
			}
			rev1, cfg1 := b.Engine.Running()
			if rev1 != rev0 || !cfg1.Equal(cfg0) || b.Kernel.LogLen() != log0 {
				t.Fatalf("nothing may be applied")
			}
			if _, ok := b.Kernel.Object("route/" + dst); !ok {
				t.Errorf("the route must still be in the kernel")
			}
			// The control: the same commit not held applies, and takes the route away.
			b.MustApply(alice, ca)
			if _, ok := b.Kernel.Object("route/" + dst); ok {
				t.Errorf("the unheld commit should have removed the route")
			}
			_ = ids
		})
	}
}

// No limit is no limit: a commit with no MaxImpact applies a recreate plan (the control for the refusals above).
func TestMaxImpactUnsetHoldsNothing(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"vlan-id": num(7)})
	if rep := b.MustApply(a, c); rep.Impact.Max != schema.Recreate {
		t.Errorf("%+v", rep.Impact)
	}
}
