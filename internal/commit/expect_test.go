package commit_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// A commit can carry the candidate digest and the running revision its client looked at, and the engine
// compares them inside the commit under its own locks (A-5720, MCP-6). Expected results come from what
// each test does to the candidate or the running revision, not from the comparison itself; every refusal
// has a control that applies.

func expectCode(rep *commit.Report, code string) *schema.Problem {
	for i, p := range rep.Problems {
		if p.Code == code {
			return &rep.Problems[i]
		}
	}
	return nil
}

func expectDigest(d string) func(*commit.Request) {
	return func(r *commit.Request) { r.ExpectDigest = d }
}

func expectRev(n int) func(*commit.Request) {
	return func(r *commit.Request) { r.ExpectRevision = &n }
}

func dry(r *commit.Request) { r.DryRun = true }

// still is the running revision, config and kernel log, to show nothing was applied.
type still struct {
	rev int
	cfg *schema.Config
	log int
}

func snapshot(b *testbox.Box) still {
	rev, cfg := b.Engine.Running()
	return still{rev, cfg, b.Kernel.LogLen()}
}

func (s still) check(t *testing.T, b *testbox.Box) {
	t.Helper()
	rev, cfg := b.Engine.Running()
	if rev != s.rev || !cfg.Equal(s.cfg) || b.Kernel.LogLen() != s.log {
		t.Fatalf("nothing may be applied: rev %d->%d, kernel log %d->%d", s.rev, rev, s.log, b.Kernel.LogLen())
	}
}

// routeIn is whether the running config holds a route to dst.
func routeIn(b *testbox.Box, dst string) bool {
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(fake.Route.Path) {
		if r.Get("dst").Str() == dst {
			return true
		}
	}
	return false
}

// families are the two address families each test stages a route of.
var families = []struct{ name, dst, other string }{
	{"ipv4", "198.51.100.0/24", "203.0.113.0/24"},
	{"ipv6", "2001:db8:5::/48", "2001:db8:6::/48"},
}

// The candidate changes between the dry run the client looked at and the commit: refused, E-COMMIT-2,
// nothing applied, the candidate kept. Controls: the digest of the candidate as it is now applies, and
// the report's digest is the candidate's own (GET /candidate's).
func TestExpectDigestRefusesAChangedCandidate(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			b := testbox.New(t)
			a := b.Session("alice")
			b.Base(a)
			c := b.Candidate(a)
			b.Add(a, c, fake.Route.Path, F{"dst": f.dst, "via": "tun0"})
			looked := b.Commit(a, c, dry)
			info, err := b.Engine.CandidateInfoOf(a, c)
			if err != nil {
				t.Fatal(err)
			}
			if looked.Status != commit.StatusOK || looked.Digest == "" || looked.Digest != info.Digest {
				t.Fatalf("the dry run must carry the candidate's digest: %s %q, candidate %q", looked.Status, looked.Digest, info.Digest)
			}

			b.Add(a, c, fake.Route.Path, F{"dst": f.other, "via": "tun0"})
			s := snapshot(b)
			rep := b.Commit(a, c, expectDigest(looked.Digest), expectRev(looked.Latest))
			pr := expectCode(rep, "E-COMMIT-2")
			if rep.Status != commit.StatusRefused || pr == nil {
				t.Fatalf("a changed candidate must be refused with E-COMMIT-2: %s %+v", rep.Status, rep.Problems)
			}
			if !strings.Contains(pr.Message, "candidate has changed") || !strings.Contains(pr.Message, "nothing was applied") || pr.Field != "expect-digest" {
				t.Errorf("the refusal must say the candidate changed and nothing was applied: %+v", pr)
			}
			if expectCode(rep, "E-COMMIT-3") != nil {
				t.Errorf("the running configuration did not change: %+v", rep.Problems)
			}
			s.check(t, b)
			if routeIn(b, f.dst) || routeIn(b, f.other) {
				t.Fatal("no route may be running")
			}
			// A dry run with the old digest says the same.
			if d := b.Commit(a, c, dry, expectDigest(looked.Digest)); d.Status != commit.StatusRefused || expectCode(d, "E-COMMIT-2") == nil {
				t.Errorf("a dry run with the old digest: %s %+v", d.Status, d.Problems)
			}
			// The candidate is still there, and still not being committed: it can be edited and committed.
			if info, err := b.Engine.CandidateInfoOf(a, c); err != nil || info.Pending != 2 {
				t.Fatalf("the candidate must be kept: %+v %v", info, err)
			}

			// Control: looked at again, the digest of the candidate as it is applies both routes.
			again := b.Commit(a, c, dry)
			if again.Digest == looked.Digest {
				t.Fatalf("the digest must have moved with the candidate: %q", again.Digest)
			}
			b.MustApply(a, c, expectDigest(again.Digest), expectRev(again.Latest))
			if !routeIn(b, f.dst) || !routeIn(b, f.other) {
				t.Errorf("the control commit should run both routes")
			}
		})
	}
}

// Another session's commit lands between the dry run and the commit: refused, E-COMMIT-3, nothing
// applied. The same for a rollback, to a revision and of a session. Controls: the revision as it is now
// applies, and a commit or rollback with no expectation applies as it always did.
func TestExpectRevisionRefusesALandedCommit(t *testing.T) {
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			b := testbox.New(t)
			alice, bob := b.Session("alice"), b.Session("bob")
			b.Base(alice)
			ca := b.Candidate(alice)
			b.Add(alice, ca, fake.Route.Path, F{"dst": f.dst, "via": "tun0"})
			looked := b.Commit(alice, ca, dry)

			cb := b.Candidate(bob)
			b.Add(bob, cb, fake.Route.Path, F{"dst": f.other, "via": "tun0"})
			b.MustApply(bob, cb)
			s := snapshot(b)
			if s.rev == looked.Latest {
				t.Fatal("bob's commit should have moved the running revision")
			}

			rep := b.Commit(alice, ca, expectDigest(looked.Digest), expectRev(looked.Latest))
			pr := expectCode(rep, "E-COMMIT-3")
			if rep.Status != commit.StatusRefused || pr == nil {
				t.Fatalf("a commit looked at on an older revision must be refused with E-COMMIT-3: %s %+v", rep.Status, rep.Problems)
			}
			want := fmt.Sprintf("revision %d now, not %d", s.rev, looked.Latest)
			if !strings.Contains(pr.Message, "running configuration has changed") || !strings.Contains(pr.Message, want) || !strings.Contains(pr.Message, "nothing was applied") {
				t.Errorf("the refusal must say the running configuration changed, %q: %q", want, pr.Message)
			}
			s.check(t, b)
			if routeIn(b, f.dst) {
				t.Fatal("alice's route may not be running")
			}

			// Rollbacks, to a revision and of a session, with the old revision: refused, nothing applied.
			to := looked.Latest
			rb, err := b.Engine.Commit(context.Background(), commit.Request{Actor: bob, RollbackTo: &to, ExpectRevision: &looked.Latest})
			if err != nil || rb.Status != commit.StatusRefused || expectCode(rb, "E-COMMIT-3") == nil || expectCode(rb, "E-COMMIT-3").Path != "/rollback" {
				t.Fatalf("a rollback looked at on an older revision: %v %+v", err, rb)
			}
			rs, err := b.Engine.Commit(context.Background(), commit.Request{Actor: bob, RollbackSession: bob.Session, ExpectRevision: &looked.Latest})
			if err != nil || rs.Status != commit.StatusRefused || expectCode(rs, "E-COMMIT-3") == nil {
				t.Fatalf("a session rollback looked at on an older revision: %v %+v", err, rs)
			}
			// A rollback has no candidate, so a digest to expect is refused rather than ignored.
			rd, err := b.Engine.Commit(context.Background(), commit.Request{Actor: bob, RollbackTo: &to, ExpectDigest: looked.Digest})
			if err != nil || rd.Status != commit.StatusRejected || expectCode(rd, "E-COMMIT-2") == nil {
				t.Fatalf("a rollback with a digest to expect: %v %+v", err, rd)
			}
			s.check(t, b)

			// Controls: the revision as it is now applies; then the rollback of bob's commit, given the
			// revision as it is then, applies too.
			now := b.Commit(alice, ca, dry)
			b.MustApply(alice, ca, expectDigest(now.Digest), expectRev(now.Latest))
			if !routeIn(b, f.dst) || !routeIn(b, f.other) {
				t.Fatal("the control commit should run both routes")
			}
			cur, _ := b.Engine.Running()
			rb, err = b.Engine.Commit(context.Background(), commit.Request{Actor: bob, RollbackTo: &to, ExpectRevision: &cur})
			if err != nil || rb.Status != commit.StatusApplied {
				t.Fatalf("a rollback given the running revision must apply: %v %+v", err, rb)
			}
			if routeIn(b, f.dst) || routeIn(b, f.other) {
				t.Errorf("the rollback should have taken both routes away")
			}
		})
	}
}

// Nothing expected compares nothing: a commit with neither field applies over a candidate changed since
// its dry run and over a commit landed since, as before (the control for every refusal here).
func TestExpectUnsetComparesNothing(t *testing.T) {
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	b.Base(alice)
	ca := b.Candidate(alice)
	b.Add(alice, ca, fake.Route.Path, F{"dst": "198.51.100.0/24", "via": "tun0"})
	b.Commit(alice, ca, dry)
	b.Add(alice, ca, fake.Route.Path, F{"dst": "2001:db8:5::/48", "via": "tun0"})
	cb := b.Candidate(bob)
	b.Set(bob, cb, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(bob, cb)
	b.MustApply(alice, ca)
	if !routeIn(b, "198.51.100.0/24") || !routeIn(b, "2001:db8:5::/48") {
		t.Errorf("both routes should run")
	}
}

// expectHook boots a box whose commit runs hook inside the commit, once it is armed: with the commit lock
// held, just before the candidate's lock is taken for the comparison. arm makes the next commit run it.
func expectHook(t *testing.T, hook func(b *testbox.Box)) (b *testbox.Box, a commit.Actor, arm func(), ran func() bool) {
	t.Helper()
	b = testbox.New(t)
	a = b.Session("alice")
	b.Base(a)
	var armed, done atomic.Bool
	b.Options.Probe = func(point string) {
		if point == "commit:expect:before" && armed.CompareAndSwap(true, false) {
			hook(b)
			done.Store(true)
		}
	}
	b.Restart()
	return b, b.Session("alice"), func() { armed.Store(true) }, done.Load
}

// The window itself: the candidate changes after the client looked and after the commit has started,
// inside the commit, before the comparison. Refused, E-COMMIT-2, and nothing applied. The control runs
// the same hook with no digest expected: the hook's change is then applied, which shows the change really
// lands inside the commit, so it is the in-lock comparison that refuses it.
func TestExpectDigestHoldsInsideTheCommit(t *testing.T) {
	for _, f := range families {
		for _, control := range []bool{false, true} {
			name := f.name
			if control {
				name += "-control"
			}
			t.Run(name, func(t *testing.T) {
				var a commit.Actor
				var cand string
				var hookErr error
				b, act, arm, ran := expectHook(t, func(b *testbox.Box) {
					_, _, hookErr = b.Engine.Add(a, cand, fake.Route.Path, F{"dst": f.other, "via": "tun0"}, commit.Placement{})
				})
				a = act
				cand = b.Candidate(a)
				b.Add(a, cand, fake.Route.Path, F{"dst": f.dst, "via": "tun0"})
				looked := b.Commit(a, cand, dry)
				s := snapshot(b)
				arm()
				if control {
					b.MustApply(a, cand, expectRev(looked.Latest))
					if !ran() || hookErr != nil {
						t.Fatalf("the hook must have staged its route inside the commit: ran %v, %v", ran(), hookErr)
					}
					if !routeIn(b, f.dst) || !routeIn(b, f.other) {
						t.Fatal("with no digest expected, the change made inside the commit is applied")
					}
					return
				}
				rep := b.Commit(a, cand, expectDigest(looked.Digest), expectRev(looked.Latest))
				if !ran() || hookErr != nil {
					t.Fatalf("the hook must have staged its route inside the commit: ran %v, %v", ran(), hookErr)
				}
				if rep.Status != commit.StatusRefused || expectCode(rep, "E-COMMIT-2") == nil {
					t.Fatalf("a candidate changed inside the commit must be refused with E-COMMIT-2: %s %+v", rep.Status, rep.Problems)
				}
				s.check(t, b)
				if routeIn(b, f.dst) || routeIn(b, f.other) {
					t.Fatal("no route may be running")
				}
				if info, err := b.Engine.CandidateInfoOf(a, cand); err != nil || info.Pending != 2 {
					t.Fatalf("the candidate keeps both routes: %+v %v", info, err)
				}
			})
		}
	}
}

// The running revision is compared once the commit lock is held, not before: alice's commit, given the
// revision she looked at, starts while bob's commit holds the lock; bob's lands first, so alice's is
// refused, E-COMMIT-3, with nothing of hers applied. The control is the same order with no revision
// expected, which applies alice's commit over bob's.
func TestExpectRevisionIsComparedUnderTheLock(t *testing.T) {
	for _, f := range families {
		for _, control := range []bool{false, true} {
			name := f.name
			if control {
				name += "-control"
			}
			t.Run(name, func(t *testing.T) {
				reached, release := make(chan struct{}), make(chan struct{})
				b, alice, arm, _ := expectHook(t, func(*testbox.Box) {
					close(reached)
					<-release
				})
				bob := b.Session("bob")
				ca, cb := b.Candidate(alice), b.Candidate(bob)
				b.Add(alice, ca, fake.Route.Path, F{"dst": f.dst, "via": "tun0"})
				b.Add(bob, cb, fake.Route.Path, F{"dst": f.other, "via": "tun0"})
				looked := b.Commit(alice, ca, dry)

				arm()
				var wg sync.WaitGroup
				var bobRep *commit.Report
				wg.Add(1)
				go func() {
					defer wg.Done()
					bobRep, _ = b.Engine.Commit(context.Background(), commit.Request{Actor: bob, Candidate: cb})
				}()
				<-reached // bob's commit holds the lock
				var aliceRep *commit.Report
				var aliceErr error
				wg.Add(1)
				started := make(chan struct{})
				go func() {
					defer wg.Done()
					req := commit.Request{Actor: alice, Candidate: ca}
					if !control {
						req.ExpectDigest, req.ExpectRevision = looked.Digest, &looked.Latest
					}
					close(started)
					aliceRep, aliceErr = b.Engine.Commit(context.Background(), req)
				}()
				<-started
				// Alice's commit is now waiting for the lock: a comparison made before it would still see
				// the revision she looked at.
				time.Sleep(200 * time.Millisecond)
				close(release)
				wg.Wait()
				if bobRep == nil || bobRep.Status != commit.StatusApplied {
					t.Fatalf("bob's commit: %+v", bobRep)
				}
				if aliceErr != nil {
					t.Fatal(aliceErr)
				}
				if control {
					if aliceRep.Status != commit.StatusApplied || !routeIn(b, f.dst) || !routeIn(b, f.other) {
						t.Fatalf("with nothing expected, alice's commit applies over bob's: %s %+v", aliceRep.Status, aliceRep.Problems)
					}
					return
				}
				if aliceRep.Status != commit.StatusRefused || expectCode(aliceRep, "E-COMMIT-3") == nil {
					t.Fatalf("alice's commit must be refused with E-COMMIT-3: %s %+v", aliceRep.Status, aliceRep.Problems)
				}
				if routeIn(b, f.dst) || !routeIn(b, f.other) {
					t.Fatal("only bob's route may be running")
				}
			})
		}
	}
}

// A goroutine edits the candidate while the commit runs, many times over. Whatever the interleaving, a
// commit given the digest it looked at applies exactly what was looked at: when it applies, the edit was
// refused (the candidate was being committed, or gone) and the running config has the looked-at value;
// when the edit landed, the commit was refused with E-COMMIT-2 and nothing applied. Both outcomes are
// counted, and the run is repeated until each has been seen, so the test cannot pass on one alone.
func TestExpectDigestUnderConcurrentEdits(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	applied, refused := 0, 0
	for i := 0; i < 400 && (applied < 3 || refused < 3); i++ {
		c := b.Candidate(a)
		mtu := 1300 + i%100
		b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(mtu)})
		looked := b.Commit(a, c, dry)
		if looked.Status != commit.StatusOK {
			// The same value as running: nothing to commit.
			_ = b.Engine.Discard(a, c)
			continue
		}
		s := snapshot(b)
		var editErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, editErr = b.Engine.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1200)}, false)
		}()
		rep := b.Commit(a, c, expectDigest(looked.Digest))
		wg.Wait()
		_, cfg := b.Engine.Running()
		wan, _ := schema.FindRow(b.Engine.Registry().Object(fake.Link.Path), cfg, "wan0")
		switch rep.Status {
		case commit.StatusApplied:
			applied++
			if editErr == nil {
				t.Fatalf("round %d: the commit applied and the edit was also taken", i)
			}
			if got := wan.Get("mtu").String(); got != fmt.Sprint(mtu) {
				t.Fatalf("round %d: applied mtu %s, looked at %d", i, got, mtu)
			}
		case commit.StatusRefused:
			refused++
			if expectCode(rep, "E-COMMIT-2") == nil || editErr != nil {
				t.Fatalf("round %d: refused without the edit landing: %+v, edit %v", i, rep.Problems, editErr)
			}
			s.check(t, b)
			_ = b.Engine.Discard(a, c)
		default:
			t.Fatalf("round %d: %s %+v", i, rep.Status, rep.Problems)
		}
	}
	t.Logf("applied %d, refused %d", applied, refused)
	if applied == 0 || refused == 0 {
		t.Skipf("only one interleaving was seen (applied %d, refused %d): the deterministic tests above cover the other", applied, refused)
	}
}
