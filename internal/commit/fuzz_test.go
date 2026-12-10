package commit_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// prefixes are spelt in several ways on purpose: the fuzzer shouldn't only ever see
// canonical addresses.
func randomPrefix(r *rand.Rand) string {
	n := r.IntN(6)
	switch r.IntN(5) {
	case 0:
		return fmt.Sprintf("2001:db8:%x::/48", n)
	case 1:
		return fmt.Sprintf("2001:DB8:%X::/48", n)
	case 2:
		return fmt.Sprintf("2001:0db8:%04x:0::/48", n)
	case 3:
		return fmt.Sprintf("198.51.%d.0/24", n)
	}
	return fmt.Sprintf("2001:db8:%x:0:0:0:0:0/48", n)
}

func randomEndpoint(r *rand.Rand) string {
	if r.IntN(2) == 0 {
		return fmt.Sprintf("[2001:DB8::%x]:51820", r.IntN(5)+1)
	}
	return fmt.Sprintf("192.0.2.%d:51820", r.IntN(5)+1)
}

// randomEdit makes one edit, valid or not. An edit the engine refuses just doesn't
// land, and that's fine: what's being tested is what the pipeline does with whatever
// a candidate ends up holding.
func randomEdit(r *rand.Rand, b *testbox.Box, a commit.Actor, c string) {
	e := b.Engine
	link := func() string { return fmt.Sprintf("l%d", r.IntN(4)) }
	tun := func() string { return fmt.Sprintf("t%d", r.IntN(3)) }
	switch r.IntN(15) {
	case 0:
		e.Add(a, c, fake.Link.Path, F{"name": link(), "mtu": num(1000 + r.IntN(8000))}, commit.Placement{})
	case 1:
		e.Set(a, c, fake.Link.Path, link(), F{"mtu": num(1000 + r.IntN(2000))}, false)
	case 2:
		e.Set(a, c, fake.Link.Path, link(), F{"speed": []string{"auto", "100m", "1g"}[r.IntN(3)]}, false)
	case 3:
		e.Set(a, c, fake.Link.Path, link(), F{"vlan-id": num(r.IntN(4))}, false)
	case 4:
		e.Set(a, c, fake.Link.Path, link(), F{"disabled": r.IntN(2) == 0}, false)
	case 5:
		e.Remove(a, c, fake.Link.Path, link())
	case 6:
		e.Add(a, c, fake.Tunnel.Path, F{"name": tun(), "parent": link(), "peer-endpoint": randomEndpoint(r)}, commit.Placement{})
	case 7:
		// Missing its required parent: only validation can catch this.
		e.Add(a, c, fake.Tunnel.Path, F{"name": tun()}, commit.Placement{})
	case 8:
		e.Set(a, c, fake.Tunnel.Path, tun(), F{"peer-endpoint": randomEndpoint(r)}, false)
	case 9:
		e.Add(a, c, fake.Route.Path, F{"dst": randomPrefix(r), "via": tun()}, commit.Placement{})
	case 10:
		e.Remove(a, c, fake.Route.Path, randomPrefix(r))
	case 11:
		e.Add(a, c, fake.Policy.Path, F{"name": fmt.Sprintf("p%d", r.IntN(3)), "action": []string{"lookup", "drop"}[r.IntN(2)]}, commit.Placement{})
	case 12:
		// An invalid condition sometimes: a field that would be ignored.
		e.Add(a, c, fake.Policy.Path, F{"name": fmt.Sprintf("q%d", r.IntN(3)), "action": "drop", "table-size": num(5)}, commit.Placement{})
	case 13:
		e.Set(a, c, fake.Daemon.Path, "", F{"log-level": []string{"info", "debug"}[r.IntN(2)]}, false)
	case 14:
		// Disabling a link with a tunnel on it draws a warning that needs acknowledging.
		e.Set(a, c, fake.Link.Path, "wan0", F{"disabled": r.IntN(2) == 0}, false)
	}
}

// agreement is the part of a report both a dry run and a commit must fill in the same.
type agreement struct {
	Rows      []schema.RowDiff
	Conflicts []commit.Conflict
	Problems  []schema.Problem
	Plan      []string
	Impact    commit.ImpactSummary
}

func agreed(rep *commit.Report) agreement {
	return agreement{rep.Rows, rep.Conflicts, rep.Problems, testbox.PlanOps(rep.Plan), rep.Impact}
}

func diskState(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		// A dry run writes its own audit entry, and nothing else. Candidates aren't
		// touched either, but their save time isn't part of any dry run anyway.
		if strings.Contains(filepath.ToSlash(p), "/audit/") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[p] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type fuzzStats struct{ seen map[string]int }

// runAgreement runs one randomised session. For each round it makes a candidate, runs
// a dry run, then a commit of the same thing, and requires them to agree on every
// result. It returns which statuses it reached, so the caller can check the fuzzer
// really covered the paths it claims to.
func runAgreement(t *testing.T, seed uint64, stats *fuzzStats) {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, seed^0x5bd1e995))
	b := testbox.New(t)
	alice := b.Session("alice")
	bob := b.Session("bob")
	b.Base(alice)

	for round := range 8 {
		// A second session sometimes commits underneath, so conflicts come up.
		var stale string
		if r.IntN(3) == 0 {
			stale = b.Candidate(alice)
			for range r.IntN(3) + 1 {
				randomEdit(r, b, alice, stale)
			}
			other := b.Candidate(bob)
			for range r.IntN(3) + 1 {
				randomEdit(r, b, bob, other)
			}
			b.Commit(bob, other, func(rq *commit.Request) { rq.Acknowledge = []string{"L-T01"} })
			b.Engine.Discard(bob, other)
		}
		c := stale
		if c == "" {
			c = b.Candidate(alice)
			for range r.IntN(4) + 1 {
				randomEdit(r, b, alice, c)
			}
		}
		// Sometimes acknowledge the warnings, so both needs-ack and past it are covered.
		var ack []string
		if r.IntN(2) == 0 {
			ack = []string{"L-T01"}
		}
		// Sometimes the other session holds a guard, so a refusal gets tested too.
		held := r.IntN(10) == 0
		if held {
			if _, err := b.Engine.SafeModeOn(bg, bob, commit.SafeModeOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		// Faults a dry run can see, and so must fail both the same way: a daemon's
		// config check refusing, and the kernel failing to read.
		switch r.IntN(8) {
		case 0:
			b.Kernel.Inject(fake.Fault{Kind: fake.FailCheck, KeyPrefix: "link/"})
		case 1:
			b.Kernel.Inject(fake.Fault{Kind: fake.FailActual, KeyPrefix: "tunnel/"})
		}
		// Apply faults can't be predicted by a dry run. They're injected between the
		// two, and the assertion allows for exactly that one difference.
		applyFault := r.IntN(6) == 0

		kernelBefore := testbox.Dump(b.Kernel.Dump())
		logBefore := b.Kernel.LogLen()
		headBefore := b.Engine.StatusNow().Head
		disk := diskState(t, b.Dir)
		dry := b.Commit(alice, c, func(rq *commit.Request) { rq.DryRun = true; rq.Acknowledge = ack })

		// A dry run changes nothing at all.
		if got := testbox.Dump(b.Kernel.Dump()); got != kernelBefore || b.Kernel.LogLen() != logBefore {
			t.Fatalf("seed %d round %d: a dry run touched the kernel", seed, round)
		}
		if b.Engine.StatusNow().Head != headBefore {
			t.Fatalf("seed %d round %d: a dry run wrote a commit", seed, round)
		}
		if after := diskState(t, b.Dir); !reflect.DeepEqual(disk, after) {
			t.Fatalf("seed %d round %d: a dry run changed files on disk", seed, round)
		}

		if applyFault {
			b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, Times: 1})
		}
		real := b.Commit(alice, c, func(rq *commit.Request) { rq.Acknowledge = ack })
		b.Kernel.ClearFaults()
		stats.seen[real.Status]++
		stats.seen["dry:"+dry.Status]++
		if real.Failed != nil {
			stats.seen["failed:"+real.Failed.Step]++
		}

		if !reflect.DeepEqual(agreed(dry), agreed(real)) {
			d, _ := json.Marshal(agreed(dry))
			a, _ := json.Marshal(agreed(real))
			t.Fatalf("seed %d round %d: dry run and commit disagree\n dry:  %s\n real: %s", seed, round, d, a)
		}

		switch dry.Status {
		case commit.StatusOK:
			if real.Status != commit.StatusApplied && !(applyFault && real.Status == commit.StatusReverted && len(real.Plan) > 0) {
				t.Fatalf("seed %d round %d: a dry run passed what the commit then rejected (R-05): %s %+v %+v", seed, round, real.Status, real.Problems, real.Failed)
			}
			if real.Status == commit.StatusApplied && !applyFault {
				if err := testbox.SameOps(testbox.PlanOps(real.Plan), testbox.WitnessDelta(b.Kernel.Log(), logBefore)); err != nil {
					t.Fatalf("seed %d round %d: %v", seed, round, err)
				}
			}
		default:
			if real.Status != dry.Status {
				t.Fatalf("seed %d round %d: dry run said %s, and the commit said %s", seed, round, dry.Status, real.Status)
			}
			if b.Kernel.LogLen() != logBefore || b.Engine.StatusNow().Head != headBefore {
				t.Fatalf("seed %d round %d: a refused commit (%s) changed something", seed, round, real.Status)
			}
		}

		if held {
			if err := b.Engine.SafeModeOff(bg, bob); err != nil {
				t.Fatal(err)
			}
		}
		if real.Status != commit.StatusApplied {
			b.Engine.Discard(alice, c)
		}
	}
	res, err := b.Engine.CheckIntegrity()
	if err != nil || !res.OK() {
		t.Fatalf("seed %d: the chains should hold: %v %+v", seed, err, res)
	}
}

// T-COMMIT-3 / R-05: dry run and commit share one code path. A fuzzer shows they agree
// on every result. Run with go test -fuzz=FuzzDryRunAgrees for longer.
func FuzzDryRunAgrees(f *testing.F) {
	for _, s := range []uint64{1, 2, 3, 4, 5} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		runAgreement(t, seed, &fuzzStats{seen: map[string]int{}})
	})
}

// TestDryRunAgreesCoverage runs a fixed set of seeds on every push, and fails if the
// run didn't reach every status: a fuzzer stuck on one path proves nothing.
func TestDryRunAgreesCoverage(t *testing.T) {
	seeds := 40
	if testing.Short() {
		seeds = 10
	}
	stats := &fuzzStats{seen: map[string]int{}}
	for seed := range seeds {
		runAgreement(t, uint64(seed)+100, stats)
	}
	t.Logf("statuses reached: %v", stats.seen)
	if testing.Short() {
		return // too few seeds to expect every status
	}
	for _, want := range []string{
		commit.StatusApplied, commit.StatusReverted, commit.StatusRejected, commit.StatusNeedsAck,
		commit.StatusNoChange, commit.StatusRefused, "dry:" + commit.StatusOK,
		"failed:check", "failed:plan", "failed:apply",
	} {
		if stats.seen[want] == 0 {
			t.Errorf("the fuzzer never reached %s, so it isn't testing it: %v", want, stats.seen)
		}
	}
}
