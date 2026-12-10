package commit_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// keeper is a subsystem that keeps what a build tells it, as the rule says: only from a build marked
// Running. It records every build it is given, and can refuse at check.
type keeper struct {
	mu      sync.Mutex
	builds  []string // "desired|prepare <links> running=<bool>"
	kept    int      // the links of the last running build
	refuse  bool
	applied int
}

func links(e *schema.Effective) int { return len(e.Config.Rows(fake.Link.Path)) }

func (k *keeper) note(what string, e *schema.Effective) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.builds = append(k.builds, fmt.Sprintf("%s %d running=%v", what, links(e), e.Running))
	if e.Running {
		k.kept = links(e)
	}
}
func (*keeper) Name() string        { return "keeper" }
func (*keeper) DependsOn() []string { return []string{"fake-link"} }
func (k *keeper) Desired(e *schema.Effective) (recon.State, error) {
	k.note("desired", e)
	return links(e), nil
}
func (k *keeper) Prepare(_ context.Context, e *schema.Effective) { k.note("prepare", e) }
func (k *keeper) Actual(context.Context) (recon.State, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.applied, nil
}
func (*keeper) Plan(d, a recon.State) []recon.Op {
	if d == a {
		return nil
	}
	return []recon.Op{{Kind: "set", Object: "keeper", Impact: schema.Live, Data: d}}
}
func (k *keeper) Check(context.Context, []recon.Op) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.refuse {
		return errors.New("keeper refuses")
	}
	return nil
}
func (k *keeper) Apply(_ context.Context, ops []recon.Op) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, op := range ops {
		k.applied = op.Data.(int)
	}
	return nil
}
func (*keeper) Verify(context.Context, recon.State) []recon.Drift { return nil }

func (k *keeper) take() ([]string, int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	b := k.builds
	k.builds = nil
	return b, k.kept
}

// A-3940, A-4000: the engine marks a build Running only for the config that runs or is being applied.
// A dry run's builds, and the lockout and stale-address checks of a commit, are not; the compile of a
// commit is; a commit refused at its daemon check builds the running config again, so a subsystem
// that kept the refused target's facts keeps the running config's again. The dynamic layer is told
// the same. Controls: the commit that applies leaves the target's facts kept, and an effective view
// is never a running build.
func TestTheEngineTellsEachBuildWhetherItIsTheRunningConfig(t *testing.T) {
	k := &keeper{}
	var dmu sync.Mutex
	var dyn []string
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{k}}, func(o *commit.Options) {
		o.Dynamic = func(c *schema.Config, _ map[schema.PoolName]map[string]uint32, running bool) schema.Layer {
			dmu.Lock()
			defer dmu.Unlock()
			dyn = append(dyn, fmt.Sprintf("%d running=%v", len(c.Rows(fake.Link.Path)), running))
			return schema.Layer{}
		}
	})
	takeDyn := func() []string {
		dmu.Lock()
		defer dmu.Unlock()
		d := dyn
		dyn = nil
		return d
	}
	a := box.Session("alice")
	box.Base(a)
	if _, kept := k.take(); kept != 1 {
		t.Fatalf("the control: after the first commit the running build keeps %d links, want 1", kept)
	}
	takeDyn()

	stage := func() string {
		c := box.Candidate(a)
		box.Add(a, c, fake.Link.Path, testbox.F{"name": "wan1"})
		return c
	}
	// A dry run: every build of the two-link target is not running, and nothing is kept from it.
	cand := stage()
	if rep := box.Commit(a, cand, func(r *commit.Request) { r.DryRun = true }); rep.Status == commit.StatusRejected {
		t.Fatalf("dry run: %+v", rep)
	}
	builds, kept := k.take()
	for _, b := range builds {
		if strings.HasPrefix(b, "desired 2") || strings.HasPrefix(b, "prepare 2") {
			if strings.HasSuffix(b, "running=true") {
				t.Errorf("a dry run built the target as the running config: %v", builds)
			}
		}
	}
	if !slices.Contains(builds, "desired 2 running=false") || kept != 1 {
		t.Errorf("dry run: builds %v, kept %d (want the target built, not running, and 1 kept)", builds, kept)
	}
	for _, d := range takeDyn() {
		if d == "2 running=true" {
			t.Errorf("a dry run built the dynamic layer for the target as running")
		}
	}

	// A commit refused at check: its compile is a running build, then the running config is built again.
	k.mu.Lock()
	k.refuse = true
	k.mu.Unlock()
	if rep := box.Commit(a, cand); rep.Status != commit.StatusRejected || rep.Failed == nil || rep.Failed.Step != "check" {
		t.Fatalf("the refused commit: %+v", rep)
	}
	builds, kept = k.take()
	if !slices.Contains(builds, "desired 2 running=true") {
		t.Errorf("the commit's compile was not a running build: %v", builds)
	}
	if last := builds[len(builds)-1]; last != "desired 1 running=true" || kept != 1 {
		t.Errorf("after the refusal the running config was not built again: last %q, kept %d, builds %v", last, kept, builds)
	}
	d := takeDyn()
	if len(d) == 0 || d[0] != "2 running=false" {
		t.Errorf("the lockout and stale-address checks built the target's layer as running, or not first: %v", d)
	}

	// The control: the same commit applied keeps the target's.
	k.mu.Lock()
	k.refuse = false
	k.mu.Unlock()
	box.MustApply(a, cand)
	if _, kept := k.take(); kept != 2 {
		t.Errorf("the control: after the commit applied, %d links kept, want 2", kept)
	}
	_, running := box.Engine.Running()
	if box.Engine.EffectiveView(running).Running {
		t.Error("an effective view is built as the running config")
	}
}
