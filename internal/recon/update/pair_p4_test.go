package update

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/update/bootenv"
)

// A revert asked for on a box that holds the active role hands the role over first, and does
// nothing if it can't. Without that the box rebooted while still carrying the traffic.
func peerForRevert(t *testing.T, role *string, flips bool) (*offEnv, *[]string) {
	t.Helper()
	pe := newOffEnv(t)
	pe.s.mu.Lock()
	pe.s.envs = []bootenv.BE{bootenvBE("fw-1.1.0", "1.1.0", true, "committed"), bootenvBE("fw-1.0.0", "1.0.0", false, "committed")}
	pe.s.mu.Unlock()
	var mu sync.Mutex
	acts := &[]string{}
	pe.sub.o.PairRole = func() string { mu.Lock(); defer mu.Unlock(); return *role }
	pe.sub.o.PairEnv = func() *recon.ActionEnv {
		ae := pe.ae()
		ae.User = ByPair
		ae.RunAction = func(_ context.Context, path, _, name string, args map[string]any) (map[string]any, error) {
			mu.Lock()
			defer mu.Unlock()
			// The real action refuses an argument its schema does not declare: the first lab run
			// passed "by" to failover and got "this action has no argument by".
			if err := declaredArgs(path, name, args); err != nil {
				return nil, err
			}
			*acts = append(*acts, path+" "+name)
			if flips {
				*role = "standby"
			}
			return nil, nil
		}
		return ae
	}
	return pe, acts
}

// declaredArgs is the engine's own refusal of an action argument the schema doesn't declare, for the
// actions the HA object has.
func declaredArgs(path, name string, args map[string]any) error {
	for _, o := range schemaha.Objects() {
		if o.Path != path {
			continue
		}
		for _, a := range o.Actions {
			if a.Name != name {
				continue
			}
			for k := range args {
				ok := false
				for _, f := range a.Args {
					ok = ok || f.Name == k
				}
				if !ok {
					return fmt.Errorf("%s: this action has no argument %s", path, k)
				}
			}
			return nil
		}
		return fmt.Errorf("%s: no action %s", path, name)
	}
	return fmt.Errorf("no object %s", path)
}

func shortWaits(t *testing.T) {
	a, b, c := selfActiveWait, selfActivePoll, giveUpWait
	selfActiveWait, selfActivePoll, giveUpWait = 200*time.Millisecond, 5*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { selfActiveWait, selfActivePoll, giveUpWait = a, b, c })
}

func TestRevertOnTheActiveBoxGivesTheRoleUpFirst(t *testing.T) {
	shortWaits(t)
	// The role moves: the box asks for the planned failover, then goes back.
	role := "active"
	pe, acts := peerForRevert(t, &role, true)
	err := pe.sub.Revert(context.Background(), ByPair)
	if got := strings.Join(*acts, ","); got != "/system/ha failover" {
		t.Fatalf("actions %q, error %v", got, err)
	}
	waitFor(func() bool { return activations(pe) > 0 || pe.sub.flowState() != StIdle })
	if err != nil || (activations(pe) == 0 && pe.sub.flowState() == StIdle) {
		t.Errorf("the revert did not go on after the give-up: %v, %d activations, calls %v", err, activations(pe), pe.fw.calls)
	}
	// The role does not move: it refuses and activates nothing.
	role = "active"
	pe2, acts2 := peerForRevert(t, &role, false)
	err = pe2.sub.Revert(context.Background(), ByPair)
	if err == nil || !strings.Contains(err.Error(), "still holds") {
		t.Fatalf("a box that kept the role was reverted: %v", err)
	}
	if n := activations(pe2); n != 0 || pe2.sub.flowState() != StIdle {
		t.Errorf("the boot environment was activated while active: %d calls", n)
	}
	if len(*acts2) != 1 {
		t.Errorf("actions %v", *acts2)
	}
	// Control: a standby box asks for nothing.
	role = "standby"
	pe3, acts3 := peerForRevert(t, &role, true)
	pe3.sub.Revert(context.Background(), ByPair)
	if len(*acts3) != 0 {
		t.Errorf("a standby box gave a role up: %v", *acts3)
	}
}

// The driver's roll back of the peer returns only once this box holds the role.
func TestRevertPeerWaitsForThisBoxToBeActive(t *testing.T) {
	shortWaits(t)
	r := newPairRig(t)
	r.pe.s.mu.Lock()
	r.pe.s.envs = []bootenv.BE{bootenvBE("fw-1.1.0", "1.1.0", true, "committed"), bootenvBE("fw-1.0.0", "1.0.0", false, "committed")}
	r.pe.s.mu.Unlock()
	r.ha.selfNotActive = true
	err := r.driver.RevertPeer(context.Background())
	if err == nil || !strings.Contains(err.Error(), "doesn't hold the active role") {
		t.Fatalf("returned without this box active: %v", err)
	}
	r.ha.selfNotActive = false
	if err := r.driver.RevertPeer(context.Background()); err != nil && strings.Contains(err.Error(), "active role") {
		t.Fatalf("with this box active: %v", err)
	}
}

// activations counts the boot environment activations fw-update was asked for.
func activations(pe *offEnv) int {
	pe.fw.mu.Lock()
	defer pe.fw.mu.Unlock()
	n := 0
	for _, c := range pe.fw.calls {
		if len(c) > 2 && c[0] == "be" && c[1] == "activate" {
			n++
		}
	}
	return n
}

func waitFor(f func() bool) {
	// 20 s, not 2: a loaded lab VM starved a goroutine for longer (A-3832); a hang still fails.
	for i := 0; i < 2000 && !f(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

// The version before this one is a different version: a retried update leaves other installs of the
// running one, and the revert went to the newest of them (found by the lab's failed-soak round).
func TestRevertGoesToAnOlderVersionNotAnotherInstallOfThisOne(t *testing.T) {
	shortWaits(t)
	role := "standby"
	pe, _ := peerForRevert(t, &role, true)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mk := func(name, ver string, running bool, h int) bootenv.BE {
		e := bootenvBE(name, ver, running, "committed")
		e.Installed = t0.Add(time.Duration(h) * time.Hour)
		return e
	}
	pe.s.mu.Lock()
	pe.s.envs = []bootenv.BE{mk("fw-1.1.0-2", "1.1.0", true, 3), mk("fw-1.1.0", "1.1.0", false, 2), mk("fw-1.0.0", "1.0.0", false, 1)}
	pe.s.mu.Unlock()
	if err := pe.sub.Revert(context.Background(), ByPair); err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return activations(pe) > 0 })
	pe.fw.mu.Lock()
	defer pe.fw.mu.Unlock()
	for _, c := range pe.fw.calls {
		if len(c) > 2 && c[0] == "be" && c[1] == "activate" {
			if c[2] != "fw-1.0.0" {
				t.Errorf("went back to %s, not the older version fw-1.0.0", c[2])
			}
			return
		}
	}
	t.Errorf("no activation: %v", pe.fw.calls)
}

// The peer has just been let go of its failover hold, so the planned failover is refused for a moment
// ("the peer is fault"): the give-up asks again before it counts (found by the lab's failed-soak round).
func TestRevertAsksAgainWhenTheFailoverIsRefusedForAMoment(t *testing.T) {
	shortWaits(t)
	role := "active"
	pe, acts := peerForRevert(t, &role, true)
	refusals := 0
	prev := pe.sub.o.PairEnv
	pe.sub.o.PairEnv = func() *recon.ActionEnv {
		ae := prev()
		inner := ae.RunAction
		ae.RunAction = func(c context.Context, path, sel, name string, args map[string]any) (map[string]any, error) {
			if name == "failover" && refusals < 3 {
				refusals++
				return nil, fmt.Errorf("the peer is fault. Use force to do it anyway")
			}
			return inner(c, path, sel, name, args)
		}
		return ae
	}
	if err := pe.sub.Revert(context.Background(), ByPair); err != nil {
		t.Fatalf("a refusal that passed was held against the revert: %v", err)
	}
	if refusals != 3 || len(*acts) != 1 {
		t.Errorf("refusals %d, accepted %v", refusals, *acts)
	}
	// Control: a refusal that does not pass ends it, naming the refusal.
	role = "active"
	pe2, _ := peerForRevert(t, &role, true)
	prev2 := pe2.sub.o.PairEnv
	pe2.sub.o.PairEnv = func() *recon.ActionEnv {
		ae := prev2()
		ae.RunAction = func(context.Context, string, string, string, map[string]any) (map[string]any, error) {
			return nil, fmt.Errorf("the peer is fault. Use force to do it anyway")
		}
		return ae
	}
	if err := pe2.sub.Revert(context.Background(), ByPair); err == nil || !strings.Contains(err.Error(), "the peer is fault") {
		t.Errorf("a standing refusal: %v", err)
	}
	if n := activations(pe2); n != 0 {
		t.Errorf("activated %d times after a refusal that stood", n)
	}
}

// The way back goes to the version the running one was installed from, not to the newest
// committed one. Here 1.1.0 stays on disk, newer than 1.0.0, from before an operator went back to
// 1.0.0 by hand and updated again; the running 1.2.0 came from 1.0.0. The control above (no origin
// recorded) keeps the old rule.
func TestPairRevertGoesToTheVersionItCameFrom(t *testing.T) {
	role := "standby"
	pe, _ := peerForRevert(t, &role, true)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mk := func(name, ver string, running bool, h int, from string) bootenv.BE {
		e := bootenvBE(name, ver, running, "committed")
		e.Installed, e.From = t0.Add(time.Duration(h)*time.Hour), from
		return e
	}
	pe.s.mu.Lock()
	pe.s.envs = []bootenv.BE{mk("fw-1.2.0", "1.2.0", true, 3, "fw-1.0.0"), mk("fw-1.1.0", "1.1.0", false, 2, ""), mk("fw-1.0.0", "1.0.0", false, 1, "")}
	pe.s.mu.Unlock()
	if err := pe.sub.Revert(context.Background(), ByPair); err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return activations(pe) > 0 })
	pe.fw.mu.Lock()
	defer pe.fw.mu.Unlock()
	for _, c := range pe.fw.calls {
		if len(c) > 2 && c[0] == "be" && c[1] == "activate" {
			if c[2] != "fw-1.0.0" {
				t.Errorf("went back to %s, not the version it came from, fw-1.0.0", c[2])
			}
			// The pair's way back goes on a degraded pool and a backup target that cannot be reached.
			if !slices.Contains(c, "degraded-pool") {
				t.Errorf("the way back does not carry degraded-pool: %v", c)
			}
			return
		}
	}
	t.Errorf("no activation: %v", pe.fw.calls)
}
