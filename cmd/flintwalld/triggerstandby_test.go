package main

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The one-shot actions of a trigger must not fire on the standby of an HA pair. This runs
// the daemon's own triggers() with the role it is handed and reads what the subsystem does: a
// webhook of an on-activate action is queued on the active box (the control, the same set-up with
// the role false) and is not queued on the standby. The webhook user does not exist in the test,
// so a queued delivery waits in the queue, which is what is counted. It reads no source text, so a
// rename changes nothing and a role that stops reaching the subsystem fails the standby case.
// What it does not cover is the closure main() hands in (the HA role read as "standby"): the lab
// check on a pair, with a webhook trigger and one receiver, is the test of that.
func TestTriggersAreToldTheHARole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		standby bool
		want    int
	}{{"active control", false, 1}, {"standby", true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			system.HoldPaths = append(system.HoldPaths, fake.Tunnel.Path)
			t.Cleanup(func() { system.HoldPaths = system.HoldPaths[:len(system.HoldPaths)-1] })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var engine atomic.Pointer[commit.Engine]
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			sub, err := triggers(ctx, t.TempDir(), &engine, &addons{}, func() bool { return tc.standby }, log)
			if err != nil {
				t.Fatal(err)
			}
			box := testbox.NewWith(t, testbox.With{Objects: system.TriggerObjects, Subsystems: []recon.Subsystem{sub}})
			engine.Store(box.Engine)
			a := box.Session("alice")
			ids := box.Base(a)
			c := box.Candidate(a)
			ids["lte0"] = box.Add(a, c, fake.Link.Path, testbox.F{"name": "lte0"})
			box.MustApply(a, c)
			c = box.Candidate(a)
			tid := box.Add(a, c, system.TriggerPath, testbox.F{"name": "lte-down", "clear-after": "0s", "boot-grace": "0s"})
			box.Add(a, c, system.TriggerConditionPath, testbox.F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
			box.Add(a, c, system.TriggerActionPath, testbox.F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": "https://192.0.2.1/fw", "body": `{"t":"{trigger}"}`})
			box.MustApply(a, c)
			sub.Step(ctx)
			if err := box.Kernel.Do("delete", "link/lte0", nil); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for sub.Pending("") < 1 && time.Now().Before(deadline) {
				sub.Step(ctx)
				time.Sleep(20 * time.Millisecond)
			}
			// Let a standby's step finish and settle before reading that nothing was queued.
			time.Sleep(200 * time.Millisecond)
			if got := sub.Pending(""); got != tc.want {
				t.Fatalf("%d webhooks queued, want %d", got, tc.want)
			}
		})
	}
}

// The closure the daemon gives the trigger subsystem and OSPF is run against each role, not
// matched in the source text. Active and HA off are the controls for the roles that hold one-shot actions.
func TestHAStandbyFollowsTheRole(t *testing.T) {
	for _, tc := range []struct {
		role string
		want bool
	}{
		{"", false},       // HA off
		{"active", false}, // control
		{"standby", true},
		{"fault", true}, // a box that isn't forwarding
		{"mixed", true},
	} {
		if got := haStandby(func() string { return tc.role })(); got != tc.want {
			t.Errorf("role %q: standby %v, want %v", tc.role, got, tc.want)
		}
	}
	// The role is read each time, not once.
	role := "active"
	f := haStandby(func() string { return role })
	if f() {
		t.Fatal("active read as standby")
	}
	role = "standby"
	if !f() {
		t.Error("a role that moved to standby is still read as active")
	}
}
