package commit_test

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// Drift compiles the running config and verifies every subsystem, which a commit's apply
// and a reconcile pass also do, and the subsystems are written for passes that never overlap. It
// takes the lock they take: while a commit is applying it waits, as the status of an apply would.
// The control is the same read with nothing applying, which answers at once.
func TestDriftWaitsForAnApplyInProgress(t *testing.T) {
	b := testbox.New(t)
	ctx := context.Background()
	if _, err := b.Engine.Drift(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
	release := commit.HoldEngineForTest(b.Engine)
	done := make(chan error, 1)
	go func() { _, err := b.Engine.Drift(ctx); done <- err }()
	select {
	case <-done:
		release()
		t.Fatal("Drift answered while an apply held the engine")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Drift never answered after the apply ended")
	}
	// A reader whose request ends gives up waiting rather than holding on.
	release = commit.HoldEngineForTest(b.Engine)
	defer release()
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := b.Engine.Drift(cctx); err == nil {
		t.Error("Drift answered with the engine held and its request over")
	}
}
