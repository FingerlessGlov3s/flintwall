package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// What the box commits by itself waits for an operator: an open candidate, safe mode and a pending
// confirm each refuse it, and with none it commits as the system.
func TestSystemCommitWaitsForQuiet(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	ids := b.Base(a)
	mtu := []commit.SystemRow{{Path: fake.Link.Path, ID: ids["wan0"], Fields: F{"mtu": num(1400)}}}
	if why := b.Engine.Quiet(); why != "" {
		t.Fatalf("quiet after the base: %s", why)
	}
	c := b.Candidate(a)
	if b.Engine.Quiet() == "" {
		t.Error("an open candidate is quiet")
	}
	if _, err := b.Engine.SystemCommit(bg, "test", mtu, "by itself", true); err == nil {
		t.Error("a system commit went in with a candidate open")
	}
	if err := b.Engine.Discard(a, c); err != nil {
		t.Fatal(err)
	}
	on(t, b, a)
	if b.Engine.Quiet() == "" {
		t.Error("safe mode held is quiet")
	}
	if _, err := b.Engine.SystemCommit(bg, "test", mtu, "by itself", true); err == nil {
		t.Error("a system commit went in with safe mode held")
	}
	if err := b.Engine.SafeModeOff(bg, a); err != nil {
		t.Fatal(err)
	}
	// The control: quiet, it commits, as the system, and leaves no candidate behind.
	rep, err := b.Engine.SystemCommit(bg, "test", mtu, "by itself", true)
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if why := b.Engine.Quiet(); why != "" {
		t.Errorf("the system's candidate stayed: %s", why)
	}
	// A revert doesn't wait.
	c = b.Candidate(a)
	if _, err := b.Engine.SystemCommit(bg, "test", []commit.SystemRow{{Path: fake.Link.Path, ID: ids["wan0"], Fields: F{"mtu": num(1300)}}}, "back", false); err != nil {
		t.Errorf("a revert waited: %v", err)
	}
	b.Engine.Discard(a, c)
}
