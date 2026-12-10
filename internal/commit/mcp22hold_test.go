package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
)

// A-5736 (MCP-22): a commit reverted at its verify step tells the caller why when the caller may read every
// path, as a user of a group whose rules read "/" may (and a token whose group and scope both do): the reason
// comes from the whole box, all of which that caller can read, and the same reason is in the revision's
// history. Before, every caller over the API got "withheld", whatever its rules, and only root saw the reason.
// The expected result is that policy: the report's reason is the one root's report gives for the same
// fault. Controls: root's own report (the reason, unheld), and a caller whose rules read only part of the
// box, who is still held and is told where the reason can be read.
func TestVerifyRevertCarriesItsReasonToAReaderOfEverything(t *testing.T) {
	b, root, _ := p5Box(t)
	ann := p5Group(t, b, root, "ops", "ann", []string{"/:read,write"}, []string{"commit"})
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/test/link:read,write"}, []string{"commit"})
	revert := func(a commit.Actor, mtu int) *commit.Report {
		t.Helper()
		b.Kernel.Inject(fake.Fault{Kind: fake.SilentDrop, KeyPrefix: "link/wan0", Op: "update"})
		defer b.Kernel.ClearFaults()
		c := b.Candidate(a)
		b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(mtu)})
		rep := b.Commit(a, c)
		if rep.Status != commit.StatusReverted || rep.Failed == nil || rep.Failed.Step != "verify" {
			t.Fatalf("%s: want a revert at verify: %s %+v", a.User, rep.Status, rep.Failed)
		}
		return rep
	}
	want := revert(root, 1401).Failed.Error
	if want == "" || strings.HasPrefix(want, "withheld") {
		t.Fatalf("control: root's report has no reason: %q", want)
	}
	rep := revert(ann, 1402)
	if got := rep.Failed.Error; strings.HasPrefix(got, "withheld") || !strings.Contains(got, "wan0") {
		t.Errorf("a reader of every path is not told why the commit was reverted: %q (root is told %q)", got, want)
	}
	if len(rep.Plan) == 0 || rep.Plan[0].Object == "" {
		t.Errorf("a reader of every path is given the plan in the held form: %+v", rep.Plan)
	}
	// The reason it was given is the one the revision's history keeps.
	if h, err := b.Engine.History(1); err != nil || !strings.Contains(h[0].Reason, rep.Failed.Error) {
		t.Errorf("the history's reason %q does not hold the report's %q (%v)", h[0].Reason, rep.Failed.Error, err)
	}
	// Control: a caller who reads part of the box is held, and told where the reason is to be read.
	got := revert(olga, 1403).Failed.Error
	if !strings.HasPrefix(got, "withheld") || strings.Contains(got, "wan0") {
		t.Errorf("a path-limited caller is shown the whole box's reason: %q", got)
	}
	for _, w := range []string{"may read every path", "history", "audit log"} {
		if !strings.Contains(got, w) {
			t.Errorf("the held reason does not say where it can be read (%q): %q", w, got)
		}
	}
}
