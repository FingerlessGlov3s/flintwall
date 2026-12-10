package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// The engine's own action environment says whether a commit waits for its /confirm (A-3287).
// The update's refusal is tested against a stand-in; this is the wiring behind the stand-in. The
// control is the same engine before the commit, and after the confirm.
func TestActionEnvSaysWhetherAConfirmWaits(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	if b.Engine.ActionEnv(a).ConfirmWaiting() {
		t.Fatal("control: no commit waits and the environment says one does")
	}
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 20 * time.Minute })
	if !b.Engine.ActionEnv(a).ConfirmWaiting() {
		t.Error("a commit waits for its confirm and the environment says none does")
	}
	if err := b.Engine.Confirm(bg, a); err != nil {
		t.Fatal(err)
	}
	if b.Engine.ActionEnv(a).ConfirmWaiting() {
		t.Error("control: the commit was confirmed and the environment still says one waits")
	}
}
