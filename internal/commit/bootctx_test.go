package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
)

// What a subsystem is applied at the core's boot, it is told is the boot, so a container with
// start-on-boot=no stays stopped; a commit or a reconcile later is not the boot, so it starts
// (CT-STARTBOOT-1).
func TestBootAppliesCarryTheBootMark(t *testing.T) {
	sub := &stubSub{name: "stub-boot", alone: true}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{sub}})
	b.Base(b.Session("alice"))
	sub.boots, sub.applied = nil, false
	b.PowerCycle()
	if len(sub.boots) == 0 {
		t.Fatal("nothing applied at boot")
	}
	for _, v := range sub.boots {
		if !v {
			t.Errorf("an apply at boot wasn't marked: %v", sub.boots)
		}
	}
	sub.boots, sub.applied = nil, false
	if _, err := b.Engine.Reconcile(bg, "test"); err != nil {
		t.Fatal(err)
	}
	if len(sub.boots) == 0 || sub.boots[0] {
		t.Errorf("a reconcile after boot was marked as boot: %v", sub.boots)
	}
}
