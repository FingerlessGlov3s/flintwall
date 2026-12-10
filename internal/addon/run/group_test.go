package run

import "testing"

// One process exiting is the addon's exit: the rest are killed at once, its reason is the one told,
// and the exit is told only when the last has gone. The control: with one process, its own exit is
// told at once.
func TestGroupFirstExitIsTheAddons(t *testing.T) {
	kills := 0
	g := newGroup(3, func() { kills++ })
	if r, done := g.exited("exit 1"); done || r != "exit 1" || kills != 1 {
		t.Fatalf("first: %q %v, %d kills", r, done, kills)
	}
	if r, done := g.exited("killed: SIGKILL"); done || r != "exit 1" || kills != 1 {
		t.Fatalf("second: %q %v, %d kills", r, done, kills)
	}
	if r, done := g.exited("killed: SIGKILL"); !done || r != "exit 1" {
		t.Fatalf("last: %q %v", r, done)
	}
	one := newGroup(1, func() { t.Fatal("killed with nothing left") })
	if r, done := one.exited("exit 0"); !done || r != "exit 0" {
		t.Fatalf("one process: %q %v", r, done)
	}
}
