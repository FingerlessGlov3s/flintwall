//go:build unix

package box

import (
	"strings"
	"testing"
)

// Two fw-update processes must not run state-changing commands at once. flock is per open
// file description, so two opens in one process behave as two processes.
func TestLockExcludesASecondHolder(t *testing.T) {
	u := &Updater{P: Paths{Run: t.TempDir()}}
	first, err := u.Lock()
	if err != nil {
		t.Fatal(err)
	}
	_, err = u.Lock()
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		first()
		t.Fatalf("second lock while held: %v, want E-UPDATE-BUSY", err)
	}
	first()
	// the control: once released it can be taken again
	again, err := u.Lock()
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	again()
}

func TestLockCreatesItsDirectory(t *testing.T) {
	u := &Updater{P: Paths{Run: t.TempDir() + "/not/yet"}}
	unlock, err := u.Lock()
	if err != nil {
		t.Fatalf("no run directory yet: %v", err)
	}
	unlock()
}
