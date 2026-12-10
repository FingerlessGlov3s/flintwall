//go:build linux

package espmount

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A-1702: a second taker waits while the lock is held, gives up after its wait saying who holds it,
// and gets it once it is let go. flock locks belong to the open file, so two opens in one process
// contend as two processes would.
func TestASecondTakerWaitsAndIsToldWhoHoldsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "esp.lock")
	un, err := Lock(path, "esp-status", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = Lock(path, "console", 300*time.Millisecond)
	if err == nil {
		t.Fatal("a second taker got the lock while it was held")
	}
	if waited := time.Since(start); waited < 300*time.Millisecond {
		t.Errorf("gave up after %s, before its wait", waited)
	}
	if !strings.Contains(err.Error(), "esp-status") {
		t.Errorf("the error doesn't say who holds it: %v", err)
	}
	un()
	// Positive control: once let go, the same taker gets it at once.
	un2, err := Lock(path, "console", 300*time.Millisecond)
	if err != nil {
		t.Fatalf("after the holder let go: %v", err)
	}
	un2()
}

func TestATakerWaitingGetsTheLockWhenItIsLetGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "esp.lock")
	un, err := Lock(path, "sync-esp", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(400 * time.Millisecond)
		un()
	}()
	start := time.Now()
	un2, err := Lock(path, "console", 5*time.Second)
	if err != nil {
		t.Fatalf("waited and didn't get it: %v", err)
	}
	defer un2()
	if waited := time.Since(start); waited < 300*time.Millisecond {
		t.Errorf("got the lock after %s, while it was still held", waited)
	}
}
