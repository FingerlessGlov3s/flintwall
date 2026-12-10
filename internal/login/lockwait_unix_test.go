//go:build unix

package login

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A-3831: a helper whose state lock is held by another process (a core that was stopped while it
// held it) gives up after LockWait with an error that says so, and does not wait for ever. The
// controls: it waits that long and no less, it takes the lock the moment the holder lets go, and with
// no holder it is immediate.
func TestTheStateLockWaitIsBounded(t *testing.T) {
	old := LockWait
	LockWait = 300 * time.Millisecond
	t.Cleanup(func() { LockWait = old })
	dir := t.TempDir()
	path := filepath.Join(dir, LockFile)

	unlock, err := lockDir(path)
	if err != nil {
		t.Fatalf("no holder: %v", err)
	}
	// A second open file description in the same process contends, as another process does.
	start := time.Now()
	_, err = lockDir(path)
	took := time.Since(start)
	if !errors.Is(err, ErrLockBusy) {
		t.Fatalf("a held lock: %v, want ErrLockBusy", err)
	}
	if took < 250*time.Millisecond || took > 3*time.Second {
		t.Errorf("gave up after %v, want about 300ms", took)
	}
	// The same bound through the helpers' own entry point.
	if err := UpdateState(dir, func(*State) error { return nil }); !errors.Is(err, ErrLockBusy) {
		t.Errorf("UpdateState with the lock held: %v, want ErrLockBusy", err)
	}
	// Positive control: let go, and the next helper takes it at once.
	unlock()
	start = time.Now()
	u2, err := lockDir(path)
	if err != nil || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("after the holder let go: %v after %v", err, time.Since(start))
	}
	u2()
	// A holder that lets go inside the wait is waited for.
	u3, _ := lockDir(path)
	go func() { time.Sleep(100 * time.Millisecond); u3() }()
	if u4, err := lockDir(path); err != nil {
		t.Errorf("a holder that let go inside the wait: %v", err)
	} else {
		u4()
	}
}
