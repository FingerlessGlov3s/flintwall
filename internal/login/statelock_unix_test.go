//go:build unix

package login

import (
	"sync"
	"testing"
	"time"
)

// Password hashing (argon2id, 64 MiB) must not run inside the state lock, or every other
// state write on the box (a recorded login, an unlock, a second-factor count) waits behind every
// login in progress. This used to compare wall-clock times, which -race and a busy VM broke without
// the lock being held: the update was starved of CPU by the hashes, not blocked. It now stands in for
// the hash with a function that waits, and reads the structure instead: every login has to be inside
// its hash at the same time (inside the lock they would queue on it, one at a time), and a state
// update has to finish while they all are. Each wait has a generous limit, only to fail instead of hang.
func TestStateLockNotHeldWhileHashing(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 5, Window: time.Minute, Duration: time.Hour, IPv6Prefix: 64})
	const logins = 6
	entered := make(chan struct{}, logins)
	release := make(chan struct{})
	orig := verifyPassword
	verifyPassword = func(hash, plain []byte) bool {
		entered <- struct{}{}
		<-release
		return false
	}
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() { free(); verifyPassword = orig })

	var wg sync.WaitGroup
	for i := 0; i < logins; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			src := []string{"192.0.2.20", "192.0.2.21", "192.0.2.22", "2001:db8:1::1", "2001:db8:2::1", "192.0.2.23"}[i]
			f.try("alice", "wrong", src, "ssh")
		}(i)
	}
	for i := 0; i < logins; i++ {
		select {
		case <-entered:
		case <-time.After(20 * time.Second):
			free()
			wg.Wait()
			t.Fatalf("only %d of %d logins reached the hash: the others are held up before it, by the state lock", i, logins)
		}
	}
	// All the logins are inside the hash now. The control for the check below: they hold the hash open.
	done := make(chan error, 1)
	go func() {
		done <- UpdateState(f.dir, func(s *State) error { s.Unlock("bob"); return nil })
	}()
	select {
	case err := <-done:
		if err != nil {
			free()
			wg.Wait()
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		free()
		wg.Wait()
		t.Fatal("a state update could not finish while the logins were hashing: hashing runs inside the state lock")
	}
	free()
	wg.Wait()
}

// Many logins at once: with the hashing outside the lock they run side by side.
func TestConcurrentLoginsCounted(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 100, Window: time.Hour, Duration: time.Hour, IPv6Prefix: 64})
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	t0 := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = f.try("alice", "wrong", "192.0.2.50", "ssh")
		}(i)
	}
	wg.Wait()
	t.Logf("%d concurrent wrong logins took %v", n, time.Since(t0))
	for i, err := range errs {
		if !refused(err) {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	st, err := ReadState(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	// No lost update: every failure is counted.
	if got := len(st.Failures[lockKey("alice", "192.0.2.50")]); got != n {
		t.Fatalf("%d failures counted of %d", got, n)
	}
}
