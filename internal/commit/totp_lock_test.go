package commit_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
)

// Checking a recovery-shaped code is ten argon2id verifications, and the process-wide TOTP
// lock must not be held through them: TOTPEnrolled, which every new session asks, waits for that
// lock. The test counts, and does not time (a comparison of milliseconds failed under load in
// seven recorded runs): while one wrong code is being checked, a TOTPEnrolled that starts and ends inside
// the check is counted. With the lock held through the check none can; with it free several do. The control is
// the same count on a check that holds the lock, which is the code with the fix taken out.
func TestRecoveryCodeCheckDoesNotHoldTheTOTPLock(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	now := a.Clock.Now()

	var inCheck atomic.Bool
	var inside atomic.Int64
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-stop:
				return
			default:
			}
			started := inCheck.Load()
			a.Engine.TOTPEnrolled("alice")
			if started && inCheck.Load() {
				inside.Add(1)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(10 * time.Millisecond)
	inCheck.Store(true)
	res, _, err := commit.CheckCodeForTest(a.Engine, "alice", "abcde-fghjk", now.Add(time.Hour))
	inCheck.Store(false)
	close(stop)
	<-finished
	if err != nil || res != 0 {
		t.Fatalf("%d %v", res, err)
	}
	if inside.Load() == 0 {
		t.Error("no TOTPEnrolled call finished while a wrong code was being checked: the lock is held through the check")
	}
}

// Hashing outside the lock must not let one recovery code be used twice, or let parallel
// wrong guesses for one user skip the wrong-code delay. The same right code sent twice at once is
// taken once; two wrong guesses at once are one counted wrong and one told to wait.
func TestParallelCodesForOneUserStillCountOnce(t *testing.T) {
	a := newTOTPBox(t)
	codes := a.enrol()
	now := a.Clock.Now()
	run := func(code string) (results [2]int) {
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, _, err := commit.CheckCodeForTest(a.Engine, "alice", code, now)
				if err != nil {
					t.Error(err)
				}
				results[i] = res
			}()
		}
		wg.Wait()
		return
	}
	const wrong, right, wait = 0, 1, 2
	if r := run(codes[0]); r[0]+r[1] != right { // one right (1) and one wrong (0)
		t.Errorf("the same recovery code sent twice at once gave %v, want one right and one not", r)
	}
	now = now.Add(time.Hour)
	r := run("abcde-fghjk")
	if !(r[0] == wrong && r[1] == wait) && !(r[0] == wait && r[1] == wrong) {
		t.Errorf("two wrong guesses at once gave %v, want one wrong and one wait", r)
	}
}
