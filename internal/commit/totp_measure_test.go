package commit_test

import (
	"os"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
)

// Measurement: how long one wrong recovery-shaped code takes to check, and the longest a
// concurrent TOTPEnrolled (which every new session asks) waits meanwhile. Run with
// FLINTWALL_MEASURE=1.
func TestMeasureRecoveryCodeLockHold(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("a measurement: set FLINTWALL_MEASURE=1")
	}
	a := newTOTPBox(t)
	a.enrol()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var worst time.Duration
	var n int
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			t0 := time.Now()
			a.Engine.TOTPEnrolled("alice")
			if d := time.Since(t0); d > worst {
				worst = d
			}
			n++
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(20 * time.Millisecond)
	now := a.Clock.Now()
	var took time.Duration
	for i := 0; i < 3; i++ {
		now = now.Add(time.Hour) // past the wrong-code delay
		t0 := time.Now()
		res, _, err := commit.CheckCodeForTest(a.Engine, "alice", "abcde-fghjk", now)
		took += time.Since(t0)
		if err != nil || res != 0 {
			t.Fatalf("%d %v", res, err)
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("a wrong recovery-shaped code: %v each; TOTPEnrolled waited at worst %v over %d calls", took/3, worst, n)
}
