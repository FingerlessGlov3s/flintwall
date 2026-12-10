//go:build unix

package box

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Alarms raised at the same moment by separate holders of the lock are all kept. Each goroutine
// opens its own file description, as separate fw-update programs do, so the flock is what orders them.
// Without the lock the shared read-change-write loses entries (the break check removes it).
func TestAlarmsRaisedTogetherAreAllKept(t *testing.T) {
	r := newRig(t)
	const n = 24
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r.u.P.Raise(Alarm{Kind: fmt.Sprintf("update-test-%d", i), Severity: "warning", Detail: "x", Time: time.Now()})
		}()
	}
	wg.Wait()
	al, err := r.u.P.Alarms()
	if err != nil || len(al) != n {
		t.Errorf("%d alarms kept of %d: %v", len(al), n, err)
	}
	// Clearing them together leaves none.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r.u.P.Clear(fmt.Sprintf("update-test-%d", i))
		}()
	}
	wg.Wait()
	if al, _ := r.u.P.Alarms(); len(al) != 0 {
		t.Errorf("%d alarms left", len(al))
	}
}
