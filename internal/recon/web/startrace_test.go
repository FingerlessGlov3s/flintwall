package web

import (
	"sync"
	"testing"
	"time"
)

// Two starts of the process at once (the supervisor after a death, a pass that finds it gone, the
// restart action) leave one process, the second's, and the first is stopped, not left listening on its own
// copies of the sockets; and turning the service off leaves none. Control: the same starts one after the other
// leave one (so the count is of live processes and not of starts), and the test sees the fault when the lock is
// taken away (see the break check).
func TestTwoStartsOfTheProcessLeaveOne(t *testing.T) {
	r := newRig(t)
	inner := r.s.o.Start
	r.s.o.Start = func(spec ProcSpec) (Proc, error) {
		time.Sleep(60 * time.Millisecond) // the bind and the start take a few milliseconds in life; here more
		return inner(spec)
	}
	d := r.desired(r.certA)
	live := func() int {
		r.mu.Lock()
		defer r.mu.Unlock()
		n := 0
		for _, p := range r.procs {
			select {
			case <-p.done:
			default:
				n++
			}
		}
		return n
	}
	if err := r.s.startWith(d); err != nil {
		t.Fatal(err)
	}
	if err := r.s.startWith(d); err != nil || live() != 1 {
		t.Fatalf("two starts one after the other: %v, %d live", err, live())
	}
	// Each start begins while the one before is inside its bind and start (the files are written by then, so
	// the starts do not fail over them): the window the fault is in.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); time.Sleep(time.Duration(i) * 20 * time.Millisecond); r.s.startWith(d) }()
	}
	wg.Wait()
	if n := live(); n != 1 {
		t.Errorf("four starts at once left %d processes live, want 1", n)
	}
	r.s.stop()
	if n := live(); n != 0 {
		t.Errorf("the service turned off left %d processes live", n)
	}
	if r.s.proc != nil {
		t.Error("the subsystem still holds a process")
	}
}
