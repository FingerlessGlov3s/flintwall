package web

import (
	"testing"
	"time"
)

// slowProc is a process that ends only when told, after Stop: what CloseAndWait must wait for.
type slowProc struct {
	*fakeProc
	stopped chan struct{}
}

func (p *slowProc) Stop() { close(p.stopped) }

// A-4354: when the core stops, CloseAndWait returns once the web process has ended, not before (a process still
// running is waited for); one that never ends is given up on at the limit, and said (false).
func TestCloseAndWaitWaitsForTheProcess(t *testing.T) {
	r := newRig(t)
	if err := r.apply(r.desired(r.certA)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	if len(r.procs) != 1 {
		r.mu.Unlock()
		t.Fatalf("%d processes started", len(r.procs))
	}
	p := r.procs[0]
	r.mu.Unlock()
	sp := &slowProc{fakeProc: p, stopped: make(chan struct{})}
	r.s.mu.Lock()
	r.s.proc = sp
	r.s.mu.Unlock()
	// The process ends 100 ms after it was told to stop.
	go func() { <-sp.stopped; time.Sleep(100 * time.Millisecond); p.die() }()
	start := time.Now()
	if !r.s.CloseAndWait(5 * time.Second) {
		t.Fatal("gave up on a process that ended")
	}
	if took := time.Since(start); took < 90*time.Millisecond {
		t.Fatalf("returned after %v, before the process ended", took)
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("returned with the process running")
	}
	// The control: a process that never ends is given up on at the limit.
	r2 := newRig(t)
	if err := r2.apply(r2.desired(r2.certA)); err != nil {
		t.Fatal(err)
	}
	r2.mu.Lock()
	never := &slowProc{fakeProc: r2.procs[0], stopped: make(chan struct{})}
	r2.mu.Unlock()
	r2.s.mu.Lock()
	r2.s.proc = never
	r2.s.mu.Unlock()
	if r2.s.CloseAndWait(50 * time.Millisecond) {
		t.Fatal("said a process that never ended was gone")
	}
}
// A-4380: a restart in flight when the core is told to stop. The old process was stopped and the new one is being
// started when CloseAndWait is called; the process that must be gone before it returns is the new one (and the old
// one), not the snapshot taken before the start lock. Before the fix it returned at once and the new process was
// signalled but never waited for.
func TestCloseAndWaitWaitsForARestartInFlight(t *testing.T) {
	r := newRig(t)
	if err := r.apply(r.desired(r.certA)); err != nil {
		t.Fatal(err)
	}
	startGate := make(chan struct{})
	inStart := make(chan struct{})
	var slow *slowProc
	realStart := r.s.o.Start
	r.s.o.Start = func(spec ProcSpec) (Proc, error) {
		p, _ := realStart(spec)
		close(inStart)
		<-startGate // the restart is in flight until the test says
		slow = &slowProc{fakeProc: p.(*fakeProc), stopped: make(chan struct{})}
		go func() { <-slow.stopped; time.Sleep(150 * time.Millisecond); slow.die() }()
		return slow, nil
	}
	d := r.desired(r.certA)
	go r.s.startWith(d) // a restart: stops the first process, starts a second
	<-inStart
	done := make(chan bool)
	begin := time.Now()
	go func() { done <- r.s.CloseAndWait(5 * time.Second) }()
	time.Sleep(50 * time.Millisecond)
	close(startGate)
	if !<-done {
		t.Fatal("gave up on a process that ended")
	}
	if took := time.Since(begin); took < 140*time.Millisecond {
		t.Fatalf("returned after %v, before the restarted process ended", took)
	}
	select {
	case <-slow.Done():
	default:
		t.Fatal("returned with the restarted process still running")
	}
}
