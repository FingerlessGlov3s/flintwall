package manager

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/spec"
)

// slowHost is a fake whose Prepare waits for the test, as a clone and an id walk of a large image do.
// Everything but Prepare is the fake's, called under the manager's lock as the real host's are.
type slowHost struct {
	*fakeHost
	mu       sync.Mutex
	gate     chan struct{} // Prepare returns when it is closed
	prepared []spec.Container
	running  int32
	peak     int32
	err      error
}

func (h *slowHost) Prepare(c spec.Container) error {
	n := atomic.AddInt32(&h.running, 1)
	for {
		p := atomic.LoadInt32(&h.peak)
		if n <= p || atomic.CompareAndSwapInt32(&h.peak, p, n) {
			break
		}
	}
	h.mu.Lock()
	h.prepared = append(h.prepared, c)
	gate := h.gate
	err := h.err
	h.mu.Unlock()
	<-gate
	atomic.AddInt32(&h.running, -1)
	return err
}

func (h *slowHost) preparedNames() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, c := range h.prepared {
		out = append(out, c.Name)
	}
	return out
}

func asyncSetup() (*Manager, *slowHost) {
	h := &slowHost{fakeHost: &fakeHost{images: map[string]bool{dig: true}, running: map[string]time.Time{}, fail: map[string]error{}}, gate: make(chan struct{})}
	c := &clock{t: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)}
	m := New(h, c.now)
	m.SyncHealth = true
	return m, h
}

func within(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: not within 5 s", what)
}

// spawned reads the fake's calls under the manager's lock, as its callers do.
func spawned(m *Manager, h *slowHost, name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range h.calls {
		if c == "spawn "+name {
			return true
		}
	}
	return false
}

// A start's Prepare does not hold the manager's lock: with one stuck, the manager still answers, and the
// container then starts when it returns (A-2726). The control is that start, which fails if the worker's
// result is never taken.
func TestPrepareDoesNotHoldTheLock(t *testing.T) {
	m, h := asyncSetup()
	done := make(chan struct{})
	go func() { m.Apply([]spec.Container{ctSpec("big", false)}, true); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Apply waited for Prepare")
	}
	within(t, "the worker has started", func() bool { return len(h.preparedNames()) == 1 })
	answered := make(chan Status, 1)
	go func() { answered <- state(m, "id-big") }()
	select {
	case st := <-answered:
		if st.State != lifecycle.Starting {
			t.Errorf("while preparing: %+v", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the manager's lock is held through Prepare")
	}
	if spawned(m, h, "big") {
		t.Fatal("it started before it was prepared")
	}
	close(h.gate)
	within(t, "it starts once prepared", func() bool { return spawned(m, h, "big") })
}

// Twenty first starts don't all prepare at once: at most MaxPrepares do, and every one still starts. With
// the gate shut for the first group, the peak is the limit; control: all twenty were prepared in the end.
func TestPreparesAreLimited(t *testing.T) {
	m, h := asyncSetup()
	var specs []spec.Container
	for i := 0; i < 20; i++ {
		specs = append(specs, ctSpec(string(rune('a'+i)), false))
	}
	m.Apply(specs, true)
	within(t, "a full group is preparing", func() bool { return atomic.LoadInt32(&h.running) == MaxPrepares })
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&h.running); got != MaxPrepares {
		t.Errorf("%d preparing, want the limit %d", got, MaxPrepares)
	}
	close(h.gate)
	within(t, "every container is prepared and started", func() bool {
		for _, s := range specs {
			if !spawned(m, h, s.Name) {
				return false
			}
		}
		return true
	})
	if p := atomic.LoadInt32(&h.peak); p != MaxPrepares {
		t.Errorf("peak %d, want %d", p, MaxPrepares)
	}
}

// A container taken out of config while it prepares is not torn down under Prepare: nothing is detached
// until Prepare is back, and then it is never started. With it left in config the same prepare ends in a
// start, which is the control.
func TestRemovedWhilePreparingWaitsForPrepare(t *testing.T) {
	m, h := asyncSetup()
	m.Apply([]spec.Container{ctSpec("gone", false), ctSpec("kept", false)}, true)
	within(t, "both are preparing", func() bool { return len(h.preparedNames()) == 2 })
	m.Apply([]spec.Container{ctSpec("kept", false)}, false)
	time.Sleep(100 * time.Millisecond)
	m.mu.Lock()
	for _, c := range h.calls {
		if c == "detach gone" || c == "spawn gone" || c == "signal-SIGTERM gone" {
			t.Errorf("%s while Prepare was still running", c)
		}
	}
	m.mu.Unlock()
	close(h.gate)
	within(t, "the kept one starts", func() bool { return spawned(m, h, "kept") })
	within(t, "the removed one is torn down", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, still := m.cts["id-gone"]
		return !still
	})
	if spawned(m, h, "gone") {
		t.Error("a container removed while it prepared was started")
	}
}

// A manual stop during Prepare is finished when it returns: stopped, never spawned.
func TestStopWhilePreparing(t *testing.T) {
	m, h := asyncSetup()
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	within(t, "it is preparing", func() bool { return len(h.preparedNames()) == 1 })
	m.Action("id-solo", "stop")
	close(h.gate)
	within(t, "it is stopped", func() bool {
		return state(m, "id-solo").State == lifecycle.Stopped || state(m, "id-solo").State == lifecycle.Held
	})
	if spawned(m, h, "solo") {
		t.Error("a container stopped while it prepared was started")
	}
}

// A Prepare that fails is recorded as a failed start, with its error, and nothing is attached or spawned.
func TestPrepareFailureIsRecorded(t *testing.T) {
	m, h := asyncSetup()
	h.err = errors.New("no space left")
	close(h.gate)
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	within(t, "the failure is recorded", func() bool { return state(m, "id-solo").LastError == "no space left" })
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range h.calls {
		if c == "attach solo" || c == "spawn solo" {
			t.Errorf("after a failed Prepare: %s", c)
		}
	}
}

// A config change that doesn't restart a container, a live limit, during its Prepare means the config
// Prepare made is stale: it prepares again with the new one, once, and then starts.
func TestSpecChangedWhilePreparingPreparesAgain(t *testing.T) {
	m, h := asyncSetup()
	s := ctSpec("solo", false)
	m.Apply([]spec.Container{s}, true)
	within(t, "it is preparing", func() bool { return len(h.preparedNames()) == 1 })
	s.MemoryMax = 512 << 20
	m.Apply([]spec.Container{s}, false)
	close(h.gate)
	within(t, "it starts", func() bool { return spawned(m, h, "solo") })
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.prepared) != 2 || h.prepared[0].MemoryMax != 256<<20 || h.prepared[1].MemoryMax != 512<<20 {
		t.Errorf("prepared %d times, limits %v", len(h.prepared), func() (o []int64) {
			for _, c := range h.prepared {
				o = append(o, c.MemoryMax)
			}
			return
		}())
	}
}
