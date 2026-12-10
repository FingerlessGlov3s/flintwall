package trigger

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	tr "flintwall.org/flintwall/internal/trigger"
)

// gateSender blocks every send until released, and counts them by delivery.
type gateSender struct {
	mu      sync.Mutex
	entered map[string]int
	release chan struct{}
}

func (g *gateSender) Send(ctx context.Context, r tr.Request) tr.Result {
	g.mu.Lock()
	g.entered[r.Headers[tr.HeaderDelivery]]++
	g.mu.Unlock()
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	return tr.Result{Status: 200}
}

func (g *gateSender) count(id string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entered[id]
}

// countCore counts how often the loop asks for the engine, which every evaluation does once.
type countCore struct {
	statusCore
	n *atomic.Int64
}

func (countCore) Secrets() *store.Secrets { return nil }

func newSendTest(t *testing.T, gate *gateSender, n *atomic.Int64) *Subsystem {
	t.Helper()
	now := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	s, err := New(Options{Dir: t.TempDir(), Sender: gate, Now: func() time.Time { return now }, Interval: 10 * time.Millisecond,
		Core: func() Core { n.Add(1); return countCore{n: n} }})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue(tr.Delivery{ID: "d1", Trigger: "wan", URL: "http://192.0.2.130:8080/fw", Method: "POST",
		Created: now, Deadline: now.Add(time.Hour), Next: now}); err != nil {
		t.Fatal(err)
	}
	return s
}

// A webhook to a receiver that doesn't answer holds up the loop that evaluates every
// trigger: the send ran in it. Here a send is stuck for as long as the test likes, and the loop
// must go on evaluating meanwhile. The control is the loop before anything is stuck.
func TestASlowWebhookDoesNotStopTheLoop(t *testing.T) {
	gate := &gateSender{entered: map[string]int{}, release: make(chan struct{})}
	var n atomic.Int64
	s := newSendTest(t, gate, &n)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for gate.count("d1") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gate.count("d1") == 0 {
		t.Fatal("the delivery was never sent")
	}
	// The send is stuck. The loop's evaluations must still be counted.
	before := n.Load()
	time.Sleep(300 * time.Millisecond)
	if got := n.Load() - before; got < 5 {
		t.Errorf("with a send stuck the loop evaluated %d times in 300 ms, want at least 5 (every 10 ms)", got)
	}
	close(gate.release)
}

// The fire action sends the queue from its own goroutine while the loop may be sending
// it: one delivery went out twice at once. Two sends of the queue at the same moment must send a
// delivery once; the control is a second send afterwards, which finds nothing due.
func TestTwoSendsOfTheQueueSendADeliveryOnce(t *testing.T) {
	gate := &gateSender{entered: map[string]int{}, release: make(chan struct{})}
	var n atomic.Int64
	s := newSendTest(t, gate, &n)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.SendDue(context.Background()) }()
	}
	time.Sleep(200 * time.Millisecond)
	close(gate.release)
	wg.Wait()
	if got := gate.count("d1"); got != 1 {
		t.Errorf("the delivery was sent %d times by two sends at once, want 1", got)
	}
	s.SendDue(context.Background())
	if got := gate.count("d1"); got != 1 {
		t.Errorf("after it was delivered a further send sent it again: %d", got)
	}
}
