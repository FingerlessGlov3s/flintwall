package lldp

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// slowConn takes a while to close, as a socket does that waits for its receive to return, and
// notes whether a send or receive ran after the close began (the descriptor reuse).
type slowConn struct {
	*fakeConn
	delay  time.Duration
	mu     sync.Mutex
	closed bool
	late   int
}

func (c *slowConn) Close() error {
	time.Sleep(c.delay)
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.fakeConn.Close()
}

func (c *slowConn) Send(b []byte) error {
	c.mu.Lock()
	if c.closed {
		c.late++
	}
	c.mu.Unlock()
	return c.fakeConn.Send(b)
}

// Closing many ports takes about one wait, not one for each, and a view is not held up while it
// happens. The control: the ports open and run before the close.
func TestClosingPortsIsParallelAndOutsideTheLock(t *testing.T) {
	const n = 10
	conns := map[string]Conn{}
	slow := map[string]*slowConn{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("lan%d", i)
		s := &slowConn{fakeConn: newFake(name, byte(i+1)), delay: 300 * time.Millisecond}
		slow[name] = s
		conns[name] = s
	}
	e := NewEngine(Options{
		Open:      func(name string) (Conn, error) { return conns[name], nil },
		Chassis:   testEngine(nil, nil).o.Chassis,
		FastStart: 5 * time.Millisecond,
	})
	defer e.Close()
	want := map[string]PortConfig{}
	for name := range conns {
		want[name] = cfg(name, "tx-and-rx")
	}
	e.Apply(want)
	if got := len(e.Ports()); got != n {
		t.Fatalf("control: %d ports run", got)
	}
	done := make(chan struct{})
	start := time.Now()
	go func() { e.Apply(map[string]PortConfig{}); close(done) }()
	time.Sleep(60 * time.Millisecond)
	viewStart := time.Now()
	if got := len(e.Ports()); got != 0 {
		t.Errorf("%d ports shown while closing", got)
	}
	if d := time.Since(viewStart); d > 150*time.Millisecond {
		t.Errorf("the port view waited %v for the closes", d)
	}
	<-done
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("closing %d ports took %v, one after another", n, d)
	}
	for name, s := range slow {
		if s.late != 0 {
			t.Errorf("%s: %d sends after its close began", name, s.late)
		}
	}
}
