package lldp

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// errConn fails its next receives, then behaves as the fake.
type errConn struct {
	*fakeConn
	errs atomic.Int32
}

func (c *errConn) Recv() ([]byte, error) {
	if c.errs.Add(-1) >= 0 {
		return nil, errors.New("network is down")
	}
	return c.fakeConn.Recv()
}

// One receive error (an interface set down and up) does not end the port's hearing. Control: the
// same port hears a neighbour before. A port whose receive keeps failing is shown as not running, is drift
// for Verify through Running, and the next Apply opens it again.
func TestAReceiveErrorDoesNotEndTheReceiveLoop(t *testing.T) {
	old := rxRetry
	rxRetry = 5 * time.Millisecond
	defer func() { rxRetry = old }()

	a := &errConn{fakeConn: newFake("lan0", 1)}
	a.errs.Store(1)
	e := testEngine(map[string]*fakeConn{}, nil)
	e.o.Open = func(string) (Conn, error) { return a, nil }
	defer e.Close()
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "rx-only")})
	a.rx <- goodFrame(1, 120)
	waitFor(t, "a neighbour after one error", func() bool { return len(e.Table.Neighbors()) == 1 })
	if v := e.Ports(); len(v) != 1 || v[0].State != "running" {
		t.Errorf("view: %+v", v)
	}

	// A socket that never works again: the port is shown failed and reopened by the next Apply.
	b := &errConn{fakeConn: newFake("lan1", 2)}
	b.errs.Store(1 << 20)
	opens := 0
	e.o.Open = func(string) (Conn, error) {
		opens++
		if opens == 1 {
			return b, nil
		}
		return newFake("lan1", 3), nil
	}
	want := map[string]PortConfig{"lan0": cfg("lan0", "rx-only"), "lan1": cfg("lan1", "rx-only")}
	e.Apply(want)
	waitFor(t, "the port to be given up", func() bool { return e.Failed()["lan1"] != "" })
	if _, ok := e.Running()["lan1"]; ok {
		t.Error("a port with a dead socket is reported running")
	}
	for _, v := range e.Ports() {
		if v.Name == "lan1" && v.State == "running" {
			t.Errorf("view says running: %+v", v)
		}
	}
	e.Apply(want)
	if opens != 2 || e.Failed()["lan1"] != "" {
		t.Errorf("the port was not opened again: opens %d, failed %v", opens, e.Failed())
	}
	if _, ok := e.Running()["lan1"]; !ok {
		t.Error("the reopened port is not running")
	}
}

// sendErrConn fails every send.
type sendErrConn struct{ *fakeConn }

func (c *sendErrConn) Send([]byte) error { return errors.New("network is down") }

// A port with no carrier (administratively down) fails every send and is not given up as a dead
// socket however many sends fail. Control: the same failing sends on a port with a carrier give it up.
func TestSendsFailingOnADownPortDoNotKillItsSocket(t *testing.T) {
	for _, carrier := range []bool{false, true} {
		c := &sendErrConn{newFake("lan0", 1)}
		c.carrier.Store(carrier)
		e := testEngine(map[string]*fakeConn{}, nil)
		e.o.Open = func(string) (Conn, error) { return c, nil }
		e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "tx-only")})
		e.mu.Lock()
		p := e.ports["lan0"]
		e.mu.Unlock()
		for i := 0; i < 3*rxGiveUp; i++ {
			e.send("lan0", p)
		}
		dead := p.deadWhy() != ""
		e.Close()
		if dead == !carrier {
			t.Errorf("carrier %v: dead is %v", carrier, dead)
		}
	}
}
