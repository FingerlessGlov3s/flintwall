package lldp

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	name    string
	mac     net.HardwareAddr
	sent    chan []byte
	rx      chan []byte
	done    chan struct{}
	once    sync.Once
	carrier atomic.Bool
}

func newFake(name string, last byte) *fakeConn {
	c := &fakeConn{name: name, mac: net.HardwareAddr{2, 0, 0, 0, 1, last}, sent: make(chan []byte, 200), rx: make(chan []byte, 200), done: make(chan struct{})}
	c.carrier.Store(true)
	return c
}

func (c *fakeConn) Send(b []byte) error {
	select {
	case c.sent <- append([]byte(nil), b...):
	default:
	}
	return nil
}
func (c *fakeConn) Recv() ([]byte, error) {
	select {
	case b := <-c.rx:
		return b, nil
	case <-c.done:
		return nil, errors.New("closed")
	}
}
func (c *fakeConn) Close() error          { c.once.Do(func() { close(c.done) }); return nil }
func (c *fakeConn) MAC() net.HardwareAddr { return c.mac }
func (c *fakeConn) Index() uint32         { return 7 }
func (c *fakeConn) Carrier() bool         { return c.carrier.Load() }

var chassis = net.HardwareAddr{2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}

func testEngine(conns map[string]*fakeConn, fail map[string]bool) *Engine {
	return NewEngine(Options{
		Open: func(n string) (Conn, error) {
			if fail[n] {
				return nil, errors.New("operation not permitted")
			}
			return conns[n], nil
		},
		Chassis:   func() (net.HardwareAddr, error) { return chassis, nil },
		FastStart: 5 * time.Millisecond,
	})
}

func cfg(name, mode string) PortConfig {
	return PortConfig{Name: name, Mode: mode, Interval: 30, Hold: 4, SysName: "fw1", SysDesc: "Flintwall 1.0", PortIDSubtype: "interface-name",
		Mgmt: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
}

func frames(c *fakeConn, n int, wait time.Duration) []Frame {
	var out []Frame
	deadline := time.After(wait)
	for len(out) < n {
		select {
		case b := <-c.sent:
			_, f, err := Decode(b)
			if err != nil {
				panic(err)
			}
			out = append(out, f)
		case <-deadline:
			return out
		}
	}
	return out
}

func TestEngineSendsFastStartThenShutdown(t *testing.T) {
	a, b := newFake("lan0", 1), newFake("lan1", 2)
	e := testEngine(map[string]*fakeConn{"lan0": a, "lan1": b}, nil)
	defer e.Close()
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "tx-and-rx"), "lan1": cfg("lan1", "rx-only")})
	fs := frames(a, 4, time.Second)
	if len(fs) != 4 {
		t.Fatalf("%d frames of the fast start", len(fs))
	}
	f := fs[0]
	if net.HardwareAddr(f.Chassis.Value).String() != chassis.String() || f.Chassis.Subtype != SubChassisMAC || string(f.Port.Value) != "lan0" || f.Port.Subtype != SubPortIfName ||
		f.TTL != 121 || string(f.SysName) != "fw1" || string(f.PortDesc) != "lan0" || len(f.Mgmt) != 2 || !f.HasCaps || f.Caps != 0x10 {
		t.Errorf("%+v", f)
	}
	// The control for rx-only: the same engine, a port that must send nothing.
	if got := frames(b, 1, 150*time.Millisecond); len(got) != 0 {
		t.Errorf("an rx-only port sent %d frames", len(got))
	}
	// Turning sending off sends the shutdown frame, and then nothing.
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "rx-only"), "lan1": cfg("lan1", "rx-only")})
	last := Frame{TTL: 1}
	deadline := time.After(time.Second)
	for last.TTL != 0 {
		select {
		case raw := <-a.sent:
			_, last, _ = Decode(raw)
		case <-deadline:
			t.Fatal("no shutdown frame")
		}
	}
	if string(last.Port.Value) != "lan0" || last.SysName != nil || last.HasCaps {
		t.Errorf("shutdown frame: %+v", last)
	}
	time.Sleep(60 * time.Millisecond)
	for len(a.sent) > 0 {
		<-a.sent
	}
	if got := frames(a, 1, 120*time.Millisecond); len(got) != 0 {
		t.Errorf("a port sent after its shutdown: %d", len(got))
	}
	if c := e.Table.Counters("lan0"); c.Sent < 5 {
		t.Errorf("sent counter: %+v", c)
	}
}

func TestEngineCloseSendsShutdownAndDisabledOpensNothing(t *testing.T) {
	a := newFake("lan0", 1)
	opened := 0
	e := NewEngine(Options{Open: func(n string) (Conn, error) { opened++; return a, nil }, Chassis: func() (net.HardwareAddr, error) { return chassis, nil }, FastStart: 5 * time.Millisecond})
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "no"), "lan9": cfg("lan9", "")})
	if opened != 0 || len(e.Ports()) != 0 {
		t.Errorf("a disabled port opened a socket: %d", opened)
	}
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "tx-only")})
	if got := frames(a, 1, time.Second); len(got) != 1 {
		t.Fatal("no first frame")
	}
	e.Close()
	var ttl0 bool
	for len(a.sent) > 0 {
		_, f, _ := Decode(<-a.sent)
		ttl0 = f.TTL == 0
	}
	if !ttl0 {
		t.Error("the last frame of a clean stop is not a shutdown frame")
	}
}

func TestEngineOnePortFailingLeavesTheOthers(t *testing.T) {
	a := newFake("lan0", 1)
	e := testEngine(map[string]*fakeConn{"lan0": a}, map[string]bool{"lan1": true})
	defer e.Close()
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "tx-only"), "lan1": cfg("lan1", "tx-and-rx")})
	if len(frames(a, 1, time.Second)) != 1 {
		t.Error("the working port did not send")
	}
	if why := e.Failed()["lan1"]; why == "" {
		t.Error("the failing port has no reason")
	}
	views := e.Ports()
	if len(views) != 2 || views[1].Name != "lan1" || views[1].State == "running" || views[0].State != "running" {
		t.Errorf("%+v", views)
	}
	// The next pass tries it again, and it works.
	e2 := testEngine(map[string]*fakeConn{"lan0": a, "lan1": newFake("lan1", 2)}, nil)
	defer e2.Close()
	e2.Apply(map[string]PortConfig{"lan1": cfg("lan1", "tx-and-rx")})
	if len(e2.Failed()) != 0 || len(e2.Running()) != 1 {
		t.Error("the control, a port that opens")
	}
}

func goodFrame(chassisLast byte, ttl uint16) []byte {
	return Encode(Sent{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 9, chassisLast}, Chassis: net.HardwareAddr{2, 0, 0, 0, 0, chassisLast}, Port: ID{SubPortIfName, []byte("ge1")}, TTL: ttl,
		SysName: "sw", Mgmt: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for", what)
}

func TestEngineReceives(t *testing.T) {
	a := newFake("lan0", 1)
	e := testEngine(map[string]*fakeConn{"lan0": a}, nil)
	defer e.Close()
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "rx-only")})
	a.rx <- goodFrame(1, 120)
	waitFor(t, "a neighbour", func() bool { return len(e.Table.Neighbors()) == 1 })
	n := e.Table.Neighbors()[0]
	if n.Port != "lan0" || string(n.Frame.SysName) != "sw" || n.Frame.TTL != 120 || n.Expires.Sub(n.LastSeen) != 120*time.Second {
		t.Errorf("%+v", n)
	}
	// The same neighbour again is a refresh, not a second row.
	a.rx <- goodFrame(1, 60)
	waitFor(t, "a refresh", func() bool { return e.Table.Neighbors()[0].Frame.TTL == 60 })
	if len(e.Table.Neighbors()) != 1 {
		t.Error("a refresh added a row")
	}
	// A TTL of 0 removes it.
	a.rx <- goodFrame(1, 0)
	waitFor(t, "the neighbour to go", func() bool { return len(e.Table.Neighbors()) == 0 })
	// Another protocol is ignored, a malformed LLDP frame is counted, and our own frame is not a neighbour.
	other := goodFrame(2, 120)
	other[12], other[13] = 0x08, 0x00
	a.rx <- other
	a.rx <- goodFrame(3, 120)[:20]
	own := goodFrame(4, 120)
	copy(own[6:12], a.mac)
	a.rx <- own
	waitFor(t, "the discard", func() bool { return e.Table.Counters("lan0").Discarded == 1 })
	time.Sleep(50 * time.Millisecond)
	if len(e.Table.Neighbors()) != 0 || e.Table.Counters("lan0").Discarded != 1 {
		t.Errorf("neighbours %d, counters %+v", len(e.Table.Neighbors()), e.Table.Counters("lan0"))
	}
	// A port that does not listen counts and keeps nothing: tx-only.
	b := newFake("lan1", 2)
	e2 := testEngine(map[string]*fakeConn{"lan1": b}, nil)
	defer e2.Close()
	e2.Apply(map[string]PortConfig{"lan1": cfg("lan1", "tx-only")})
	b.rx <- goodFrame(5, 120)
	time.Sleep(80 * time.Millisecond)
	if len(e2.Table.Neighbors()) != 0 {
		t.Error("a tx-only port kept a neighbour")
	}
}

func TestTableLimitsAgingAndRate(t *testing.T) {
	tb := NewTable()
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	_, f, _ := Decode(goodFrame(1, 100))
	add := func(port string, id byte, ttl uint16) {
		f2 := f
		f2.Chassis = ID{SubChassisMAC, []byte{2, 0, 0, 0, 0, id}}
		f2.TTL = ttl
		tb.Add(port, net.HardwareAddr{2, 0, 0, 0, 9, id}, f2, now)
	}
	for i := byte(1); i <= 5; i++ {
		add("lan0", i, 100)
	}
	if n := len(tb.Neighbors()); n != MaxPerPort || tb.Counters("lan0").TooMany != 1 { // the oldest is put out for the fifth
		t.Errorf("a fifth neighbour on a port: %d held, %+v", n, tb.Counters("lan0"))
	}
	// The control: a fifth neighbour on another port is fine, and an existing one refreshes when full.
	add("lan1", 9, 100)
	add("lan0", 2, 100)
	if len(tb.Neighbors()) != MaxPerPort+1 || tb.Counters("lan0").TooMany != 1 {
		t.Errorf("%d held, %+v", len(tb.Neighbors()), tb.Counters("lan0"))
	}
	// The total.
	tb2 := NewTable()
	for p := 0; p < 80; p++ {
		for i := byte(1); i <= 4; i++ {
			f2 := f
			f2.Chassis = ID{SubChassisMAC, []byte{2, 0, byte(p), 0, 0, i}}
			tb2.Add("port"+string(rune('A'+p%26))+string(rune('a'+p/26)), nil, f2, now)
		}
	}
	if len(tb2.Neighbors()) != MaxTotal {
		t.Errorf("total held: %d", len(tb2.Neighbors()))
	}
	// Aging: gone when the TTL runs out, counted, and not before.
	tb.Sweep(now.Add(99 * time.Second))
	if len(tb.Neighbors()) != MaxPerPort+1 {
		t.Error("aged out early")
	}
	tb.Sweep(now.Add(101 * time.Second))
	if len(tb.Neighbors()) != 0 || tb.Counters("lan0").AgedOut != uint64(MaxPerPort) {
		t.Errorf("%d held, %+v", len(tb.Neighbors()), tb.Counters("lan0"))
	}
	// The rate: ten in a second, then dropped and counted, then a new second.
	rt := NewTable()
	ok := 0
	for i := 0; i < 25; i++ {
		if rt.Allow("lan0", now.Add(time.Duration(i)*time.Millisecond)) {
			ok++
		}
	}
	if ok != RatePerSecond || rt.Counters("lan0").RateLimited != uint64(25-RatePerSecond) {
		t.Errorf("allowed %d, %+v", ok, rt.Counters("lan0"))
	}
	if !rt.Allow("lan0", now.Add(1100*time.Millisecond)) || !rt.Allow("lan1", now) {
		t.Error("the next second, and another port, are not limited")
	}
}

// A neighbour's TLV counters ride on its frame, and a TTL that is huge is kept only to MaxHold.
func TestTableCountsTLVs(t *testing.T) {
	tb := NewTable()
	_, f, _ := Decode(goodFrame(1, 65535))
	f.TLVsDiscarded = 3
	tb.Add("lan0", nil, f, time.Now())
	if tb.Counters("lan0").TLVsDiscarded != 3 {
		t.Errorf("%+v", tb.Counters("lan0"))
	}
	if d := tb.Neighbors()[0].Expires.Sub(tb.Neighbors()[0].LastSeen); d != MaxHold { // the lifetime kept is clamped
		t.Errorf("ttl %v", d)
	}
}

// A neighbour seen or gone is told with the table's lock let go, so a callback that reads the
// table (as the log does through the engine) cannot wait on the lock the caller holds.
func TestTableEventsAreToldWithoutTheLock(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	tb := NewTable()
	var seen, gone int
	tb.Event = func(kind string, n Neighbor) {
		tb.Counters(n.Port) // takes the table's lock: a deadlock if the caller still holds it
		if kind == "seen" {
			seen++
		} else {
			gone++
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, f, _ := Decode(goodFrame(1, 100))
		tb.Add("lan0", net.HardwareAddr{2, 0, 0, 0, 9, 1}, f, now)
		// Past the four a port keeps: each new identity is a seen and a gone.
		for i := byte(2); i < 8; i++ {
			_, f, _ := Decode(goodFrame(i, 100))
			tb.Add("lan0", net.HardwareAddr{2, 0, 0, 0, 9, i}, f, now.Add(time.Duration(i)*time.Millisecond))
		}
		_, f0, _ := Decode(goodFrame(7, 0))
		tb.Add("lan0", net.HardwareAddr{2, 0, 0, 0, 9, 7}, f0, now.Add(time.Second))
		tb.Sweep(now.Add(time.Hour))
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the table's events waited on the table's own lock")
	}
	// 7 seen, 3 pushed out, 1 removed by TTL 0, then the rest aged out: positive control that events fire.
	if seen != 7 || gone != 7 {
		t.Errorf("seen %d gone %d, want 7 and 7", seen, gone)
	}
}

// The port view and the receive loops, each with an event a frame, must not meet in a deadlock.
func TestEnginePortViewWhileNeighboursChange(t *testing.T) {
	a := newFake("lan0", 1)
	e := testEngine(map[string]*fakeConn{"lan0": a}, nil)
	var clock atomic.Int64
	e.o.Now = func() time.Time { return time.Unix(0, clock.Add(int64(2*time.Second))) } // each event may log
	defer e.Close()
	e.Apply(map[string]PortConfig{"lan0": cfg("lan0", "rx-only")})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case a.rx <- goodFrame(byte(i%250)+1, 120):
			}
		}
	}()
	// The view loop starts once frames are flowing, or a fast machine finishes it before the receive loop
	// has taken one, and the test proves nothing.
	for deadline := time.Now().Add(5 * time.Second); e.Table.Counters("lan0").Received == 0; {
		if time.Now().After(deadline) {
			close(stop)
			wg.Wait()
			t.Fatalf("control: no frame was received in 5 s, %+v", e.Table.Counters("lan0"))
		}
		time.Sleep(time.Millisecond)
	}
	finished := make(chan struct{})
	go func() {
		for i := 0; i < 3000; i++ {
			e.Ports()
			e.Table.Sweep(time.Unix(0, 0))
		}
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("the port view and the receive loop stopped each other")
	}
	close(stop)
	wg.Wait()
	if c := e.Table.Counters("lan0"); c.Received == 0 {
		t.Errorf("control: no frame was received, %+v", c)
	}
}
