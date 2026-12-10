package lldp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// PortConfig is what one port is to do.
type PortConfig struct {
	Name          string
	Mode          string // disabled, rx-only, tx-only, tx-and-rx
	Why           string
	Interval      int // seconds
	Hold          int
	SysName       string
	SysDesc       string
	PortDesc      string
	PortIDSubtype string // interface-name or mac
	Mgmt          []netip.Addr
	Bridge        bool
}

func (c PortConfig) tx() bool { return c.Mode == "tx-only" || c.Mode == "tx-and-rx" }
func (c PortConfig) rx() bool { return c.Mode == "rx-only" || c.Mode == "tx-and-rx" }

// Conn is a port's socket.
type Conn interface {
	// Send writes one whole Ethernet frame.
	Send(frame []byte) error
	// Recv blocks for the next frame, and returns an error once the Conn is closed.
	Recv() ([]byte, error)
	Close() error
	// MAC is the port's own address, used as the frames' source.
	MAC() net.HardwareAddr
	// Index is the port's interface index.
	Index() uint32
	// Carrier says whether the link is up.
	Carrier() bool
}

// Options for the engine.
type Options struct {
	// Open opens a port's socket.
	Open func(name string) (Conn, error)
	// Chassis is the chassis ID: the lowest permanent MAC of the box's physical ports.
	Chassis func() (net.HardwareAddr, error)
	Log     *slog.Logger
	// FastStart is the gap between the four frames sent on start and on a change.
	FastStart time.Duration
	Now       func() time.Time
}

// Engine runs the ports.
type Engine struct {
	o     Options
	Table *Table
	mu    sync.Mutex
	ports map[string]*port
	fails map[string]string
	// logMu guards lastL alone, so that logging an event never takes mu.
	logMu sync.Mutex
	lastL map[string]time.Time
}

type port struct {
	cfg     PortConfig
	conn    Conn
	stop    chan struct{}
	changed chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	sending Sent
	chassis net.HardwareAddr
	// dead is why the port's socket no longer works: its receive failed over and over, or its sends did. The
	// port is then not running, and the next pass opens it again.
	dead      string
	sendFails int
	// sendErr is why the last frame was not sent, "" once one is (A-5437): the log says a reason when it
	// starts or changes and when frames go out again, not on every interval, and status shows it.
	sendErr string
}

// rxRetry is how long the receive loop waits after an error before it asks the socket again, and
// rxGiveUp how many errors in a row end it. A packet socket reports "network is down" once when its
// interface is set down and works again when it is up; one that has gone for good keeps failing.
var (
	rxRetry  = time.Second
	rxGiveUp = 10
)

// failed marks a port's socket as no longer working.
func (p *port) fail(why string) {
	p.mu.Lock()
	if p.dead == "" {
		p.dead = why
	}
	p.mu.Unlock()
}

func (p *port) deadWhy() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dead
}

// NewEngine makes an engine with no ports.
func NewEngine(o Options) *Engine {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.FastStart == 0 {
		o.FastStart = time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	e := &Engine{o: o, Table: NewTable(), ports: map[string]*port{}, fails: map[string]string{}, lastL: map[string]time.Time{}}
	e.Table.Event = e.logEvent
	return e
}

// logEvent logs a neighbour seen or gone, at most one line a second for each port.
func (e *Engine) logEvent(kind string, n Neighbor) {
	e.logMu.Lock()
	last := e.lastL[n.Port]
	now := e.o.Now()
	ok := now.Sub(last) >= time.Second
	if ok {
		e.lastL[n.Port] = now
	}
	e.logMu.Unlock()
	if ok {
		e.o.Log.Info("lldp neighbour "+kind, "interface", n.Port, "chassis", n.Frame.Chassis.ChassisString(), "port", n.Frame.Port.PortString(), "name", Escape(string(n.Frame.SysName)))
	}
}

// Apply makes the ports as asked: opens the ones that should run, updates the ones that changed (and
// sends a fresh fast start), and closes the rest after a shutdown frame. A port that can't be opened is
// recorded and the others go on.
func (e *Engine) Apply(want map[string]PortConfig) {
	e.mu.Lock()
	var closing []*port
	for name, p := range e.ports {
		if c, ok := want[name]; !ok || c.Mode == "no" || c.Mode == "" {
			closing = append(closing, e.detachLocked(name, p))
		}
	}
	// The closed ports are waited for after the lock is let go, all at once: a port's loops take up
	// to the receive timeout to end, and the views must not wait that long for each.
	defer func() { finishAll(e, closing) }()
	defer e.mu.Unlock()
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		cfg := want[name]
		if cfg.Mode == "no" || cfg.Mode == "" {
			delete(e.fails, name)
			continue
		}
		if p, ok := e.ports[name]; ok && p.deadWhy() != "" {
			// Its socket stopped working (the interface went away and came back, or its receive failed for
			// good): close it and open the port again below.
			e.o.Log.Warn("lldp port socket stopped working, opening it again", "interface", name, "why", p.deadWhy())
			closing = append(closing, e.detachLocked(name, p))
		}
		if p, ok := e.ports[name]; ok {
			if sameConfig(p.cfg, cfg) {
				continue
			}
			// A change in what is sent, or the end of sending: shutdown frame, then the new fast start.
			if p.cfg.tx() && !cfg.tx() {
				e.shutdown(p)
			}
			if !cfg.rx() {
				e.Table.Forget(name)
			}
			p.mu.Lock()
			p.cfg = cfg
			p.mu.Unlock()
			select {
			case p.changed <- struct{}{}:
			default:
			}
			continue
		}
		conn, err := e.o.Open(name)
		if err != nil {
			e.fails[name] = err.Error()
			continue
		}
		delete(e.fails, name)
		p := &port{cfg: cfg, conn: conn, stop: make(chan struct{}), changed: make(chan struct{}, 1)}
		e.ports[name] = p
		p.wg.Add(2)
		go e.rxLoop(name, p)
		go e.txLoop(name, p)
	}
}

func sameConfig(a, b PortConfig) bool {
	if a.Name != b.Name || a.Mode != b.Mode || a.Interval != b.Interval || a.Hold != b.Hold || a.SysName != b.SysName || a.SysDesc != b.SysDesc ||
		a.PortDesc != b.PortDesc || a.PortIDSubtype != b.PortIDSubtype || a.Bridge != b.Bridge || len(a.Mgmt) != len(b.Mgmt) {
		return false
	}
	for i := range a.Mgmt {
		if a.Mgmt[i] != b.Mgmt[i] {
			return false
		}
	}
	return true
}

// Why is the config a port runs with now, for the view (Why changes nothing on the wire).
// detachLocked takes a port out of the engine after its shutdown frame; finishAll ends its loops.
func (e *Engine) detachLocked(name string, p *port) *port {
	if p.cfg.tx() {
		e.shutdown(p)
	}
	delete(e.ports, name)
	return p
}

// finishAll stops detached ports at once. Each port's loops are told, its socket waits for the call
// each is in and then closes, so the descriptor's number is never given to another open while a
// loop can still use it, and the loops are waited for.
func finishAll(e *Engine, ps []*port) {
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			close(p.stop)
			p.conn.Close()
			p.wg.Wait()
			e.Table.Forget(p.cfg.Name)
		}()
	}
	wg.Wait()
}

// Close ends every port, each with its shutdown frame.
func (e *Engine) Close() {
	e.mu.Lock()
	var closing []*port
	for name, p := range e.ports {
		closing = append(closing, e.detachLocked(name, p))
	}
	e.mu.Unlock()
	finishAll(e, closing)
}

func (e *Engine) sent(name string, p *port, ttl uint16) (Sent, error) {
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()
	chassis, err := e.o.Chassis()
	if err != nil || len(chassis) != 6 {
		return Sent{}, fmt.Errorf("the chassis ID can't be read: %v", err)
	}
	pid := ID{Subtype: SubPortIfName, Value: []byte(name)}
	if cfg.PortIDSubtype == "mac" {
		pid = ID{Subtype: SubPortMAC, Value: p.conn.MAC()}
	}
	s := Sent{SrcMAC: p.conn.MAC(), Chassis: chassis, Port: pid, TTL: ttl, PortDesc: cfg.PortDesc, SysName: cfg.SysName, SysDesc: cfg.SysDesc,
		Bridge: cfg.Bridge, Mgmt: cfg.Mgmt, IfIndex: p.conn.Index()}
	if s.PortDesc == "" {
		s.PortDesc = name
	}
	return s, nil
}

func ttlOf(cfg PortConfig) uint16 {
	t := cfg.Interval*cfg.Hold + 1
	if t > MaxTTL {
		t = MaxTTL
	}
	return uint16(t)
}

func (e *Engine) send(name string, p *port) {
	select {
	case <-p.stop:
		return
	default:
	}
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()
	if !cfg.tx() {
		return
	}
	s, err := e.sent(name, p, ttlOf(cfg))
	if err != nil {
		e.notSent(name, p, err, true)
		return
	}
	p.mu.Lock()
	p.sending = s
	p.chassis = s.Chassis
	p.mu.Unlock()
	if err := p.conn.Send(Encode(s)); err != nil {
		e.notSent(name, p, err, p.conn.Carrier())
		// A port with no carrier (an interface set administratively down, or with no row) fails every send
		// and works again when it is up: its socket is not dead, and calling it so would open a drift
		// repair every few minutes for as long as the port is down.
		down := !p.conn.Carrier()
		p.mu.Lock()
		if down {
			p.sendFails = 0
		} else {
			p.sendFails++
		}
		give := p.sendFails >= rxGiveUp
		p.mu.Unlock()
		if give {
			p.fail("sending failed: " + err.Error())
		}
		return
	}
	p.mu.Lock()
	p.sendFails = 0
	was := p.sendErr
	p.sendErr = ""
	p.mu.Unlock()
	e.Table.Sent(name)
	if was != "" {
		e.o.Log.Info("lldp frames sent again", "interface", name, "frames-not-sent", e.Table.Counters(name).NotSent)
	}
}

// notSent counts a frame that was not sent and logs it when the reason is new: the first failure, or
// another reason than the last (A-5437). The same reason again, every interval while a port is down or
// unplugged, is only counted (frames-not-sent, and last-send-error in status), and logged at debug.
// A port with no carrier is expected not to send, so its first line is info; with a carrier, warning.
func (e *Engine) notSent(name string, p *port, err error, carrier bool) {
	e.Table.NotSent(name)
	msg := err.Error()
	p.mu.Lock()
	again := p.sendErr == msg
	p.sendErr = msg
	p.mu.Unlock()
	switch {
	case again:
		e.o.Log.Debug("lldp frame not sent", "interface", name, "err", err)
	case !carrier:
		e.o.Log.Info("lldp frame not sent", "interface", name, "err", err, "carrier", "none",
			"then", "counted in frames-not-sent, and said again when the reason changes or frames go out")
	default:
		e.o.Log.Warn("lldp frame not sent", "interface", name, "err", err,
			"then", "counted in frames-not-sent, and said again when the reason changes or frames go out")
	}
}

// shutdown sends the frame that tells neighbours to forget this port (TTL 0).
func (e *Engine) shutdown(p *port) {
	if s, err := e.sent(p.cfg.Name, p, 0); err == nil {
		if p.conn.Send(Encode(s)) == nil {
			e.Table.Sent(p.cfg.Name)
		}
	}
}

func (e *Engine) txLoop(name string, p *port) {
	defer p.wg.Done()
	fast := func() bool {
		for i := 0; i < 4; i++ {
			e.send(name, p)
			select {
			case <-p.stop:
				return false
			case <-time.After(e.o.FastStart):
			}
		}
		return true
	}
	carrier := p.conn.Carrier()
	if !fast() {
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next := e.o.Now()
	for {
		p.mu.Lock()
		iv := time.Duration(p.cfg.Interval) * time.Second
		p.mu.Unlock()
		select {
		case <-p.stop:
			return
		case <-p.changed:
			if !fast() {
				return
			}
			next = e.o.Now().Add(iv)
		case <-tick.C:
			c := p.conn.Carrier()
			if c && !carrier {
				if !fast() {
					return
				}
				next = e.o.Now().Add(iv)
			}
			carrier = c
			if !e.o.Now().Before(next) {
				e.send(name, p)
				next = e.o.Now().Add(iv)
			}
		}
	}
}

func (e *Engine) rxLoop(name string, p *port) {
	defer p.wg.Done()
	fails := 0
	for {
		b, err := p.conn.Recv()
		if err != nil {
			select {
			case <-p.stop:
				return
			default:
			}
			fails++
			if fails >= rxGiveUp {
				p.fail("receiving failed: " + err.Error())
				return
			}
			select {
			case <-p.stop:
				return
			case <-time.After(rxRetry):
			}
			continue
		}
		fails = 0
		p.mu.Lock()
		rx := p.cfg.rx()
		mine := p.conn.MAC()
		p.mu.Unlock()
		if !rx {
			continue
		}
		now := e.o.Now()
		if !e.Table.Allow(name, now) {
			continue
		}
		src, f, err := Decode(b)
		if err != nil {
			if errors.Is(err, ErrNotLLDP) {
				continue // another protocol on the same socket is not a bad LLDP frame
			}
			e.Table.Discard(name)
			continue
		}
		// Our own frame looped back (a bridge, a mirror) is not a neighbour.
		if string(src) == string(mine) {
			continue
		}
		e.Table.Add(name, src, f, now)
	}
}

// PortView is what a port shows.
type PortView struct {
	Name    string
	Mode    string
	Why     string
	State   string
	Sending string
	// SendErr is why the last frame was not sent, "" when it was.
	SendErr  string
	Counters Counters
}

// Ports lists the ports that run or failed to.
func (e *Engine) Ports() []PortView {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []PortView
	for name, p := range e.ports {
		p.mu.Lock()
		v := PortView{Name: name, Mode: p.cfg.Mode, Why: p.cfg.Why, State: "running"}
		if p.dead != "" {
			v.State = "failed: socket stopped: " + p.dead
		}
		if p.cfg.tx() && len(p.sending.Chassis) == 6 {
			v.Sending = fmt.Sprintf("chassis %s, port %s, ttl %d", p.sending.Chassis, p.sending.Port.PortString(), ttlOf(p.cfg))
		}
		v.SendErr = p.sendErr
		p.mu.Unlock()
		v.Counters = e.Table.Counters(name)
		out = append(out, v)
	}
	for name, why := range e.fails {
		out = append(out, PortView{Name: name, State: "failed: socket not open: " + why, Counters: e.Table.Counters(name)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Failed says why a port that should run does not.
func (e *Engine) Failed() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]string{}
	for k, v := range e.fails {
		out[k] = v
	}
	for k, p := range e.ports {
		if why := p.deadWhy(); why != "" {
			out[k] = why
		}
	}
	return out
}

// Running is the configs of the ports that run.
func (e *Engine) Running() map[string]PortConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]PortConfig{}
	for n, p := range e.ports {
		p.mu.Lock()
		if p.dead == "" {
			out[n] = p.cfg
		}
		p.mu.Unlock()
	}
	return out
}
