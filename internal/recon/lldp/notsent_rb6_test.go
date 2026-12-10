package lldp

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
)

// sendFails is a port's socket whose sends fail with err while err is set.
type sendFails struct {
	*fakeConn
	mu  sync.Mutex
	err error
}

func (c *sendFails) Send(b []byte) error {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.fakeConn.Send(b)
}

func (c *sendFails) set(err error) { c.mu.Lock(); c.err = err; c.mu.Unlock() }

// lines counts the log lines holding s, by level.
func lines(buf *bytes.Buffer, s string) map[string]int {
	out := map[string]int{}
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, s) {
			for _, lv := range []string{"DEBUG", "INFO", "WARN", "ERROR"} {
				if strings.Contains(l, "level="+lv) {
					out[lv]++
				}
			}
		}
	}
	return out
}

// A-5437: a port that can't send, every interval (a disabled or unplugged port
// fails each send with "network is down"), is logged once when it starts, and again only when the reason
// changes or frames go out again; each frame not sent is counted, and the reason is in the port's status.
// A port with no carrier logs at info; with a carrier, a failure is a warning. The control is the first
// failure, which is logged, and the change of reason, which is logged again.
func TestAFrameNotSentIsLoggedOncePerReason(t *testing.T) {
	var buf bytes.Buffer
	c := &sendFails{fakeConn: newFake("lan0", 1)}
	e := NewEngine(Options{Chassis: func() (net.HardwareAddr, error) { return chassis, nil }, Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	p := &port{cfg: cfg("lan0", "tx-and-rx"), conn: c, stop: make(chan struct{})}
	e.ports["lan0"] = p
	view := func() PortView {
		for _, v := range e.Ports() {
			if v.Name == "lan0" {
				return v
			}
		}
		t.Fatal("no port view")
		return PortView{}
	}

	// Down, no carrier: twenty intervals.
	c.carrier.Store(false)
	down := errors.New("write: network is down")
	c.set(down)
	for i := 0; i < 20; i++ {
		e.send("lan0", p)
	}
	got := lines(&buf, "lldp frame not sent")
	if got["INFO"] != 1 || got["WARN"] != 0 || got["DEBUG"] != 19 {
		t.Errorf("twenty sends with no carrier logged %v, want one at info and the rest at debug", got)
	}
	if v := view(); v.Counters.NotSent != 20 || v.SendErr != down.Error() || v.Counters.Sent != 0 {
		t.Errorf("status: not sent %d, error %q, sent %d", v.Counters.NotSent, v.SendErr, v.Counters.Sent)
	}

	// Another reason, with a carrier: said again, at warning.
	buf.Reset()
	c.carrier.Store(true)
	c.set(errors.New("write: no buffer space available"))
	e.send("lan0", p)
	e.send("lan0", p)
	if got := lines(&buf, "lldp frame not sent"); got["WARN"] != 1 || got["DEBUG"] != 1 || got["INFO"] != 0 {
		t.Errorf("a new reason with a carrier logged %v, want one warning, then debug", got)
	}

	// Back: one line that frames go out again, the error cleared, the count kept.
	buf.Reset()
	c.set(nil)
	e.send("lan0", p)
	e.send("lan0", p)
	if got := lines(&buf, "lldp frames sent again"); got["INFO"] != 1 {
		t.Errorf("sending again logged %v, want one line at info", got)
	}
	if v := view(); v.SendErr != "" || v.Counters.NotSent != 22 || v.Counters.Sent != 2 {
		t.Errorf("after: error %q, not sent %d, sent %d", v.SendErr, v.Counters.NotSent, v.Counters.Sent)
	}

	// And down again is news again.
	buf.Reset()
	c.carrier.Store(false)
	c.set(down)
	e.send("lan0", p)
	if got := lines(&buf, "lldp frame not sent"); got["INFO"] != 1 {
		t.Errorf("down again logged %v, want one line at info", got)
	}
}
