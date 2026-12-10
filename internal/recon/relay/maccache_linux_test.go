//go:build linux

package relay

import (
	"net/netip"
	"testing"
	"time"
)

var x1, x2 = [3]byte{1, 2, 3}, [3]byte{4, 5, 6}

// A miss in the MAC cache returns at once: the receive loop calls get. await, which a
// goroutine of its own calls, still waits for a frame that shows up a moment late. Controls: a hit
// is returned by both, and await gives up after macWait. IPv4 has no option 79, so the keys are
// IPv6 (a link-local with a zone, which is stripped, and a global).
func TestMACCacheGetNeverWaits(t *testing.T) {
	c := newMACCache()
	ll := netip.MustParseAddr("fe80::1%eth0")
	gl := netip.MustParseAddr("2001:db8::7")
	mac := []byte{2, 0, 0, 0, 0, 1}

	start := time.Now()
	for i := 0; i < 50; i++ {
		if _, ok := c.get(ll, x1); ok {
			t.Fatal("a miss was a hit")
		}
	}
	if d := time.Since(start); d > 5*time.Millisecond {
		t.Errorf("50 misses took %v: get waits", d)
	}

	c.mu.Lock()
	c.m[macKey{ll.WithZone(""), x1}] = macEntry{mac: mac}
	c.mu.Unlock()
	if got, ok := c.get(ll, x1); !ok || string(got) != string(mac) {
		t.Errorf("control: get = %x %v", got, ok)
	}
	if got, ok := c.await(ll, x1); !ok || string(got) != string(mac) {
		t.Errorf("control: await = %x %v", got, ok)
	}

	go func() {
		time.Sleep(3 * time.Millisecond)
		c.mu.Lock()
		c.m[macKey{gl, x1}] = macEntry{mac: mac}
		c.mu.Unlock()
	}()
	if got, ok := c.await(gl, x1); !ok || string(got) != string(mac) {
		t.Errorf("await did not see a frame that came 3 ms late: %x %v", got, ok)
	}
	start = time.Now()
	if _, ok := c.await(netip.MustParseAddr("2001:db8::99"), x1); ok {
		t.Error("await found a MAC nobody sent")
	}
	if d := time.Since(start); d < macWait/2 || d > 10*macWait {
		t.Errorf("await gave up after %v, want about %v", d, macWait)
	}
}

// A MAC is kept for one message (source address and transaction id). A second
// MAC for the same message disputes it for good, so a device that sends a frame with a client's
// source address and transaction id cannot put its own MAC in that client's request. A frame with
// the client's address and another transaction id (the device's forged frame sent earlier, whose
// MAC the old cache believed ten minutes on) is never what a later message is given. Controls: a
// message seen with one MAC is returned (also seen again), another client's entry is untouched, and
// the table is bounded without being emptied.
func TestMACCacheIsPerMessageAndDisputeIsFinal(t *testing.T) {
	c := newMACCache()
	now := time.Now()
	victim, other := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
	m1, m2, m3 := []byte{2, 0, 0, 0, 0, 1}, []byte{2, 0, 0, 0, 0, 2}, []byte{2, 0, 0, 0, 0, 3}
	c.learn(victim, x1, m1, now)
	c.learn(other, x1, m3, now)
	c.learn(victim, x1, m1, now)
	if got, ok := c.get(victim, x1); !ok || string(got) != string(m1) {
		t.Fatalf("control: %x %v", got, ok)
	}
	// The device's frame for an earlier message: the victim's next message has another id.
	c.learn(victim, x2, m2, now.Add(-time.Hour))
	c.learn(victim, [3]byte{7, 7, 7}, m1, now)
	if got, ok := c.get(victim, [3]byte{7, 7, 7}); !ok || string(got) != string(m1) {
		t.Errorf("a forged frame with another transaction id changed the answer: %x %v", got, ok)
	}
	c.learn(victim, x1, m2, now) // another device, the same message
	if got, ok := c.get(victim, x1); ok {
		t.Errorf("a disputed message was answered with %x", got)
	}
	c.learn(victim, x1, m1, now.Add(time.Hour)) // no later frame ends the dispute
	if _, ok := c.get(victim, x1); ok {
		t.Errorf("the dispute ended with a later frame")
	}
	if got, ok := c.get(other, x1); !ok || string(got) != string(m3) {
		t.Errorf("another client's entry changed: %x %v", got, ok)
	}
	d := newMACCache()
	for i := 0; i < macCacheMax+10; i++ {
		d.learn(netip.AddrFrom16([16]byte{0xfe, 0x80, 15: 0, 14: byte(i >> 8), 13: byte(i)}), x1, m1, now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(d.m) != macCacheMax {
		t.Errorf("the table holds %d, want %d", len(d.m), macCacheMax)
	}
}
