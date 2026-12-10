package netattach

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeClock advances only when sleep is called, so a wait that never ends is bounded by d.
type fakeClock struct {
	tb testing.TB
	t  time.Time
}

func (c *fakeClock) now() time.Time { return c.t }
func (c *fakeClock) sleep(d time.Duration) {
	c.t = c.t.Add(d)
	if c.t.Sub(time.Unix(0, 0)) > time.Minute {
		c.tb.Fatalf("the wait never gave up")
	}
}

func addr(s string, flags int) v6Addr { return v6Addr{IP: net.ParseIP(s), Flags: flags} }

func TestWaitUsable(t *testing.T) {
	ll := "fe80::1"
	ula := "2001:db8:1::5"
	t.Run("tentative then usable returns", func(t *testing.T) {
		c := &fakeClock{tb: t, t: time.Unix(0, 0)}
		calls := 0
		err := waitUsable(func() ([]v6Addr, error) {
			calls++
			if calls < 4 {
				return []v6Addr{addr(ll, 0), addr(ula, ifaTentative)}, nil
			}
			return []v6Addr{addr(ll, 0), addr(ula, 0)}, nil
		}, 10*time.Second, c.now, c.sleep)
		if err != nil || calls != 4 {
			t.Fatalf("err %v after %d reads, want nil after 4", err, calls)
		}
	})
	t.Run("still tentative at the limit names the address", func(t *testing.T) {
		c := &fakeClock{tb: t, t: time.Unix(0, 0)}
		err := waitUsable(func() ([]v6Addr, error) {
			return []v6Addr{addr(ll, 0), addr(ula, ifaTentative)}, nil
		}, time.Second, c.now, c.sleep)
		if err == nil || !strings.Contains(err.Error(), ula) || strings.Contains(err.Error(), ll) || !strings.Contains(err.Error(), "tentative") {
			t.Fatalf("got %v, want a tentative error naming only %s", err, ula)
		}
		if c.t.Sub(time.Unix(0, 0)) < time.Second {
			t.Fatalf("gave up after %v, before the limit", c.t.Sub(time.Unix(0, 0)))
		}
	})
	t.Run("dadfailed fails at once", func(t *testing.T) {
		c := &fakeClock{tb: t, t: time.Unix(0, 0)}
		err := waitUsable(func() ([]v6Addr, error) {
			return []v6Addr{addr(ula, ifaDadFailed|ifaTentative)}, nil
		}, 10*time.Second, c.now, c.sleep)
		if err == nil || !strings.Contains(err.Error(), ula) || !strings.Contains(err.Error(), "failed duplicate") {
			t.Fatalf("got %v", err)
		}
		if !c.t.Equal(time.Unix(0, 0)) {
			t.Fatalf("waited %v before failing", c.t.Sub(time.Unix(0, 0)))
		}
	})
	t.Run("no IPv6 address waits for nothing", func(t *testing.T) {
		c := &fakeClock{tb: t, t: time.Unix(0, 0)}
		err := waitUsable(func() ([]v6Addr, error) { return nil, nil }, 10*time.Second, c.now, c.sleep)
		if err != nil || !c.t.Equal(time.Unix(0, 0)) {
			t.Fatalf("err %v, waited %v", err, c.t.Sub(time.Unix(0, 0)))
		}
	})
	t.Run("a read error is returned", func(t *testing.T) {
		c := &fakeClock{tb: t, t: time.Unix(0, 0)}
		want := errors.New("boom")
		if err := waitUsable(func() ([]v6Addr, error) { return nil, want }, time.Second, c.now, c.sleep); err != want {
			t.Fatalf("got %v", err)
		}
	})
}
