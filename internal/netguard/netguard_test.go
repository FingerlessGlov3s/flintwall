package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func own() ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}, nil
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		addr  string
		local bool
		bad   bool
	}{
		{"127.0.0.1:80", false, true},
		{"[::1]:80", false, true},
		{"0.0.0.0:80", false, true},
		{"[::]:80", false, true},
		{"[::ffff:127.0.0.1]:80", false, true}, // loopback in the mapped form
		{"198.51.100.7:25", false, true},       // an own address, v4
		{"[2001:db8::7]:25", false, true},      // an own address, v6
		{"127.0.0.1:80", true, false},          // allow-local
		{"[::1]:80", true, false},
		{"198.51.100.7:25", true, false},
		// Positive controls: a far address is not refused, in both families.
		{"203.0.113.9:25", false, false},
		{"[2001:db8::9]:25", false, false},
		{"not-an-address", false, true}, // fails closed
	} {
		err := Check(tc.addr, tc.local, own)
		if (err != nil) != tc.bad {
			t.Errorf("Check(%q, local=%v) = %v, want refused=%v", tc.addr, tc.local, err, tc.bad)
		}
	}
}

// The dialer's Control sees the address actually connected to: a listener on loopback is refused in
// both families, and reached with allow-local.
func TestControlDial(t *testing.T) {
	for _, nw := range []struct{ net, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		l, err := net.Listen(nw.net, nw.addr)
		if err != nil {
			t.Logf("%s: %v (skipped)", nw.net, err)
			continue
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		d := &net.Dialer{Control: Control(false)}
		if c, err := d.DialContext(context.Background(), nw.net, l.Addr().String()); err == nil {
			c.Close()
			t.Errorf("%s: dialled the box itself without allow-local", nw.net)
		}
		d = &net.Dialer{Control: Control(true)}
		c, err := d.DialContext(context.Background(), nw.net, l.Addr().String())
		if err != nil {
			t.Errorf("%s: allow-local didn't reach it: %v", nw.net, err)
		} else {
			c.Close()
		}
		l.Close()
	}
}

// A-4067: when the box's own addresses can't be read, Check refuses every address with
// allow-local off, both families, where it used to refuse loopback only and let an own address
// through. Controls: allow-local still connects, and the same address with the list read is let
// through when it is not the box's.
func TestCheckFailsClosedWhenTheOwnAddressesCantBeRead(t *testing.T) {
	broken := func() ([]netip.Addr, error) { return nil, errors.New("netlink: interrupted") }
	for _, a := range []string{"198.51.100.7:25", "[2001:db8::7]:25", "203.0.113.9:25", "[2001:db8::9]:25"} {
		if err := Check(a, false, broken); err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Errorf("Check(%s) with the list unreadable = %v, want refused with the reason", a, err)
		}
		if err := Check(a, true, broken); err != nil {
			t.Errorf("Check(%s) with allow-local = %v", a, err)
		}
	}
	if err := Check("203.0.113.9:25", false, own); err != nil {
		t.Errorf("control: a far address with the list read is refused: %v", err)
	}
	// The kernel's read itself: a failed one is an error from OwnAddrs and OwnPrefixes, never an empty list.
	saved := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = saved })
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("netlink: interrupted") }
	if l, err := OwnAddrs(); err == nil || l != nil {
		t.Errorf("OwnAddrs on a failed read = %v, %v", l, err)
	}
	if err := Check("[2001:db8::7]:25", false, nil); err == nil {
		t.Error("the default read failing let an address through")
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.7"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)}}, nil
	}
	ps, err := OwnPrefixes()
	if err != nil || len(ps) != 2 || ps[0].String() != "198.51.100.7/24" || ps[1].String() != "2001:db8::7/64" {
		t.Errorf("OwnPrefixes = %v, %v", ps, err)
	}
	if err := Check("198.51.100.7:25", false, nil); err == nil {
		t.Error("control: an own address read from the kernel is let through")
	}
}
