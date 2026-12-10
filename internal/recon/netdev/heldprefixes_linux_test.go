package netdev

import (
	"encoding/binary"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// rtmsg makes the head of a route message: family, destination length, type and flags.
func rtmsg(fam, dstLen, typ byte, flags uint32) []byte {
	m := make([]byte, 12)
	m[0], m[1], m[7] = fam, dstLen, typ
	binary.NativeEndian.PutUint32(m[8:], flags)
	return m
}

// A-2440: the dump keeps the routes a delegation could overlap and parses nothing else.
func TestHeldKeepKeepsOnlyWhatCouldOverlap(t *testing.T) {
	for _, c := range []struct {
		name string
		msg  []byte
		keep bool
	}{
		{"a unicast route", rtmsg(unix.AF_INET6, 64, unix.RTN_UNICAST, 0), true},
		{"an unreachable route", rtmsg(unix.AF_INET6, 48, unix.RTN_UNREACHABLE, 0), true},
		{"a blackhole route", rtmsg(unix.AF_INET6, 48, unix.RTN_BLACKHOLE, 0), true},
		{"a prohibit route", rtmsg(unix.AF_INET6, 48, unix.RTN_PROHIBIT, 0), true},
		{"a default route", rtmsg(unix.AF_INET6, 0, unix.RTN_UNICAST, 0), false},
		{"a cached exception", rtmsg(unix.AF_INET6, 128, unix.RTN_UNICAST, unix.RTM_F_CLONED), false},
		{"a multicast route", rtmsg(unix.AF_INET6, 8, unix.RTN_MULTICAST, 0), false},
		{"a local route", rtmsg(unix.AF_INET6, 128, unix.RTN_LOCAL, 0), false},
		{"a short message", []byte{unix.AF_INET6, 64}, false},
	} {
		if got := heldKeep(c.msg); got != c.keep {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.keep)
		}
	}
}

// The reader against a real kernel: a dummy link with an address, a connected route, a route in
// another table and an unreachable route, and a default one that is not reported. It needs root and
// the ip program, and changes the box's routes for the length of the run (all removed).
func TestHeldPrefixes6ReadsTheKernel(t *testing.T) {
	testenv.NeedRoot(t, "root is needed")
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the ip program")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwh0", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwh0").Run()
	run("link", "set", "fwh0", "up")
	run("-6", "addr", "add", "2001:db8:a1::1/64", "dev", "fwh0", "nodad")
	run("-6", "route", "add", "2001:db8:a2::/48", "dev", "fwh0", "table", "4711")
	run("-6", "route", "add", "unreachable", "2001:db8:a3::/48")
	defer exec.Command("ip", "-6", "route", "del", "unreachable", "2001:db8:a3::/48").Run()
	run("-6", "route", "add", "default", "dev", "fwh0", "metric", "9998")
	defer exec.Command("ip", "-6", "route", "del", "default", "dev", "fwh0", "metric", "9998").Run()
	k := &Kernel{}
	got, err := k.HeldPrefixes6()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]HeldPrefix{}
	for _, h := range got {
		if h.Prefix.Bits() == 0 {
			t.Errorf("a default route was reported: %+v", h)
		}
		if h.Prefix.Addr().Is4() {
			t.Errorf("an IPv4 prefix was reported: %+v", h)
		}
		seen[h.Prefix.String()] = h
	}
	for _, w := range []struct {
		prefix, origin string
		unreach        bool
	}{
		{"2001:db8:a1::/64", "", false},
		{"2001:db8:a2::/48", "table 4711", false},
		{"2001:db8:a3::/48", "unreachable", true},
	} {
		h, ok := seen[w.prefix]
		if !ok {
			t.Errorf("%s is not reported", w.prefix)
			continue
		}
		if !strings.Contains(h.Origin, w.origin) || h.Unreach != w.unreach {
			t.Errorf("%s: origin %q unreach %v", w.prefix, h.Origin, h.Unreach)
		}
	}
}
