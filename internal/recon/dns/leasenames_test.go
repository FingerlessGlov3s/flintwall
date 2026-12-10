package dns

import (
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The catalogue's table of what a client sends and the label that is registered, against the
// function that makes it. Each refused name is paired with an accepted one, so a function that
// refuses everything fails.
func TestSanitizeLabel(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"Living Room TV", "living-room-tv", true},
		{"Guest's_Phone.local", "guest-s-phone", true},
		{"--printer--", "printer", true},
		{"Büro-PC", "b-ro-pc", true},
		{"***", "", false},
		{"12345", "", false},
		{"WPAD", "", false},
		{"localhost", "", false},
		{"isatap", "", false},
		{"flintwall", "", false},
		{"flintwall2", "flintwall2", true},
		{"a.b.c", "a", true},
		{"", "", false},
	} {
		got, ok := SanitizeLabel(c.in, "flintwall")
		if got != c.want || ok != c.ok {
			t.Errorf("%q: %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	long := ""
	for i := 0; i < 70; i++ {
		long += "a"
	}
	if got, _ := SanitizeLabel(long+"-b", "x"); len(got) != 63 {
		t.Errorf("a long name is %d bytes", len(got))
	}
	if got, _ := SanitizeLabel(long[:62]+"-b", "x"); got != long[:62] {
		t.Errorf("truncation leaves a trailing dash: %q", got)
	}
}

func TestReverseNames(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("192.0.2.17")); got != "17.2.0.192.in-addr.arpa" {
		t.Error(got)
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); got != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" {
		t.Error(got)
	}
	if got := reverse64Zone(netip.MustParseAddr("2001:db8:0:100::5")); got != "0.0.1.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" {
		t.Error(got)
	}
	// Octet boundaries: a /24 or longer is its /24, a /22 is four /24s, a /16 is its /16.
	for p, want := range map[string][]string{
		"192.0.2.0/24":    {"2.0.192.in-addr.arpa"},
		"192.0.2.128/25":  {"2.0.192.in-addr.arpa"},
		"198.51.100.0/22": {"100.51.198.in-addr.arpa", "101.51.198.in-addr.arpa", "102.51.198.in-addr.arpa", "103.51.198.in-addr.arpa"},
		"10.1.0.0/16":     {"1.10.in-addr.arpa"},
	} {
		if got := reverseZones(netip.MustParsePrefix(p)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

func TestHostKeysTieFamilies(t *testing.T) {
	// A DUID-LL and a DUID-LLT carry the MAC a DHCPv4 lease has, which is what makes one host of them.
	v4 := hostKeys("02:00:00:aa:bb:cc", "", "01:02:00:00:aa:bb:cc")
	ll := hostKeys("", "00:03:00:01:02:00:00:aa:bb:cc", "")
	llt := hostKeys("", "00:01:00:01:2b:6e:47:35:02:00:00:aa:bb:cc", "")
	other := hostKeys("02:00:00:aa:bb:dd", "", "")
	for name, k := range map[string][]string{"ll": ll, "llt": llt} {
		if !intersects(v4, k) {
			t.Errorf("%s: %v does not meet %v", name, k, v4)
		}
	}
	if intersects(v4, other) {
		t.Error("two hosts are one")
	}
}

func TestNeighbourHoldAndCap(t *testing.T) {
	tr := newNeighTracker("")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	mac := "02:00:00:aa:bb:cc"
	tr.observe([]Neigh{{Addr: a("2001:db8::1"), MAC: mac}}, t0)
	tr.observe([]Neigh{{Addr: a("2001:db8::1"), MAC: mac}, {Addr: a("2001:db8::2"), MAC: mac}}, t0.Add(30*time.Minute))
	tr.observe([]Neigh{{Addr: a("2001:db8::1"), MAC: mac}, {Addr: a("2001:db8::2"), MAC: mac}, {Addr: a("2001:db8::3"), MAC: mac}}, t0.Add(40*time.Minute))
	all := map[string]bool{}
	for _, x := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
		all[neighKey(mac, x)] = true
	}
	hour := time.Hour
	if got := tr.eligible(mac, t0.Add(59*time.Minute), hour, 4, all, nil); len(got) != 0 {
		t.Errorf("before the hour: %v", got)
	}
	if got := tr.eligible(mac, t0.Add(61*time.Minute), hour, 4, all, nil); len(got) != 1 || got[0] != a("2001:db8::1") {
		t.Errorf("after the hour: %v", got)
	}
	// Everything past its hold, a cap of two: the longest-held two.
	got := tr.eligible(mac, t0.Add(3*time.Hour), hour, 2, all, nil)
	if len(got) != 2 || got[0] != a("2001:db8::1") || got[1] != a("2001:db8::2") {
		t.Errorf("capped: %v", got)
	}
	if got := tr.eligible(mac, t0.Add(3*time.Hour), hour, 3, all, nil); len(got) != 3 {
		t.Errorf("the cap raised: %v", got)
	}
	// An address named another way takes no place under the cap: the third comes in.
	got = tr.eligible(mac, t0.Add(3*time.Hour), hour, 2, all, map[netip.Addr]bool{a("2001:db8::1"): true})
	if len(got) != 2 || got[0] != a("2001:db8::2") || got[1] != a("2001:db8::3") {
		t.Errorf("one named by a lease: %v", got)
	}
	// One no longer in the table has no record, though it is remembered; the others are the control.
	some := map[string]bool{neighKey(mac, "2001:db8::2"): true, neighKey(mac, "2001:db8::3"): true}
	if got := tr.eligible(mac, t0.Add(3*time.Hour), hour, 4, some, nil); len(got) != 2 || got[0] != a("2001:db8::2") {
		t.Errorf("one gone from the table: %v", got)
	}
	if got := tr.eligible("02:00:00:aa:bb:dd", t0.Add(3*time.Hour), hour, 4, all, nil); len(got) != 0 {
		t.Errorf("another MAC: %v", got)
	}
	// Gone for longer than the hold: forgotten, and a return starts again.
	tr.forget(t0.Add(40*time.Minute+2*time.Hour), hour)
	if got := tr.eligible(mac, t0.Add(3*time.Hour), hour, 4, all, nil); len(got) != 0 {
		t.Errorf("forgotten: %v", got)
	}
}

// A host that shows a new global address every pass does not grow the tracker without bound. The
// newest addresses of each MAC are kept and another MAC's are not touched; the longest-held address that is
// still in the table survives, so what is eligible is unchanged. IPv6 addresses throughout: only IPv6 is tracked.
func TestNeighTrackerIsBoundedPerMAC(t *testing.T) {
	file := t.TempDir() + "/neigh.json"
	tr := newNeighTracker(file)
	mac, other := "02:00:00:aa:bb:cc", "02:00:00:aa:bb:dd"
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := netip.MustParseAddr
	keep := a("2001:db8::1")
	tr.observe([]Neigh{{Addr: keep, MAC: mac}, {Addr: a("2001:db8:1::1"), MAC: other}}, t0)
	for i := 0; i < 2*neighPerMAC; i++ {
		now := t0.Add(time.Duration(i+1) * time.Minute)
		tr.observe([]Neigh{{Addr: keep, MAC: mac}, {Addr: netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 2, byte(i >> 8), byte(i), 0, 0, 0, 0, 0, 0, 0, 1}), MAC: mac}}, now)
	}
	n, o := 0, 0
	for k := range tr.m {
		if strings.HasPrefix(k, mac+"|") {
			n++
		} else {
			o++
		}
	}
	if n != neighPerMAC || o != 1 {
		t.Errorf("tracked %d addresses of the busy MAC (want %d) and %d of the other (want 1)", n, neighPerMAC, o)
	}
	if _, ok := tr.m[neighKey(mac, keep.String())]; !ok {
		t.Error("the long-held address that is still in the table was evicted")
	}
	if b, err := os.ReadFile(file); err != nil || len(b) > 64<<10 {
		t.Errorf("the file is %d bytes (%v)", len(b), err)
	}
}
