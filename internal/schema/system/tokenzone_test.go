package system_test

import (
	"net"
	"net/netip"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// fakeHost is a host with eth0 (index 2) and eth1 (index 3), so no test needs a real interface.
func fakeHost(zone string) (int, bool) {
	switch zone {
	case "eth0", "2":
		return 2, true
	case "eth1", "3":
		return 3, true
	}
	return 0, false
}

// A-5650: a link-local source reaches the core zoned by interface index (fe80::1234%2) while the
// allowed-from entry names the interface (fe80::1234/128%eth0). Each case reads the verdict from the
// matcher with the entry written the way the catalogue asks, and every refusal has its control beside it.
func TestSourceMatchesZoneByNameOrIndex(t *testing.T) {
	for _, c := range []struct {
		name  string
		src   string
		entry string
		want  bool
	}{
		{"index source, name entry (the real box)", "fe80::1234%2", "fe80::1234/128%eth0", true},
		{"name source, index entry", "fe80::1234%eth0", "fe80::1234/128%2", true},
		{"name against the same name", "fe80::1234%eth0", "fe80::1234/128%eth0", true},
		{"index against the same index", "fe80::1234%2", "fe80::1234/128%2", true},
		{"a /64 entry by name, index source", "fe80::abcd:1%2", "fe80::/64%eth0", true},
		{"control: another interface by index", "fe80::1234%3", "fe80::1234/128%eth0", false},
		{"control: another interface by name", "fe80::1234%eth1", "fe80::1234/128%eth0", false},
		{"control: another interface, name against index", "fe80::1234%eth1", "fe80::1234/128%2", false},
		{"control: another address on the right interface", "fe80::9999%2", "fe80::1234/128%eth0", false},
		{"an entry naming no interface here", "fe80::1234%2", "fe80::1234/128%nope0", false},
		{"a source zoned by no interface here", "fe80::1234%9", "fe80::1234/128%eth0", false},
		{"a source with no zone, against a zoned entry", "fe80::1234", "fe80::1234/128%eth0", false},
		{"a global IPv6 source with a zone, against a link-local entry", "2001:db8::1234%2", "fe80::/10%eth0", false},
		{"a global IPv6 source with a zone, against a global entry kept", "2001:db8::1234%2", "2001:db8::/32", true},
		{"a global IPv6 source with a zone, against a zoned entry that would contain it", "2001:db8::1%2", "::/0%eth0", false},
		{"IPv4 against an IPv4 entry (control)", "192.0.2.10", "192.0.2.0/24", true},
		{"IPv4-mapped against an IPv4 entry (control)", "::ffff:192.0.2.10", "192.0.2.0/24", true},
		{"IPv4 outside the entry (control)", "198.51.100.10", "192.0.2.0/24", false},
		{"an unzoned global entry keeps matching a zoned source", "2001:db8::5%eth0", "2001:db8::/32", true},
	} {
		src, err := netip.ParseAddr(c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := system.SourceMatchesWith(src, []string{c.entry}, fakeHost); got != c.want {
			t.Errorf("%s: %s against %s: got %v, want %v", c.name, c.src, c.entry, got, c.want)
		}
	}
}

// With no way to resolve a zone, only identical text is the same interface: a lookup that fails closes the match.
func TestSameZoneFailsClosed(t *testing.T) {
	if !system.SameZone("eth0", "2", fakeHost) || system.SameZone("nope0", "nope0", fakeHost) {
		t.Error("control: a known zone is the same by name and index; an unknown name is never the same, even as itself")
	}
	for _, c := range [][2]string{{"eth0", "2"}, {"2", "eth0"}, {"", "eth0"}, {"eth0", ""}, {"", ""}} {
		if system.SameZone(c[0], c[1], nil) {
			t.Errorf("%q and %q matched with no resolver", c[0], c[1])
		}
		if c[0] != "" && c[1] != "" && c[0] != c[1] && !system.SameZone(c[0], c[1], fakeHost) {
			t.Errorf("control: %q and %q are the same interface on the fake host", c[0], c[1])
		}
	}
	if system.SameZone("nope0", "nope1", fakeHost) {
		t.Error("two unknown names matched")
	}
}

// The host's own lookup resolves a real interface by name and by index to one interface, and refuses a name that is none.
func TestHostZoneResolvesARealInterface(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Fatalf("no interfaces to read: %v", err)
	}
	ifi := ifs[0]
	byName, ok1 := system.HostZone(ifi.Name)
	byIndex, ok2 := system.HostZone(strconv.Itoa(ifi.Index))
	if !ok1 || !ok2 || byName != ifi.Index || byIndex != ifi.Index {
		t.Errorf("%s (index %d): by name %d %v, by index %d %v", ifi.Name, ifi.Index, byName, ok1, byIndex, ok2)
	}
	if _, ok := system.HostZone("fw-no-such-if0"); ok {
		t.Error("control: an unknown name resolved")
	}
}
