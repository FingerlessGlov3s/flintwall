package conf

import (
	"strings"
	"testing"
)

// An address written into the daemon's config as an unquoted word is parsed again, so text
// after the % cannot close the statement. The control is a real address with a real zone.
func TestBFDAddressCarriesOnlyAnAddressAndAZone(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"192.0.2.77", "192.0.2.77"},
		{"2001:db8::77", "2001:db8::77"},
		{"fe80::1%eth1", "fe80::1%eth1"},
	} {
		if got := bfdAddress(c.in); got != c.want {
			t.Errorf("control %q: %q", c.in, got)
		}
	}
	for _, bad := range []string{
		"fe80::1%a; } protocol static x { }; protocol bfd y {",
		"fe80::1%x\" ; accept ; #",
		"fe80::1%a\nb",
		"fe80::1%a\x1b[2J",
		"not an address; }",
	} {
		if got := bfdAddress(bad); strings.ContainsAny(got, ";{}\"\n\x1b") {
			t.Errorf("%q was written as %q", bad, got)
		}
	}
}
