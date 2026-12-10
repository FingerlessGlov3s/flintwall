package dhcpd

import "testing"

// The raw value shown for an integer option is the one Kea sends: ten reads as 0a. A
// value Kea would read in another base shows nothing rather than a different number.
func TestRawValueIsDecimal(t *testing.T) {
	if got := RawValue("uint8", false, "10"); got != "0a" {
		t.Errorf("10: %q", got)
	}
	if got := RawValue("uint16", false, "1000"); got != "03e8" {
		t.Errorf("1000: %q", got)
	}
	if got := RawValue("uint8", false, "010"); got != "" {
		t.Errorf("010 shown as %q", got)
	}
}
