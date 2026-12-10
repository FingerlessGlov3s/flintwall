package dhcpsrv

import "testing"

// An integer option value is a plain decimal number, as Kea reads it: 010 is not eight,
// and what Kea would read differently is refused at the check. The plain numbers are the controls.
func TestOptionIntegerIsPlainDecimal(t *testing.T) {
	for _, s := range []string{"0", "10", "255", "1000"} {
		if err := checkScalar("uint16", s); err != nil {
			t.Errorf("control %q refused: %v", s, err)
		}
	}
	if err := checkScalar("int8", "-5"); err != nil {
		t.Errorf("control -5 refused: %v", err)
	}
	for _, s := range []string{"010", "0x10", "0b11", "1_000", "+5", "-0", "00", "-", "", "1e3", " 5"} {
		if err := checkScalar("uint16", s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if n, err := ParseDecimal("10"); err != nil || n != 10 {
		t.Errorf("10 read as %d, %v", n, err)
	}
}
