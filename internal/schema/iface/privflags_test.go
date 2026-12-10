package iface

import "testing"

// NIC-PRIVFLAGS-1: a private flag is a name and on or off. The names are the driver's, so the
// schema takes any name a driver makes (letters, digits and a few marks, 31 long at most) and
// leaves the check against the driver to the commit. Each refusal has an accepted near miss.
func TestPrivFlagsFormat(t *testing.T) {
	r := reg(t)
	row := func(items ...string) []rowSpec {
		return []rowSpec{{Ethernet.Path, map[string]any{"default-name": "e0", "priv-flags": anySlice(items...)}}}
	}
	o := r.Object(Ethernet.Path)
	f := o.Field("priv-flags")
	if f == nil {
		t.Fatal("no priv-flags field")
	}
	for _, c := range []struct {
		item string
		ok   bool
	}{
		{"disable-fw-lldp=on", true},
		{"link-down-on-close=off", true},
		{"rx_cqe_compress=on", true},
		{"legacy-rx=yes", false},
		{"legacy-rx", false},
		{"=on", false},
		{"two words=on", false},
		{"a23456789012345678901234567890123=on", false},
	} {
		_, err := f.Type.Normalize([]any{c.item})
		if (err == nil) != c.ok {
			t.Errorf("%q: accepted=%v, want %v (%v)", c.item, err == nil, c.ok, err)
		}
	}
	if ps := problems(t, r, row("disable-fw-lldp=on", "legacy-rx=off")); has(ps, "E-ETH-PRIVFLAG") {
		t.Errorf("two different flags were refused as a repeat: %+v", ps)
	}
	if ps := problems(t, r, row("legacy-rx=on", "legacy-rx=off")); !has(ps, "E-ETH-PRIVFLAG") {
		t.Errorf("a flag set both ways wasn't refused: %+v", ps)
	}
}
