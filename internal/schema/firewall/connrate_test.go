package firewall

import "testing"

// A rate's text: a number a second or a minute, with a burst or one unit's worth; the rest isn't one.
func TestParseConnRate(t *testing.T) {
	for _, c := range []struct {
		in           string
		n, burst     int
		unit         string
		ok           bool
		perSecond100 int
	}{
		{"50/second:500", 50, 500, "second", true, 5000},
		{"50/second", 50, 50, "second", true, 5000},
		{"600/minute", 600, 600, "minute", true, 1000},
		{"auto", 0, 0, "", false, 0},
		{"off", 0, 0, "", false, 0},
		{"none", 0, 0, "", false, 0},
		{"5/hour", 0, 0, "", false, 0},
		{"0/second", 0, 0, "", false, 0},
		{"5/second:0", 0, 0, "", false, 0},
	} {
		n, unit, burst, ok := ParseConnRate(c.in)
		if n != c.n || unit != c.unit || burst != c.burst || ok != c.ok {
			t.Errorf("%s: %d %s %d %v, wanted %d %s %d %v", c.in, n, unit, burst, ok, c.n, c.unit, c.burst, c.ok)
		}
		if ok {
			r := ConnRate{ConnLimit: ConnLimit{Count: n}, Unit: unit, Burst: burst}
			if got := int(r.PerSecond()*100 + 0.5); got != c.perSecond100 {
				t.Errorf("%s: %d hundredths a second, wanted %d", c.in, got, c.perSecond100)
			}
		}
	}
	if _, _, _, ok := ParseConnRate(DefaultWANConnRate); !ok {
		t.Errorf("the default %q doesn't parse", DefaultWANConnRate)
	}
}
