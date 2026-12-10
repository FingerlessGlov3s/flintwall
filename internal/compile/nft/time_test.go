package nft

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A row's time is the box's local time, written as the UTC day and hours the kernel compares. The
// expected lines are worked out by hand from the zone's offset (A-117).
func TestTimeIsWrittenInUTC(t *testing.T) {
	at := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		v    string
		off  int
		want []string
	}{
		{"mon 08:00-17:00", 3600, []string{`meta day "Monday" meta hour "07:00:00"-"15:59:59"`}},
		{"mon 00:30-02:00", 3600, []string{`meta day "Sunday" meta hour "23:30:00"-"23:59:59"`, `meta day "Monday" meta hour "00:00:00"-"00:59:59"`}},
		{"fri 22:00-02:00", 0, []string{`meta day "Friday" meta hour "22:00:00"-"23:59:59"`, `meta day "Saturday" meta hour "00:00:00"-"01:59:59"`}},
		{"sun", -5 * 3600, []string{`meta day "Sunday" meta hour "05:00:00"-"23:59:59"`, `meta day "Monday" meta hour "00:00:00"-"04:59:59"`}},
		{"sat", 0, []string{`meta day "Saturday"`}},
	} {
		o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "time": c.v, "name": "r"}), func(in *Input) {
			in.Zone, in.Now = time.FixedZone("Z", c.off), at
		})
		var got []string
		for _, l := range strings.Split(chain(t, o, "pair_LAN.WAN"), "\n") {
			if i := strings.Index(l, "meta day"); i >= 0 && strings.Contains(l, " accept ") {
				m := l[i:]
				m = m[:strings.Index(m, " counter")]
				got = append(got, m)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q at %+d: %q, wanted %q", c.v, c.off, got, c.want)
		}
		if o.TZOffset != c.off || !o.TimeRows {
			t.Errorf("%q: the offset it was written for is %d, %v", c.v, o.TZOffset, o.TimeRows)
		}
	}
}

// Text the compiler can't read exactly is refused, and the rule that carries it matches nothing,
// rather than becoming a wider window than was written. Positive controls: the same days
// and hours with the space between them compile to the window that was written.
func TestTimeUnreadableMatchesNothing(t *testing.T) {
	for _, v := range []string{"mon08:00-17:00", "mon,tue,wed,thu,fri08:00-17:00", "mon 08:00-08:00", "mon 24:00-02:00", "mon 08:00:30-17:00", "funday", "mon 08:00-17:00 UTC", "08:00"} {
		c := &compiler{out: &Output{}}
		alts, why := c.timeAlts(v)
		if why == "" || len(alts) != 0 {
			t.Errorf("%q: alternatives %q, reason %q; wanted a refusal", v, alts, why)
		}
	}
	c := &compiler{out: &Output{}}
	alts, why := c.timeAlts("mon,tue 08:00-17:00")
	want := []string{`meta day "Monday" meta hour "08:00:00"-"16:59:59"`, `meta day "Tuesday" meta hour "08:00:00"-"16:59:59"`}
	if why != "" || !slices.Equal(alts, want) {
		t.Errorf("control: %q %q, wanted %q", alts, why, want)
	}
}
