package firewall

import "testing"

// The time match is days, hours or both, with a space between the two. Text the compiler would read
// as a wider window than was written is refused, each case worked out by hand.
func TestTimeMatchText(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		// Positive controls: what the catalogue documents.
		{"mon", true},
		{"mon,tue,wed,thu,fri", true},
		{"08:00-17:00", true},
		{"mon,fri 08:00-17:30", true},
		{"fri 22:00-02:00", true}, // past midnight, into the next day, as documented
		{"sun 00:00-23:59", true},
		// Days and hours run together: the compiler read these as every day, 00:08 to 17:00.
		{"mon08:00-17:00", false},
		{"mon,tue,wed,thu,fri08:00-17:00", false},
		// Not expressible, or not what it says.
		{"mon 08:00-08:00", false}, // empty or a full day, ambiguous
		{"mon 24:00-02:00", false},
		{"mon 08:00:30-17:00", false},
		{"mon 08:00-17:00 UTC", false},
		{"mon 08:00+0100-17:00", false},
		{"monday", false},
		{"Mon 08:00-17:00", false},
		{"mon  08:00-17:00", false},
		{" mon 08:00-17:00", false},
		{"mon 8:00-17:00", false},
		{"mon 08:00-", false},
		{"mon,", false},
		{"", true}, // unset is any time, as before
	} {
		_, err := timeMatch.Normalize(c.in)
		if (err == nil) != c.ok {
			t.Errorf("%q: error %v, wanted ok=%v", c.in, err, c.ok)
		}
	}
}
