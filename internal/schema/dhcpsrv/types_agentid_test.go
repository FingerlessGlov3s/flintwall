package dhcpsrv

import "testing"

// Hex that does not decode is an error, and not an empty id. Controls: text, and whole
// bytes of hex in either case.
func TestParseAgentID(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
		bad  bool
	}{
		{"eth1", "eth1", false}, {"0xabcd", "\xab\xcd", false}, {"0xABcd", "\xab\xcd", false},
		{"0xabc", "", true}, {"0xzz", "", true}, {"0x", "", true},
	} {
		got, err := ParseAgentID(c.in)
		if (err != nil) != c.bad || string(got) != c.want {
			t.Errorf("%q: %x, %v", c.in, got, err)
		}
	}
}
