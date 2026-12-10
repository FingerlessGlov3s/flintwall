package tool

import "testing"

// ping's own "ping: " is said once; a message without it gets it (the control).
func TestPingErrSaysThePrefixOnce(t *testing.T) {
	for in, want := range map[string]string{
		"ping: connect: Network unreachable": "ping: connect: Network unreachable",
		"connect: Network unreachable":       "ping: connect: Network unreachable",
		"":                                   "ping: ",
	} {
		if got := pingErr(in); got != want {
			t.Errorf("pingErr(%q) = %q, want %q", in, got, want)
		}
	}
}
