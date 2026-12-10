package main

import "testing"

// Which commands change state, and so take the lock. trial runs for the whole trial and
// must not hold it, as keep and revert, which confirm that trial, would be refused.
func TestTakesLock(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"install", "x.fwi"}, true}, {[]string{"arm"}, true}, {[]string{"cancel"}, true},
		{[]string{"keep"}, true}, {[]string{"revert"}, true}, {[]string{"boot-report"}, true}, {[]string{"retain", "3"}, true},
		{[]string{"be", "activate", "x"}, true}, {[]string{"be", "remove", "x"}, true}, {[]string{"be", "pin", "x"}, true}, {[]string{"be", "unpin", "x"}, true},
		{[]string{"status"}, false}, {[]string{"verify", "x"}, false}, {[]string{"be", "list"}, false}, {[]string{"trial"}, false},
		{[]string{"be"}, false}, {nil, false},
	} {
		if got := takesLock(c.args); got != c.want {
			t.Errorf("%v: %v, want %v", c.args, got, c.want)
		}
	}
}
