package cli

import "testing"

// A-5441. A route's check shows as a flag in print: C while the controlling check is up, F while it is down and
// holds the route out. The controls: a route with no check, and one whose check has not answered, show neither.
// Both families read the same status field, so both are tried.
func TestPrintFlagsRouteCheck(t *testing.T) {
	cases := []struct {
		name string
		path string
		dst  string
		st   map[string]any
		want string
	}{
		{"v4 passing", "/ip/route", "198.51.100.0/24", map[string]any{"check-state": "up"}, "C"},
		{"v4 failing", "/ip/route", "198.51.100.0/24", map[string]any{"check-state": "down"}, "F"},
		{"v6 passing", "/ipv6/route", "2001:db8:1::/48", map[string]any{"check-state": "up"}, "C"},
		{"v6 failing", "/ipv6/route", "2001:db8:1::/48", map[string]any{"check-state": "down"}, "F"},
		{"v4 no check", "/ip/route", "198.51.100.0/24", map[string]any{"check-state": "none"}, ""},
		{"v6 no check", "/ipv6/route", "2001:db8:1::/48", map[string]any{"check-state": "none"}, ""},
		{"v6 unanswered", "/ipv6/route", "2001:db8:1::/48", map[string]any{"check-state": "unknown"}, ""},
		{"v4 status not read", "/ip/route", "198.51.100.0/24", nil, ""},
	}
	for _, c := range cases {
		o := &Object{Path: c.path, Kind: "collection", Key: "id"}
		r := effRow{ID: "0", Fields: map[string]effField{"dst-address": {Value: c.dst}}, Status: c.st}
		if got := flags(o, r); got != c.want {
			t.Errorf("%s: flags %q, want %q", c.name, got, c.want)
		}
	}
}
