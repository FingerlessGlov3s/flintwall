package netdev

import "testing"

// A peer that had an endpoint written and now has none is removed and added again, as an
// update with no endpoint leaves the old one in the kernel. A peer that never had one, and one
// whose endpoint merely roamed, are left alone.
func TestPeerLosingItsEndpointIsAddedAgain(t *testing.T) {
	s := &WireGuard{}
	plan := func(from, to map[string]any) []string {
		d0, err := s.Desired(tunnelEffective(t, from))
		if err != nil {
			t.Fatal(err)
		}
		a := wgActualFrom(d0.(WGDesired))
		d1, err := s.Desired(tunnelEffective(t, to))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, op := range s.Plan(d1.(WGDesired), a) {
			act := op.Data.(wgAction)
			out = append(out, act.Do+" "+act.Pub)
		}
		return out
	}
	with := map[string]any{"endpoint-address": "198.51.100.7", "endpoint-port": 51820}
	with6 := map[string]any{"endpoint-address": "2001:db8::7", "endpoint-port": 51820}
	for name, c := range map[string]struct {
		from, to map[string]any
		want     string
	}{
		"responder set":                 {with, map[string]any{"endpoint-address": "198.51.100.7", "endpoint-port": 51820, "responder": true}, "peer-replace " + key(1)},
		"endpoint taken off":            {with, nil, "peer-replace " + key(1)},
		"responder set, v6":             {with6, map[string]any{"endpoint-address": "2001:db8::7", "endpoint-port": 51820, "responder": true}, "peer-replace " + key(1)},
		"endpoint off, v6":              {with6, nil, "peer-replace " + key(1)},
		"endpoint changed (control)":    {with, with6, "peer-update " + key(1)},
		"never had one (control)":       {nil, nil, ""},
		"responder from none (control)": {nil, map[string]any{"responder": true}, ""},
	} {
		got := plan(c.from, c.to)
		switch {
		case c.want == "" && len(got) != 0, c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s: plan %v, want %q", name, got, c.want)
		}
	}
}
