package netdev

import "testing"

func TestLinkOwner(t *testing.T) {
	ends := map[string]string{"ct1": "container/web"}
	for _, c := range []struct {
		name, kind string
		owned      bool
		want       string
	}{
		{"ct1", "veth", false, "container/web"},
		{"ct2", "veth", false, "external"}, // a host end no container names now
		{"eth0", "ethernet", false, "kernel"},
		{"eth0", "ethernet", true, "static"},
		{"br0", "bridge", true, "static"},
	} {
		if got := linkOwner(c.name, c.kind, c.owned, ends); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
