package api

import (
	"testing"

	"flintwall.org/flintwall/internal/paging"
)

// A view with more than 1,000 rows and no paging asked for is cut to 1,000; one with fewer is whole; one that
// asked for anything is left as asked; the route view is left whole (its refusal stands).
func TestCapViewRows(t *testing.T) {
	for _, c := range []struct {
		name string
		path string
		n    int
		q    paging.Query
		want int
	}{
		{"over, nothing asked", "/firewall/connection", 1001, paging.Query{}, 1000},
		{"exactly the default", "/firewall/connection", 1000, paging.Query{}, 0},
		{"under", "/firewall/connection", 3, paging.Query{}, 0},
		{"a limit asked", "/firewall/connection", 5000, paging.Query{Limit: 50}, 50},
		{"a sort asked, no limit", "/firewall/connection", 5000, paging.Query{Sort: "age"}, 1000},
		{"the IPv4 route view", "/ip/route", 5000, paging.Query{}, 0},
		{"the IPv6 route view", "/ipv6/route", 5000, paging.Query{}, 0},
		{"a view with no key is never cut", "/addon/view", 5000, paging.Query{}, 0},
	} {
		key := "id"
		if c.path == "/addon/view" {
			key = ""
		}
		if got := capViewRows(c.path, c.n, c.q, key).Limit; got != c.want {
			t.Errorf("%s: limit %d, want %d", c.name, got, c.want)
		}
	}
}
