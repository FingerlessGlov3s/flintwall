package api

import (
	"net/http/httptest"
	"testing"
)

// ListParams checks the paging parameters of the audit and history routes. A limit over the
// maximum is clamped to it; one at or under it stays; none means the route's default (the
// history route's is no limit, the audit route's is 200, and a limit of 0 asked for is no limit only
// where the default is).
func TestListParams(t *testing.T) {
	cases := []struct {
		q        string
		def      int
		after    int64
		limit    int
		badField string
		wantOK   bool
	}{
		{"", 0, 0, 0, "", true},
		{"after=5&limit=7", 0, 5, 7, "", true},
		{"limit=10000", 0, 0, 10000, "", true},
		{"limit=10001", 0, 0, maxListLimit, "", true},
		{"limit=99999999999", 0, 0, maxListLimit, "", true},
		{"after=x", 0, 0, 0, "after", false},
		{"after=-1", 0, 0, 0, "after", false},
		{"limit=-1", 0, 0, 0, "limit", false},
		{"limit=0x10", 0, 0, 0, "limit", false},
		// The audit route: no limit, and a limit of 0, are the default and never the whole log.
		{"", defaultAuditLimit, 0, defaultAuditLimit, "", true},
		{"limit=0", defaultAuditLimit, 0, defaultAuditLimit, "", true},
		{"after=9", defaultAuditLimit, 9, defaultAuditLimit, "", true},
		{"limit=5", defaultAuditLimit, 0, 5, "", true},
		{"limit=99999999999", defaultAuditLimit, 0, maxListLimit, "", true},
		{"limit=x", defaultAuditLimit, 0, 0, "limit", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/rest/audit?"+c.q, nil)
		after, limit, bad := listParams(r, c.def)
		if (bad == "") != c.wantOK || bad != c.badField {
			t.Errorf("%q: bad = %q", c.q, bad)
			continue
		}
		if c.wantOK && (after != c.after || limit != c.limit) {
			t.Errorf("%q (default %d): after %d limit %d, want %d %d", c.q, c.def, after, limit, c.after, c.limit)
		}
	}
}
