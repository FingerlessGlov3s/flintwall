package api_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"flintwall.org/flintwall/internal/api"
)

// A-2930: GET /rest/<path>?view=status answers every running row's status in one
// request, each the same as that row's own /status. The expected answers are the per-row
// endpoint's, read separately. Routes of both families.
func TestStatusListingMatchesEachRow(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	for _, dst := range []string{"198.51.100.0/24", "2001:db8:7::/48"} {
		if r := b.call("POST", "/rest/test/route", map[string]any{"dst": dst, "via": "tun0"}, ch(c)); r.status != http.StatusCreated {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	b.commit(c)
	for _, path := range []string{"/rest/test/route", "/rest/test/link"} {
		r := b.call("GET", path+"?view=status", nil, nil)
		if r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", path, r.status, r.body)
		}
		var doc struct {
			Rows []struct {
				ID       string          `json:"id"`
				Status   map[string]any  `json:"status"`
				Problems json.RawMessage `json:"problems"`
			} `json:"rows"`
		}
		if err := json.Unmarshal(r.body, &doc); err != nil {
			t.Fatal(err)
		}
		var list struct {
			Rows []struct {
				ID string `json:"id"`
			} `json:"rows"`
		}
		json.Unmarshal(b.call("GET", path, nil, nil).body, &list)
		if len(list.Rows) == 0 || len(doc.Rows) != len(list.Rows) {
			t.Fatalf("%s: %d status rows for %d rows", path, len(doc.Rows), len(list.Rows))
		}
		for i, row := range doc.Rows {
			if row.ID != list.Rows[i].ID {
				t.Errorf("%s: row %d is %s, the listing's is %s", path, i, row.ID, list.Rows[i].ID)
			}
			one := b.call("GET", path+"/"+esc(row.ID)+"/status", nil, nil)
			var want map[string]any
			json.Unmarshal(one.body, &want)
			if one.status != http.StatusOK || row.Problems != nil || !reflect.DeepEqual(row.Status, want) {
				t.Errorf("%s %s: %v (%s), its own status %d %v", path, row.ID, row.Status, row.Problems, one.status, want)
			}
		}
	}
}

// The listing is refused where a row's status is: a path the group can't read (control: a path
// it can), and with a candidate named, as status is of the running config and a candidate's rows
// have none.
func TestStatusListingRefusals(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	if r := b.call("GET", "/rest/test/route?view=status", nil, hdr{"X-Test-Deny-Path": "/test/route"}); r.status != http.StatusForbidden {
		t.Errorf("a path the group can't read: %d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/test/route?view=status", nil, hdr{"X-Test-Deny-Path": "/test/link"}); r.status != http.StatusOK {
		t.Errorf("control, a path the group can read: %d %s", r.status, r.body)
	}
	c := b.candidate("alice")
	if r := b.call("GET", "/rest/test/route?view=status", nil, hdr{api.HeaderCandidate: c}); r.status != http.StatusBadRequest {
		t.Errorf("with a candidate: %d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/test/route?view=effective", nil, hdr{api.HeaderCandidate: c}); r.status != http.StatusOK {
		t.Errorf("control, the effective view of a candidate: %d %s", r.status, r.body)
	}
}
