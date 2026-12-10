package api_test

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"
)

// A-4261 (M8-1-FIELDS): ?view=status&fields= keeps the named status fields inside each row's status, as a list
// window asks for only the columns it shows. The expected values are each row's own /status, read apart. A name
// that is no status field is refused (fail closed), with a control that a real one is not. Links of the fake
// kernel; routes of both families.
func TestStatusListingFields(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	for _, dst := range []string{"198.51.100.0/24", "2001:db8:7::/48"} {
		if r := b.call("POST", "/rest/test/route", map[string]any{"dst": dst, "via": "tun0"}, ch(c)); r.status != http.StatusCreated {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	b.commit(c)
	type doc struct {
		Rows []struct {
			ID     string         `json:"id"`
			Status map[string]any `json:"status"`
		} `json:"rows"`
	}
	read := func(path string) doc {
		t.Helper()
		r := b.call("GET", path, nil, nil)
		if r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", path, r.status, r.body)
		}
		var d doc
		if err := json.Unmarshal(r.body, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	keys := func(m map[string]any) string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return strings.Join(ks, ",")
	}
	// The control: without fields, every status field (more than the one asked for below).
	all := read("/rest/test/link?view=status")
	if len(all.Rows) == 0 || len(all.Rows[0].Status) < 2 {
		t.Fatalf("control: the full listing has %+v", all.Rows)
	}
	cut := read("/rest/test/link?view=status&fields=ifindex,running")
	if len(cut.Rows) != len(all.Rows) {
		t.Fatalf("%d rows with fields, %d without", len(cut.Rows), len(all.Rows))
	}
	for _, row := range cut.Rows {
		if keys(row.Status) != "ifindex,running" {
			t.Errorf("%s: status %v, want ifindex and running only", row.ID, row.Status)
		}
		var own map[string]any
		json.Unmarshal(b.call("GET", "/rest/test/link/"+esc(row.ID)+"/status", nil, nil).body, &own)
		for k, v := range row.Status {
			if g, w := jsonText(v), jsonText(own[k]); g != w {
				t.Errorf("%s %s: %s, its own status says %s", row.ID, k, g, w)
			}
		}
	}
	routes := read("/rest/test/route?view=status&fields=active")
	if len(routes.Rows) < 2 {
		t.Fatalf("routes: %+v", routes.Rows)
	}
	for _, row := range routes.Rows {
		if keys(row.Status) != "active" {
			t.Errorf("route %s: status %v", row.ID, row.Status)
		}
	}
	if r := b.call("GET", "/rest/test/link?view=status&fields=ifindex,nonesuch", nil, nil); r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "nonesuch") {
		t.Errorf("a name that is no status field: %d %s", r.status, r.body)
	}
	// mtu is a field of a link, not a status field: still refused, as fields= here is about status.
	if r := b.call("GET", "/rest/test/link?view=status&fields=mtu", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("a config field's name: %d %s", r.status, r.body)
	}
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
