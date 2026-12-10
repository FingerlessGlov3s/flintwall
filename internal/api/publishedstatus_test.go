package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// A-5261: a row a subsystem made (a lease's address, as the DHCP client names its rows, an addon's route) says in its
// status that it is dynamic and whose it is, in the listing and on its own. The subsystem's status says "dynamic no,
// owner static" of such a row when the kernel holds it as its own; the core's knowledge of who published it wins. The
// controls are a row of the configuration, which stays static, and a published row of the other family.
func TestStatusOfAPublishedRowSaysItIsDynamic(t *testing.T) {
	owners := map[string]string{"dyn-v4": "/ip/dhcp-client eth1", "dyn-v6": "addon:vpn-manager"}
	dsts := map[string]string{"dyn-v4": "198.51.100.64/26", "dyn-v6": "2001:db8:77::/48"}
	b := newBoxWith(t, testbox.With{}, func(o *commit.Options) {
		o.Dynamic = func(*schema.Config, map[schema.PoolName]map[string]uint32, bool) schema.Layer {
			l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
			for id, dst := range dsts {
				k := schema.RowKey{Path: fake.Route.Path, ID: id}
				v, err := schema.Prefix.Normalize(dst)
				if err != nil {
					t.Fatal(err)
				}
				l.Rows[k] = schema.NewRow(id, "").With("dst", v)
				l.RowOwners[k] = owners[id]
			}
			return l
		}
	})
	b.baseConfig()
	read := func(sel string) map[string]any {
		t.Helper()
		r := b.call("GET", "/rest/test/route/"+esc(sel)+"/status", nil, nil)
		if r.status != http.StatusOK {
			t.Fatalf("status of %s: %d %s", sel, r.status, r.body)
		}
		var st map[string]any
		if err := json.Unmarshal(r.body, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	for id, dst := range dsts {
		st := read(dst)
		if st["dynamic"] != true || st["owner"] != owners[id] {
			t.Errorf("%s: status says dynamic %v owner %v, want true and %q", dst, st["dynamic"], st["owner"], owners[id])
		}
	}
	// In the listing too: the owner column and the dynamic flag come from there.
	list := b.call("GET", "/rest/test/route?view=status", nil, nil)
	if list.status != http.StatusOK {
		t.Fatalf("%d %s", list.status, list.body)
	}
	var doc struct {
		Rows []struct {
			ID     string         `json:"id"`
			Status map[string]any `json:"status"`
		} `json:"rows"`
	}
	json.Unmarshal(list.body, &doc)
	seen := 0
	for _, r := range doc.Rows {
		if want, ok := owners[r.ID]; ok {
			seen++
			if r.Status["dynamic"] != true || r.Status["owner"] != want {
				t.Errorf("listing, %s: %v", r.ID, r.Status)
			}
		}
	}
	if seen != 2 {
		t.Errorf("the listing held %d of the 2 published rows: %s", seen, list.body)
	}
	// The control: a route of the configuration is not dynamic and is its own.
	st := read("2001:db8:1::/48")
	if st["dynamic"] != false || st["owner"] != "static" {
		t.Errorf("a row of the configuration: dynamic %v owner %v, want false and static", st["dynamic"], st["owner"])
	}
}
