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

// A-5160: a row a subsystem or an addon made at run time is in the effective listing, and is read one by one by its
// id in the same view, with the owner who made it, so a window opened from the list can show it. The control is a row
// no layer has, which is still not found.
func TestEffectiveRowOfADynamicRowIsRead(t *testing.T) {
	const dyn = "dyn-route-1"
	b := newBoxWith(t, testbox.With{}, func(o *commit.Options) {
		o.Dynamic = func(*schema.Config, map[schema.PoolName]map[string]uint32, bool) schema.Layer {
			l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
			k := schema.RowKey{Path: fake.Route.Path, ID: dyn}
			v, err := schema.Prefix.Normalize("2001:db8:77::/48")
			if err != nil {
				t.Fatal(err)
			}
			l.Rows[k] = schema.NewRow(dyn, "").With("dst", v)
			l.RowOwners[k] = "addon:vpn-manager"
			return l
		}
	})
	b.baseConfig()
	list := b.call("GET", "/rest/test/route?view=effective", nil, nil)
	if list.status != http.StatusOK {
		t.Fatalf("%d %s", list.status, list.body)
	}
	var doc struct {
		Rows []struct {
			ID    string `json:"id"`
			Owner string `json:"owner"`
		} `json:"rows"`
	}
	json.Unmarshal(list.body, &doc)
	listed := false
	for _, r := range doc.Rows {
		listed = listed || (r.ID == dyn && r.Owner == "addon:vpn-manager")
	}
	if !listed {
		t.Fatalf("the listing does not show the dynamic row: %s", list.body)
	}
	one := b.call("GET", "/rest/test/route/"+dyn+"?view=effective", nil, nil)
	if one.status != http.StatusOK {
		t.Fatalf("the dynamic row's own read: %d %s", one.status, one.body)
	}
	var got struct {
		ID     string                    `json:"id"`
		Owner  string                    `json:"owner"`
		Fields map[string]map[string]any `json:"fields"`
	}
	json.Unmarshal(one.body, &got)
	if got.ID != dyn || got.Owner != "addon:vpn-manager" || got.Fields["dst"]["value"] != "2001:db8:77::/48" {
		t.Errorf("the dynamic row read as %s", one.body)
	}
	// An object with a key is listed by it, so a list opens the row by its key, and its status reads the same way.
	if byKey := b.call("GET", "/rest/test/route/"+esc("2001:db8:77::/48")+"?view=effective", nil, nil); byKey.status != http.StatusOK {
		t.Errorf("the dynamic row read by its key: %d %s", byKey.status, byKey.body)
	}
	if st := b.call("GET", "/rest/test/route/"+esc("2001:db8:77::/48")+"/status", nil, nil); st.status != http.StatusOK {
		t.Errorf("the dynamic row's status read by its key: %d %s", st.status, st.body)
	}
	if st := b.call("GET", "/rest/test/route/"+esc("2001:db8:78::/48")+"/status", nil, nil); st.status != http.StatusNotFound {
		t.Errorf("control, the status of a key no layer has: %d %s", st.status, st.body)
	}
	if r := b.call("GET", "/rest/test/route/no-such-row?view=effective", nil, nil); r.status != http.StatusNotFound {
		t.Errorf("control, a row no layer has: %d %s", r.status, r.body)
	}
}
