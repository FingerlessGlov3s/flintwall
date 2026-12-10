package schema

import "testing"

// v9Fields are the stored fields of each row of a path.
func v9Fields(t *testing.T, objects map[string]any, path string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range v7Rows(t, objects, path) {
		out = append(out, r["fields"].(map[string]any))
	}
	return out
}

const v9Old = `{
 "/ip/dhcp-client": [
  {"id": "01J0000000000000000000D001", "fields": {"interface": "wan0", "check-gateway": "01J0000000000000000000K001"}},
  {"id": "01J0000000000000000000D002", "fields": {"interface": "wan1"}}
 ],
 "/interface/pppoe-client": [
  {"id": "01J0000000000000000000P001", "fields": {"name": "ppp0", "interface": "wan2", "user": "u"}},
  {"id": "01J0000000000000000000P002", "fields": {"name": "ppp1", "interface": "wan3", "user": "u", "add-default-route": true}},
  {"id": "01J0000000000000000000P003", "fields": {"name": "ppp2", "interface": "wan4", "user": "u", "add-default-route": false}}
 ],
 "/interface/l2tp-client": [
  {"id": "01J0000000000000000000L001", "fields": {"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u"}}
 ],
 "/ip/route": [
  {"id": "01J0000000000000000000R001", "fields": {"dst-address": "0.0.0.0/0", "gateway": ["192.0.2.1"], "check-gateway": "icmp"}}
 ]
}`

// T-WANCHECK-1: the DHCP client's check-gateway is default-route-check, and an absent one stays absent (the
// control: the second client); a PPPoE client that never said add-default-route is pinned to false, since its
// default changed to yes, while one that said true or false keeps it; an L2TP client (whose default is still no)
// and a static route's own check-gateway are not touched.
func TestMigrateV9RenamesAndPins(t *testing.T) {
	objects := v7Doc(t, v9Old)
	if err := migrateV9(objects); err != nil {
		t.Fatal(err)
	}
	d := v9Fields(t, objects, "/ip/dhcp-client")
	if _, old := d[0]["check-gateway"]; old || d[0]["default-route-check"] != "01J0000000000000000000K001" {
		t.Errorf("the first client: %v", d[0])
	}
	if _, has := d[1]["default-route-check"]; has || len(d[1]) != 1 {
		t.Errorf("the second client gained a field: %v", d[1])
	}
	p := v9Fields(t, objects, "/interface/pppoe-client")
	for i, want := range []any{false, true, false} {
		if p[i]["add-default-route"] != want {
			t.Errorf("pppoe row %d: add-default-route %v, want %v", i, p[i]["add-default-route"], want)
		}
	}
	if _, has := v9Fields(t, objects, "/interface/l2tp-client")[0]["add-default-route"]; has {
		t.Error("an L2TP client was pinned")
	}
	if v9Fields(t, objects, "/ip/route")[0]["check-gateway"] != "icmp" {
		t.Error("a static route's check-gateway was renamed")
	}
	both := v7Doc(t, `{"/ip/dhcp-client": [{"id": "x", "fields": {"check-gateway": "a", "default-route-check": "b"}}]}`)
	if migrateV9(both) == nil {
		t.Error("both names set was accepted")
	}
}

func TestMigrateTextRowV9(t *testing.T) {
	d := map[string]string{"interface": "wan0", "check-gateway": "chk"}
	if err := MigrateTextRowV9("/ip/dhcp-client", d); err != nil || d["default-route-check"] != "chk" || d["check-gateway"] != "" || len(d) != 2 {
		t.Errorf("dhcp row: %v %v", d, err)
	}
	p := map[string]string{"name": "ppp0"}
	MigrateTextRowV9("/interface/pppoe-client", p)
	if p["add-default-route"] != "no" {
		t.Errorf("pppoe row not pinned: %v", p)
	}
	y := map[string]string{"add-default-route": "yes"}
	MigrateTextRowV9("/interface/pppoe-client", y)
	l := map[string]string{"name": "l2tp0"}
	MigrateTextRowV9("/interface/l2tp-client", l)
	if y["add-default-route"] != "yes" || len(l) != 1 {
		t.Errorf("controls: %v %v", y, l)
	}
}

// A candidate staged at version 8: the rename follows a set and an unset; a new PPPoE row is pinned (it was no when
// written); an edit of an existing row is not, or it would write over a stored yes.
func TestStagedV9(t *testing.T) {
	locate := func(id string) string {
		if id == "old" {
			return "/interface/pppoe-client"
		}
		return ""
	}
	out, err := MigrateStaged([]StagedChange{
		{Path: "/ip/dhcp-client", ID: "d", Set: map[string]any{"check-gateway": "k"}},
		{Path: "/ip/dhcp-client", ID: "d", Unset: []string{"check-gateway"}},
		{Path: "/interface/pppoe-client", ID: "new", Set: map[string]any{"name": "ppp9"}},
		{Path: "/interface/pppoe-client", ID: "old", Set: map[string]any{"user": "v"}},
		{Path: "/interface/pppoe-client", ID: "new2", Set: map[string]any{"add-default-route": true}},
	}, 8, locate)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Set["default-route-check"] != "k" || len(out[0].Set) != 1 || out[1].Unset[0] != "default-route-check" {
		t.Errorf("rename: %+v %+v", out[0], out[1])
	}
	if out[2].Set["add-default-route"] != false {
		t.Errorf("new row not pinned: %+v", out[2])
	}
	if _, has := out[3].Set["add-default-route"]; has {
		t.Errorf("an existing row's edit was pinned: %+v", out[3])
	}
	if out[4].Set["add-default-route"] != true {
		t.Errorf("an explicit yes was changed: %+v", out[4])
	}
}
