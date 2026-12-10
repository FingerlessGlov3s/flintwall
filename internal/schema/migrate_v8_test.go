package schema

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

const v8Old = `{
 "/routing/route": [
  {"id": "01J0000000000000000000R001", "fields": {"dst-address": "0.0.0.0/0", "gateway": ["198.51.100.1"], "distance": 5, "tos": 16}},
  {"id": "01J0000000000000000000R002", "fields": {"dst-address": "::/0", "gateway": ["fe80::1%wan0"], "route-pref": "high", "tos": 0, "kernel-scope": "auto"}},
  {"id": "01J0000000000000000000R003", "fields": {"dst-address": "203.0.113.0/24", "gateway": ["2001:db8::1%wan0"], "comment": "via an IPv6 next hop"}},
  {"id": "01J0000000000000000000R004", "fields": {"dst-address": "2001:db8:5::/48", "type": "blackhole", "realm": "2/5", "comment": "old"}},
  {"id": "01J0000000000000000000R005", "fields": {"dst-address": "192.0.2.128/25", "gateway": ["192.0.2.1"], "expires": "60s"}}
 ],
 "/system/trigger/condition": [
  {"id": "01J0000000000000000000C001", "fields": {"trigger": "t", "object": "/routing/route", "dst-address": "::/0", "via-interface": "wan0"}},
  {"id": "01J0000000000000000000C002", "fields": {"trigger": "t", "object": "/routing/route", "dst-address": "0.0.0.0/0", "via-interface": "wan0"}},
  {"id": "01J0000000000000000000C003", "fields": {"trigger": "t", "object": "/interface/pppoe-client/wan0", "state": "up"}}
 ],
 "/system/trigger/action": [
  {"id": "01J0000000000000000000T001", "fields": {"trigger": "t", "type": "disable", "when": "while-active", "object": "/routing/route/01J0000000000000000000R002"}},
  {"id": "01J0000000000000000000T002", "fields": {"trigger": "t", "type": "enable", "when": "while-active", "object": "/routing/route/01J0000000000000000000R005"}}
 ],
 "/system/user/group": [
  {"id": "01J0000000000000000000G001", "fields": {"name": "routes", "path-rules": ["/routing:read,write"]}},
  {"id": "01J0000000000000000000G002", "fields": {"name": "addrs", "path-rules": ["/ip:read,write"]}}
 ]
}`

// T-IPSPLIT-ROUTES: each route goes to its family's table by its destination, with its id and in its order; an
// IPv4 route by an IPv6 gateway is IPv4's; the other family's fields go, quietly when they said nothing and with a
// note otherwise; trigger conditions and actions follow; a group that could reach the routes still can, and one
// that could not (/ip) is not given them.
func TestMigrateV8MovesRoutesByFamily(t *testing.T) {
	objects := v7Doc(t, v8Old)
	if err := migrateV8(objects); err != nil {
		t.Fatal(err)
	}
	if _, ok := objects["/routing/route"]; ok {
		t.Error("the mixed table is still there")
	}
	ids := func(path string) []string {
		var out []string
		for _, r := range v7Rows(t, objects, path) {
			out = append(out, r["id"].(string))
		}
		return out
	}
	for path, want := range map[string][]string{
		"/ip/route":   {"01J0000000000000000000R001", "01J0000000000000000000R003", "01J0000000000000000000R005"},
		"/ipv6/route": {"01J0000000000000000000R002", "01J0000000000000000000R004"},
	} {
		if got := ids(path); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	r4, r6 := v7Rows(t, objects, "/ip/route"), v7Rows(t, objects, "/ipv6/route")
	if f := r4[0]["fields"].(map[string]any); f["tos"] != float64(16) || f["distance"] != float64(5) || f["comment"] != nil {
		t.Errorf("an IPv4 route lost a field or got a note: %v", f)
	}
	if f := r4[1]["fields"].(map[string]any); f["comment"] != "via an IPv6 next hop" || len(f["gateway"].([]any)) != 1 {
		t.Errorf("the route by an IPv6 next hop changed: %v", f)
	}
	// tos=0 and kernel-scope=auto said nothing on an IPv6 route, so they go with no note; route-pref stays.
	if f := r6[0]["fields"].(map[string]any); f["tos"] != nil || f["kernel-scope"] != nil || f["route-pref"] != "high" || f["comment"] != nil {
		t.Errorf("the IPv6 default: %v", f)
	}
	// realm on an IPv6 route and expires on an IPv4 one were refused at commit: dropped, and said so.
	if f := r6[1]["fields"].(map[string]any); f["realm"] != nil || !strings.HasPrefix(f["comment"].(string), FamilyNote) || !strings.Contains(f["comment"].(string), "realm=2/5") || !strings.HasSuffix(f["comment"].(string), "Its comment was: old") {
		t.Errorf("realm on an IPv6 route: %v", f)
	}
	if f := r4[2]["fields"].(map[string]any); f["expires"] != nil || !strings.Contains(f["comment"].(string), "expires=60s") {
		t.Errorf("expires on an IPv4 route: %v", f)
	}
	conds := v7Rows(t, objects, "/system/trigger/condition")
	for i, want := range []string{"/ipv6/route", "/ip/route", "/interface/pppoe-client/wan0"} {
		if got := conds[i]["fields"].(map[string]any)["object"]; got != want {
			t.Errorf("condition %d: object %v, want %s", i, got, want)
		}
	}
	acts := v7Rows(t, objects, "/system/trigger/action")
	for i, want := range []string{"/ipv6/route/01J0000000000000000000R002", "/ip/route/01J0000000000000000000R005"} {
		if got := acts[i]["fields"].(map[string]any)["object"]; got != want {
			t.Errorf("action %d: object %v, want %s", i, got, want)
		}
	}
	groups := v7Rows(t, objects, "/system/user/group")
	rules := func(i int) []string { return fieldStrings(groups[i]["fields"].(map[string]any)["path-rules"]) }
	for _, p := range []string{"/ip/route", "/ipv6/route"} {
		for _, verb := range []string{"read", "write"} {
			if !rulesAllow(rules(0), p, verb) {
				t.Errorf("the routes group lost %s on %s: %v", verb, p, rules(0))
			}
			if rulesAllow(rules(1), p, verb) {
				t.Errorf("the /ip group was given %s on %s: %v", verb, p, rules(1))
			}
		}
	}
	// Control: the /ip group keeps what it had.
	if !rulesAllow(rules(1), "/ip/address", "write") || !slices.Contains(rules(1), "/ip:read,write") {
		t.Errorf("the /ip group lost its own rule: %v", rules(1))
	}
	again := v7Doc(t, v8Old)
	if err := migrateV8(again); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, objects) {
		t.Error("the same old config read twice gave different rows")
	}
}

// A route whose destination does not parse stops the migration, naming the row.
func TestMigrateV8RefusesADamagedRoute(t *testing.T) {
	objects := v7Doc(t, `{"/routing/route": [{"id": "01J0000000000000000000R009", "fields": {"dst-address": "nonsense"}}]}`)
	err := migrateV8(objects)
	if err == nil || !strings.Contains(err.Error(), "01J0000000000000000000R009") {
		t.Fatalf("got %v", err)
	}
}

// A staged change to a route goes to its family's table by the destination it sets, or by where the row is now
// when it sets none; an unset of the other family's field is dropped; a trigger's staged object follows.
func TestMigrateStagedV8(t *testing.T) {
	locate := func(id string) string {
		if id == "01J0000000000000000000R002" {
			return "/ipv6/route"
		}
		return ""
	}
	in := []StagedChange{
		{Path: "/routing/route", ID: "01J0000000000000000000R001", Set: map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.1"}}},
		{Path: "/routing/route", ID: "01J0000000000000000000R002", Set: map[string]any{"distance": float64(7)}, Unset: []string{"tos", "route-pref"}},
		{Path: "/system/trigger/condition", ID: "01J0000000000000000000C001", Set: map[string]any{"object": "/routing/route", "dst-address": "::/0"}},
		{Path: "/system/trigger/action", ID: "01J0000000000000000000T001", Set: map[string]any{"object": "/routing/route/01J0000000000000000000R002"}},
	}
	out, err := MigrateStaged(in, 7, locate)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Path != "/ip/route" || out[1].Path != "/ipv6/route" {
		t.Errorf("paths: %s, %s", out[0].Path, out[1].Path)
	}
	if !reflect.DeepEqual(out[1].Unset, []string{"route-pref"}) {
		t.Errorf("the IPv6 route's unset: %v", out[1].Unset)
	}
	if out[2].Set["object"] != "/ipv6/route" || out[3].Set["object"] != "/ipv6/route/01J0000000000000000000R002" {
		t.Errorf("triggers: %v, %v", out[2].Set, out[3].Set)
	}
	if keys := StagedKeys("/routing/route", "x", 7); len(keys) != 3 || keys[1].Path != "/ip/route" || keys[2].Path != "/ipv6/route" {
		t.Errorf("staged keys: %v", keys)
	}
}
