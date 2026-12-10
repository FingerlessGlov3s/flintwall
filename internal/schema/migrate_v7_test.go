package schema

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// v7Doc is an old config's objects, as decoded JSON.
func v7Doc(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func v7Rows(t *testing.T, objects map[string]any, path string) []map[string]any {
	t.Helper()
	rows, err := rowList(objects, path)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

const v7Old = `{
 "/ip/address": [
  {"id": "01J0000000000000000000A001", "fields": {"address": "192.0.2.1/24", "interface": "lan0", "broadcast": "192.0.2.255"}},
  {"id": "01J0000000000000000000A002", "fields": {"address": "2001:db8:1::1/64", "interface": "lan0", "no-dad": true, "from-pool": "isp"}},
  {"id": "01J0000000000000000000A003", "fields": {"address": "198.51.100.2", "interface": "wan0"}},
  {"id": "01J0000000000000000000A004", "fields": {"address": "2001:db8:ff::2", "interface": "wan0", "comment": "uplink"}}
 ],
 "/ip/neighbor": [
  {"id": "01J0000000000000000000N001", "fields": {"address": "2001:db8:1::10", "interface": "lan0", "router": true, "mac-address": "02:00:00:00:00:10"}},
  {"id": "01J0000000000000000000N002", "fields": {"address": "192.0.2.10", "interface": "lan0", "mac-address": "02:00:00:00:00:10"}}
 ]
}`

// T-IPSPLIT-MOVE: each address and neighbour row goes to its family's table with its id, in its order; IPv4's
// stay, IPv6's move; reading the same old config again gives the same rows.
func TestMigrateV7MovesRowsByFamily(t *testing.T) {
	objects := v7Doc(t, v7Old)
	if err := migrateV7(objects); err != nil {
		t.Fatal(err)
	}
	ids := func(path string) []string {
		var out []string
		for _, r := range v7Rows(t, objects, path) {
			out = append(out, r["id"].(string))
		}
		return out
	}
	for path, want := range map[string][]string{
		"/ip/address":    {"01J0000000000000000000A001", "01J0000000000000000000A003"},
		"/ipv6/address":  {"01J0000000000000000000A002", "01J0000000000000000000A004"},
		"/ip/neighbor":   {"01J0000000000000000000N002"},
		"/ipv6/neighbor": {"01J0000000000000000000N001"},
	} {
		if got := ids(path); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	// Every field of each row is as it was: nothing of a well-formed row is dropped or noted.
	v6 := v7Rows(t, objects, "/ipv6/address")
	if f := v6[0]["fields"].(map[string]any); f["from-pool"] != "isp" || f["no-dad"] != true || f["comment"] != nil {
		t.Errorf("an IPv6 address lost a field: %v", f)
	}
	if f := v6[1]["fields"].(map[string]any); f["comment"] != "uplink" {
		t.Errorf("a comment was changed: %v", f)
	}
	if f := v7Rows(t, objects, "/ip/address")[0]["fields"].(map[string]any); f["broadcast"] != "192.0.2.255" {
		t.Errorf("an IPv4 address lost a field: %v", f)
	}
	if f := v7Rows(t, objects, "/ipv6/neighbor")[0]["fields"].(map[string]any); f["router"] != true {
		t.Errorf("an IPv6 neighbour lost router: %v", f)
	}
	again := v7Doc(t, v7Old)
	if err := migrateV7(again); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, objects) {
		t.Errorf("a second read gives other rows")
	}
}

// T-IPSPLIT-DROP: a field that cannot be on the new table (only an old snapshot can hold one) is dropped and the
// comment says so; a row with none keeps its comment (the near miss).
func TestMigrateV7DropsNeverEffectiveFields(t *testing.T) {
	objects := v7Doc(t, `{"/ip/address": [
  {"id": "01J0000000000000000000A001", "fields": {"address": "2001:db8::1/64", "interface": "lan0", "broadcast": "auto", "label": "lan0:x", "comment": "mine"}},
  {"id": "01J0000000000000000000A002", "fields": {"address": "192.0.2.1/24", "interface": "lan0", "eui-64": true}},
  {"id": "01J0000000000000000000A003", "fields": {"address": "192.0.2.2/24", "interface": "lan0", "comment": "kept"}}],
 "/ip/neighbor": [{"id": "01J0000000000000000000N001", "fields": {"address": "192.0.2.9", "interface": "lan0", "router": true}}]}`)
	if err := migrateV7(objects); err != nil {
		t.Fatal(err)
	}
	f6 := v7Rows(t, objects, "/ipv6/address")[0]["fields"].(map[string]any)
	if _, ok := f6["broadcast"]; ok || f6["label"] != nil {
		t.Errorf("IPv4 fields stayed on an IPv6 address: %v", f6)
	}
	c := f6["comment"].(string)
	if !strings.HasPrefix(c, FamilyNote) || !strings.Contains(c, "label=lan0:x") || !strings.Contains(c, "Its comment was: mine") {
		t.Errorf("the comment doesn't say what was dropped: %q", c)
	}
	v4 := v7Rows(t, objects, "/ip/address")
	if f := v4[0]["fields"].(map[string]any); f["eui-64"] != nil || !strings.Contains(f["comment"].(string), "eui-64=true") {
		t.Errorf("an IPv6 field stayed on an IPv4 address, or wasn't said: %v", f)
	}
	if f := v4[1]["fields"].(map[string]any); f["comment"] != "kept" {
		t.Errorf("a row with nothing dropped had its comment changed: %v", f)
	}
	if f := v7Rows(t, objects, "/ip/neighbor")[0]["fields"].(map[string]any); f["router"] != nil || !strings.HasPrefix(f["comment"].(string), FamilyNote) {
		t.Errorf("router stayed on an IPv4 neighbour: %v", f)
	}
}

// A row whose address isn't an address of either family stops the migration, naming the row.
func TestMigrateV7RefusesAnAddressOfNoFamily(t *testing.T) {
	objects := v7Doc(t, `{"/ip/address": [{"id": "01J0000000000000000000A001", "fields": {"address": "lan0-addr", "interface": "lan0"}}]}`)
	err := migrateV7(objects)
	if err == nil || !strings.Contains(err.Error(), "01J0000000000000000000A001") {
		t.Fatalf("got %v", err)
	}
	// The control: a well-formed one of each family is no error.
	if err := migrateV7(v7Doc(t, v7Old)); err != nil {
		t.Fatal(err)
	}
}

// T-IPSPLIT-SETTINGS: every field of the old settings goes where the map says, the both-family ones into both
// tables, an unset one into neither.
func TestMigrateV7SplitsSettings(t *testing.T) {
	objects := v7Doc(t, `{
 "/ip/settings": [{"id": "singleton", "fields": {"ipv4-forward": false, "ipv6-forward": true, "accept-source-route": true,
   "ipv6-hop-limit": 60, "icmp-ipv6-rate-limit": 50, "ipv4-frag-time": 20, "rp-filter": "strict", "management-from": "config",
   "ipv6-neighbor-gc-thresh1": 10, "tcp-syncookies": "force"}}],
 "/ip/settings/interface": [
  {"id": "01J0000000000000000000S001", "fields": {"interface": "lan0", "rp-filter": "strict", "accept-ra": "2", "ipv6-mtu": 1400,
    "forwarding": "no", "arp-timeout": "45s", "domain": "lan.example.org", "routed-prefix": ["203.0.113.0/27", "2001:db8:6::/48"],
    "return-path": "same-interface", "stable-secret": "secret:01J0000000000000000000K001", "comment": "c", "disabled": true}},
  {"id": "01J0000000000000000000S002", "fields": {"interface": "wan0", "accept-ra": "2"}},
  {"id": "01J0000000000000000000S003", "fields": {"interface": "dmz0", "arp-ignore": "1"}}
 ]}`)
	if err := migrateV7(objects); err != nil {
		t.Fatal(err)
	}
	fields := func(path string, i int) map[string]any {
		return v7Rows(t, objects, path)[i]["fields"].(map[string]any)
	}
	want4 := map[string]any{"forward": false, "accept-source-route": true, "ipv4-frag-time": nil, "frag-time": 20.0, "rp-filter": "strict",
		"management-from": "config", "tcp-syncookies": "force"}
	want6 := map[string]any{"forward": true, "accept-source-route": true, "hop-limit": 60.0, "icmp-rate-limit": 50.0, "neighbor-gc-thresh1": 10.0}
	g4, g6 := fields("/ip/settings", 0), fields("/ipv6/settings", 0)
	for k, v := range want4 {
		if !reflect.DeepEqual(g4[k], v) {
			t.Errorf("/ip/settings %s = %v, want %v", k, g4[k], v)
		}
	}
	if !reflect.DeepEqual(g6, want6) {
		t.Errorf("/ipv6/settings = %v, want %v", g6, want6)
	}
	if id := v7Rows(t, objects, "/ipv6/settings")[0]["id"]; id != "singleton" {
		t.Errorf("the IPv6 settings row is %v", id)
	}
	rows6 := v7Rows(t, objects, "/ipv6/settings/interface")
	if len(rows6) != 2 {
		t.Fatalf("IPv6 per-interface rows: %v", rows6)
	}
	if rows6[0]["id"] != V7SplitID("01J0000000000000000000S001") || rows6[1]["id"] != V7SplitID("01J0000000000000000000S002") {
		t.Errorf("the IPv6 rows' ids aren't made from the old rows': %v %v", rows6[0]["id"], rows6[1]["id"])
	}
	lan4 := fields("/ip/settings/interface", 0)
	lan6 := rows6[0]["fields"].(map[string]any)
	for k, v := range map[string]any{"interface": "lan0", "rp-filter": "strict", "forwarding": "no", "arp-timeout": "45s", "domain": "lan.example.org",
		"routed-prefix": []any{"203.0.113.0/27"}, "return-path": "same-interface", "comment": "c", "disabled": true} {
		if !reflect.DeepEqual(lan4[k], v) {
			t.Errorf("lan0's IPv4 %s = %v, want %v", k, lan4[k], v)
		}
	}
	for _, k := range []string{"accept-ra", "ipv6-mtu", "mtu", "stable-secret"} {
		if _, ok := lan4[k]; ok {
			t.Errorf("lan0's IPv4 row has %s", k)
		}
	}
	for k, v := range map[string]any{"interface": "lan0", "accept-ra": "2", "mtu": 1400.0, "forwarding": "no", "neighbor-timeout": "45s",
		"domain": "lan.example.org", "routed-prefix": []any{"2001:db8:6::/48"}, "return-path": "same-interface",
		"stable-secret": "secret:01J0000000000000000000K001", "comment": "c", "disabled": true} {
		if !reflect.DeepEqual(lan6[k], v) {
			t.Errorf("lan0's IPv6 %s = %v, want %v", k, lan6[k], v)
		}
	}
	for _, k := range []string{"rp-filter", "arp-timeout", "ipv6-mtu"} {
		if _, ok := lan6[k]; ok {
			t.Errorf("lan0's IPv6 row has %s", k)
		}
	}
	// An IPv6-only row leaves its IPv4 row as the interface alone, with the old id; an IPv4-only row gets no IPv6 row.
	if w := fields("/ip/settings/interface", 1); !reflect.DeepEqual(w, map[string]any{"interface": "wan0"}) {
		t.Errorf("wan0's IPv4 row: %v", w)
	}
	if v7Rows(t, objects, "/ip/settings/interface")[1]["id"] != "01J0000000000000000000S002" {
		t.Errorf("wan0's IPv4 row has lost its id")
	}
	for _, r := range rows6 {
		if r["fields"].(map[string]any)["interface"] == "dmz0" {
			t.Errorf("an IPv4-only row got an IPv6 row")
		}
	}
}

// T-IPSPLIT-STAGED: a staged change goes where its row went: an address by its value, or by where the running
// config has its row when it doesn't give one; a settings change splits as its row did, unsets included.
func TestStagedV7(t *testing.T) {
	loc := func(id string) string {
		if id == "01J0000000000000000000A009" {
			return "/ipv6/address"
		}
		return ""
	}
	got := stagedV7(StagedChange{Path: "/ip/address", ID: "01J0000000000000000000A001", Set: map[string]any{"address": "2001:db8::1/64"}}, loc)
	if len(got) != 1 || got[0].Path != "/ipv6/address" {
		t.Errorf("an IPv6 address: %+v", got)
	}
	got = stagedV7(StagedChange{Path: "/ip/address", ID: "01J0000000000000000000A009", Set: map[string]any{"comment": "x"}}, loc)
	if len(got) != 1 || got[0].Path != "/ipv6/address" {
		t.Errorf("a change to an IPv6 address that doesn't give it: %+v", got)
	}
	got = stagedV7(StagedChange{Path: "/ip/address", ID: "01J0000000000000000000A008", Set: map[string]any{"comment": "x"}}, loc)
	if len(got) != 1 || got[0].Path != "/ip/address" {
		t.Errorf("a change to an IPv4 address that doesn't give it (the control): %+v", got)
	}
	got = stagedV7(StagedChange{Path: "/ip/settings/interface", ID: "01J0000000000000000000S001",
		Set: map[string]any{"accept-ra": "2", "rp-filter": "no"}, Unset: []string{"ipv6-mtu", "forwarding", "arp-timeout"}}, nil)
	if len(got) != 2 {
		t.Fatalf("a settings change: %+v", got)
	}
	if got[0].Path != "/ip/settings/interface" || got[0].ID != "01J0000000000000000000S001" || got[0].Set["rp-filter"] != "no" ||
		!reflect.DeepEqual(got[0].Unset, []string{"forwarding", "arp-timeout"}) {
		t.Errorf("its IPv4 half: %+v", got[0])
	}
	if got[1].Path != "/ipv6/settings/interface" || got[1].ID != V7SplitID("01J0000000000000000000S001") || got[1].Set["accept-ra"] != "2" ||
		!reflect.DeepEqual(got[1].Unset, []string{"mtu", "forwarding", "neighbor-timeout"}) {
		t.Errorf("its IPv6 half: %+v", got[1])
	}
	got = stagedV7(StagedChange{Path: "/ip/settings", ID: "singleton", Set: map[string]any{"ipv4-forward": true}}, nil)
	if len(got) != 1 || got[0].Set["forward"] != true || got[0].Path != "/ip/settings" {
		t.Errorf("an IPv4-only settings change: %+v", got)
	}
	got = stagedV7(StagedChange{Path: "/firewall/rule", ID: "x", Set: map[string]any{"name": "r"}}, nil)
	if len(got) != 1 || got[0].Path != "/firewall/rule" {
		t.Errorf("a change elsewhere moved: %+v", got)
	}
}

// A trigger that holds or watches an IPv6 address by id follows it to its new table; one on an IPv4 address (the
// control) and one on another table are left as they were.
func TestMigrateV7MovesTriggerObjects(t *testing.T) {
	objects := v7Doc(t, `{"/ip/address": [
  {"id": "01J0000000000000000000A001", "fields": {"address": "2001:db8::1/64", "interface": "lan0"}},
  {"id": "01J0000000000000000000A002", "fields": {"address": "192.0.2.1/24", "interface": "lan0"}}],
 "/system/trigger/action": [
  {"id": "01J0000000000000000000T001", "fields": {"type": "disable", "object": "/ip/address/01J0000000000000000000A001"}},
  {"id": "01J0000000000000000000T002", "fields": {"type": "disable", "object": "/ip/address/01J0000000000000000000A002"}},
  {"id": "01J0000000000000000000T003", "fields": {"type": "disable", "object": "/interface/wireguard/wg0"}}],
 "/system/trigger/condition": [
  {"id": "01J0000000000000000000T004", "fields": {"object": "/ip/address/01J0000000000000000000A001"}}]}`)
	if err := migrateV7(objects); err != nil {
		t.Fatal(err)
	}
	acts := v7Rows(t, objects, "/system/trigger/action")
	for i, want := range []string{"/ipv6/address/01J0000000000000000000A001", "/ip/address/01J0000000000000000000A002", "/interface/wireguard/wg0"} {
		if got := acts[i]["fields"].(map[string]any)["object"]; got != want {
			t.Errorf("action %d: %v, want %s", i, got, want)
		}
	}
	if got := v7Rows(t, objects, "/system/trigger/condition")[0]["fields"].(map[string]any)["object"]; got != "/ipv6/address/01J0000000000000000000A001" {
		t.Errorf("condition: %v", got)
	}
}
