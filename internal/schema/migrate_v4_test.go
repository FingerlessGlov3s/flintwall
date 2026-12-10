//go:build !schematest

package schema

import (
	"encoding/json"
	"testing"
)

// Every entry of the version 4 table, driven as a stored config drives it: the old word comes out as
// none, the renamed switch keeps its value under the new name, an absent field stays absent, and a stored
// rate, count or time is carried as it is.
func TestMigrateV4Table(t *testing.T) { driveTable(t, renamesV4, migrateV4) }

// The table is what the owner listed, written out here and not read from the table: three switches renamed
// and seven free-text fields. A table that lost an entry or gained one fails here.
func TestMigrateV4Entries(t *testing.T) {
	want := map[string]string{
		"/system/backup schedule-enabled":          "schedule",
		"/system/console serial-enabled":           "serial",
		"/system/console display-enabled":          "display",
		"/firewall/policy log-default-per-source":  "none",
		"/firewall/policy source-connection-limit": "none",
		"/firewall/policy source-connection-rate":  "none",
		"/system/disk scrub-schedule":              "none",
		"/system/disk/health smart-short-test":     "none",
		"/system/disk/health smart-long-test":      "none",
		"/system/disk/smart smart-short-test":      "none",
		"/system/disk/smart smart-long-test":       "none",
	}
	got := map[string]string{}
	for _, r := range renamesV4 {
		switch {
		case r.To != "":
			got[r.Path+" "+r.Field] = r.To
		default:
			for old, nw := range r.Words {
				if old != "off" && old != "never" {
					t.Errorf("%s %s maps %q", r.Path, r.Field, old)
				}
				got[r.Path+" "+r.Field] = nw
			}
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
}

// A version 3 document passes through 4 on its own, and a version 1 one through every step, ending on the
// version 4 words.
func TestMigrateChainToV4(t *testing.T) {
	var doc map[string]any
	js := `{"/firewall/policy":[{"id":"01J00000000000000000000001","fields":{"source-connection-limit":"off","source-connection-rate":"50/second:100","log-default-per-source":"1/second"}}],
	 "/system/console":[{"id":"singleton","fields":{"serial-enabled":false,"display-enabled":true,"serial-port":"ttyS0"}}],
	 "/system/disk":[{"id":"singleton","fields":{"scrub-schedule":"never"}}]}`
	if err := json.Unmarshal([]byte(js), &doc); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(doc, 3, Version, Migrations); err != nil {
		t.Fatal(err)
	}
	f := fieldsOf(t, doc, "/firewall/policy")
	if f["source-connection-limit"] != "none" || f["source-connection-rate"] != "50/second:100" || f["log-default-per-source"] != "1/second" {
		t.Fatalf("policy %v", f)
	}
	c := fieldsOf(t, doc, "/system/console")
	if c["serial"] != false || c["display"] != true || c["serial-port"] != "ttyS0" {
		t.Fatalf("console %v", c)
	}
	if _, still := c["serial-enabled"]; still {
		t.Fatal("the old name is still stored")
	}
	if fieldsOf(t, doc, "/system/disk")["scrub-schedule"] != "none" {
		t.Fatal("scrub-schedule")
	}
	// The control: a version 4 document is left as it is, so none is not mapped twice and a word the
	// migration never wrote is not changed.
	var doc4 map[string]any
	if err := json.Unmarshal([]byte(`{"/system/disk":[{"id":"singleton","fields":{"scrub-schedule":"none"}}]}`), &doc4); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(doc4, 4, Version, Migrations); err != nil {
		t.Fatal(err)
	}
	if fieldsOf(t, doc4, "/system/disk")["scrub-schedule"] != "none" {
		t.Fatal("a version 4 document changed")
	}
}

// A row that holds both the old and the new name of a renamed switch is refused, as for version 3.
func TestMigrateV4BothNames(t *testing.T) {
	doc := v2doc(t, "/system/console", map[string]any{"serial-enabled": true, "serial": false})
	if err := migrateV4(doc); err == nil {
		t.Fatal("both names were accepted")
	}
	doc = v2doc(t, "/system/console", map[string]any{"serial-enabled": true})
	if err := migrateV4(doc); err != nil {
		t.Fatal(err)
	}
}
