//go:build !schematest

package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func v2doc(t *testing.T, path string, fields map[string]any) map[string]any {
	t.Helper()
	return map[string]any{path: []any{map[string]any{"id": "01J00000000000000000000001", "fields": fields}}}
}

func fieldsOf(t *testing.T, objects map[string]any, path string) map[string]any {
	t.Helper()
	rows, ok := objects[path].([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("%s: rows %v", path, objects[path])
	}
	return rows[0].(map[string]any)["fields"].(map[string]any)
}

// Every entry of the table, driven the way a stored config drives it: a v2 row with each old value
// comes out with the new word, a row with the field absent stays absent, and a word the table does not
// know in an enum fails the migration.
func TestMigrateV3Table(t *testing.T) { driveTable(t, renamesV3, migrateV3) }

// driveTable is that test for any version's table.
func driveTable(t *testing.T, table []rename, migrateV3 func(map[string]any) error) {
	seen := map[string]bool{}
	for _, r := range table {
		key := r.Path + " " + r.Field
		if seen[key] {
			t.Errorf("%s is in the table twice, so a stored word could be mapped twice", key)
		}
		seen[key] = true
		if r.Arg != "" {
			continue
		}
		to := r.To
		if to == "" {
			to = r.Field
		}
		var cases []struct{ old, want any }
		switch {
		case r.Invert:
			cases = append(cases, struct{ old, want any }{true, false}, struct{ old, want any }{false, true})
		case r.ToBool != nil:
			for o, b := range r.ToBool {
				cases = append(cases, struct{ old, want any }{o, b})
			}
		case r.Words != nil:
			for o, n := range r.Words {
				cases = append(cases, struct{ old, want any }{o, n})
			}
			// A value that is not a word (a number, a duration) is carried as it is.
			if !r.Closed {
				cases = append(cases, struct{ old, want any }{"30m", "30m"})
			}
		default:
			cases = append(cases, struct{ old, want any }{"x", "x"})
		}
		for _, c := range cases {
			doc := v2doc(t, r.Path, map[string]any{r.Field: c.old, "other": "kept"})
			if err := migrateV3(doc); err != nil {
				t.Errorf("%s %v: %v", key, c.old, err)
				continue
			}
			f := fieldsOf(t, doc, r.Path)
			if f[to] != c.want {
				t.Errorf("%s: %v became %v, want %v", key, c.old, f[to], c.want)
			}
			if to != r.Field {
				if _, still := f[r.Field]; still {
					t.Errorf("%s: the old name is still stored", key)
				}
			}
			if f["other"] != "kept" {
				t.Errorf("%s: another field changed", key)
			}
		}
		// Absent stays absent: the new default is the old one, said the new way.
		doc := v2doc(t, r.Path, map[string]any{"other": "kept"})
		if err := migrateV3(doc); err != nil {
			t.Fatal(err)
		}
		if f := fieldsOf(t, doc, r.Path); len(f) != 1 {
			t.Errorf("%s: an absent field appeared: %v", key, f)
		}
		if r.Closed || r.ToBool != nil {
			doc := v2doc(t, r.Path, map[string]any{r.Field: "a word nobody wrote"})
			if err := migrateV3(doc); err == nil {
				t.Errorf("%s: an unknown word did not fail the migration", key)
			}
		}
		if r.Invert {
			doc := v2doc(t, r.Path, map[string]any{r.Field: "yes"})
			if err := migrateV3(doc); err == nil {
				t.Errorf("%s: a non-bool did not fail the migration", key)
			}
		}
	}
}

// A document that names both the old and the new field of a rename is refused rather than merged.
func TestMigrateV3BothNames(t *testing.T) {
	doc := v2doc(t, "/system/service/ssh", map[string]any{"enabled": true, "disabled": false})
	if err := migrateV3(doc); err == nil {
		t.Fatal("both enabled and disabled stored was accepted")
	}
	// The control: the same row with only the old name migrates.
	doc = v2doc(t, "/system/service/ssh", map[string]any{"enabled": true})
	if err := migrateV3(doc); err != nil {
		t.Fatal(err)
	}
}

// A path the document does not hold is left alone, and a non-list is refused.
func TestMigrateV3Shapes(t *testing.T) {
	if err := migrateV3(map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if err := migrateV3(map[string]any{"/system/service/ssh": "nope"}); err == nil || !strings.Contains(err.Error(), "list") {
		t.Fatalf("a non-list: %v", err)
	}
}

// The whole chain: a version 1 document passes through 2 and on to 3.
func TestMigrateChainToV3(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(`{"/ip/dhcp-server":[{"id":"01J00000000000000000000001","fields":{"lease-time":"infinite"}}]}`), &doc); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(doc, 1, Version, Migrations); err != nil {
		t.Fatal(err)
	}
	if got := fieldsOf(t, doc, "/ip/dhcp-server")["lease-time"]; got != "unlimited" {
		t.Fatalf("lease-time %v", got)
	}
}
