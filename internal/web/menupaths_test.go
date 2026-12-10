package web

import (
	"encoding/json"
	"os"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// The left menu is composed in the page from the schema's paths (ui/src/schema/menu.ts). Its unit test reads the
// product's own paths and titles from ui/src/fixtures/menu-paths.json; this test keeps that file true, so the page's
// test of "every path is still reachable" runs on the product's real tree and not on a made-up one.
// FLINTWALL_UPDATE_MENU_PATHS=1 rewrites the file.
func TestMenuPathsFixtureIsTrue(t *testing.T) {
	type row struct {
		Path  string `json:"path"`
		Title string `json:"title"`
	}
	var rows []row
	for _, o := range all.Objects() {
		rows = append(rows, row{o.Path, o.Title})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	want, err := json.MarshalIndent(rows, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	const file = "../../ui/src/fixtures/menu-paths.json"
	if os.Getenv("FLINTWALL_UPDATE_MENU_PATHS") == "1" {
		if err := os.WriteFile(file, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is out of date: run FLINTWALL_UPDATE_MENU_PATHS=1 go test ./internal/web -run TestMenuPathsFixtureIsTrue", file)
	}
}
