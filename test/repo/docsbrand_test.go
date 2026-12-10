package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The docs site shows the Flintwall mark in its header and as its favicon. Both are copies of
// assets/brand, so a change to the mark there that is not carried to the site fails here.
func TestDocsSiteUsesTheBrandMark(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if read("site/static/favicon.svg") != read("assets/brand/favicon.svg") {
		t.Error("site/static/favicon.svg is not a copy of assets/brand/favicon.svg")
	}
	// The header's mark is drawn in the text colour, so it is not a copy of the file: its shape is.
	shape := regexp.MustCompile(`<polygon points="[^"]*"|<path d="[^"]*"`)
	want := shape.FindAllString(read("assets/brand/flintwall-mark.svg"), -1)
	got := shape.FindAllString(read("site/layouts/partials/mark.html"), -1)
	if len(want) != 2 {
		t.Fatalf("the brand mark should be one polygon and one path, found %d shapes", len(want))
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("the header's mark is not the brand mark's shape:\n got %q\nwant %q", got, want)
	}
	// An internal id has no place in a file a browser is sent.
	for _, f := range []string{"assets/brand/favicon.svg", "assets/brand/flintwall-mark.svg", "assets/brand/flintwall-mark-on-dark.svg"} {
		if regexp.MustCompile(`\b[ADRTN]-\d+\b`).MatchString(read(f)) {
			t.Errorf("%s names an internal id", f)
		}
	}
}

// The web interface carries the same mark: the web process's icons are a copy of the favicon, and the login's mark
// (the interface's, and the page without script) has the brand mark's shape.
func TestWebUsesTheBrandMark(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	if read("internal/web/icons/favicon.svg") != read("assets/brand/favicon.svg") {
		t.Error("internal/web/icons/favicon.svg is not a copy of assets/brand/favicon.svg: run node ui/scripts/build.mjs")
	}
	shape := regexp.MustCompile(`<polygon points="[^"]*"|<path d="[^"]*"`)
	want := shape.FindAllString(read("assets/brand/flintwall-mark.svg"), -1)
	for _, f := range []string{"ui/src/login/Mark.tsx", "internal/web/pages.go"} {
		got := shape.FindAllString(read(f), -1)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Errorf("%s: the mark is not the brand mark's shape:\n got %q\nwant %q", f, got, want)
		}
	}
}
