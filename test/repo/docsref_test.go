package repotest

import (
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/docgen"
	"flintwall.org/flintwall/internal/schema/all"
)

// The user docs' reference is committed, and generated from the schema by cmd/fw-docgen. A change
// to a field, a default, a help text or a code that is not followed by `go run ./cmd/fw-docgen`
// fails here, so the reference can't drift from the product.
func TestGeneratedReferenceIsCurrent(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	codes, err := docgen.LoadCodes(filepath.Join(root, "docs/spec/settings"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := docgen.Generate(reg, codes)
	if err != nil {
		t.Fatal(err)
	}
	diff, err := docgen.Diff(filepath.Join(root, "site/content"), files)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diff {
		t.Error(d)
	}
	if len(diff) > 0 {
		t.Error("the committed reference is out of date: run `go run ./cmd/fw-docgen` from the top of the repo")
	}
}
