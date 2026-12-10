package main

import (
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
)

// The manifest the package ships parses, and its objects build into the registry's.
func TestManifest(t *testing.T) {
	m, err := manifest.Parse(manifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 1 || objs[0].Path != "/addon/ddns/record" || len(objs[0].Actions) != 1 {
		t.Fatalf("objects: %+v", objs)
	}
}
