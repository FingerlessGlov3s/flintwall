package main

import (
	_ "embed"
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
	if len(objs) != 2 || objs[1].Path != "/addon/vpn-manager/tunnel" || objs[1].GrantsIn == nil {
		t.Fatalf("objects: %+v", objs)
	}
}
