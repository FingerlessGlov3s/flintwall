package main

import (
	"os"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
)

// The probe's manifest is read by the box at install, so it's checked here first.
func TestProbeManifest(t *testing.T) {
	b, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SchemaObjects(); err != nil {
		t.Fatal(err)
	}
}
