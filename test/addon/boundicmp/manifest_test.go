package main

import (
	"os"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
)

// The manifest is read by the box at install, so it's checked here first, with what the operator
// is asked to approve: binding to an interface and ping sockets, and nothing else on the network.
func TestBoundICMPManifest(t *testing.T) {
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
	items := m.Capabilities.Items()
	for _, want := range []string{"bind sockets to any interface", "ping"} {
		if !slices.Contains(items, want) {
			t.Errorf("the approval doesn't list %q: %v", want, items)
		}
	}
	if len(m.Capabilities.Network.Outbound) != 0 || len(m.Capabilities.Network.Listen) != 0 {
		t.Errorf("outbound or listen asked for: %+v", m.Capabilities.Network)
	}
}
