package main

import (
	"strconv"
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
	if len(objs) != 2 || objs[0].Path != "/addon/port-mapping/instance" || objs[0].GrantsIn == nil {
		t.Fatalf("objects: %+v", objs)
	}
}

// A-2491: the ports the shipped manifest declares are the ones the core keeps out of every port map,
// each once, and match what the addon actually serves (NAT-PMP and PCP's, SSDP's, UPnP's).
func TestManifestDeclaresItsListeners(t *testing.T) {
	m, err := manifest.Parse(manifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, l := range m.Listeners() {
		k := l.Proto + "/" + strconv.Itoa(l.Port)
		if got[k] {
			t.Errorf("%s declared twice", k)
		}
		got[k] = true
		if l.Owner != "addon:port-mapping" {
			t.Errorf("owner %q", l.Owner)
		}
	}
	for _, want := range []string{"udp/5351", "udp/1900", "tcp/5000"} {
		if !got[want] {
			t.Errorf("%s isn't declared: %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("declared %v", got)
	}
}
