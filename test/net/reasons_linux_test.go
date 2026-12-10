//go:build linux

package nettest

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// The Linux-only coverage maps, held to the same rules as the others (see reasons_test.go).
func TestLinuxReasonsAreHonest(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	tests := repoTests(t)
	maps := map[string]map[string]string{"notKernel": notKernel, "routingNotKernel": routingNotKernel,
		"set1Elsewhere": set1Elsewhere(), "elsewhere": elsewhere, "dhcpElsewhere": dhcpElsewhere}
	n := 0
	for name, m := range maps {
		n += len(m)
		for _, p := range reasonProblems(name, m, reg, tests, "") {
			t.Error(p)
		}
	}
	// Keyed by field name alone, for the /ip/dns objects.
	n += len(dnsSettingsElsewhere)
	for _, p := range reasonProblems("dnsSettingsElsewhere", dnsSettingsElsewhere, reg, tests, "/ip/dns") {
		t.Error(p)
	}
	if n < 300 {
		t.Errorf("only %d reasons were checked, so this isn't checking what it says", n)
	}
}
