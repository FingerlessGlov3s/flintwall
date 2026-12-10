//go:build !flintwall_test

package main

import (
	"flag"
	"testing"
)

func TestShippedBuildHasNoFlagToTurnTheFirewallOff(t *testing.T) {
	if off := noFirewallFlag(); *off {
		t.Error("it starts with the firewall off")
	}
	if flag.Lookup("no-firewall") != nil {
		t.Error("the shipped build registers --no-firewall")
	}
}

// Every switch that exists for tests is an unknown flag in the shipped build.
func TestShippedBuildHasNoTestFlags(t *testing.T) {
	var s string
	cmdlineFileFlag(&s)
	for _, n := range []string{"cmdline-file", "no-firewall", "tpm-simulator", "ntp-no-clock", "clock-unsynced-after"} {
		if flag.Lookup(n) != nil {
			t.Errorf("the shipped build registers --%s", n)
		}
	}
}
