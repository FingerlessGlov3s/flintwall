package iface

import "testing"

// A list marks a row running (the R flag) from its status's running. Every interface kind that has a rate, so a
// list of it shows traffic, must also say whether it is up: an Ethernet port once did not, and its list showed
// no flag on a port that was up. The control: the kinds that already had it are in the same loop.
func TestEveryInterfaceWithRatesSaysRunning(t *testing.T) {
	seen := 0
	for _, o := range Objects() {
		hasRate, hasRunning := false, false
		for _, s := range o.Status {
			hasRate = hasRate || s.Name == "rx-rate"
			hasRunning = hasRunning || s.Name == "running"
		}
		// A WireGuard peer's health is its last handshake, not an up state.
		if !hasRate || o.Path == "/interface/wireguard/peer" {
			continue
		}
		seen++
		if !hasRunning {
			t.Errorf("%s has a rate but no running status", o.Path)
		}
	}
	if seen < 8 {
		t.Fatalf("only %d interface kinds with rates found: the loop is not looking at them", seen)
	}
	hasRunning := false
	for _, s := range Ethernet.Status {
		hasRunning = hasRunning || s.Name == "running"
	}
	if !hasRunning {
		t.Error("an Ethernet port's status has no running")
	}
}
