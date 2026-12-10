package dhcpsrv

import "testing"

// A reservation's circuit id is compared as bytes with the lease's (A-2326): text eth1 is
// 0x65746831. The lease's id comes from the relay's option 82 as Kea stores it in a relayed lease's
// user context (the member read on Kea 3.0 in the lab, 2026-11-22), the one form. A different id, an
// id in another spelling and the empty id are the controls.
func TestAgentIDMatchesKeasStoredForm(t *testing.T) {
	// sub-option 1 is eth1, sub-option 2 is r1: the member as Kea writes it.
	circuit := CircuitFromSubOptions("0x010465746831" + "02027231")
	if circuit != "65746831" {
		t.Fatalf("circuit id %q, want 65746831", circuit)
	}
	for _, row := range []string{"eth1", "0x65746831"} {
		if !LeaseAgentIDMatches(row, circuit) {
			t.Errorf("row %q does not match %q", row, circuit)
		}
	}
	for _, other := range []string{"65746832", "eth2", "0x6574", "", "0x65746831", "65:74:68:31"} {
		if LeaseAgentIDMatches("eth1", other) {
			t.Errorf("lease id %q matches eth1", other)
		}
	}
	if AgentIDKey("0x65746831") != AgentIDKey("eth1") {
		t.Error("the hex spelling of the row differs from its text")
	}
}

// CircuitFromSubOptions reads the sub-options as type, length, data; the id is sub-option 1 wherever
// it is, upper case or not, and nothing is guessed from a member that is cut short or has no id.
func TestCircuitFromSubOptions(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"0x01046C616E3002027231", "6c616e30"}, // the form seen in the lab: circuit id lan0, remote id r1
		{"0x02027231" + "01026162", "6162"},    // sub-option 1 after another
		{"0x0100", ""},                         // an empty id is no id
		{"0x02027231", ""},                     // no sub-option 1
		{"0x010565746831", ""},                 // length past the end
		{"0x0104zz", ""},                       // not hex
		{"", ""},
		{"0x0103", ""}, // cut short
	} {
		if got := CircuitFromSubOptions(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}
