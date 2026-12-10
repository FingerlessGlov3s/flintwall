package netdev

import "testing"

// The audit's Wrong 3: BIRD writes OSPF and BGP both as protocol 12, so the metric's rank tells them.
func TestBirdOrigin(t *testing.T) {
	for metric, want := range map[uint32]string{110005: "ospf", 20006: "bgp", 200006: "bgp", 5: "ospf", 1000: "bird", 20007: "bird"} {
		if got := BirdOrigin(metric); got != want {
			t.Errorf("metric %d: %s, want %s", metric, got, want)
		}
	}
}
