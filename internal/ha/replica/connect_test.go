package replica

import (
	"strings"
	"sync"
	"testing"
)

func TestMismatches(t *testing.T) {
	local := map[string]string{"lan4": InstanceKey(4, 1, 150), "lan6": InstanceKey(6, 1, 150), "wan4": InstanceKey(4, 2, 150)}
	// The control: the same instances, other priorities.
	peer := map[string]string{"lan4": InstanceKey(4, 1, 100), "lan6": InstanceKey(6, 1, 100), "wan4": InstanceKey(4, 2, 100)}
	if m := Mismatches(local, peer); len(m) != 0 {
		t.Fatalf("a matching pair: %v", m)
	}
	peer["wan4"] = InstanceKey(4, 3, 100)
	peer["lan6"] = InstanceKey(6, 1, 150)
	delete(peer, "lan4")
	peer["dmz4"] = InstanceKey(4, 9, 100)
	got := strings.Join(Mismatches(local, peer), "\n")
	for _, want := range []string{"E-HA-20: dmz4 is on the peer", "E-HA-20: lan4 is on this box", "W-HA-20: lan6", "E-HA-20: wan4 is IPv4 vrid 2 here and IPv4 vrid 3"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from\n%s", want, got)
		}
	}
	if Mismatches(local, nil) != nil {
		t.Error("an unheard peer gave mismatches")
	}
}

// W-HA-9: an active-only BGP peer whose router id differs between the boxes, on a peer of each
// family. The same ids, a peer only one box lists and an unheard peer are the controls.
func TestRouterIDMismatches(t *testing.T) {
	local := map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.250", "only-here": "192.0.2.1"}
	peer := map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.250", "only-there": "192.0.2.2"}
	if m := RouterIDMismatches(local, peer); len(m) != 0 {
		t.Fatalf("matching ids: %v", m)
	}
	if m := RouterIDMismatches(local, nil); len(m) != 0 {
		t.Fatalf("an unheard peer: %v", m)
	}
	peer["isp4"], peer["isp6"] = "192.0.2.3", "198.51.100.3"
	got := RouterIDMismatches(local, peer)
	if len(got) != 2 || !strings.HasPrefix(got[0], "W-HA-9: the active-only BGP peer isp4 has router id 192.0.2.250 here and 192.0.2.3") ||
		!strings.HasPrefix(got[1], "W-HA-9: the active-only BGP peer isp6 has router id 192.0.2.250 here and 198.51.100.3") {
		t.Errorf("got %q", got)
	}
}

// W-HA-9 over the pair's channel: each box's heartbeat carries its active-only peers' router ids,
// and both boxes' status says when they differ, and stops once they agree, the control.
func TestRouterIDsAtConnect(t *testing.T) {
	var mu sync.Mutex
	b4 := "192.0.2.3"
	ridsA := func() map[string]string { return map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.250"} }
	ridsB := func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		return map[string]string{"isp4": b4, "isp6": "192.0.2.250"}
	}
	p := newPairRIDs(t, good, goodA, ridsA, ridsB)
	mismatch := func(r *Replicator) string { m, _ := r.Status()["instance-mismatch"].(string); return m }
	eventually(t, "W-HA-9 on A", func() bool { return strings.Contains(mismatch(p.ra), "W-HA-9: the active-only BGP peer isp4") })
	eventually(t, "W-HA-9 on B", func() bool { return strings.Contains(mismatch(p.rb), "W-HA-9: the active-only BGP peer isp4") })
	if strings.Contains(mismatch(p.ra), "isp6") {
		t.Error("isp6, the same on both, was reported")
	}
	mu.Lock()
	b4 = "192.0.2.250"
	mu.Unlock()
	eventually(t, "W-HA-9 cleared on A", func() bool { return !strings.Contains(mismatch(p.ra), "W-HA-9") })
	eventually(t, "W-HA-9 cleared on B", func() bool { return !strings.Contains(mismatch(p.rb), "W-HA-9") })
}
