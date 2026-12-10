package qos

import "testing"

// A dump that failed is said as that, and not as a qdisc that isn't there. The control is the
// same device read whole, which is "active" when ours and "isn't there yet" when it has no root of ours.
func TestADeviceReadThatFailedIsNotAMissingQdisc(t *testing.T) {
	ours := &DevState{Name: "eth0", Qdiscs: []QdiscState{{Kind: "htb", Handle: RootHandle, Parent: handleRoot}}}
	if p := deviceProblem(ours, ""); p != "" {
		t.Errorf("control, a whole read of ours: %q", p)
	}
	empty := &DevState{Name: "eth0"}
	if p := deviceProblem(empty, ""); p != "error: the qdisc isn't there yet" {
		t.Errorf("control, a device with no root of ours: %q", p)
	}
	failed := &DevState{Name: "eth0", ReadErr: "the filters: netlink receive: interrupted"}
	if p := deviceProblem(failed, ""); p == "" || p == "error: the qdisc isn't there yet" {
		t.Errorf("a failed filter dump reads as %q", p)
	}
}

// The counters of a qdisc that was not read are left out of the status, never 0 beside an error state.
// The control is a qdisc that was read, which has them.
func TestCountersOfAQdiscThatWasNotReadAreLeftOut(t *testing.T) {
	out := map[string]any{}
	fillCounters(out, nil)
	if len(out) != 0 {
		t.Errorf("no qdisc was read and the status says %v", out)
	}
	fillCounters(out, &QdiscState{Stats: Stats{Bytes: 5, Packets: 2}})
	if _, has := out["sent-bytes"]; !has {
		t.Errorf("a qdisc that was read has no counters: %v", out)
	}
}
