//go:build linux

package netdev

import (
	"strings"
	"testing"
)

// The other half of "a refused dynamic MTU is an alarm and not an apply error" is in the
// apply, and the test above calls refuseMTU itself. This one gives the real kernel (a scratch network
// namespace, so it needs root) an MTU it refuses, as a veth refuses one below 68, through applyChanges:
// a change marked as dynamic returns no error, leaves the link's MTU alone and raises the refusal; the
// same change from the configuration returns the kernel's error (the control), and a value the kernel takes
// is written (the second control).
func TestARefusedDynamicMTUIsNotAnApplyErrorOnTheRealKernel(t *testing.T) {
	inNetns(t)
	set, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var links *Links
	for _, s := range set.Subsystems {
		if l, ok := s.(*Links); ok {
			links = l
		}
	}
	if links == nil {
		t.Fatal("the set has no links subsystem")
	}
	sh(t, "ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1")
	mtu := func() string {
		// Read with iproute2, not with the code under test.
		f := strings.Fields(sh(t, "ip", "-o", "link", "show", "v0"))
		for i, w := range f {
			if w == "mtu" && i+1 < len(f) {
				return f[i+1]
			}
		}
		t.Fatalf("no mtu in %q", f)
		return ""
	}
	apply := func(to string, dyn bool) error {
		cur, err := readLinks()
		if err != nil {
			t.Fatal(err)
		}
		spec := LinkSpec{ID: "01J00000000000000000000V00", Name: "v0", Kind: "veth", Path: "/interface/veth"}
		return links.applyChanges(linkAction{Do: "update", Spec: spec, Old: cur["v0"], Changes: []change{{What: "mtu", Field: "mtu", To: to, Dyn: dyn}}})
	}
	if mtu() != "1500" {
		t.Fatalf("the test link starts at %s", mtu())
	}
	if err := apply("1400", true); err != nil || mtu() != "1400" {
		t.Fatalf("control: a dynamic value the kernel takes: %v, mtu %s", err, mtu())
	}
	if err := apply("40", true); err != nil {
		t.Errorf("a dynamic MTU the kernel refuses is an apply error: %v", err)
	}
	if mtu() != "1400" {
		t.Errorf("the refused value changed the link: %s", mtu())
	}
	links.refMu.Lock()
	n := len(links.refused)
	links.refMu.Unlock()
	if n != 1 {
		t.Errorf("the refusal is recorded %d times, want 1", n)
	}
	if err := apply("40", false); err == nil {
		t.Error("control: the same value from the configuration was not an apply error")
	}
}
