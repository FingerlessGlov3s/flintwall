package iface

import "testing"

// A CPU mask group after a comma is a 32-bit word, so more than 8 digits in one is refused
// rather than written as a different mask. The controls are the masks that were always valid.
func TestCPUMaskGroupsAreWords(t *testing.T) {
	for _, name := range []string{"rps-cpus", "xps-cpus", "irq-affinity"} {
		f := Ethernet.Field(name)
		if f == nil {
			t.Fatalf("no %s", name)
		}
		for _, ok := range []string{"3", "ff,ffffffff", "1,00000003", "123456789", "0,00000001,00000002"} {
			if _, err := f.Type.Normalize(ok); err != nil {
				t.Errorf("%s %q refused: %v", name, ok, err)
			}
		}
		for _, bad := range []string{"1,123456789", "ff,fffffffff,1", "1,"} {
			if _, err := f.Type.Normalize(bad); err == nil {
				t.Errorf("%s %q was accepted", name, bad)
			}
		}
	}
}
