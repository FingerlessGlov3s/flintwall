package iface

import (
	"strings"
	"testing"
)

// oldModes are the 14 link modes the table had before it was the kernel's whole list. They keep
// their names and their bits.
var oldModes = map[int]string{
	0: "10M-baseT-half", 1: "10M-baseT-full", 2: "100M-baseT-half", 3: "100M-baseT-full",
	4: "1G-baseT-half", 5: "1G-baseT-full", 12: "10G-baseT-full", 15: "2.5G-baseX-full",
	17: "1G-baseKX-full", 18: "10G-baseKX4-full", 19: "10G-baseKR-full", 41: "1G-baseX-full",
	47: "2.5G-baseT-full", 48: "5G-baseT-full",
}

func TestTheOldLinkModesKeepTheirNames(t *testing.T) {
	for bit, name := range oldModes {
		if got, ok := LinkModeName(bit); !ok || got != name {
			t.Errorf("bit %d is %q (%t), was %q", bit, got, ok, name)
		}
		if got, ok := LinkModeBit(name); !ok || got != bit {
			t.Errorf("%s is bit %d (%t), was %d", name, got, ok, bit)
		}
	}
}

func TestEveryKernelLinkModeRoundTrips(t *testing.T) {
	if len(KernelLinkModes) != 121 {
		t.Fatalf("%d kernel modes: the 6.18 list has bits 0 to 120", len(KernelLinkModes))
	}
	seen := map[string]int{}
	named := 0
	for bit := range KernelLinkModes {
		name, ok := LinkModeName(bit)
		if LinkModeNotSpeed(bit) {
			if ok {
				t.Errorf("bit %d (%s) is not a speed and has the name %s", bit, KernelLinkModes[bit], name)
			}
			continue
		}
		if !ok {
			t.Errorf("bit %d (%s) has no name", bit, KernelLinkModes[bit])
			continue
		}
		named++
		if other, dup := seen[name]; dup {
			t.Errorf("%s is bit %d and bit %d", name, other, bit)
		}
		seen[name] = bit
		if back, ok := LinkModeBit(name); !ok || back != bit {
			t.Errorf("%s: bit %d came back as %d (%t)", name, bit, back, ok)
		}
		if strings.ContainsAny(name, " /") {
			t.Errorf("%q has a character a name cannot", name)
		}
	}
	if named != 108 {
		t.Errorf("%d named modes, want 108 (121 bits less 13 that are not speeds)", named)
	}
	// Nothing past the list is named: a newer kernel's bit is none of ours.
	if _, ok := LinkModeName(121); ok {
		t.Error("bit 121 has a name")
	}
}

// Spelled out by hand from the kernel's names, not made by the function that makes them.
func TestLinkModeNamesForEachSpeedFamily(t *testing.T) {
	for bit, want := range map[int]string{
		21: "20G-baseMLD2-full", 24: "40G-baseCR4-full", 28: "56G-baseCR4-full", 31: "25G-baseCR-full",
		34: "50G-baseCR2-full", 37: "100G-baseSR4-full", 39: "100G-baseLR4_ER4-full", 20: "10G-baseR_FEC",
		44: "10G-baseLR-full", 63: "200G-baseSR4-full", 71: "400G-baseLR8_ER8_FR8-full", 67: "100M-baseT1-full",
		68: "1G-baseT1-full", 90: "100M-baseFX-half", 91: "100M-baseFX-full", 92: "10M-baseT1L-full",
		96: "800G-baseDR8_2-full", 99: "10M-baseT1S-full", 100: "10M-baseT1S-half", 101: "10M-baseT1S_P2MP-half",
		102: "10M-baseT1BRR-full", 120: "800G-baseVR4-full", 85: "400G-baseKR4-full", 89: "400G-baseCR4-full",
	} {
		if got, _ := LinkModeName(bit); got != want {
			t.Errorf("bit %d is %q, want %q", bit, got, want)
		}
	}
}

func TestOnlyKernelLinkModesAreAccepted(t *testing.T) {
	f := Ethernet.Field("advertise")
	if f == nil {
		t.Fatal("no advertise field")
	}
	all := []any{}
	for _, n := range LinkModeNames(len(KernelLinkModes)) {
		all = append(all, n)
	}
	if _, err := f.Type.Normalize(all); err != nil {
		t.Fatalf("every mode together: %v", err)
	}
	for _, bad := range []string{"3G-baseT-full", "1G-baseT", "1G-baseT-Full", "Pause", "Autoneg", "1.6T-baseCR8-full", ""} {
		_, err := f.Type.Normalize([]any{"1G-baseT-full", bad})
		if err == nil {
			t.Errorf("%q was accepted", bad)
			continue
		}
		// A type's error never quotes its input: it says which element, and the nearest mode when one is close.
		if bad != "" && (!strings.Contains(err.Error(), "element 1") || strings.Contains(err.Error(), bad)) {
			t.Errorf("the error for %q does not say which element, or quotes it: %v", bad, err)
		}
	}
	e := Ethernet.Field("eee-advertise")
	if _, err := e.Type.Normalize([]any{"1G-baseT-full", "10G-baseKR-full"}); err != nil {
		t.Errorf("EEE modes: %v", err)
	}
	if _, err := e.Type.Normalize([]any{"100G-baseKR4-full"}); err == nil {
		t.Error("EEE took a mode past its 32 bits")
	}
}
