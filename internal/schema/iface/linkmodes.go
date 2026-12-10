package iface

import (
	"strconv"
	"strings"
)

// Link modes are the bits of the kernel's ethtool link mode bitmap, as the catalogue names them.
// KernelLinkModes is the kernel's own list for 6.18 (bits 0 to 120), read from a running 6.18.58
// kernel's string set of link modes (ETH_SS_LINK_MODES) and matching linux/ethtool.h; bits are
// only ever added at the end, so a later kernel adds names and never moves one. The kernel writes
// "10baseT/Half"; the underscore here is the same name as the header's.
var KernelLinkModes = [...]string{
	"10baseT_Half",
	"10baseT_Full",
	"100baseT_Half",
	"100baseT_Full",
	"1000baseT_Half",
	"1000baseT_Full",
	"Autoneg",
	"TP",
	"AUI",
	"MII",
	"FIBRE",
	"BNC",
	"10000baseT_Full",
	"Pause",
	"Asym_Pause",
	"2500baseX_Full",
	"Backplane",
	"1000baseKX_Full",
	"10000baseKX4_Full",
	"10000baseKR_Full",
	"10000baseR_FEC",
	"20000baseMLD2_Full",
	"20000baseKR2_Full",
	"40000baseKR4_Full",
	"40000baseCR4_Full",
	"40000baseSR4_Full",
	"40000baseLR4_Full",
	"56000baseKR4_Full",
	"56000baseCR4_Full",
	"56000baseSR4_Full",
	"56000baseLR4_Full",
	"25000baseCR_Full",
	"25000baseKR_Full",
	"25000baseSR_Full",
	"50000baseCR2_Full",
	"50000baseKR2_Full",
	"100000baseKR4_Full",
	"100000baseSR4_Full",
	"100000baseCR4_Full",
	"100000baseLR4_ER4_Full",
	"50000baseSR2_Full",
	"1000baseX_Full",
	"10000baseCR_Full",
	"10000baseSR_Full",
	"10000baseLR_Full",
	"10000baseLRM_Full",
	"10000baseER_Full",
	"2500baseT_Full",
	"5000baseT_Full",
	"None",
	"RS",
	"BASER",
	"50000baseKR_Full",
	"50000baseSR_Full",
	"50000baseCR_Full",
	"50000baseLR_ER_FR_Full",
	"50000baseDR_Full",
	"100000baseKR2_Full",
	"100000baseSR2_Full",
	"100000baseCR2_Full",
	"100000baseLR2_ER2_FR2_Full",
	"100000baseDR2_Full",
	"200000baseKR4_Full",
	"200000baseSR4_Full",
	"200000baseLR4_ER4_FR4_Full",
	"200000baseDR4_Full",
	"200000baseCR4_Full",
	"100baseT1_Full",
	"1000baseT1_Full",
	"400000baseKR8_Full",
	"400000baseSR8_Full",
	"400000baseLR8_ER8_FR8_Full",
	"400000baseDR8_Full",
	"400000baseCR8_Full",
	"LLRS",
	"100000baseKR_Full",
	"100000baseSR_Full",
	"100000baseLR_ER_FR_Full",
	"100000baseCR_Full",
	"100000baseDR_Full",
	"200000baseKR2_Full",
	"200000baseSR2_Full",
	"200000baseLR2_ER2_FR2_Full",
	"200000baseDR2_Full",
	"200000baseCR2_Full",
	"400000baseKR4_Full",
	"400000baseSR4_Full",
	"400000baseLR4_ER4_FR4_Full",
	"400000baseDR4_Full",
	"400000baseCR4_Full",
	"100baseFX_Half",
	"100baseFX_Full",
	"10baseT1L_Full",
	"800000baseCR8_Full",
	"800000baseKR8_Full",
	"800000baseDR8_Full",
	"800000baseDR8_2_Full",
	"800000baseSR8_Full",
	"800000baseVR8_Full",
	"10baseT1S_Full",
	"10baseT1S_Half",
	"10baseT1S_P2MP_Half",
	"10baseT1BRR_Full",
	"200000baseCR_Full",
	"200000baseKR_Full",
	"200000baseDR_Full",
	"200000baseDR_2_Full",
	"200000baseSR_Full",
	"200000baseVR_Full",
	"400000baseCR2_Full",
	"400000baseKR2_Full",
	"400000baseDR2_Full",
	"400000baseDR2_2_Full",
	"400000baseSR2_Full",
	"400000baseVR2_Full",
	"800000baseCR4_Full",
	"800000baseKR4_Full",
	"800000baseDR4_Full",
	"800000baseDR4_2_Full",
	"800000baseSR4_Full",
	"800000baseVR4_Full",
}

// notSpeedModes are the bits of the bitmap that are not a speed and duplex: auto-negotiation, the
// connector types, pause and forward error correction. They are part of what a port advertises,
// and are kept as they are when a row sets which speeds to advertise.
var notSpeedModes = map[int]bool{6: true, 7: true, 8: true, 9: true, 10: true, 11: true, 13: true, 14: true, 16: true, 49: true, 50: true, 51: true, 74: true}

// LinkModeBit is the bit of a catalogue mode name, and false for a name that is none.
func LinkModeBit(name string) (int, bool) {
	b, ok := modeBitByName[name]
	return b, ok
}

// LinkModeName is the catalogue name of a bit, and false for a bit that is not a speed mode: one
// of the others in the bitmap, or one this kernel's list does not reach.
func LinkModeName(bit int) (string, bool) {
	n, ok := modeNameByBit[bit]
	return n, ok
}

// LinkModeNotSpeed says whether a bit is one of the non-speed bits of the bitmap.
func LinkModeNotSpeed(bit int) bool { return notSpeedModes[bit] }

// LinkModeNames lists every catalogue mode name in bit order. EEE takes only those in the first 32
// bits, the width of the kernel's EEE masks.
func LinkModeNames(maxBit int) []string {
	var out []string
	for b := range KernelLinkModes {
		if n, ok := modeNameByBit[b]; ok && b < maxBit {
			out = append(out, n)
		}
	}
	return out
}

// The two tables are made as the package starts, before any variable that lists the names.
var modeNameByBit, modeBitByName = linkModeTables()

func linkModeTables() (map[int]string, map[string]int) {
	byBit, byName := map[int]string{}, map[string]int{}
	for b, k := range KernelLinkModes {
		if notSpeedModes[b] {
			continue
		}
		n := linkModeCatalogueName(k)
		byBit[b], byName[n] = n, b
	}
	return byBit, byName
}

// linkModeCatalogueName turns the kernel's 100000baseKR4_Full into 100G-baseKR4-full, and
// 2500baseX_Full into 2.5G-baseX-full: the speed in the unit it is spoken in, "base", the
// signalling and medium, and the duplex. The kernel's separator between the type and the duplex is
// the last underscore, and a type may have underscores of its own (LR4_ER4, DR8_2).
func linkModeCatalogueName(k string) string {
	i := strings.Index(k, "base")
	mbps, _ := strconv.Atoi(k[:i])
	rest := k[i+len("base"):]
	duplex := ""
	if j := strings.LastIndex(rest, "_"); j >= 0 {
		switch rest[j+1:] {
		case "Half":
			duplex, rest = "-half", rest[:j]
		case "Full":
			duplex, rest = "-full", rest[:j]
		}
	}
	return speedWord(mbps) + "-base" + rest + duplex
}

// speedWord writes a speed in Mb/s the way the catalogue does: 10M, 2.5G, 800G, 1.6T.
func speedWord(mbps int) string {
	f := func(v float64, unit string) string { return strconv.FormatFloat(v, 'f', -1, 64) + unit }
	switch {
	case mbps >= 1_000_000:
		return f(float64(mbps)/1_000_000, "T")
	case mbps >= 1000:
		return f(float64(mbps)/1000, "G")
	}
	return f(float64(mbps), "M")
}
