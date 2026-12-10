package replica

import (
	"fmt"
	"sort"
	"strings"
)

// InstanceKey is how an instance is described in the heartbeat: its family, VRID and priority.
func InstanceKey(family int, vrid, priority int64) string {
	return fmt.Sprintf("IPv%d vrid %d priority %d", family, vrid, priority)
}

func vridOf(s string) string {
	if i := strings.Index(s, " priority "); i >= 0 {
		return s[:i]
	}
	return s
}

// Mismatches are the checks at connect between this box's instances and the peer's, by name:
// E-HA-20, an instance one box has and the other doesn't, or a different family or VRID, which the
// pair would never agree on; and W-HA-20, equal priorities, which work by address tie-break but make
// the outcome hard to read.
func Mismatches(local, peer map[string]string) []string {
	if local == nil || peer == nil {
		return nil
	}
	var out []string
	names := map[string]bool{}
	for n := range local {
		names[n] = true
	}
	for n := range peer {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		l, lok := local[n]
		p, pok := peer[n]
		switch {
		case !pok:
			out = append(out, fmt.Sprintf("E-HA-20: %s is on this box and not the peer", n))
		case !lok:
			out = append(out, fmt.Sprintf("E-HA-20: %s is on the peer and not this box", n))
		case vridOf(l) != vridOf(p):
			out = append(out, fmt.Sprintf("E-HA-20: %s is %s here and %s on the peer", n, vridOf(l), vridOf(p)))
		case l == p:
			out = append(out, fmt.Sprintf("W-HA-20: %s has the same priority on both boxes", n))
		}
	}
	return out
}

// RouterIDMismatches is W-HA-9 at connect: an active-only BGP peer whose session would carry another
// router id on each box, so after a failover its neighbour sees a new BGP identifier from the same
// address. Router ids are each box's own, so only the boxes together can tell; an instance's
// ha-router-id gives both one. A peer one box doesn't list is left to the config's own checks.
func RouterIDMismatches(local, peer map[string]string) []string {
	var out []string
	names := make([]string, 0, len(local))
	for n := range local {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if p, ok := peer[n]; ok && p != local[n] {
			out = append(out, fmt.Sprintf("W-HA-9: the active-only BGP peer %s has router id %s here and %s on the peer, so its neighbour sees another BGP identifier after a failover: set ha-router-id on its instance", n, local[n], p))
		}
	}
	return out
}
