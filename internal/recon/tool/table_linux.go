//go:build linux

package tool

import (
	"fmt"
	"net"
	"net/netip"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/netdev"
)

// toolSlots is how many runs can probe by a table at once. A run takes one of the marks 0x80000000,
// 0xa0000000, 0xc0000000 and 0xe0000000: bit 31 set and two bits of slot, which no other packet
// mark uses (the packet mark's fields end at bit 23).
const toolSlots = 4

// toolMask is the part of the mark the tools use.
const toolMask = 0xe0000000

// toolPref is the preference of a slot's temporary rules: a band of their own (four, one per slot),
// ahead of the announced prefixes' and main's, so a sweep can tell them from anything else.
func toolPref(slot int) int { return netdev.ToolPrefLo + slot }

// routeByTable makes the temporary rule that sends the run's marked packets to the table, and
// returns the mark and what removes the rule. The rule is gone when the run ends, on every path
// out; a crash in between leaves a rule for a mark nothing else uses, which the next run of the
// same slot replaces.
func (s *Subsystem) routeByTable(target netip.Addr, table uint32) (uint32, func(), error) {
	s.mu.Lock()
	slot := -1
	for i := range s.slots {
		if !s.slots[i] {
			slot = i
			s.slots[i] = true
			break
		}
	}
	s.mu.Unlock()
	if slot < 0 {
		return 0, nil, recon.Refused("E-TOOL-7", "four runs are already probing by a table: wait for one")
	}
	mark := uint32(0x80000000) | uint32(slot)<<29
	fam := 4
	if target.Is6() {
		fam = 6
	}
	pref := toolPref(slot)
	// Whatever a run that did not finish left in this slot's preference goes first, whatever table it
	// was for.
	if _, err := netdev.SweepToolRules(toolMask, func(p int) bool { return p != pref }); err != nil {
		s.o.Log.Warn("a temporary rule of a finished tool run can't be removed", "err", err)
	}
	if err := netdev.ToolRule(true, fam, pref, mark, toolMask, table); err != nil {
		s.freeSlot(slot)
		return 0, nil, fmt.Errorf("the temporary rule for table %d can't be added: %v", table, err)
	}
	reply := fam == 4
	if reply {
		if err := netdev.ToolReplyRule(true, pref, target, table); err != nil {
			_ = netdev.ToolRule(false, fam, pref, mark, toolMask, table)
			s.freeSlot(slot)
			return 0, nil, fmt.Errorf("the temporary reply rule for table %d can't be added: %v", table, err)
		}
	}
	return mark, func() {
		if err := netdev.ToolRule(false, fam, pref, mark, toolMask, table); err != nil {
			s.o.Log.Warn("the tool's temporary rule can't be removed", "table", table, "err", err)
		}
		if reply {
			if err := netdev.ToolReplyRule(false, pref, target, table); err != nil {
				s.o.Log.Warn("the tool's temporary reply rule can't be removed", "table", table, "err", err)
			}
		}
		s.freeSlot(slot)
	}, nil
}

// sweepRules removes the temporary rules of runs that no longer exist, as a restart of the core
// mid-run leaves them: every rule in the tools' preferences that no slot in use owns.
func (s *Subsystem) sweepRules() {
	s.mu.Lock()
	held := func(pref int) bool {
		i := pref - netdev.ToolPrefLo
		return i >= 0 && i < len(s.slots) && s.slots[i]
	}
	n, err := netdev.SweepToolRules(toolMask, held)
	s.mu.Unlock()
	if err != nil {
		s.o.Log.Warn("a temporary rule of a finished tool run can't be removed", "err", err)
	}
	if n > 0 {
		s.o.Log.Warn("rules left by a tool run that did not finish were removed", "rules", n)
	}
}

func (s *Subsystem) freeSlot(i int) {
	s.mu.Lock()
	s.slots[i] = false
	s.mu.Unlock()
}

// interfaceMTU is an interface's MTU now.
func interfaceMTU(name string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return i.MTU, nil
}
