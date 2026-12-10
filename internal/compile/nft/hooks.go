package nft

import "fmt"

// OptionalHooks are the base chains written only when they hold a rule (A-771): an empty filter
// chain at raw or mangle priority does nothing, and each costs every packet a pass through its hook,
// about half a microsecond a new connection over the four on the forwarding path. The nat chains are
// always written: the kernel translates a connection already translated from within its nat hooks,
// so taking the last NAT row's chains away would stop the translation of connections still running
// on it. input, forward and output decide everything, with a drop policy, and are always there.
var OptionalHooks = map[string]bool{"raw_pre": true, "raw_out": true, "mangle_pre": true, "mangle_in": true, "mangle_fwd": true, "mangle_out": true, "mangle_post": true}

// dropEmptyHooks leaves out the optional base chains with no rules.
func (c *compiler) dropEmptyHooks() {
	kept := c.out.Chains[:0]
	for _, ch := range c.out.Chains {
		if OptionalHooks[ch.Name] && len(ch.Rules) == 0 {
			delete(c.chains, ch.Name)
			continue
		}
		kept = append(kept, ch)
	}
	c.out.Chains = kept
}

// MangleChain is the chain a logged mangle row's matching packets go to (A-773), by its row, its
// chain and the family of its line.
func MangleChain(rowID, chain string, fam int) string {
	n := "mg_" + rowID + "_" + chain
	if fam != 0 {
		n += fmt.Sprintf("_%d", fam)
	}
	return n
}
