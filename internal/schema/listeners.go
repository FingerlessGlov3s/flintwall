package schema

import (
	"slices"
	"strings"
)

// Listener is a local port some part of the box listens on that no configuration row names, such as
// the ports an addon's manifest declares in network.listen. A rule that must keep clear of the box's
// own services reads them from the registry (A-2491).
type Listener struct {
	// Owner is who listens, such as addon:port-mapping.
	Owner string
	// Proto is tcp or udp.
	Proto string
	Port  int
}

// PortUse is a port of the box's own that something listens on, with what it is, for a rule that must
// keep clear of every one of them.
type PortUse struct {
	Service string
	Proto   string
	Port    int
}

// BoxPorts lists the box's own listeners that a rule may not hand to anyone else: the services'
// settings, and each WireGuard tunnel's port, with the number the allocator gave a tunnel on auto.
// The product's registry sets the function; one with none lists nothing.
func (r *Registry) BoxPorts(c *Config, ids map[PoolName]map[string]uint32) []PortUse {
	if r == nil || r.boxPorts == nil {
		return nil
	}
	return r.boxPorts(r, c, ids)
}

// SetBoxPorts sets what BoxPorts reads.
func (r *Registry) SetBoxPorts(f func(*Registry, *Config, map[PoolName]map[string]uint32) []PortUse) { r.boxPorts = f }

// DeclareListeners records the ports an owner's software listens on. The daemon declares each
// installed addon's before the registry is used; a later declaration for one owner replaces the
// earlier.
func (r *Registry) DeclareListeners(owner string, ls []Listener) {
	r.listeners = slices.DeleteFunc(r.listeners, func(l Listener) bool { return l.Owner == owner })
	for _, l := range ls {
		l.Owner = owner
		r.listeners = append(r.listeners, l)
	}
	slices.SortFunc(r.listeners, func(a, b Listener) int {
		if c := strings.Compare(a.Owner, b.Owner); c != 0 {
			return c
		}
		if c := strings.Compare(a.Proto, b.Proto); c != 0 {
			return c
		}
		return a.Port - b.Port
	})
}

// Listeners returns every declared listener, by owner, protocol and port. Nothing may change the
// slice.
func (r *Registry) Listeners() []Listener {
	if r == nil {
		return nil
	}
	return r.listeners
}
