package fw

import (
	"context"
	"fmt"
	"net/netip"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

var _ recon.LockoutChecker = (*Firewall)(nil)

// Has says whether an alias holds an address now, as a config has it. An alias with no data
// holds nothing, as the rows that name it wait for it.
func (a *Aliases) Has(c *schema.Config, name string, addr netip.Addr) bool {
	addr = addr.Unmap()
	v4, v6 := a.Contents(c, name)
	if addr.Is4() {
		return nft.Contains(v4, addr)
	}
	return nft.Contains(v6, addr)
}

// Lockout implements recon.LockoutChecker: the firewall's half of W-FW-38. The session is a
// new connection from its source to the box's address and port it reached, on the interface that
// holds that address now, walked through the running config and then the next. It speaks only
// when running lets it in and next doesn't, so what the simulator can't know stays quiet.
func (s *Firewall) Lockout(running, next *schema.Config, p recon.SessionPath) string {
	world, _ := s.snapshot()
	if w, err := readWorld(); err == nil {
		world = w
	}
	local := p.Local.Addr().Unmap()
	for dev, addrs := range world.Addrs {
		for _, x := range addrs {
			if x.Addr == local {
				return s.lockoutOn(running, next, p, dev)
			}
		}
	}
	return ""
}

// lockoutOn is Lockout for a session that came in on an interface.
func (s *Firewall) lockoutOn(running, next *schema.Config, p recon.SessionPath, in string) string {
	local := p.Local.Addr().Unmap()
	pkt := Packet{Src: p.Source.Addr().Unmap(), Dst: local, Proto: "tcp", SPort: int(p.Source.Port()), DPort: int(p.Local.Port()), In: in}
	world, _ := s.snapshot()
	lookup := func(c *schema.Config) Lookup {
		lk := s.simLookup(c, world)
		lk.Local = func(a netip.Addr) bool { return a == local }
		return lk
	}
	// Each config as the table the box would load for it, walked as the kernel walks it (A-2263).
	// What can't be compiled says nothing: this is a warning, not a guess.
	eval := func(c *schema.Config) (*Simulation, error) {
		t, err := s.configTable(c)
		if err != nil {
			return nil, err
		}
		return EvaluateTable(c, t, pkt, lookup(c))
	}
	before, err := eval(running)
	if err != nil || before.Verdict != "accepted" {
		return ""
	}
	after, err := eval(next)
	if err != nil || after.Verdict == "accepted" {
		return ""
	}
	where := after.Pair
	if where == "" {
		where = "no zone holds " + in
	}
	return fmt.Sprintf("the firewall: a connection from %s to %s on %s would be %s (%s, %s)", pkt.Src, p.Local, in, after.Verdict, where, after.Rule)
}

// configTable is the table the box would load for a config held as a plain one, as the lockout check
// holds it, with running's numbers where they fit.
func (s *Firewall) configTable(c *schema.Config) (*Compiled, error) {
	var ids map[schema.PoolName]map[string]uint32
	var reg *schema.Registry
	if env := s.environment(context.Background()); env != nil {
		if r := env.Running(); r != nil {
			ids, reg = r.IDs, r.Registry
		}
	}
	if reg == nil {
		r, err := simRegistry()
		if err != nil {
			return nil, err
		}
		reg = r
	}
	d, err := s.Compile(simEffective(reg, c, ids))
	if err != nil {
		return nil, err
	}
	return &Compiled{Out: d.Out, Contents: d.Contents}, nil
}
