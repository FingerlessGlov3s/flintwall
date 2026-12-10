package bird

import (
	"context"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// The show actions of the OSPF areas, interfaces and neighbours and of BFD sessions. An area's and an
// interface's row name an instance through the running config's build; a neighbour or a BFD session is a row of a
// view and is read from the daemon.

var (
	reAreaArg = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}$`)
	reTypeArg = regexp.MustCompile(`^[0-9]{1,5}$`)
)

var reSymbol = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// bareName is a protocol's name as the daemon's OSPF show commands take it: a symbol written as it is. A quoted name
// is a syntax error there, though the commands that take a pattern accept one; the names a row's id makes are
// letters, digits and underscores, and anything else is refused here rather than sent.
func bareName(proto string) (string, error) {
	if !reSymbol.MatchString(proto) {
		return "", recon.Refused("E-BIRD-4", "the protocol name %q can't be written to the daemon's command", proto)
	}
	return proto, nil
}

// lsadbCommand is the daemon's link state database command for an instance, narrowed by what is given. area, lsaType
// and router are checked here as well as by the schema, as BIRD reads a word it does not know as part of the next one.
func lsadbCommand(proto, area, lsaType, router string, self bool) (string, error) {
	var b strings.Builder
	b.WriteString("show ospf lsadb")
	if area != "" {
		if !reAreaArg.MatchString(area) {
			return "", recon.BadArg("area", "E-BIRD-3", "area must be a number or a dotted quad, such as 0 or 0.0.0.1")
		}
		b.WriteString(" area " + area)
	}
	if lsaType != "" {
		if !reTypeArg.MatchString(lsaType) {
			return "", recon.BadArg("type", "E-BIRD-3", "type must be the LSA type as a number, such as 1 for a router LSA")
		}
		b.WriteString(" type " + lsaType)
	}
	switch {
	case self && router != "":
		return "", recon.BadArg("router", "E-BIRD-3", "self and router can't both be given: self is this router's own LSAs")
	case self:
		b.WriteString(" self")
	case router != "":
		a, err := netip.ParseAddr(router)
		if err != nil || !a.Is4() {
			return "", recon.BadArg("router", "E-BIRD-3", "router must be a router id written as an IPv4 address, such as 192.0.2.1")
		}
		b.WriteString(" router " + a.String())
	}
	name, err := bareName(proto)
	if err != nil {
		return "", err
	}
	b.WriteString(" " + name)
	return b.String(), nil
}

// instanceOfArea is the BIRD protocol name of the OSPF instance an area belongs to, from the running config's build.
func (s *Subsystem) instanceOfArea(areaID string) (proto, areaNumber string, err error) {
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	if e == nil {
		return "", "", recon.Unavailable("E-BIRD-1", "the running config isn't known yet: try again once the routing daemon is configured")
	}
	a, ok := e.Row(routing.OSPFAreaPath, areaID)
	if !ok {
		return "", "", recon.Refused("E-BIRD-6", "area %q is not in the running config, so no instance runs it yet: commit it first", areaID)
	}
	return conf.Name("ospf", a.Get("instance").Str()), a.Get("area-id").Str(), nil
}

// ifaceMatches says whether an interface name is taken by a list of names and patterns, with a leading - for one to
// leave out. The first that matches decides, as BIRD reads them.
func ifaceMatches(patterns []string, name string) bool {
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "-")
		p = strings.TrimPrefix(p, "-")
		if ok, err := path.Match(p, name); err == nil && ok {
			return !neg
		}
	}
	return false
}

func neighborRow(m Model, n ctl.Neighbor) map[string]any {
	return map[string]any{"instance": label(m, n.Protocol), "router-id": n.RouterID, "priority": n.Priority, "state": n.State,
		"position": n.Position, "timeout": n.DeadTime, "interface": n.Interface, "address": n.Address}
}

// showOSPFBFD answers the show actions of areas, interfaces, neighbours and BFD sessions.
func (s *Subsystem) showOSPFBFD(ctx context.Context, m Model, pth, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	str := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	switch {
	case pth == routing.OSPFAreaPath && name == "show-lsdb":
		if row == nil {
			return nil, recon.BadArg("selector", "E-BIRD-2", "no OSPF area %q", selector)
		}
		proto, area, err := s.instanceOfArea(row.ID)
		if err != nil {
			return nil, err
		}
		cmd, err := lsadbCommand(proto, area, "", "", false)
		if err != nil {
			return nil, err
		}
		return s.reply(ctx, cmd)
	case pth == routing.OSPFInterfacePath && name == "show-neighbors":
		if row == nil {
			return nil, recon.BadArg("selector", "E-BIRD-2", "no OSPF interface row %q", selector)
		}
		proto, _, err := s.instanceOfArea(row.Get("area").Str())
		if err != nil {
			return nil, err
		}
		var pats []string
		for _, v := range row.Get("interfaces").Items() {
			pats = append(pats, v.Str())
		}
		name, err := bareName(proto)
		if err != nil {
			return nil, err
		}
		cmd := "show ospf neighbors " + name
		rep, err := s.o.Ctl.Do(ctx, cmd)
		if err != nil {
			return nil, err
		}
		rows := []map[string]any{}
		for _, n := range ctl.ParseOSPFNeighbors(rep) {
			if ifaceMatches(pats, n.Interface) {
				rows = append(rows, neighborRow(m, n))
			}
		}
		return map[string]any{"command": cmd, "neighbors": rows}, nil
	case pth == routing.OSPFNeighborPath && name == "show-lsdb":
		rep, err := s.o.Ctl.Do(ctx, "show ospf neighbors")
		if err != nil {
			return nil, err
		}
		// A neighbour row's id is made of what names it (its instance, router id and interface, joined by commas), so
		// the row is the one whose router id is one of the parts and whose other parts agree.
		parts := strings.Split(selector, ",")
		for _, n := range ctl.ParseOSPFNeighbors(rep) {
			if !containsStr(parts, n.RouterID) {
				continue
			}
			if len(parts) > 1 && !containsStr(parts, n.Interface) && !containsStr(parts, label(m, n.Protocol)) {
				continue
			}
			cmd, err := lsadbCommand(n.Protocol, "", "", n.RouterID, false)
			if err != nil {
				return nil, err
			}
			return s.reply(ctx, cmd)
		}
		return nil, recon.BadArg("selector", "E-BIRD-2", "no OSPF neighbour %q", selector)
	case pth == routing.BFDSessionPath && name == "show-sessions":
		return s.bfdSessions(ctx, str("address"), str("interface"), str("family"), str("type"))
	}
	return nil, recon.ErrNoAction
}

func containsStr(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// reply runs a show command and gives its lines.
func (s *Subsystem) reply(ctx context.Context, cmd string) (map[string]any, error) {
	rep, err := s.o.Ctl.Do(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return map[string]any{"command": cmd, "reply": rep.Lines()}, nil
}

// bfdSessions lists the sessions, narrowed by address, interface, family and kind. A filter that names an address
// that is not one is refused, not read as no match.
func (s *Subsystem) bfdSessions(ctx context.Context, address, iface, family, kind string) (map[string]any, error) {
	var want netip.Addr
	if address != "" {
		a, err := netip.ParseAddr(address)
		if err != nil {
			return nil, recon.BadArg("address", "E-BIRD-3", "address must be an IP address, such as 192.0.2.1 or 2001:db8::1")
		}
		want = a.WithZone("")
	}
	rep, err := s.o.Ctl.Do(ctx, "show bfd sessions all")
	if err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	for _, b := range ctl.ParseBFDSessions(rep) {
		d := b.Detail
		addr, _, _ := strings.Cut(d.Get("Address"), "%")
		a, aerr := netip.ParseAddr(addr)
		if want.IsValid() && (aerr != nil || a.WithZone("") != want) {
			continue
		}
		if iface != "" && d.Get("Interface") != iface {
			continue
		}
		if family != "" && (aerr != nil || (family == "ipv4") != a.Unmap().Is4()) {
			continue
		}
		multihop := d.Get("Session type") == "Multihop"
		if kind != "" && (kind == "multihop") != multihop {
			continue
		}
		rows = append(rows, map[string]any{"address": d.Get("Address"), "interface": d.Get("Interface"), "session-type": d.Get("Session type"),
			"state": d.Get("Session state"), "multihop": multihop, "remote-state": d.Get("Remote state"),
			"last-change": d.Get("Last state change"), "local-diagnostic": d.Get("Local diagnostic"), "remote-diagnostic": d.Get("Remote diagnostic"),
			"local-discriminator": d.Get("Local discriminator"), "remote-discriminator": d.Get("Remote discriminator"),
			"transmit-timer": d.Get("Transmit timer"), "detect-timer": d.Get("Detect timer")})
	}
	return map[string]any{"sessions": rows}, nil
}

// instanceConfig is the generated text of the peers that use a BGP instance, in the order of their names.
func (s *Subsystem) instanceConfig(m Model, id string) (string, error) {
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	if e == nil {
		return "", recon.Unavailable("E-BIRD-1", "the running config isn't known yet: try again once the routing daemon is configured")
	}
	var names []string
	for n, o := range m.Names {
		if o.Path != routing.BGPPeerPath {
			continue
		}
		peer, ok := e.Config.Row(routing.BGPPeerPath, o.ID)
		if !ok {
			continue
		}
		if in, ok := routing.PeerInstance(e.Config, peer); ok && in.ID == id {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "", recon.Refused("E-BIRD-5", "no peer uses BGP instance %q, so the daemon has nothing generated for it", id)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(m.Sessions[n])
	}
	return b.String(), nil
}
