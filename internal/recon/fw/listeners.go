package fw

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/listeners"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// readListeners reads the kernel's sockets; tests replace it.
var readListeners = listeners.Read

// Exposure is which zones can reach a listening socket through their input policy.
type Exposure struct {
	// Exposed are zones that are not management zones whose input policy lets traffic reach the
	// socket: the zones a new listener must not appear in unasked (UPD-LISTEN-1).
	Exposed []string
	// Management are zones that reach it as management: role=management, or a management service.
	Management []string
	// Detail is one line for each zone that reaches it, with what let it in.
	Detail []string
}

// Kind is exposed, management or none.
func (e Exposure) Kind() string {
	switch {
	case len(e.Exposed) > 0:
		return "exposed"
	case len(e.Management) > 0:
		return "management"
	}
	return "none"
}

// probeSources are the sources a zone's traffic is tried from: a host in each connected prefix of
// the zone's interface, and an address from elsewhere. A rule that only lets a prefix in is found
// by the first; one that lets anyone in, by either.
func probeSources(w World, iface string, fam int) []netip.Addr {
	var out []netip.Addr
	for _, a := range w.Addrs[iface] {
		if (fam == 4) != a.Addr.Is4() || a.Addr.IsLinkLocalUnicast() {
			continue
		}
		pre, err := a.Addr.Prefix(a.Bits)
		if err != nil {
			continue
		}
		peer := pre.Addr().Next()
		if peer == a.Addr {
			peer = peer.Next()
		}
		if pre.Contains(peer) {
			out = append(out, peer)
		}
	}
	if fam == 4 {
		return append(out, netip.MustParseAddr("198.51.100.77"))
	}
	return append(out, netip.MustParseAddr("2001:db8:ffff::77"))
}

// boxAddrs are the box's own addresses of a family on an interface, global ones first.
func boxAddrs(w World, iface string, fam int) []netip.Addr {
	var g, l []netip.Addr
	for _, a := range w.Addrs[iface] {
		if (fam == 4) != a.Addr.Is4() {
			continue
		}
		if a.Addr.IsLinkLocalUnicast() {
			l = append(l, a.Addr)
		} else {
			g = append(g, a.Addr)
		}
	}
	return append(g, l...)
}

// anyBoxAddr is every address of the box of a family, those of the interface a packet arrives on
// first: the kernel takes a packet for any local address from any interface, so a rule that names
// one is a way in to a wildcard socket from every zone it lets reach it.
func anyBoxAddr(w World, iface string, fam int) []netip.Addr {
	out := boxAddrs(w, iface, fam)
	have := make(map[netip.Addr]bool, len(out))
	for _, a := range out {
		have[a] = true
	}
	others := make([]string, 0, len(w.Addrs))
	for n := range w.Addrs {
		if n != iface {
			others = append(others, n)
		}
	}
	sort.Strings(others)
	for _, n := range others {
		for _, a := range boxAddrs(w, n, fam) {
			if !have[a] {
				have[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// ExposureOf asks, for each zone and family the socket can be reached by, whether the zone's input
// policy lets a packet to it through, by the simulator (so it reads the rules as the compiler
// does). A socket on a loopback address is reached by the box itself and no zone. A socket bound
// to one address is reached through any interface, as the kernel takes a packet for any local
// address from any interface; a wildcard one, through any address of the box (anyBoxAddr). A rule it
// can't decide (one that needs a mark, a connection state) counts as letting traffic in, and a
// simulation that fails counts too: it fails closed.
func ExposureOf(c *schema.Config, t *Compiled, sock listeners.Socket, w World, lk Lookup) Exposure {
	return exposureOf(c, t, sock, w, lk, nil)
}

// exposureOf is ExposureOf with the box's address classes, which a view of many sockets makes once.
func exposureOf(c *schema.Config, t *Compiled, sock listeners.Socket, w World, lk Lookup, cl *dstClasses) Exposure {
	var ex Exposure
	if sock.Addr.IsLoopback() {
		return ex
	}
	if t == nil {
		var err error
		if t, err = CompileConfig(c, lk); err != nil {
			// Fails closed: every zone is exposed, with why.
			for _, z := range c.Rows(fwschema.ZonePath) {
				ex.Exposed = append(ex.Exposed, z.Get("name").Str())
			}
			ex.Detail = append(ex.Detail, "could not be decided: "+err.Error())
			sort.Strings(ex.Exposed)
			return ex
		}
	}
	var fams []int
	switch {
	case sock.Dual:
		fams = []int{4, 6}
	case sock.Addr.Is4():
		fams = []int{4}
	default:
		fams = []int{6}
	}
	for _, z := range c.Rows(fwschema.ZonePath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if z.Get("disabled").Bool() {
			continue
		}
		zone, role := z.Get("name").Str(), fwschema.RoleOf(z)
		viaMgmt, viaOther := false, false
		var why []string
	probe:
		for _, it := range z.Get("interfaces").Items() {
			iface := it.Str()
			if _, here := w.MTU[iface]; !here {
				continue
			}
			for _, fam := range fams {
				dsts := []netip.Addr{sock.Addr}
				if sock.Wildcard() {
					dsts = anyBoxAddr(w, iface, fam)
					if cl == nil && !exposureFullProbe {
						cl = newDstClasses(t, lk, w)
					}
					if cl != nil && !exposureFullProbe {
						dsts = cl.reps(dsts)
					}
				}
				for _, dst := range dsts {
					// The socket's address is the box's, whatever the box's addresses are now.
					local := lk
					local.Local = func(a netip.Addr) bool { return a == dst || lk.Local != nil && lk.Local(a) }
					for _, src := range probeSources(w, iface, fam) {
						sim, err := EvaluateTable(c, t, Packet{Src: src, Dst: dst, Proto: sock.Proto, SPort: 40000, DPort: int(sock.Port), In: iface}, local)
						switch {
						case err != nil:
							viaOther = true
							why = append(why, fmt.Sprintf("%s: could not be decided (%v)", iface, err))
						case sim.ToZone == "self" && sim.Verdict == "accepted":
							if role == fwschema.RoleManagement || sim.Rule == "management" {
								viaMgmt = true
							} else {
								viaOther = true
							}
							why = append(why, fmt.Sprintf("%s from %s: accepted by %s", iface, src, sim.Rule))
						case sim.ToZone == "self" && sim.MayLetIn:
							if role == fwschema.RoleManagement {
								viaMgmt = true
							} else {
								viaOther = true
							}
							why = append(why, fmt.Sprintf("%s from %s: may be let in by %s", iface, src, strings.Join(sim.MayMatch, ", ")))
						default:
							continue
						}
						// One reason a zone and family is enough.
						continue probe
					}
				}
			}
		}
		switch {
		case viaOther:
			ex.Exposed = append(ex.Exposed, zone)
		case viaMgmt:
			ex.Management = append(ex.Management, zone)
		}
		if len(why) > 0 {
			ex.Detail = append(ex.Detail, zone+" ("+role+"): "+strings.Join(why, "; "))
		}
	}
	sort.Strings(ex.Exposed)
	sort.Strings(ex.Management)
	return ex
}

func addressZone(c *schema.Config, w World, a netip.Addr) string {
	if a.IsUnspecified() {
		return ""
	}
	for iface, addrs := range w.Addrs {
		for _, x := range addrs {
			if x.Addr == a {
				z, ok := fwschema.ZoneOf(c, iface)
				if !ok && w.VMACParent[iface] != "" {
					z, _ = fwschema.ZoneOf(c, w.VMACParent[iface])
				}
				return z
			}
		}
	}
	return ""
}

// ListenerRows is /firewall/listener: each listening socket with the zones that reach it.
func ListenerRows(c *schema.Config, t *Compiled, socks []listeners.Socket, w World, lk Lookup, eph [2]uint16) []map[string]any {
	rows := make([]map[string]any, 0, len(socks))
	if t == nil {
		t, _ = CompileConfig(c, lk) // once for every socket; one that will not compile is decided in exposureOf, as before
	}
	var cl *dstClasses
	if t != nil && !exposureFullProbe && slices.ContainsFunc(socks, func(s listeners.Socket) bool { return s.Wildcard() }) {
		cl = newDstClasses(t, lk, w)
	}
	for _, sock := range socks {
		ex := exposureOf(c, t, sock, w, lk, cl)
		scope := "address"
		switch {
		case sock.Addr.IsLoopback():
			scope = "loopback"
		case sock.Wildcard():
			scope = "wildcard"
		}
		strs := func(l []string) []any {
			out := make([]any, 0, len(l))
			for _, s := range l {
				out = append(out, s)
			}
			return out
		}
		row := map[string]any{
			"name": sock.ID(), "protocol": sock.Proto, "address": sock.Addr.String(), "port": sock.Port, "family": sock.Family(),
			"scope": scope, "process": sock.Process, "pid": sock.PID, "user-id": sock.UID, "address-zone": addressZone(c, w, sock.Addr),
			"exposed-to": strs(ex.Exposed), "management-to": strs(ex.Management), "exposure": ex.Kind(), "detail": strs(ex.Detail),
			"ephemeral": sock.Port >= eph[0] && sock.Port <= eph[1],
		}
		// A socket whose process could not be found has no process id, which is not 0.
		if sock.PID <= 0 {
			delete(row, "pid")
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *Firewall) listeners(ctx context.Context, q map[string]string) ([]map[string]any, error) {
	env := s.environment(ctx)
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	socks, err := readListeners()
	if err != nil {
		return nil, err
	}
	c := env.Running().HeldConfig() // with the triggers' holds
	// The table the box loads, walked as the kernel walks it (A-2263). One that won't compile is
	// compiled from config alone, and failing that every zone is exposed.
	t, err := s.simTable(env.Running())
	if err != nil {
		t = nil
	}
	world, _ := s.snapshot()
	if w, err := readWorld(); err == nil {
		world = w
	}
	world.VMACParent = schemaha.VMACParents(schemaha.VMACs(env.Running()))
	lo, hi := listeners.EphemeralRange()
	rows := ListenerRows(c, t, socks, world, s.simLookup(c, world), [2]uint16{lo, hi})
	if want := q["exposure"]; want != "" {
		rows = slices.DeleteFunc(rows, func(r map[string]any) bool { return r["exposure"] != want })
	}
	return rows, nil
}
