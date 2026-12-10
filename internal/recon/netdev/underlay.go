package netdev

import (
	"maps"
	"net/netip"
	"sort"

	"flintwall.org/flintwall/internal/schema"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// A strict L2TP underlay (A-751): the client's host route to its server goes in a managed table of
// its own, underlay-<client>, with a blackhole for each family behind it, and a rule sends this
// box's own packets to the server there, ahead of everything but the checks' private paths. With
// the underlay gone, the route goes or the kernel ignores it, the blackhole answers, and the
// tunnel's packets go nowhere rather than out of another WAN. A LAN client's traffic to the same
// address follows the ordinary routes, as the rule is for this box's own packets only.

// underlaySpec is one L2TP client's strict underlay.
type underlaySpec struct {
	ID, Name  string // the client's row id and interface name
	Table     uint32
	TableName string
	// Server is the address the route and rule go to: a literal connect-to, or the address the
	// client's attempt uses. Invalid while neither is known, when only the table and its
	// blackholes are there.
	Server netip.Addr
	// Dynamic says the server came from the client's attempt, so the route comes and goes with it.
	Dynamic bool
	Hop     HopSpec
	Metric  uint32
}

// underlayOwner names a strict underlay's table, in the table pool, and its rule.
func underlayOwner(id string) string { return "underlay:" + id }

// underlayClients is every enabled L2TP client with a strict underlay, in the config.
func underlayClients(c *schema.Config) []schema.Row {
	var out []schema.Row
	for _, r := range c.Rows(pschema.L2TPPath) {
		if r.Get("disabled").Bool() || !pschema.StrictUnderlay(r.Get) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// underlaySpecs compiles the strict underlays. It reads the config, and the server addresses the
// PPP subsystem has now, as the return path reads the kernel's defaults.
func (k *Kernel) underlaySpecs(e *schema.Effective) []underlaySpec {
	var servers map[string]netip.Addr
	if k.UnderlayServers != nil {
		servers = maps.Clone(k.UnderlayServers())
	}
	var out []underlaySpec
	for _, row := range underlayClients(e.Config) {
		r, ok := e.Row(pschema.L2TPPath, row.ID)
		if !ok {
			continue
		}
		table, ok := e.ID(schema.PoolTable, underlayOwner(r.ID))
		if !ok {
			continue // not given a number yet: the next pass has one
		}
		name := r.Get("name").Str()
		s := underlaySpec{ID: r.ID, Name: name, Table: table, TableName: pschema.UnderlayTableName(name),
			Metric: uint32(r.Get("underlay-distance").Int())*1000 + 1}
		if a, err := netip.ParseAddr(r.Get("connect-to").Str()); err == nil {
			s.Server = a.Unmap()
		} else if a, ok := servers[r.ID]; ok {
			s.Server, s.Dynamic = a, true
		}
		gw, _ := netip.ParseAddr(r.Get("underlay-gateway").Str())
		s.Hop = HopSpec{Addr: gw, Dev: r.Get("underlay-interface").Str(), Weight: 1}
		if s.Server.IsValid() && gw.IsValid() && gw.Is4() != s.Server.Is4() {
			s.Server = netip.Addr{} // a name's address of the other family: validation refuses a literal
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// addUnderlayTables puts in each strict underlay's table: a blackhole for each family, always, and
// the host route to the server once its address is known.
func (s *Routes) addUnderlayTables(d *RoutesDesired, e *schema.Effective) {
	for _, u := range s.k.underlaySpecs(e) {
		why := u.Name + "'s strict underlay"
		d.Tables = append(d.Tables, TableInfo{ID: u.Table, Name: u.TableName, Managed: true})
		for _, dst := range familyRoutes("both") {
			d.Routes = append(d.Routes, RouteSpec{Key: routeKey(u.Table, dst, terminalMetric), Table: u.Table, TableName: u.TableName, Dst: dst,
				Metric: terminalMetric, Type: "blackhole", Proto: protoManaged, Kind: "terminal", Rows: []string{u.ID}, Because: why})
		}
		if !u.Server.IsValid() {
			continue
		}
		dst := netip.PrefixFrom(u.Server, u.Server.BitLen())
		d.Routes = append(d.Routes, RouteSpec{Key: routeKey(u.Table, dst, u.Metric), Table: u.Table, TableName: u.TableName, Dst: dst, Metric: u.Metric,
			Type: "unicast", Hops: []HopSpec{u.Hop}, TargetScope: 10, Scope: 30, Proto: protoManaged, Kind: "underlay", Rows: []string{u.ID},
			Because: why, Dynamic: u.Dynamic})
	}
}

// addUnderlayRules sends this box's own packets to each strict underlay's server into its table:
// iif lo is what the kernel's lookup for a local socket, and the firewall's source check, give.
func (s *Rules) addUnderlayRules(d *RulesDesired, e *schema.Effective, prev map[string]int) error {
	var owners []string
	var specs []underlaySpec
	for _, u := range s.k.underlaySpecs(e) {
		if u.Server.IsValid() {
			owners = append(owners, underlayOwner(u.ID))
			specs = append(specs, u)
		}
	}
	got, err := assignFixed("strict L2TP underlays", owners, 1, prev, bandUnderlayLo, bandUnderlayHi)
	if err != nil {
		return err
	}
	maps.Copy(d.Prefs, got)
	for _, u := range specs {
		o := underlayOwner(u.ID)
		d.Rules = append(d.Rules, RuleSpec{Owner: o, Generated: true, Because: u.Name + "'s own packets to its server go by its underlay or nowhere",
			Family: familyInt(u.Server), Pref: got[o], Action: frToTable, Table: u.Table, Dst: netip.PrefixFrom(u.Server, u.Server.BitLen()), IIF: "lo", Suppress: -1})
	}
	return nil
}
