package dhcpd

import (
	"slices"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// staticIndex is a config's DHCP servers and static leases laid out for lookup, built once for a
// config and used for every lease, so matching a lease to its static rows does not read every row
// of the config for each lease (A-982).
type staticIndex struct {
	// servers are the enabled servers' names, by family.
	servers [2]map[string]bool
	// rows are each family's enabled static leases, in the config's order.
	rows [2][]schema.EffRow
	// by finds rows by server and one identifier: the position of each row in rows.
	by [2]map[staticKey][]int
	// always are the IPv4 static leases that are in their aliases whether their host is on or not.
	always []schema.EffRow
}

type staticKey struct {
	kind   byte // 'm' MAC address, 'c' client-id, 'a' agent circuit-id, 'd' DUID
	server string
	value  string
}

func buildStaticIndex(e *schema.Effective) *staticIndex {
	x := &staticIndex{}
	for i, path := range []string{dhcpsrv.ServerPath, dhcpsrv.Server6Path} {
		x.servers[i] = map[string]bool{}
		for _, r := range enabledRows(e.Rows(path)) {
			x.servers[i][r.Get("name").Str()] = true
		}
	}
	for i, path := range []string{dhcpsrv.LeasePath, dhcpsrv.Lease6Path} {
		x.by[i] = map[staticKey][]int{}
		x.rows[i] = enabledRows(e.Rows(path))
		for n, r := range x.rows[i] {
			server := r.Get("server").Str()
			add := func(kind byte, field string) {
				if v := r.Get(field).Str(); v != "" {
					if kind == 'a' {
						v = dhcpsrv.AgentIDKey(v)
					}
					k := staticKey{kind, server, v}
					x.by[i][k] = append(x.by[i][k], n)
				}
			}
			if i == 0 {
				add('m', "mac-address")
				add('c', "client-id")
				add('a', "agent-circuit-id")
			} else {
				add('d', "duid")
				add('m', "mac-address")
			}
		}
	}
	for _, sl := range x.rows[0] {
		if sl.Get("alias-mode").Str() == "always" && sl.Get("address").Str() != "" {
			x.always = append(x.always, sl)
		}
	}
	return x
}

func famIdx(family int) int {
	if family == 6 {
		return 1
	}
	return 0
}

// serverOn says a lease's server is configured and on.
func (x *staticIndex) serverOn(l Lease) bool { return x.servers[famIdx(l.Family)][l.Server] }

// staticFor is the static leases a lease comes from, in the config's order.
func (x *staticIndex) staticFor(l Lease) []schema.EffRow {
	f := famIdx(l.Family)
	var hit []int
	look := func(kind byte, v string) {
		if v != "" {
			hit = append(hit, x.by[f][staticKey{kind, l.Server, v}]...)
		}
	}
	if f == 0 {
		look('m', l.MAC)
		look('c', l.ClientID)
		look('a', l.CircuitID)
	} else {
		look('d', l.DUID)
		look('m', l.MAC)
	}
	if len(hit) == 0 {
		return nil
	}
	slices.Sort(hit)
	hit = slices.Compact(hit)
	out := make([]schema.EffRow, len(hit))
	for i, n := range hit {
		out[i] = x.rows[f][n]
	}
	return out
}

// statics keeps the index of the config last asked about. A config does not change, so its index
// is good until another config is the one that runs.
type statics struct {
	mu  sync.Mutex
	e   *schema.Effective
	idx *staticIndex
}

func (c *statics) of(e *schema.Effective) *staticIndex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.e != e || c.idx == nil {
		c.e, c.idx = e, buildStaticIndex(e)
	}
	return c.idx
}

// rowLeases answers "which lease does this static row hold" for every row with one walk of the lease
// table, kept while the table and the config are as they were. The index answers which rows
// a lease comes from; a status read of a row needs the other way, and asking it by walking the table
// for each row is rows times leases.
type rowLeases struct {
	mu    sync.Mutex
	e     *schema.Effective
	gen   uint64
	valid bool
	by    map[string]Lease // by family and row id
}

func rowKey(family int, id string) string { return string(rune('0'+family)) + "|" + id }

// leaseOfRow is the first lease, in the table's order, that came from a static row.
func (s *Subsystem) leaseOfRow(e *schema.Effective, family int, id string) (Lease, bool) {
	c := &s.rowLeases
	gen := s.leases.generation()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid || c.e != e || c.gen != gen {
		idx := s.sidx.of(e)
		c.by = map[string]Lease{}
		for _, l := range s.leases.view() {
			if l.Type == "registered" {
				continue
			}
			for _, sl := range idx.staticFor(l) {
				k := rowKey(l.Family, sl.ID)
				if _, have := c.by[k]; !have {
					c.by[k] = l
				}
			}
		}
		c.e, c.gen, c.valid = e, gen, true
	}
	l, ok := c.by[rowKey(family, id)]
	return l, ok
}
