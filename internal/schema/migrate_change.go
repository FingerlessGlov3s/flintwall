package schema

import (
	"fmt"
	"slices"
)

// StagedChange is one row's staged change in its stored form: the fields set, as decoded JSON, and the
// names unset. It is what a candidate's journal holds (A-4072).
type StagedChange struct {
	Path, ID string
	Set      map[string]any
	Unset    []string
	// Src is, in MigrateStaged's answer, the index of the change it came from: a change to a row that a
	// migration split into two comes back as two changes (A-5220).
	Src int
}

// renameTables is the table of each version's rename migration, by the version it migrates from.
var renameTables = map[int][]rename{2: renamesV3, 3: renamesV4, 4: renamesV5, 8: renamesV9}

// stagedMoves are the migrations that move or split rows between paths, by the version they migrate from.
// A staged change goes through them by its own rules, as it holds only what it changes: a change to an
// address that doesn't give the address can't be put in its family's table by its value (A-5220).
var stagedMoves = map[int]func(StagedChange, func(id string) string) []StagedChange{6: stagedV7, 7: stagedV8, 8: stagedV9}

// MigrateStaged brings staged changes from schema version from to this build's by the migrations the
// stored config is brought by: the same tables, so a candidate staged under the old words means what it
// said. A set field goes through the migration as a field of a row. An unset one has no value, so it is
// followed by name through the renames alone. locate says which path holds a row of this id in this
// build's running config, or "" when none does (nil is none). The input is not changed.
func MigrateStaged(changes []StagedChange, from int, locate func(id string) string) ([]StagedChange, error) {
	if from < 6 {
		for _, c := range changes {
			if c.Path != "/firewall/rule" && c.Path != "/firewall/nat" && c.Path != "/firewall/mangle" {
				continue
			}
			_, set := c.Set["port"]
			if set || slices.Contains(c.Unset, "port") {
				return nil, errPortRemoved(c.Path)
			}
		}
	}
	if locate == nil {
		locate = func(string) string { return "" }
	}
	var out []StagedChange
	for i, c := range changes {
		cs := []StagedChange{{Path: c.Path, ID: c.ID, Set: copyFields(c.Set), Unset: slices.Clone(c.Unset)}}
		for v := from; v < Version; v++ {
			var next []StagedChange
			for _, x := range cs {
				if move := stagedMoves[v]; move != nil {
					next = append(next, move(x, locate)...)
					continue
				}
				y, err := stagedStep(x, v)
				if err != nil {
					return nil, err
				}
				next = append(next, y)
			}
			cs = next
		}
		for j := range cs {
			cs[j].Src = i
		}
		out = append(out, cs...)
	}
	return out, nil
}

// stagedStep is one row-local migration of one change: the set fields as a row, the unset ones by name.
func stagedStep(c StagedChange, v int) (StagedChange, error) {
	fields := c.Set
	if fields == nil {
		fields = map[string]any{}
	}
	objects := map[string]any{c.Path: []any{map[string]any{"id": c.ID, "fields": fields}}}
	if err := Migrate(objects, v, v+1, Migrations); err != nil {
		return c, err
	}
	out := StagedChange{Path: c.Path, ID: c.ID, Set: fields}
	for _, name := range c.Unset {
		n, err := renamedField(c.Path, name, v, v+1)
		if err != nil {
			return c, err
		}
		out.Unset = append(out.Unset, n)
	}
	return out, nil
}

// renamedField is the name a field has at schema version to, given the name it had at schema version from.
func renamedField(path, name string, from, to int) (string, error) {
	for v := from; v < to; v++ {
		for _, r := range renameTables[v] {
			if r.Path == path && r.Field == name && r.Arg == "" && r.To != "" {
				name = r.To
				break
			}
		}
	}
	if name == "" {
		return "", fmt.Errorf("%s: an empty field name", path)
	}
	return name, nil
}

// stagedV7 is the version 7 split for one staged change (A-5218, A-5220). An address or neighbour goes to its
// family's table by the address it sets, or else by where this build has the row; a settings change splits by
// the field map, its IPv6 half on the row the stored config's migration made.
func stagedV7(c StagedChange, locate func(string) string) []StagedChange {
	switch c.Path {
	case "/ip/address", "/ip/neighbor":
		to := map[string]string{"/ip/address": "/ipv6/address", "/ip/neighbor": "/ipv6/neighbor"}[c.Path]
		is6 := locate(c.ID) == to
		if a, ok := c.Set["address"].(string); ok {
			is6, _ = valueIs6(a)
		}
		drop := v7AddrDrop6
		if c.Path == "/ip/neighbor" {
			drop = nil
		}
		if is6 {
			drop = v7AddrDrop4
			if c.Path == "/ip/neighbor" {
				drop = v7NeighDrop4
			}
			c.Path = to
		}
		if c.Set != nil {
			dropFields(c.Set, drop, "it applies to the other family only")
		}
		c.Unset = slices.DeleteFunc(c.Unset, func(n string) bool { return slices.Contains(drop, n) })
		return []StagedChange{c}
	case "/ip/settings", "/ip/settings/interface":
		m, to, id6 := V7SettingsMap, "/ipv6/settings", c.ID
		if c.Path == "/ip/settings/interface" {
			m, to, id6 = V7SettingsIfMap, "/ipv6/settings/interface", V7SplitID(c.ID)
		}
		f4, f6 := SplitV7Fields(m, c.Set)
		var u4, u6 []string
		for _, n := range c.Unset {
			w := v7Where(m, n)
			if n == "routed-prefix" {
				w = both(n)
			}
			if w.To4 != "" {
				u4 = append(u4, w.To4)
			}
			if w.To6 != "" {
				u6 = append(u6, w.To6)
			}
		}
		var out []StagedChange
		if len(f4) > 0 || len(u4) > 0 {
			out = append(out, StagedChange{Path: c.Path, ID: c.ID, Set: f4, Unset: u4})
		}
		if f6 != nil || len(u6) > 0 {
			out = append(out, StagedChange{Path: to, ID: id6, Set: f6, Unset: u6})
		}
		return out
	}
	return []StagedChange{c}
}

// StagedKeys are the rows a staged change to path and id written at schema version from can be on in this
// build: its own, and the rows a migration moved or split it to. A candidate's edit that takes the change
// back takes back each of them.
func StagedKeys(path, id string, from int) []RowKey {
	out := []RowKey{{Path: path, ID: id}}
	if path == v8RouteFrom && from < 8 && Version >= 8 {
		return append(out, RowKey{Path: "/ip/route", ID: id}, RowKey{Path: "/ipv6/route", ID: id})
	}
	if from >= 7 || Version < 7 {
		return out
	}
	switch path {
	case "/ip/address":
		out = append(out, RowKey{Path: "/ipv6/address", ID: id})
	case "/ip/neighbor":
		out = append(out, RowKey{Path: "/ipv6/neighbor", ID: id})
	case "/ip/settings":
		out = append(out, RowKey{Path: "/ipv6/settings", ID: id})
	case "/ip/settings/interface":
		out = append(out, RowKey{Path: "/ipv6/settings/interface", ID: V7SplitID(id)})
	}
	return out
}
