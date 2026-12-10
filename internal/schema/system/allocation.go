package system

import (
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// AllocationPath is the view of the identity numbers: marks, table ids, zones and the rest (R-12).
const AllocationPath = "/system/allocation"

func poolNames() []string {
	out := make([]string, 0, len(schema.Pools))
	for p := range schema.Pools {
		out = append(out, string(p))
	}
	slices.Sort(out)
	return out
}

// Allocation shows every identity number given out, by pool, and frees retired ones. A
// number stays with its owner, a row's permanent id or a name, for good, and is only retired when
// the owner goes, so a rollback gets it back and no new owner takes a mark old connections carry.
// Retired numbers fill a pool in the end; purge frees them.
var Allocation = schema.Object{
	Path:  AllocationPath,
	Title: "Identity numbers",
	Help:  "Every number given out from a pool (marks, routing tables, zones and the rest) and whether its owner is still in the config. Read from the allocator, never stored. purge frees retired numbers.",
	Kind:  schema.Collection,
	View:  true,
	Status: []schema.StatusField{
		{Name: "pool", Type: schema.String(64), Help: "The pool the number comes from, such as marks or routing tables."},
		{Name: "owner", Type: schema.String(256), Help: "The row id, or name, the number belongs to."},
		{Name: "number", Type: schema.String(16), Help: "The number given out."},
		{Name: "state", Type: schema.StateWords("in-use=ok,retired=off"), Help: "in-use, or retired once its owner left the running config."},
	},
	Actions: []schema.Action{{Name: "purge", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Frees retired numbers in a pool, so a new owner can have them once the pool's fresh numbers run out. Refused for a number a retained revision uses, as a rollback to it would give its row a different number, unless force=yes. Audited.", Args: []schema.Field{
		{Name: "pool", Type: schema.Enum(poolNames()...), Required: true, Help: "The pool to purge from."},
		{Name: "owner", Type: schema.String(256), Help: "Only this owner's number. Unset is every retired number in the pool."},
		{Name: "force", Type: schema.Bool, Help: "Free numbers a retained revision uses too. Rolling back to that revision then gives the row a new number, and connections older than the purge may carry the old one."},
	}}},
}
