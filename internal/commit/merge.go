package commit

import (
	"fmt"
	"sort"

	"flintwall.org/flintwall/internal/schema"
)

// Op says what a candidate does to a row.
type Op string

const (
	OpAdd    Op = "add"
	OpUpdate Op = "update"
	OpRemove Op = "remove"
)

// RowChange is a candidate's edit to one row. It records only what the session
// changed, never a whole row, which is what lets two sessions edit different fields
// of one row and merge.
type RowChange struct {
	Op  Op
	Set map[string]schema.Value // a zero Value means back to the default
	Pos string                  // new position. Empty means unmoved
}

// Changes is a candidate's edits.
type Changes map[schema.RowKey]*RowChange

// Clone returns a deep copy, for working on while the original stays in use.
func (c Changes) Clone() Changes {
	out := make(Changes, len(c))
	for k, rc := range c {
		n := &RowChange{Op: rc.Op, Pos: rc.Pos, Set: make(map[string]schema.Value, len(rc.Set))}
		for f, v := range rc.Set {
			n.Set[f] = v
		}
		out[k] = n
	}
	return out
}

func (c Changes) keys() []schema.RowKey {
	out := make([]schema.RowKey, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Conflict is one place where a candidate and a newer commit disagree. Both values
// are listed, so the person resolving it needn't go and look them up.
type Conflict struct {
	Path   string       `json:"path"`
	ID     string       `json:"id"`
	Field  string       `json:"field,omitempty"` // empty when the row as a whole conflicts
	Base   schema.Value `json:"base"`
	Yours  schema.Value `json:"yours"`
	Theirs schema.Value `json:"theirs"`
	Reason string       `json:"reason"`
}

// Merge is a three-way merge at field level. base is the revision the candidate
// started from, latest is what's running now, and changes are the candidate's. A
// field only one side changed takes that side's value. Both sides making the same
// change isn't a conflict. Pure.
func Merge(base, latest *schema.Config, changes Changes) (*schema.Config, []Conflict) {
	b := latest.Edit()
	var conflicts []Conflict
	for _, key := range changes.keys() {
		conflicts = append(conflicts, mergeRow(b, base, latest, key, changes[key])...)
	}
	return b.Done(), conflicts
}

// mergeRow writes one change's row into b, which holds latest's version of that row, and returns the
// mergeRow writes one change's row into b, which holds latest's version of that row, and returns the
// change's conflicts. Merge is this for every change in key order; a candidate's kept view is this for
// the rows an edit touched (A-2095).
func mergeRow(b *schema.Builder, base, latest *schema.Config, key schema.RowKey, ch *RowChange) []Conflict {
	baseRow, inBase := base.Row(key.Path, key.ID)
	latestRow, inLatest := latest.Row(key.Path, key.ID)
	// A singleton's row always exists. Stored rows are just the ones with
	// something set, and a singleton going from no row to one isn't an add.
	if key.ID == schema.SingletonID {
		if !inBase {
			baseRow, inBase = schema.NewRow(key.ID, ""), true
		}
		if !inLatest {
			latestRow, inLatest = schema.NewRow(key.ID, ""), true
		}
	}
	// A row committed after the base has no base version. The session saw it in
	// the merged view, so treat that as the version it edited.
	if !inBase && inLatest {
		baseRow = latestRow
	}

	var conflicts []Conflict
	switch ch.Op {
	case OpAdd:
		if inLatest {
			return []Conflict{{Path: key.Path, ID: key.ID, Reason: "a row with this id already exists"}}
		}
		r := schema.NewRow(key.ID, ch.Pos)
		for f, v := range ch.Set {
			r = r.With(f, v)
		}
		b.Put(key.Path, r)

	case OpRemove:
		if !inLatest {
			return nil // both sides removed it
		}
		if !latestRow.Equal(baseRow) {
			return []Conflict{{Path: key.Path, ID: key.ID, Reason: "you removed this row, and a newer commit changed it"}}
		}
		b.Delete(key.Path, key.ID)

	case OpUpdate:
		if !inLatest {
			return []Conflict{{Path: key.Path, ID: key.ID, Reason: "you changed this row, and a newer commit removed it"}}
		}
		r := latestRow
		fields := make([]string, 0, len(ch.Set))
		for f := range ch.Set {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		for _, f := range fields {
			ours, theirs, was := ch.Set[f], latestRow.Get(f), baseRow.Get(f)
			if theirs == ours {
				continue
			}
			if theirs != was {
				conflicts = append(conflicts, Conflict{Path: key.Path, ID: key.ID, Field: f, Base: was, Yours: ours, Theirs: theirs,
					Reason: "you and a newer commit both changed this field"})
				continue
			}
			r = r.With(f, ours)
		}
		if ch.Pos != "" && ch.Pos != latestRow.Pos {
			if latestRow.Pos != baseRow.Pos {
				conflicts = append(conflicts, Conflict{Path: key.Path, ID: key.ID, Field: "pos",
					Reason: fmt.Sprintf("you and a newer commit both moved this row: yours to %s, theirs to %s", ch.Pos, latestRow.Pos)})
			} else {
				r = r.WithPos(ch.Pos)
			}
		}
		b.Put(key.Path, r)
	}
	return conflicts
}
