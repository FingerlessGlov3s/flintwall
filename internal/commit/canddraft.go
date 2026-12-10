package commit

import (
	"fmt"
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// draft is an edit's working copy of a candidate's changes. A row is copied when the edit first reads
// it, and only then, so an edit costs the rows it touches rather than the candidate's size; the edit's
// rows are what its journal record and its undo step hold (A-2093). Until the edit is saved the
// candidate's own changes are as they were, so an edit that fails leaves nothing behind.
type draft struct {
	from    Changes
	touched map[schema.RowKey]*RowChange // a nil change: the edit removed the row's change
}

func newDraft(from Changes) *draft {
	return &draft{from: from, touched: map[schema.RowKey]*RowChange{}}
}

// Get is the edit's own copy of a row's change, to read or change in place, or nil if there is none.
func (d *draft) Get(k schema.RowKey) *RowChange {
	if rc, ok := d.touched[k]; ok {
		return rc
	}
	rc := d.from[k]
	if rc == nil {
		return nil
	}
	n := cloneRowChange(rc)
	d.touched[k] = n
	return n
}

// Put sets a row's change. The draft keeps rc.
func (d *draft) Put(k schema.RowKey, rc *RowChange) { d.touched[k] = rc }

// Delete drops a row's change.
func (d *draft) Delete(k schema.RowKey) { d.touched[k] = nil }

func (d *draft) has(k schema.RowKey) bool {
	if rc, ok := d.touched[k]; ok {
		return rc != nil
	}
	return d.from[k] != nil
}

// Len is how many rows the candidate would change.
func (d *draft) Len() int {
	n := len(d.from)
	for k, rc := range d.touched {
		_, was := d.from[k]
		switch {
		case was && rc == nil:
			n--
		case !was && rc != nil:
			n++
		}
	}
	return n
}

// Keys is every row the candidate would change. It costs the candidate's size: for the edits that work
// on all of it.
func (d *draft) Keys() []schema.RowKey {
	out := make([]schema.RowKey, 0, len(d.from)+len(d.touched))
	for k := range d.from {
		if d.has(k) {
			out = append(out, k)
		}
	}
	for k, rc := range d.touched {
		if _, was := d.from[k]; !was && rc != nil {
			out = append(out, k)
		}
	}
	return out
}

// ReplaceAll makes the candidate's changes exactly next, which the draft keeps.
func (d *draft) ReplaceAll(next Changes) {
	for k := range d.from {
		if _, ok := next[k]; !ok {
			d.touched[k] = nil
		}
	}
	for k, rc := range d.touched {
		if _, ok := next[k]; !ok && rc != nil {
			d.touched[k] = nil
		}
	}
	for k, rc := range next {
		d.touched[k] = rc
	}
}

// rebase re-expresses every change against latest, as rebaseChanges does.
func (d *draft) rebase(base, latest *schema.Config, resolve string) {
	all := make(Changes, len(d.from))
	for _, k := range d.Keys() {
		all[k] = d.Get(k)
	}
	rebaseChanges(all, base, latest, resolve)
	for k := range d.touched {
		if _, ok := all[k]; !ok {
			d.touched[k] = nil
		}
	}
	// A change the rebase replaced (an update of a removed row, kept by ours, becomes an add) is a new
	// pointer in all; the draft keeps nothing of the old one.
	for k, rc := range all {
		if d.touched[k] != rc {
			d.touched[k] = rc
		}
	}
}

// rowEdit is one row an edit changed: its change before, and after (nil: none).
type rowEdit struct {
	key           schema.RowKey
	before, after *RowChange
}

// edits is the rows the draft really changes, in key order.
func (d *draft) edits() []rowEdit {
	var out []rowEdit
	for k, after := range d.touched {
		before := d.from[k]
		if before == nil && after == nil {
			continue
		}
		if before != nil && after != nil && rowChangeEqual(before, after) {
			continue
		}
		out = append(out, rowEdit{key: k, before: before, after: after})
	}
	slices.SortFunc(out, func(a, b rowEdit) int { return compareKeys(a.key, b.key) })
	return out
}

func compareKeys(a, b schema.RowKey) int {
	switch {
	case a.Path < b.Path:
		return -1
	case a.Path > b.Path:
		return 1
	case a.ID < b.ID:
		return -1
	case a.ID > b.ID:
		return 1
	}
	return 0
}

// saveDraft makes a draft the candidate's changes, with base and touched as the candidate now holds
// them: the rows it changed are appended to the journal (or the journal is compacted), then applied to
// the candidate, its digest and its kept view. It returns the step back. On an error the candidate's
// changes are as they were. Must hold c.mu.
// saveDraft saves an edit, with c.base already the base after it and prevBase the one before; the
// step it returns takes the edit back, base and all.
func (e *Engine) saveDraft(c *candidate, d *draft, prevBase int) (changeStep, error) {
	edits := d.edits()
	rec := journalRecord{Kind: kindEdit, Base: c.base, Touched: c.touched}
	sum := c.sum
	for _, ed := range edits {
		if ed.before != nil {
			sum.xor(rowHash(fileOf(ed.key, ed.before)))
		}
		if ed.after == nil {
			rec.Rows = append(rec.Rows, journalRow{Path: ed.key.Path, ID: ed.key.ID, Gone: true})
			continue
		}
		cf := fileOf(ed.key, ed.after)
		sum.xor(rowHash(cf))
		rec.Rows = append(rec.Rows, journalRow{Path: cf.Path, ID: cf.ID, Op: cf.Op, Set: cf.Set, Unset: cf.Unset, Pos: cf.Pos})
	}
	rec.Sum = sum.String()
	line, err := encodeLine(rec)
	if err != nil {
		return changeStep{}, err
	}
	// Applied first, as a compaction writes the candidate as it will be; taken back on an error.
	apply := func(back bool) {
		for _, ed := range edits {
			rc := ed.after
			if back {
				rc = ed.before
			}
			if rc == nil {
				delete(c.changes, ed.key)
			} else {
				c.changes[ed.key] = rc
			}
		}
	}
	prevSum := c.sum
	apply(false)
	c.sum = sum
	if c.j.dirty || c.j.size-c.j.start+int64(len(line)) > e.compactBytes(c.j.start) {
		err = e.writeJournal(c)
	} else {
		err = e.appendJournal(c, line)
	}
	if err != nil {
		apply(true)
		c.sum = prevSum
		return changeStep{}, err
	}
	e.updateView(c, edits, prevBase)
	step := changeStep{rows: map[schema.RowKey]*RowChange{}, base: prevBase}
	for _, ed := range edits {
		step.rows[ed.key] = ed.before
	}
	return step, nil
}

// viewCache is a candidate's merged view, kept between edits and changed by the rows each edit
// touches, so an edit does not merge every change again (A-2095). It holds for one base and one
// running config.
type viewCache struct {
	base      int
	latest    *schema.Config
	cfg       *schema.Config
	owned     map[string]bool // the paths whose rows cfg has its own copy of
	conflicts map[schema.RowKey][]Conflict
	// shared says cfg has been handed out, so the next edit makes a changed copy rather than change it.
	shared bool
}

// view returns what the config would be if this candidate were committed now. Conflicting fields show
// the newer commit's value. The config may be kept by the caller. Must hold c.mu.
func (e *Engine) view(c *candidate) (*schema.Config, []Conflict, int, error) {
	cfg, conflicts, rev, err := e.editView(c)
	if c.vc != nil {
		c.vc.shared = true
	}
	return cfg, conflicts, rev, err
}

// editView is view for an edit's own use, inside e.edit: the config must not be kept after the edit,
// as the next one may change it in place. Must hold c.mu.
func (e *Engine) editView(c *candidate) (*schema.Config, []Conflict, int, error) {
	rev, latest := e.Running()
	if vc := c.vc; vc != nil && vc.base == c.base && vc.latest == latest {
		return vc.cfg, vc.conflictList(), rev, nil
	}
	base, err := e.configAt(c.base)
	if err != nil {
		c.vc = nil
		return nil, nil, rev, fmt.Errorf("candidate base revision %d: %w", c.base, err)
	}
	b := latest.Edit()
	vc := &viewCache{base: c.base, latest: latest, conflicts: map[schema.RowKey][]Conflict{}}
	for _, key := range c.changes.keys() {
		if cf := mergeRow(b, base, latest, key, c.changes[key]); len(cf) > 0 {
			vc.conflicts[key] = cf
		}
	}
	vc.cfg, vc.owned = b.Done(), b.Copied()
	c.vc = vc
	return vc.cfg, vc.conflictList(), rev, nil
}

// conflictList is the conflicts in key order, as Merge gives them.
func (vc *viewCache) conflictList() []Conflict {
	if len(vc.conflicts) == 0 {
		return nil
	}
	keys := make([]schema.RowKey, 0, len(vc.conflicts))
	for k := range vc.conflicts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareKeys)
	var out []Conflict
	for _, k := range keys {
		out = append(out, vc.conflicts[k]...)
	}
	return out
}

// updateView brings the kept view up to the candidate's changes after an edit of the given rows. A view
// for another base or running config is dropped, to be made again when it is next read.
func (e *Engine) updateView(c *candidate, edits []rowEdit, prevBase int) {
	vc := c.vc
	_, latest := e.Running()
	if vc == nil || vc.base != prevBase || vc.base != c.base || vc.latest != latest {
		c.vc = nil
		return
	}
	if len(edits) == 0 {
		return
	}
	base, err := e.configAt(c.base)
	if err != nil {
		c.vc = nil
		return
	}
	var b *schema.Builder
	if vc.shared {
		b = vc.cfg.Edit()
	} else {
		b = vc.cfg.EditInPlace(vc.owned)
	}
	for _, ed := range edits {
		// The row as running has it, then the candidate's change merged over it.
		if r, ok := latest.Row(ed.key.Path, ed.key.ID); ok {
			b.Put(ed.key.Path, r)
		} else {
			b.Delete(ed.key.Path, ed.key.ID)
		}
		delete(vc.conflicts, ed.key)
		if ed.after != nil {
			if cf := mergeRow(b, base, latest, ed.key, ed.after); len(cf) > 0 {
				vc.conflicts[ed.key] = cf
			}
		}
	}
	vc.cfg, vc.owned, vc.shared = b.Done(), b.Copied(), false
}
