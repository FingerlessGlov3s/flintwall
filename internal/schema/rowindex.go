package schema

import (
	"fmt"
	"slices"
	"sort"
	"sync/atomic"
)

// What a Config keeps of a path's rows besides the rows themselves: their order, and an index of
// their key (A-2800, CAND-SCALE-2). A config that is only read builds each on the first read and
// keeps it, as it never changes. A candidate's kept view is changed in place between edits
// (EditInPlace, A-2095), and there both are changed with the rows an edit touches rather than
// dropped, so naming a row by its key or placing a row in an ordered path costs a lookup, not a scan
// or a sort of the path (A-2801).

// orderChunk is the size a chunk of a changed order is split back to. A chunk is split when it grows
// past twice this, and merged with the next when both are small.
const orderChunk = 256

// rowOrder is a path's rows in Rows order. It starts as one sorted slice. The first change in place
// splits it into chunks, each a sorted slice of its own, so a row put or deleted costs a binary search
// and a copy within one chunk (A-2801). The whole order is made again from the chunks when it is next
// read, and kept until the next change. Only the config that owns the path's rows changes it.
type rowOrder struct {
	split  bool
	chunks [][]Row
	flat   atomic.Pointer[[]Row] // the whole order; nil once changed until read. Never changed once made.
}

func newRowOrder(sorted []Row) *rowOrder {
	o := &rowOrder{}
	o.flat.Store(&sorted)
	return o
}

// rows is the whole order. The slice is shared: never change it.
func (o *rowOrder) rows() []Row {
	if p := o.flat.Load(); p != nil {
		return *p
	}
	n := 0
	for _, ch := range o.chunks {
		n += len(ch)
	}
	out := make([]Row, 0, n)
	for _, ch := range o.chunks {
		out = append(out, ch...)
	}
	o.flat.Store(&out)
	return out
}

// toChunks makes the order changeable. Each chunk is a copy, so a slice handed out is never changed.
func (o *rowOrder) toChunks() {
	if o.split {
		return
	}
	flat := o.rows()
	o.chunks = make([][]Row, 0, len(flat)/orderChunk+1)
	for i := 0; i < len(flat); i += orderChunk {
		o.chunks = append(o.chunks, slices.Clone(flat[i:min(i+orderChunk, len(flat))]))
	}
	o.split = true
}

// locate is where r is, or would go, in the chunks: the first row not before r (after, with strict).
// ci is len(chunks) only when there are none.
func (o *rowOrder) locate(r Row, strict bool) (ci, i int) {
	past := func(x Row) bool {
		if strict {
			return compareRows(x, r) > 0
		}
		return compareRows(x, r) >= 0
	}
	ci = sort.Search(len(o.chunks), func(k int) bool { ch := o.chunks[k]; return past(ch[len(ch)-1]) })
	if ci == len(o.chunks) {
		if ci == 0 {
			return 0, 0
		}
		return ci - 1, len(o.chunks[ci-1])
	}
	ch := o.chunks[ci]
	return ci, sort.Search(len(ch), func(k int) bool { return past(ch[k]) })
}

func (o *rowOrder) insert(r Row) {
	o.toChunks()
	o.flat.Store(nil)
	if len(o.chunks) == 0 {
		o.chunks = [][]Row{{r}}
		return
	}
	ci, i := o.locate(r, false)
	ch := slices.Insert(o.chunks[ci], i, r)
	if len(ch) <= 2*orderChunk {
		o.chunks[ci] = ch
		return
	}
	half := len(ch) / 2
	o.chunks[ci] = slices.Clone(ch[:half])
	o.chunks = slices.Insert(o.chunks, ci+1, slices.Clone(ch[half:]))
}

// remove takes r out, found by its position and id.
func (o *rowOrder) remove(r Row) {
	o.toChunks()
	o.flat.Store(nil)
	ci, i := o.locate(r, false)
	if ci >= len(o.chunks) || i >= len(o.chunks[ci]) || o.chunks[ci][i].ID != r.ID {
		return // not there: nothing to take out
	}
	ch := slices.Delete(o.chunks[ci], i, i+1)
	switch {
	case len(ch) == 0:
		o.chunks = slices.Delete(o.chunks, ci, ci+1)
	case ci+1 < len(o.chunks) && len(ch)+len(o.chunks[ci+1]) <= orderChunk:
		o.chunks[ci] = append(ch, o.chunks[ci+1]...)
		o.chunks = slices.Delete(o.chunks, ci+1, ci+2)
	default:
		o.chunks[ci] = ch
	}
}

// replace swaps old for r, the same row changed.
func (o *rowOrder) replace(old, r Row) {
	if old.Pos != r.Pos {
		o.remove(old)
		o.insert(r)
		return
	}
	o.toChunks()
	o.flat.Store(nil)
	ci, i := o.locate(old, false)
	if ci < len(o.chunks) && i < len(o.chunks[ci]) && o.chunks[ci][i].ID == old.ID {
		o.chunks[ci][i] = r
		return
	}
	o.insert(r)
}

// before is the last row before r in the order, and after the first row after it. r need not be one
// of the rows.
func (o *rowOrder) before(r Row) (Row, bool) {
	if !o.split {
		flat := o.rows()
		i := sort.Search(len(flat), func(k int) bool { return compareRows(flat[k], r) >= 0 })
		if i == 0 {
			return Row{}, false
		}
		return flat[i-1], true
	}
	ci, i := o.locate(r, false)
	switch {
	case i > 0:
		return o.chunks[ci][i-1], true
	case ci > 0:
		p := o.chunks[ci-1]
		return p[len(p)-1], true
	}
	return Row{}, false
}

func (o *rowOrder) after(r Row) (Row, bool) {
	if !o.split {
		flat := o.rows()
		i := sort.Search(len(flat), func(k int) bool { return compareRows(flat[k], r) > 0 })
		if i == len(flat) {
			return Row{}, false
		}
		return flat[i], true
	}
	ci, i := o.locate(r, true)
	switch {
	case ci >= len(o.chunks):
		return Row{}, false
	case i < len(o.chunks[ci]):
		return o.chunks[ci][i], true
	case ci+1 < len(o.chunks):
		return o.chunks[ci+1][0], true
	}
	return Row{}, false
}

func (o *rowOrder) first() (Row, bool) {
	if !o.split {
		if flat := o.rows(); len(flat) > 0 {
			return flat[0], true
		}
		return Row{}, false
	}
	if len(o.chunks) == 0 {
		return Row{}, false
	}
	return o.chunks[0][0], true
}

func (o *rowOrder) last() (Row, bool) {
	if !o.split {
		if flat := o.rows(); len(flat) > 0 {
			return flat[len(flat)-1], true
		}
		return Row{}, false
	}
	if len(o.chunks) == 0 {
		return Row{}, false
	}
	ch := o.chunks[len(o.chunks)-1]
	return ch[len(ch)-1], true
}

// keyIndex is the ids of a path's rows by the value of one field, its key (A-2800). Keys are unique
// in a valid config, but a candidate can hold two rows with one key until it is checked, so a key
// holds a list. Only the config that owns the path's rows changes it.
type keyIndex struct {
	field string
	ids   map[Value][]string
}

func newKeyIndex(field string, rows map[string]Row) *keyIndex {
	x := &keyIndex{field: field, ids: make(map[Value][]string, len(rows))}
	for _, r := range rows {
		x.add(r)
	}
	return x
}

func (x *keyIndex) add(r Row) {
	v := r.Get(x.field)
	x.ids[v] = append(x.ids[v], r.ID)
}

func (x *keyIndex) remove(r Row) {
	v := r.Get(x.field)
	ids := slices.DeleteFunc(x.ids[v], func(id string) bool { return id == r.ID })
	if len(ids) == 0 {
		delete(x.ids, v)
	} else {
		x.ids[v] = ids
	}
}

// order is a path's kept order, made on the first read. Nil for a config still being built, which
// keeps nothing.
func (c *Config) order(path string) *rowOrder {
	if c.sorted == nil {
		return nil
	}
	if o, ok := c.sorted.Load(path); ok {
		return o.(*rowOrder)
	}
	o := newRowOrder(sortRows(c.rows[path]))
	if len(c.rows[path]) == 0 {
		return o // nothing to keep
	}
	got, _ := c.sorted.LoadOrStore(path, o)
	return got.(*rowOrder)
}

func sortRows(m map[string]Row) []Row {
	out := make([]Row, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, compareRows)
	return out
}

// RowByKey returns the row of path whose field holds v: the first in Rows order if more than one does.
func (c *Config) RowByKey(path, field string, v Value) (Row, bool) {
	var ids []string
	if x := c.keyIndex(path, field); x != nil {
		ids = x.ids[v]
	} else {
		for _, r := range c.sortedRows(path) {
			if r.Get(field) == v {
				return r, true
			}
		}
		return Row{}, false
	}
	var best Row
	found := false
	for _, id := range ids {
		r, ok := c.rows[path][id]
		if !ok {
			continue
		}
		if !found || compareRows(r, best) < 0 {
			best, found = r, true
		}
	}
	return best, found
}

func (c *Config) keyIndex(path, field string) *keyIndex {
	if c.keys == nil {
		return nil
	}
	if x, ok := c.keys.Load(path); ok && x.(*keyIndex).field == field {
		return x.(*keyIndex)
	}
	x := newKeyIndex(field, c.rows[path])
	if len(c.rows[path]) == 0 {
		return x
	}
	got, _ := c.keys.LoadOrStore(path, x)
	if got.(*keyIndex).field != field {
		return x // another field's index is kept for the path: use this one once
	}
	return got.(*keyIndex)
}

// RowBefore returns the last row of path before r in Rows order, and RowAfter the first after it. r
// need not be one of the path's rows.
func (c *Config) RowBefore(path string, r Row) (Row, bool) {
	if o := c.order(path); o != nil {
		return o.before(r)
	}
	s := c.sortedRows(path)
	i := sort.Search(len(s), func(k int) bool { return compareRows(s[k], r) >= 0 })
	if i == 0 {
		return Row{}, false
	}
	return s[i-1], true
}

func (c *Config) RowAfter(path string, r Row) (Row, bool) {
	if o := c.order(path); o != nil {
		return o.after(r)
	}
	s := c.sortedRows(path)
	i := sort.Search(len(s), func(k int) bool { return compareRows(s[k], r) > 0 })
	if i == len(s) {
		return Row{}, false
	}
	return s[i], true
}

// FirstRow and LastRow return a path's first and last rows in Rows order.
func (c *Config) FirstRow(path string) (Row, bool) {
	if o := c.order(path); o != nil {
		return o.first()
	}
	if s := c.sortedRows(path); len(s) > 0 {
		return s[0], true
	}
	return Row{}, false
}

func (c *Config) LastRow(path string) (Row, bool) {
	if o := c.order(path); o != nil {
		return o.last()
	}
	if s := c.sortedRows(path); len(s) > 0 {
		return s[len(s)-1], true
	}
	return Row{}, false
}

// CheckKept compares what c keeps of each path, its order and key index, with what the rows
// themselves give, and says how they differ. It is for tests: a kept order or index that went stale
// after an edit in place would make a lookup answer for rows that are not there.
func (c *Config) CheckKept() error {
	var err error
	if c.sorted != nil {
		c.sorted.Range(func(p, v any) bool {
			path, o := p.(string), v.(*rowOrder)
			want := sortRows(c.rows[path])
			var got []Row
			if o.split {
				for _, ch := range o.chunks {
					if len(ch) == 0 {
						err = fmt.Errorf("%s: an empty chunk is kept", path)
						return false
					}
					got = append(got, ch...)
				}
			} else {
				got = o.rows()
			}
			if f := o.flat.Load(); f != nil && o.split && !slices.EqualFunc(*f, got, Row.Equal) {
				err = fmt.Errorf("%s: the whole order kept differs from its chunks", path)
				return false
			}
			if !slices.EqualFunc(got, want, Row.Equal) {
				err = fmt.Errorf("%s: the kept order has %d rows, the rows give %d, or they differ", path, len(got), len(want))
				return false
			}
			return true
		})
	}
	if err != nil || c.keys == nil {
		return err
	}
	c.keys.Range(func(p, v any) bool {
		path, x := p.(string), v.(*keyIndex)
		want := newKeyIndex(x.field, c.rows[path])
		if len(want.ids) != len(x.ids) {
			err = fmt.Errorf("%s: the kept index has %d keys, the rows give %d", path, len(x.ids), len(want.ids))
			return false
		}
		for k, ids := range want.ids {
			got := slices.Clone(x.ids[k])
			ids = slices.Clone(ids)
			slices.Sort(got)
			slices.Sort(ids)
			if !slices.Equal(got, ids) {
				err = fmt.Errorf("%s: the kept index has %v for %s, the rows give %v", path, got, k, ids)
				return false
			}
		}
		return true
	})
	return err
}
