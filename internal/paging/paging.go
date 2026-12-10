// Package paging is the one contract for every list: limit, a cursor, a sort and the columns wanted
// (A-3477). A cursor holds the sort value and the row's identity of the last row sent and is compared
// by value, never by finding the row again, so a row that went between two pages skips nothing.
package paging

import (
	"bytes"
	"cmp"
	"container/heap"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MaxLimit is the most rows one page may be.
const MaxLimit = 10000

// Query is what a list's query parameters ask for.
type Query struct {
	// Limit is the page size, 0 for no paging.
	Limit int
	// After is the opaque cursor of the page before.
	After string
	// Sort is a field name; Desc reverses it. Empty sorts by the row's identity.
	Sort   string
	Desc   bool
	Fields []string
}

// Paged says whether the request asked for anything that makes the answer a page.
func (q Query) Paged() bool { return q.Limit > 0 || q.After != "" || q.Sort != "" || len(q.Fields) > 0 }

// Error is a refusal of the paging parameters. Param is the parameter at fault and Code E-PAGE-1.
type Error struct{ Param, Msg string }

func (e *Error) Error() string { return e.Msg }

// Parse reads limit, after, sort and fields. sortable are the fields the list can be sorted by; empty
// means any field the rows have.
func Parse(get func(string) string, sortable []string) (Query, error) {
	var q Query
	if v := get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxLimit {
			return q, &Error{"limit", fmt.Sprintf("must be a whole number from 1 to %d", MaxLimit)}
		}
		q.Limit = n
	}
	q.After = get("after")
	if v := get("sort"); v != "" {
		q.Desc = strings.HasPrefix(v, "-")
		q.Sort = strings.TrimPrefix(v, "-")
		if len(sortable) > 0 && !slices.Contains(sortable, q.Sort) {
			return q, &Error{"sort", "can't sort by " + q.Sort + ": one of " + strings.Join(sortable, ", ")}
		}
	}
	if v := get("fields"); v != "" {
		q.Fields = strings.Split(v, ",")
	}
	return q, nil
}

// Result is a page.
type Result struct {
	Rows  []map[string]any
	More  bool
	Next  string
	Total *int
	// Withheld is how many rows the caller may not read were left out, said so a page is not taken as all.
	Withheld int
}

// Doc is the page as the API answers it.
func (r Result) Doc() map[string]any {
	out := map[string]any{"rows": r.Rows, "more": r.More}
	if r.More {
		out["next"] = r.Next
	}
	if r.Total != nil {
		out["total"] = *r.Total
	}
	if r.Withheld > 0 {
		out["withheld"] = r.Withheld
	}
	return out
}

type cursor struct {
	V    int    `json:"v"`
	Sort string `json:"sort"`
	Desc bool   `json:"desc,omitempty"`
	Key  [2]any `json:"key"`
	// Ord is which of the rows that share an identity the cursor stands at: 0 where identities are unique.
	Ord int `json:"ord,omitempty"`
}

func (q Query) sortName() string {
	if q.Sort == "" {
		return "\x00id"
	}
	return q.Sort
}

func encodeCursor(q Query, sortVal any, id string, ord int) string {
	b, _ := json.Marshal(cursor{V: 1, Sort: q.sortName(), Desc: q.Desc, Key: [2]any{sortVal, id}, Ord: ord})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(q Query) (*cursor, error) {
	if q.After == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(q.After)
	var c cursor
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber() // a number keeps its digits: a 64-bit counter is not rounded through a float
		err = dec.Decode(&c)
	}
	if err != nil || c.V != 1 {
		return nil, &Error{"after", "isn't a cursor this list gave"}
	}
	if c.Sort != q.sortName() || c.Desc != q.Desc {
		return nil, &Error{"after", "is a cursor for another sort: start again without it"}
	}
	return &c, nil
}

// CursorKey is the sort value and the row identity the query's cursor stands at, for a producer that reads
// from a place in its own store and not a whole list. ok is false when there is no cursor.
func (q Query) CursorKey() (sortVal any, id string, ok bool, err error) {
	c, err := decodeCursor(q)
	if err != nil || c == nil {
		return nil, "", false, err
	}
	id, _ = c.Key[1].(string)
	return c.Key[0], id, true, nil
}

// Compare orders two values, a total order across kinds: numbers first (a number, or text that is only digits,
// as a number, so ids 8 to 12 come in that order and not 10, 11, 12, 8, 9), then times (text in RFC 3339, as a
// time, so a whole second comes before the half second after it), then addresses and prefixes as addresses (an
// IPv6 address is not text), then anything else as text. Values that compare equal in their kind are told apart
// by their text.
func Compare(a, b any) int {
	ka, kb := classify(a), classify(b)
	if ka.class != kb.class {
		return cmp.Compare(ka.class, kb.class)
	}
	c := 0
	switch ka.class {
	case classNum:
		c = compareNum(ka, kb)
	case classTime:
		c = ka.t.Compare(kb.t)
	case classAddr:
		c = ka.a.Compare(kb.a)
	}
	if c != 0 {
		return c
	}
	return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b))
}

const (
	classNum = iota
	classTime
	classAddr
	classText
)

type kind struct {
	class int
	// A whole number is neg and mag exactly; any other number only f.
	isInt bool
	neg   bool
	mag   uint64
	f     float64
	t     time.Time
	a     netip.Addr
}

func compareNum(a, b kind) int {
	if a.isInt && b.isInt {
		switch {
		case a.neg != b.neg:
			if a.neg {
				return -1
			}
			return 1
		case a.neg:
			return cmp.Compare(b.mag, a.mag)
		}
		return cmp.Compare(a.mag, b.mag)
	}
	return cmp.Compare(a.f, b.f)
}

func intKind(neg bool, mag uint64) kind {
	f := float64(mag)
	if neg {
		f = -f
	}
	return kind{class: classNum, isInt: true, neg: neg && mag != 0, mag: mag, f: f}
}

func classify(v any) kind {
	switch x := v.(type) {
	case nil:
		return kind{class: classText}
	case string:
		return classifyText(x)
	case json.Number:
		if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return signed(n)
		}
		if n, err := strconv.ParseUint(string(x), 10, 64); err == nil {
			return intKind(false, n)
		}
		if f, err := x.Float64(); err == nil {
			return kind{class: classNum, f: f}
		}
		return classifyText(string(x))
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return signed(rv.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return intKind(false, rv.Uint())
	case reflect.Float32, reflect.Float64:
		return kind{class: classNum, f: rv.Float()}
	}
	return classifyText(fmt.Sprint(v))
}

func signed(n int64) kind {
	if n < 0 {
		return intKind(true, uint64(-(n+1))+1)
	}
	return intKind(false, uint64(n))
}

func classifyText(s string) kind {
	if s != "" && len(s) <= 20 && allDigits(s) {
		if n, err := strconv.ParseUint(s, 10, 64); err == nil {
			return intKind(false, n)
		}
	}
	if len(s) >= 20 && s[4] == '-' && strings.ContainsRune(s, 'T') {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return kind{class: classTime, t: t}
		}
	}
	if a, ok := addr(s); ok {
		return kind{class: classAddr, a: a}
	}
	return kind{class: classText}
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func addr(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), true
	}
	return netip.Addr{}, false
}

func identity(row map[string]any, key string) string { return fmt.Sprint(row[key]) }

func sortValue(row map[string]any, q Query, key string) any {
	if q.Sort == "" {
		return identity(row, key)
	}
	return row[q.Sort]
}

// before says whether row a comes before row b in the query's order: the sort value, then the identity.
func before(a, b map[string]any, q Query, key string) bool {
	c := Compare(sortValue(a, q, key), sortValue(b, q, key))
	if c == 0 {
		c = Compare(identity(a, key), identity(b, key))
	}
	if c == 0 {
		c = cmp.Compare(ordOf(a), ordOf(b))
	}
	if q.Desc {
		return c > 0
	}
	return c < 0
}

// afterCursor says whether a row comes after the row the cursor stands for.
func afterCursor(row map[string]any, c *cursor, q Query, key string) bool {
	d := Compare(sortValue(row, q, key), c.Key[0])
	if d == 0 {
		d = Compare(identity(row, key), c.Key[1])
	}
	if d == 0 {
		d = cmp.Compare(ordOf(row), c.Ord)
	}
	if q.Desc {
		return d < 0
	}
	return d > 0
}

// ordKey holds, on a row of a read whose rows share an identity, which of those rows it is, in the order the
// producer gave them: a row that shares its identity is still sent, whichever side of a page's edge it falls.
// It never goes out.
const ordKey = "\x00ord"

func ordOf(row map[string]any) int {
	n, _ := row[ordKey].(int)
	return n
}

// numberDuplicates copies a row that shares its identity with an earlier one and gives it its place among them.
func numberDuplicates(rows []map[string]any, key string) []map[string]any {
	seen := make(map[string]int, len(rows))
	var out []map[string]any
	for i, r := range rows {
		id := identity(r, key)
		n := seen[id]
		seen[id] = n + 1
		if n == 0 {
			if out != nil {
				out[i] = r
			}
			continue
		}
		if out == nil {
			out = slices.Clone(rows)
		}
		c := make(map[string]any, len(r)+1)
		for k, v := range r {
			c[k] = v
		}
		c[ordKey] = n
		out[i] = c
	}
	if out == nil {
		return rows
	}
	// the first of a shared identity has ord 0 already (no field); the rest are numbered
	return out
}

func withoutOrd(rows []map[string]any) {
	for i, r := range rows {
		if _, ok := r[ordKey]; ok {
			c := make(map[string]any, len(r))
			for k, v := range r {
				if k != ordKey {
					c[k] = v
				}
			}
			rows[i] = c
		}
	}
}

// Fields keeps, of each row, the key and the columns the query asked for, for a producer that builds its rows
// after it has picked the page.
func Fields(rows []map[string]any, q Query, key string) []map[string]any { return cut(rows, q, key) }

func cut(rows []map[string]any, q Query, key string) []map[string]any {
	if len(q.Fields) == 0 {
		return rows
	}
	out := make([]map[string]any, len(rows))
	for i, r := range rows {
		m := map[string]any{key: r[key]}
		for _, f := range q.Fields {
			if v, ok := r[f]; ok {
				m[f] = v
			}
		}
		out[i] = m
	}
	return out
}

// Page pages a list held in memory: key is the field that is a row's identity. total is the number of
// rows the list has, which costs nothing here.
func Page(rows []map[string]any, q Query, key string) (Result, error) {
	if len(rows) > 0 && !hasField(rows, key) {
		// A list with no field that names one of its rows has no order that holds between two pages (a row's
		// content changes between them), so it is not paged (A-3976).
		return Result{}, &Error{"limit", "this list has no field that names one of its rows, so it can't be paged"}
	}
	rows = numberDuplicates(rows, key)
	c, err := decodeCursor(q)
	if err != nil {
		return Result{}, err
	}
	total := len(rows)
	sorted := slices.Clone(rows)
	sort.SliceStable(sorted, func(i, j int) bool { return before(sorted[i], sorted[j], q, key) })
	if c != nil {
		i := sort.Search(len(sorted), func(i int) bool { return afterCursor(sorted[i], c, q, key) })
		sorted = sorted[i:]
	}
	res := Result{Total: &total}
	if q.Limit > 0 && len(sorted) > q.Limit {
		last := sorted[q.Limit-1]
		res.More, res.Next = true, encodeCursor(q, sortValue(last, q, key), identity(last, key), ordOf(last))
		sorted = sorted[:q.Limit]
	}
	res.Rows = cut(slices.Clone(sorted), q, key)
	withoutOrd(res.Rows)
	if res.Rows == nil {
		res.Rows = []map[string]any{}
	}
	return res, nil
}

// Top keeps the page of a list read as a stream, in memory the size of the page and not the list: feed
// every row to Add, then take the page with Result. Total is not known.
type Top struct {
	q     Query
	key   string
	c     *cursor
	limit int
	h     rowHeap
	more  bool
}

type rowHeap struct {
	rows []map[string]any
	less func(a, b map[string]any) bool
}

func (h rowHeap) Len() int           { return len(h.rows) }
func (h rowHeap) Less(i, j int) bool { return h.less(h.rows[j], h.rows[i]) } // the latest on top
func (h rowHeap) Swap(i, j int)      { h.rows[i], h.rows[j] = h.rows[j], h.rows[i] }
func (h *rowHeap) Push(x any)        { h.rows = append(h.rows, x.(map[string]any)) }
func (h *rowHeap) Pop() any          { n := len(h.rows); x := h.rows[n-1]; h.rows = h.rows[:n-1]; return x }

// NewTop starts a page. q.Limit must be set.
func NewTop(q Query, key string) (*Top, error) {
	if q.Limit < 1 {
		return nil, errors.New("paging: a streamed page needs a limit")
	}
	c, err := decodeCursor(q)
	if err != nil {
		return nil, err
	}
	t := &Top{q: q, key: key, c: c, limit: q.Limit}
	t.h.less = func(a, b map[string]any) bool { return before(a, b, q, key) }
	return t, nil
}

// Add offers one row.
func (t *Top) Add(row map[string]any) {
	if t.c != nil && !afterCursor(row, t.c, t.q, t.key) {
		return
	}
	if len(t.h.rows) < t.limit {
		heap.Push(&t.h, row)
		return
	}
	t.more = true
	if before(row, t.h.rows[0], t.q, t.key) {
		t.h.rows[0] = row
		heap.Fix(&t.h, 0)
	}
}

// WantsIdentity says whether a row with this identity could still enter the page, for a page in the default order
// (no sort), where a row's place is its identity alone: a stream that can name a row's identity before it has
// built the row asks first, and builds only the rows that do. Under a sort it says yes to everything.
func (t *Top) WantsIdentity(id string) bool {
	if t.q.Sort != "" {
		return true
	}
	if t.c != nil {
		d := Compare(id, t.c.Key[0])
		if d == 0 {
			d = Compare(id, t.c.Key[1])
		}
		if t.q.Desc && d >= 0 || !t.q.Desc && d <= 0 {
			return false
		}
	}
	if len(t.h.rows) < t.limit {
		return true
	}
	d := Compare(id, identity(t.h.rows[0], t.key))
	want := d < 0
	if t.q.Desc {
		want = d > 0
	}
	if !want {
		t.more = true // a row after the page exists, though it is not built
	}
	return want
}

// WantsIdentityPrefix is WantsIdentity for a stream that knows only the start of a row's identity before it builds
// the row: whether any identity that starts with prefix could still enter the page. Rows whose identities share the
// prefix (routes the kernel keeps under one key, one for each interface) are built and offered whole, so a page edge
// that falls between two of them skips neither (A-5402). The identities are text, where a prefix orders before
// everything that starts with it.
func (t *Top) WantsIdentityPrefix(prefix string) bool {
	if t.q.Sort != "" {
		return true
	}
	if t.c != nil {
		if cid := fmt.Sprint(t.c.Key[1]); !strings.HasPrefix(cid, prefix) {
			d := Compare(prefix, cid)
			if t.q.Desc && d >= 0 || !t.q.Desc && d <= 0 {
				return false
			}
		}
	}
	if len(t.h.rows) < t.limit {
		return true
	}
	last := identity(t.h.rows[0], t.key)
	if strings.HasPrefix(last, prefix) {
		return true
	}
	d := Compare(prefix, last)
	want := d < 0
	if t.q.Desc {
		want = d > 0
	}
	if !want {
		t.more = true // a row after the page exists, though it is not built
	}
	return want
}

// Result is the page: the rows in order, and whether more follow.
func (t *Top) Result() Result {
	rows := slices.Clone(t.h.rows)
	sort.SliceStable(rows, func(i, j int) bool { return before(rows[i], rows[j], t.q, t.key) })
	res := Result{Rows: cut(rows, t.q, t.key), More: t.more}
	if res.Rows == nil {
		res.Rows = []map[string]any{}
	}
	if t.more && len(rows) > 0 {
		last := rows[len(rows)-1]
		res.Next = encodeCursor(t.q, sortValue(last, t.q, t.key), identity(last, t.key), 0)
	}
	return res
}

// hasField says whether every row has the field, as its identity needs.
func hasField(rows []map[string]any, key string) bool {
	for _, r := range rows {
		if _, ok := r[key]; !ok {
			return false
		}
	}
	return true
}
