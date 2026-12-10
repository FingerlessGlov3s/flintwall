package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Expr is a parsed where expression (05-cli): comparisons with =, !=, <, >, <=, >=, ~ for an
// RE2 match and in, joined by and, or and not, with brackets. Comparisons side by side mean
// and, and and binds tighter than or.
type Expr interface {
	Eval(row Row) (bool, error)
	Fields() []string
}

// Row is what an expression is checked against: each field's type and value, config and
// status alike, with defaults applied.
type Row map[string]Cell

// Cell is one value.
type Cell struct {
	Type  TypeMeta
	Value any
}

type boolOp struct {
	or   bool
	l, r Expr
}

func (b boolOp) Eval(row Row) (bool, error) {
	l, err := b.l.Eval(row)
	if err != nil {
		return false, err
	}
	if b.or && l {
		return true, nil
	}
	if !b.or && !l {
		return false, nil
	}
	return b.r.Eval(row)
}
func (b boolOp) Fields() []string { return append(b.l.Fields(), b.r.Fields()...) }

type not struct{ e Expr }

func (n not) Eval(row Row) (bool, error) {
	v, err := n.e.Eval(row)
	return !v, err
}
func (n not) Fields() []string { return n.e.Fields() }

type cmp struct {
	field, op, value string
	re               *regexp.Regexp
}

func (c cmp) Fields() []string { return []string{c.field} }

var ops = []string{"!=", "<=", ">=", "=", "<", ">", "~"}

// ParseWhere reads the words after where.
func ParseWhere(words []string) (Expr, error) {
	var toks []string
	for _, w := range words {
		for strings.HasPrefix(w, "(") {
			toks = append(toks, "(")
			w = w[1:]
		}
		closes := 0
		for strings.HasSuffix(w, ")") && !strings.Contains(w, "(") {
			closes++
			w = w[:len(w)-1]
		}
		if w != "" {
			toks = append(toks, w)
		}
		for ; closes > 0; closes-- {
			toks = append(toks, ")")
		}
	}
	p := &whereParser{toks: toks}
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, fmt.Errorf("where: %q isn't expected here", p.toks[p.i])
	}
	return e, nil
}

type whereParser struct {
	toks []string
	i    int
}

func (p *whereParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *whereParser) or() (Expr, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek() == "or" {
		p.i++
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		l = boolOp{or: true, l: l, r: r}
	}
	return l, nil
}

func (p *whereParser) and() (Expr, error) {
	l, err := p.unary()
	if err != nil {
		return nil, err
	}
	for {
		switch t := p.peek(); {
		case t == "and":
			p.i++
		case t == "" || t == "or" || t == ")":
			return l, nil
		}
		r, err := p.unary()
		if err != nil {
			return nil, err
		}
		l = boolOp{l: l, r: r}
	}
}

func (p *whereParser) unary() (Expr, error) {
	switch p.peek() {
	case "":
		return nil, errors.New("where: an expression is missing")
	case "not":
		p.i++
		e, err := p.unary()
		return not{e}, err
	case "(":
		p.i++
		e, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("where: a bracket isn't closed")
		}
		p.i++
		return e, nil
	}
	t := p.toks[p.i]
	p.i++
	// field in value, or field op value with spaces.
	if p.peek() == "in" || slicesContains(ops, p.peek()) {
		op := p.toks[p.i]
		p.i++
		if p.peek() == "" {
			return nil, fmt.Errorf("where: %s %s needs a value", t, op)
		}
		v := p.toks[p.i]
		p.i++
		return newCmp(t, op, v)
	}
	for _, op := range ops {
		if i := strings.Index(t, op); i > 0 {
			return newCmp(t[:i], op, t[i+len(op):])
		}
	}
	return nil, fmt.Errorf("where: %q isn't a comparison, such as mtu<1420", t)
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func newCmp(field, op, value string) (Expr, error) {
	c := cmp{field: field, op: op, value: value}
	if op == "~" {
		re, err := regexp.Compile(value)
		if err != nil {
			return nil, fmt.Errorf("where: %s~: not an RE2 expression: %v", field, err)
		}
		c.re = re
	}
	return c, nil
}

func (c cmp) Eval(row Row) (bool, error) {
	cell, ok := row[c.field]
	if !ok {
		return false, fmt.Errorf("where: there's no field %s here", c.field)
	}
	t := cell.Type
	if t.Kind == "or" && t.Elem != nil {
		if s, isStr := cell.Value.(string); !isStr || !slicesContains(t.Values, s) {
			t = *t.Elem
		}
	}
	text := plainText(cell.Type, cell.Value)
	switch c.op {
	case "~":
		return c.re.MatchString(text), nil
	case "in":
		return inMatch(t, cell.Value, c.value), nil
	}
	if t.Kind == "list" {
		// A list compares as its whole text, or as membership with in.
		if c.op == "=" {
			return sameList(t, cell.Value, c.value), nil
		}
		if c.op == "!=" {
			return !sameList(t, cell.Value, c.value), nil
		}
	}
	if text == "" && orderedKind(t) {
		// A field with no value is not equal to any value, and is neither less nor greater than one
		// It is only equal to the empty value a term can ask for. The ordered kinds used to
		// answer this each in their own way, a duration as equal to everything and a number as an error.
		switch c.op {
		case "=":
			return c.value == "", nil
		case "!=":
			return c.value != "", nil
		}
		return false, nil
	}
	n, err := compare(t, text, c.value)
	if err != nil {
		return false, fmt.Errorf("where: %s: %v", c.field, err)
	}
	switch c.op {
	case "=":
		return n == 0, nil
	case "!=":
		return n != 0, nil
	case "<":
		return n < 0, nil
	case ">":
		return n > 0, nil
	case "<=":
		return n <= 0, nil
	case ">=":
		return n >= 0, nil
	}
	return false, nil
}

// orderedKind is a kind whose values are compared by size or address rather than as text, so an
// unset one needs saying what it compares as.
func orderedKind(t TypeMeta) bool {
	switch t.Kind {
	case "int", "size", "rate", "duration", "gauge", "counter", "id", "timespan", "time":
		return true
	}
	return isAddressType(t) && t.Kind != "list"
}

func sameList(t TypeMeta, v any, want string) bool {
	items := listItems(t, v)
	wants := schema.SplitList(want)
	if len(items) != len(wants) {
		return false
	}
	elem := TypeMeta{}
	if t.Elem != nil {
		elem = *t.Elem
	}
	for i := range items {
		if n, err := compare(elem, items[i], wants[i]); err != nil || n != 0 {
			return false
		}
	}
	return true
}

// inMatch is in: an address or prefix inside a prefix, in any spelling, or an item in a list.
func inMatch(t TypeMeta, v any, want string) bool {
	var items []string
	elem := t
	if t.Kind == "list" {
		items = listItems(t, v)
		if t.Elem != nil {
			elem = *t.Elem
		}
	} else {
		items = []string{plainText(t, v)}
	}
	for _, w := range schema.SplitList(want) {
		if wp, err := netip.ParsePrefix(w); err == nil {
			wp = wp.Masked()
			for _, it := range items {
				if a, err := netip.ParseAddr(strings.Split(it, "/")[0]); err == nil {
					bits := a.BitLen()
					if p, err := netip.ParsePrefix(it); err == nil {
						bits = p.Bits()
					}
					if wp.Addr().Is4() && a.Is4In6() {
						a = a.Unmap()
						bits -= 96
					}
					if wp.Contains(a) && bits >= wp.Bits() {
						return true
					}
				}
			}
			continue
		}
		for _, it := range items {
			if n, err := compare(elem, it, w); err == nil && n == 0 {
				return true
			}
		}
	}
	return false
}

// compare orders two texts of a type: numbers by value, durations by length, addresses by
// their one spelling, yes and no as booleans, and anything else as text.
func compare(t TypeMeta, a, b string) (int, error) {
	if n, ok, err := compareStatus(t, a, b); ok {
		return n, err
	}
	switch t.Kind {
	case "int", "size", "rate":
		x, err1 := strconv.ParseFloat(a, 64)
		y, err2 := strconv.ParseFloat(strings.TrimSuffix(b, "M"), 64)
		if err2 == nil && strings.HasSuffix(b, "M") {
			y *= 1e6
		}
		if err1 != nil || err2 != nil {
			if err2 != nil {
				return 0, fmt.Errorf("%q isn't a number", b)
			}
			return 0, fmt.Errorf("%q isn't a number", a)
		}
		return cmpFloat(x, y), nil
	case "duration":
		x, err1 := schema.ParseDuration(a)
		y, err2 := schema.ParseDuration(b)
		if err2 != nil {
			return 0, fmt.Errorf("%q isn't a duration", b)
		}
		if err1 != nil {
			return 0, nil
		}
		return cmpFloat(float64(x), float64(y)), nil
	case "bool":
		return strings.Compare(boolText(a), boolText(b)), nil
	}
	if isAddressType(t) || looksLikeAddress(a) {
		return strings.Compare(canonAddr(a), canonAddr(b)), nil
	}
	return strings.Compare(a, b), nil
}

func cmpFloat(x, y float64) int {
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

func boolText(s string) string {
	switch s {
	case "true", "yes":
		return "yes"
	case "false", "no":
		return "no"
	}
	return s
}

func looksLikeAddress(s string) bool {
	_, err := netip.ParseAddr(s)
	_, err2 := netip.ParsePrefix(s)
	return err == nil || err2 == nil
}

// canonAddr is an address's one spelling, RFC 5952, so 2001:DB8::1 equals 2001:db8:0::1.
func canonAddr(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

// viewFilters is, for each view that filters on the server, the fields it tests "=" on as where does,
// or more loosely (an address there also matches as a prefix), so what it answers holds every row
// where's term would (A-817).
var viewFilters = map[string][]string{
	"/firewall/connection": {"protocol", "src-address", "dst-address", "reply-src-address", "reply-dst-address", "src-port", "dst-port",
		"tcp-state", "from-zone", "to-zone", "connection-mark", "ct-zone", "srcnat", "dstnat", "offload", "assured"},
}

// viewBools are the fields the view reads as yes or true, anything else being no: only those words
// go to it, so it's never stricter than where.
var viewBools = map[string]bool{"srcnat": true, "dstnat": true, "offload": true, "assured": true}

// viewQuery is the query string giving a view where's terms it can test itself: each "field=value"
// that has to hold for the whole expression to, those joined by and at the top. Anything under or
// or not stays the CLI's alone.
func viewQuery(path string, e Expr) string {
	fields := viewFilters[path]
	if e == nil || len(fields) == 0 {
		return ""
	}
	q := url.Values{}
	var walk func(Expr)
	walk = func(e Expr) {
		switch x := e.(type) {
		case boolOp:
			if !x.or {
				walk(x.l)
				walk(x.r)
			}
		case cmp:
			if x.op == "=" && slices.Contains(fields, x.field) && !q.Has(x.field) && (!viewBools[x.field] || slices.Contains([]string{"yes", "no", "true", "false"}, x.value)) {
				q.Set(x.field, x.value)
			}
		}
	}
	walk(e)
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}
