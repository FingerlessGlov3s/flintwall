// Package nftwalk walks a packet through the table the compiler produced, line by line and hook by
// hook, as the kernel would (A-2263). It reads the compiled text, not the config, so what it says is
// what the loaded ruleset does; where a line needs something a described packet doesn't carry, it
// says so by name and doesn't guess.
package nftwalk

import (
	"errors"
	"fmt"
	"strings"
)

// lex splits a rule's text into tokens. A quoted string is one token, with what follows it up to a
// space ("10:00:00"-"11:00:00" is one). Braces and parentheses are tokens of their own, and so is a
// comma that ends a word; a comma inside one (established,related) stays.
func lex(s string) ([]string, error) {
	var out []string
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
			continue
		case c == '{' || c == '}' || c == '(' || c == ')':
			out = append(out, string(c))
			i++
			continue
		case c == ',' && (i+1 == len(s) || s[i+1] == ' '):
			out = append(out, ",")
			i++
			continue
		}
		j := i
		for j < len(s) {
			c := s[j]
			if c == '"' {
				k := j + 1
				for k < len(s) && s[k] != '"' {
					if s[k] == '\\' {
						k++
					}
					k++
				}
				if k >= len(s) {
					return nil, errors.New("a quote isn't closed")
				}
				j = k + 1
				continue
			}
			if c == ' ' || c == '\t' || c == '{' || c == '}' || c == '(' || c == ')' {
				break
			}
			if c == ',' && (j+1 == len(s) || s[j+1] == ' ') {
				break
			}
			j++
		}
		out = append(out, s[i:j])
		i = j
	}
	return out, nil
}

// unquote takes the quotes off a string token.
func unquote(t string) string {
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		return strings.ReplaceAll(t[1:len(t)-1], `\"`, `"`)
	}
	return t
}

type nodeKind int

const (
	nField nodeKind = iota
	nConcat
	nBin
	nConst
)

// node is an expression: a field of the packet or its connection, a concatenation, a binary
// operation, or a constant.
type node struct {
	kind  nodeKind
	field string // canonical: "meta l4proto", "ip saddr", "fib daddr . mark oifname", ...
	parts []*node
	op    string
	l, r  *node
	tok   string
	group []string // a parenthesised constant: ( syn | rst )
}

// elem is one element of a set or map: its key's parts and, in a map, the value's.
type elem struct {
	key, val []string
}

type rhs struct {
	set   []elem
	isSet bool
	ref   string // @name
	tok   string
	group []string
}

type itemKind int

const (
	iMatch itemKind = iota
	iStateful
	iAssign
	iStmt
	iNAT
	iVerdict
	iVmap
)

// item is one part of a line: a match, a statement or a verdict.
type item struct {
	kind itemKind
	lhs  *node
	op   string
	rhs  rhs
	// iStateful: why the packet can't answer it.
	why string
	// fam is the family a set statement's key needs, 4 or 6, or 0: the key's header is a dependency, so
	// a packet of the other family stops the line.
	fam int
	// iAssign: lhs set val.
	val *node
	// iStmt: counter, log, notrack, flow, set-add and the like; effect says it changes what the
	// walk follows.
	stmt   string
	effect bool
	// iNAT
	nat *natStmt
	// iVerdict: accept, drop, reject, return, continue, jump, goto, queue.
	verdict, target string
	// iVmap: the key is lhs.
	vmap    []elem
	vmapRef string
}

type natStmt struct {
	kind   string // dnat, snat, masquerade, redirect
	fam    string // ip, ip6 or ""
	prefix bool   // a prefix map: nptv6, netmap
	to     string // the target's token
	byExpr *node  // dnat to <expr> map ...
	mapSet []elem
	mapRef string
	ports  string // masquerade and redirect: :ports
}

// line is a parsed rule.
type line struct {
	text  string
	tag   string
	items []item
	err   error
}

// fieldStarts are the words an expression starts with.
var fieldStarts = map[string]bool{
	"iifname": true, "oifname": true, "iif": true, "oif": true, "meta": true, "ip": true, "ip6": true, "th": true, "tcp": true, "udp": true,
	"udplite": true, "sctp": true, "dccp": true, "icmp": true, "icmpv6": true, "icmpx": true, "ct": true, "fib": true, "rt": true, "ether": true,
	"vlan": true, "exthdr": true, "jhash": true, "symhash": true, "numgen": true, "osf": true, "socket": true, "ipsec": true, "dst": true, "hbh": true,
	"frag": true, "mh": true, "srh": true, "arp": true,
}

type parser struct {
	t []string
	i int
}

func (p *parser) peek() string {
	if p.i < len(p.t) {
		return p.t[p.i]
	}
	return ""
}

func (p *parser) peekAt(n int) string {
	if p.i+n < len(p.t) {
		return p.t[p.i+n]
	}
	return ""
}

func (p *parser) next() string {
	s := p.peek()
	p.i++
	return s
}

func (p *parser) done() bool { return p.i >= len(p.t) }

func (p *parser) expect(w string) error {
	if got := p.next(); got != w {
		return fmt.Errorf("expected %q, found %q", w, got)
	}
	return nil
}

// parseLine reads a rule's text, its comment left off.
func parseLine(text, tag string) *line {
	l := &line{text: text, tag: tag}
	body := text
	if i := strings.LastIndex(body, ` comment "`); i >= 0 {
		body = body[:i]
	}
	toks, err := lex(body)
	if err != nil {
		l.err = err
		return l
	}
	p := &parser{t: toks}
	for !p.done() {
		it, err := p.item()
		if err != nil {
			l.err = fmt.Errorf("%v, at %q", err, strings.Join(toks[min(p.i, len(toks)):], " "))
			return l
		}
		l.items = append(l.items, it)
	}
	return l
}

var verdicts = map[string]bool{"accept": true, "drop": true, "return": true, "continue": true, "queue": true}

func (p *parser) item() (item, error) {
	w := p.peek()
	switch {
	case verdicts[w]:
		p.next()
		if w == "queue" {
			for !p.done() {
				p.next()
			}
		}
		return item{kind: iVerdict, verdict: w}, nil
	case w == "jump" || w == "goto":
		p.next()
		t := p.next()
		if t == "" {
			return item{}, errors.New(w + " with no chain")
		}
		return item{kind: iVerdict, verdict: w, target: t}, nil
	case w == "reject":
		p.next()
		if p.peek() == "with" {
			p.next()
			switch p.next() {
			case "tcp":
				if err := p.expect("reset"); err != nil {
					return item{}, err
				}
			case "icmp", "icmpv6", "icmpx":
				if err := p.expect("type"); err != nil {
					return item{}, err
				}
				p.next()
			default:
				return item{}, errors.New("reject with what")
			}
		}
		return item{kind: iVerdict, verdict: "reject"}, nil
	case w == "counter":
		p.next()
		if p.peek() == "name" {
			p.next()
			p.next()
		} else {
			for p.peek() == "packets" || p.peek() == "bytes" {
				p.next()
				p.next()
			}
		}
		return item{kind: iStmt, stmt: "counter"}, nil
	case w == "log":
		p.next()
		for {
			switch p.peek() {
			case "prefix", "group", "snaplen", "queue-threshold", "level":
				p.next()
				p.next()
				continue
			case "flags":
				p.next()
				if f := p.next(); f == "tcp" || f == "ip" {
					p.next()
				}
				continue
			}
			break
		}
		return item{kind: iStmt, stmt: "log"}, nil
	case w == "limit":
		p.next()
		if err := p.expect("rate"); err != nil {
			return item{}, err
		}
		if p.peek() == "over" {
			p.next()
		}
		r := p.next()
		if !strings.Contains(r, "/") {
			p.next() // "10 mbytes/second"
		}
		if p.peek() == "burst" {
			p.next()
			p.next()
			p.next()
		}
		return item{kind: iStateful, why: "a rate limit"}, nil
	case w == "quota":
		p.next()
		if p.peek() == "name" {
			p.next()
			p.next()
		} else {
			if p.peek() == "over" || p.peek() == "until" {
				p.next()
			}
			p.next()
			p.next()
			if p.peek() == "used" {
				p.next()
				p.next()
				p.next()
			}
		}
		return item{kind: iStateful, why: "a quota"}, nil
	case w == "notrack":
		p.next()
		return item{kind: iStmt, stmt: "notrack", effect: true}, nil
	case w == "flow":
		p.next()
		if p.peek() == "add" || p.peek() == "offload" {
			p.next()
		}
		p.next()
		return item{kind: iStmt, stmt: "flow"}, nil
	case w == "add" || w == "update" || w == "delete":
		p.next()
		ref := p.next()
		if !strings.HasPrefix(ref, "@") {
			return item{}, errors.New(w + " needs a set")
		}
		body, err := p.braced()
		if err != nil {
			return item{}, err
		}
		joined := " " + strings.Join(body, " ") + " "
		fam := 0
		switch {
		case strings.Contains(joined, " ip saddr ") || strings.Contains(joined, " ip daddr ") || strings.Contains(joined, " ct original ip "):
			fam = 4
		case strings.Contains(joined, " ip6 saddr ") || strings.Contains(joined, " ip6 daddr ") || strings.Contains(joined, " ct original ip6 "):
			fam = 6
		}
		switch {
		case strings.Contains(joined, " limit rate "):
			return item{kind: iStateful, why: "a rate kept for each " + keyWords(body), stmt: ref[1:], fam: fam}, nil
		case strings.Contains(joined, " ct count "):
			return item{kind: iStateful, why: "how many connections are open for each " + keyWords(body), stmt: ref[1:], fam: fam}, nil
		case strings.Contains(joined, " quota "):
			return item{kind: iStateful, why: "a quota kept for each " + keyWords(body), stmt: ref[1:], fam: fam}, nil
		}
		return item{kind: iStmt, stmt: "set-" + w, fam: fam}, nil
	case w == "dnat" || w == "snat" || w == "masquerade" || w == "redirect":
		n, err := p.natStmt()
		if err != nil {
			return item{}, err
		}
		return item{kind: iNAT, nat: n}, nil
	case fieldStarts[w]:
		return p.exprItem()
	}
	return item{}, fmt.Errorf("unknown word %q", w)
}

// keyWords says what a set's key is, in words, for a reason.
func keyWords(body []string) string {
	s := strings.Join(body, " ")
	switch {
	case strings.Contains(s, "saddr . ") && strings.Contains(s, "daddr"):
		return "pair of addresses"
	case strings.Contains(s, "saddr"):
		return "source"
	case strings.Contains(s, "daddr"):
		return "destination"
	}
	return "key"
}

// braced reads a { ... } block's tokens, nested blocks included.
func (p *parser) braced() ([]string, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	depth := 1
	var out []string
	for !p.done() {
		t := p.next()
		switch t {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return out, nil
			}
		}
		out = append(out, t)
	}
	return nil, errors.New("a brace isn't closed")
}

// setLiteral reads { elem, elem } into elements: a key of parts joined by ".", and in a map, a
// value after ":".
func (p *parser) setLiteral() ([]elem, error) {
	toks, err := p.braced()
	if err != nil {
		return nil, err
	}
	return parseElems(toks), nil
}

func parseElems(toks []string) []elem {
	var out []elem
	var cur elem
	inVal := false
	flush := func() {
		if len(cur.key) > 0 {
			out = append(out, cur)
		}
		cur, inVal = elem{}, false
	}
	for _, t := range toks {
		switch t {
		case ",":
			flush()
			continue
		case ".":
			continue
		case ":":
			inVal = true
			continue
		}
		if inVal {
			cur.val = append(cur.val, t)
		} else {
			cur.key = append(cur.key, t)
		}
	}
	flush()
	return out
}

// ElemsOf parses a set's element strings, as the compiler writes them.
func elemsOf(list []string) []elem {
	var out []elem
	for _, s := range list {
		toks, err := lex(s)
		if err != nil {
			continue
		}
		out = append(out, parseElems(toks)...)
	}
	return out
}

func (p *parser) natStmt() (*natStmt, error) {
	n := &natStmt{kind: p.next()}
	if n.kind == "dnat" || n.kind == "snat" {
		if p.peek() == "ip" || p.peek() == "ip6" {
			n.fam = p.next()
		}
		if p.peek() == "prefix" {
			p.next()
			n.prefix = true
		}
		if err := p.expect("to"); err != nil {
			return nil, err
		}
		if fieldStarts[p.peek()] {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			n.byExpr = e
			if err := p.expect("map"); err != nil {
				return nil, err
			}
			if strings.HasPrefix(p.peek(), "@") {
				n.mapRef = p.next()[1:]
			} else {
				set, err := p.setLiteral()
				if err != nil {
					return nil, err
				}
				n.mapSet = set
			}
		} else {
			n.to = p.next()
		}
	} else if p.peek() == "to" {
		p.next()
		n.ports = p.next()
	}
	for {
		switch strings.TrimSuffix(p.peek(), ",") {
		case "persistent", "random", "fully-random":
			p.next()
			continue
		}
		break
	}
	return n, nil
}

// exprItem is an expression and what follows it: a match, a set, a vmap or an existence test.
func (p *parser) exprItem() (item, error) {
	e, err := p.expr()
	if err != nil {
		return item{}, err
	}
	switch p.peek() {
	case "set":
		p.next()
		v, err := p.operand()
		if err != nil {
			return item{}, err
		}
		return item{kind: iAssign, lhs: e, val: v}, nil
	case "vmap":
		p.next()
		if strings.HasPrefix(p.peek(), "@") {
			return item{kind: iVmap, lhs: e, vmapRef: p.next()[1:]}, nil
		}
		set, err := p.setLiteral()
		if err != nil {
			return item{}, err
		}
		return item{kind: iVmap, lhs: e, vmap: set}, nil
	case "exists", "missing":
		if !strings.HasPrefix(e.field, "fib ") {
			return item{kind: iStateful, why: e.field, op: p.next()}, nil
		}
	}
	it := item{kind: iMatch, lhs: e}
	switch p.peek() {
	case "==", "!=", "<", ">", "<=", ">=", "!":
		it.op = p.next()
	}
	r, err := p.rhs()
	if err != nil {
		return item{}, err
	}
	it.rhs = r
	return it, nil
}

func (p *parser) rhs() (rhs, error) {
	t := p.peek()
	switch {
	case t == "{":
		set, err := p.setLiteral()
		return rhs{set: set, isSet: true}, err
	case strings.HasPrefix(t, "@"):
		p.next()
		return rhs{ref: t[1:]}, nil
	case t == "(":
		g, err := p.group()
		return rhs{group: g}, err
	case t == "":
		return rhs{}, errors.New("a match with no value")
	}
	p.next()
	// syn | ack, unparenthesised
	if p.peek() == "|" {
		g := []string{t}
		for p.peek() == "|" {
			p.next()
			g = append(g, p.next())
		}
		return rhs{group: g}, nil
	}
	return rhs{tok: t}, nil
}

func (p *parser) group() ([]string, error) {
	if err := p.expect("("); err != nil {
		return nil, err
	}
	var g []string
	for !p.done() {
		t := p.next()
		switch t {
		case ")":
			return g, nil
		case "|":
			continue
		}
		g = append(g, t)
	}
	return nil, errors.New("a parenthesis isn't closed")
}

// expr is a field, a concatenation of fields, or either with operators applied to constants or
// fields, by precedence.
func (p *parser) expr() (*node, error) { return p.binary(1) }

// operand is the value of a set statement: an expression or a constant, with operators.
func (p *parser) operand() (*node, error) { return p.binary(1) }

var precedence = map[string]int{"|": 1, "or": 1, "^": 2, "xor": 2, "&": 3, "and": 3, "-": 4, "+": 4, "<<": 5, ">>": 5}

func (p *parser) binary(minPrec int) (*node, error) {
	l, err := p.operandAtom()
	if err != nil {
		return nil, err
	}
	for {
		op := p.peek()
		prec, ok := precedence[op]
		if !ok || prec < minPrec {
			return l, nil
		}
		p.next()
		r, err := p.binary(prec + 1)
		if err != nil {
			return nil, err
		}
		l = &node{kind: nBin, op: op, l: l, r: r}
	}
}

func (p *parser) operandAtom() (*node, error) {
	t := p.peek()
	switch {
	case t == "(":
		g, err := p.group()
		return &node{kind: nConst, group: g}, err
	case fieldStarts[t]:
		return p.concat()
	case t == "":
		return nil, errors.New("an operator with nothing after it")
	}
	p.next()
	return &node{kind: nConst, tok: t}, nil
}

func (p *parser) concat() (*node, error) {
	f, err := p.field()
	if err != nil {
		return nil, err
	}
	if p.peek() != "." || !fieldStarts[p.peekAt(1)] {
		return f, nil
	}
	c := &node{kind: nConcat, parts: []*node{f}}
	for p.peek() == "." && fieldStarts[p.peekAt(1)] {
		p.next()
		g, err := p.field()
		if err != nil {
			return nil, err
		}
		c.parts = append(c.parts, g)
	}
	return c, nil
}

// field reads one field, in its canonical name.
func (p *parser) field() (*node, error) {
	w := p.next()
	f := func(name string) (*node, error) { return &node{kind: nField, field: name}, nil }
	switch w {
	case "iifname", "oifname", "iif", "oif":
		return f(w)
	case "meta":
		k := p.next()
		if k == "" {
			return nil, errors.New("meta what")
		}
		return f("meta " + k)
	case "ip", "ip6":
		k := p.next()
		if k == "option" {
			return f(w + " option " + p.next())
		}
		return f(w + " " + k)
	case "th", "udp", "udplite", "dccp":
		return f(w + " " + p.next())
	case "tcp":
		k := p.next()
		if k == "option" {
			o := p.next()
			if p.peek() == "size" || p.peek() == "kind" || p.peek() == "length" {
				o += " " + p.next()
			}
			return f("tcp option " + o)
		}
		return f("tcp " + k)
	case "sctp":
		k := p.next()
		if k == "chunk" {
			return f("sctp chunk " + p.next())
		}
		return f("sctp " + k)
	case "icmp", "icmpv6", "icmpx":
		return f(w + " " + p.next())
	case "ct":
		k := p.next()
		if k == "original" || k == "reply" {
			k2 := p.next()
			if k2 == "ip" || k2 == "ip6" {
				k2 += " " + p.next()
			}
			return f("ct " + k + " " + k2)
		}
		return f("ct " + k)
	case "fib":
		parts := []string{p.next()}
		for p.peek() == "." {
			p.next()
			parts = append(parts, p.next())
		}
		res := p.next()
		return f("fib " + strings.Join(parts, " . ") + " " + res)
	case "rt":
		return f("rt " + p.next())
	case "ether", "vlan", "arp":
		return f(w + " " + p.next())
	case "exthdr":
		return f("exthdr " + p.next())
	case "dst", "hbh", "frag", "mh", "srh":
		return f(w + " " + p.next())
	case "jhash", "symhash", "numgen":
		// Opaque: read to its "mod N" and options.
		var words []string
		for !p.done() && p.peek() != "mod" {
			words = append(words, p.next())
		}
		if p.peek() == "mod" {
			p.next()
			p.next()
		}
		for p.peek() == "seed" || p.peek() == "offset" {
			p.next()
			p.next()
		}
		return f(w)
	case "osf", "socket", "ipsec":
		return f(w + " " + p.next())
	}
	return nil, fmt.Errorf("unknown field %q", w)
}
