package nftwalk

import (
	"net/netip"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
)

type tri int

const (
	no tri = iota
	yes
	unk
)

type vkind int

const (
	vNum vkind = iota
	vAddr
	vStr
	vMissing // fib's "missing"
	vConcat
)

// val is a value the packet has, or why it isn't known (why), or brk when nft's expression breaks,
// which makes the match false whatever its operator (a header the packet doesn't have).
type val struct {
	kind  vkind
	n     uint64
	a     netip.Addr
	s     string
	parts []val
	why   string
	brk   bool
}

func unknown(why string) val { return val{why: why} }

var broken = val{brk: true}

// ftype is how a field's constants are read.
func ftype(field string) string {
	switch field {
	case "iifname", "oifname", "iif", "oif", "meta iifname", "meta oifname", "meta iif", "meta oif":
		return "if"
	case "meta l4proto", "ip protocol", "ip6 nexthdr", "ct protocol", "ct original protocol":
		return "proto"
	case "meta nfproto", "ct l3proto":
		return "nfproto"
	case "ct state":
		return "ctstate"
	case "ct status":
		return "ctstatus"
	case "ct direction":
		return "ctdir"
	case "tcp flags":
		return "tcpflags"
	case "icmp type":
		return "icmp4"
	case "icmpv6 type":
		return "icmp6"
	case "ip dscp", "ip6 dscp":
		return "dscp"
	case "ct helper", "meta day", "meta hour":
		return "str"
	case "ct label":
		return "label"
	case "meta priority":
		return "priority"
	}
	switch {
	case strings.HasPrefix(field, "fib "):
		if strings.HasSuffix(field, " type") {
			return "fibtype"
		}
		return "if"
	case strings.HasSuffix(field, "saddr") || strings.HasSuffix(field, "daddr"):
		return "addr"
	}
	return "num"
}

// typeOf is a node's constants' type: its leftmost field's.
func typeOf(n *node) string {
	for n != nil {
		switch n.kind {
		case nField:
			return ftype(n.field)
		case nBin:
			n = n.l
		default:
			return "num"
		}
	}
	return "num"
}

// literal reads a constant of a type.
func literal(ft, tok string, group []string) (val, bool) {
	words := group
	if words == nil {
		words = []string{tok}
	}
	switch ft {
	case "if", "str", "fibtype":
		return val{kind: vStr, s: unquote(tok)}, true
	case "addr":
		a, err := netip.ParseAddr(tok)
		return val{kind: vAddr, a: a.Unmap()}, err == nil
	case "proto":
		n, ok := ProtoNumber(tok)
		return val{n: uint64(n)}, ok
	case "nfproto":
		n, ok := nfprotos[tok]
		if !ok {
			n, ok = number(tok)
		}
		return val{n: n}, ok
	case "ctstate":
		n, ok := flagList(words, ctStates)
		return val{n: n}, ok
	case "ctstatus":
		n, ok := flagList(words, ctStatuses)
		return val{n: n}, ok
	case "tcpflags":
		n, ok := flagList(words, tcpFlags)
		return val{n: n}, ok
	case "ctdir":
		n, ok := ctDirs[tok]
		return val{n: n}, ok
	case "icmp4", "icmp6":
		n, ok := ICMPType(tok, ft == "icmp6")
		return val{n: uint64(n)}, ok
	case "dscp":
		if n, ok := dscpNames[tok]; ok {
			return val{n: n}, true
		}
	case "priority":
		if a, b, ok := strings.Cut(tok, ":"); ok {
			hi, e1 := strconv.ParseUint(a, 16, 32)
			lo, e2 := strconv.ParseUint(b, 16, 32)
			return val{n: hi<<16 | lo}, e1 == nil && e2 == nil
		}
	}
	if group != nil {
		var v uint64
		for _, g := range group {
			n, ok := number(g)
			if !ok {
				return val{}, false
			}
			v |= n
		}
		return val{n: v}, true
	}
	n, ok := number(tok)
	return val{n: n}, ok
}

func bitmask(ft string) bool { return ft == "ctstate" || ft == "ctstatus" || ft == "tcpflags" }

// field is a field's value now.
func (w *walker) field(f string) val {
	s := &w.s
	switch {
	case strings.HasPrefix(f, "ip ") || strings.HasPrefix(f, "ct original ip ") || strings.HasPrefix(f, "ct reply ip "):
		if s.v6 {
			return broken
		}
	case strings.HasPrefix(f, "ip6 ") || strings.HasPrefix(f, "ct original ip6 ") || strings.HasPrefix(f, "ct reply ip6 "):
		if !s.v6 {
			return broken
		}
	case strings.HasPrefix(f, "icmp "):
		if s.proto != 1 {
			return broken
		}
	case strings.HasPrefix(f, "icmpv6 "):
		if s.proto != 58 {
			return broken
		}
	case strings.HasPrefix(f, "tcp "):
		if s.proto != 6 {
			return broken
		}
	case strings.HasPrefix(f, "udp "):
		if s.proto != 17 {
			return broken
		}
	case strings.HasPrefix(f, "udplite "):
		if s.proto != 136 {
			return broken
		}
	case strings.HasPrefix(f, "sctp "):
		if s.proto != 132 {
			return broken
		}
	case strings.HasPrefix(f, "dccp "):
		if s.proto != 33 {
			return broken
		}
	}
	addr := func(a netip.Addr, why string) val {
		if why != "" {
			return unknown(why)
		}
		return val{kind: vAddr, a: a}
	}
	switch f {
	case "iifname", "iif", "meta iifname", "meta iif":
		return val{kind: vStr, s: s.iif}
	case "oifname", "oif", "meta oifname", "meta oif":
		return val{kind: vStr, s: s.oif}
	case "meta nfproto":
		if s.v6 {
			return val{n: 10}
		}
		return val{n: 2}
	case "meta l4proto", "ip protocol", "ip6 nexthdr":
		return val{n: uint64(s.proto)}
	case "meta mark":
		if s.markWhy != "" {
			return unknown(s.markWhy)
		}
		return val{n: uint64(s.mark)}
	case "ip saddr", "ip6 saddr":
		return addr(s.src, s.srcWhy)
	case "ip daddr", "ip6 daddr":
		return addr(s.dst, s.dstWhy)
	case "ip dscp", "ip6 dscp":
		if s.dscp < 0 {
			return unknown("the DSCP")
		}
		return val{n: uint64(s.dscp)}
	case "ip ttl":
		if s.ttl < 0 {
			return unknown("the TTL")
		}
		return val{n: uint64(s.ttl)}
	case "ip6 hoplimit":
		if s.ttl < 0 {
			return unknown("the hop limit")
		}
		return val{n: uint64(s.ttl)}
	case "th sport", "th dport":
		if !hasPorts(s.proto) {
			return unknown("the ports of a protocol that has none")
		}
		if f == "th sport" {
			return val{n: uint64(s.sport)}
		}
		return val{n: uint64(s.dport)}
	case "tcp sport", "udp sport", "udplite sport", "sctp sport", "dccp sport":
		return val{n: uint64(s.sport)}
	case "tcp dport", "udp dport", "udplite dport", "sctp dport", "dccp dport":
		return val{n: uint64(s.dport)}
	case "tcp flags":
		return val{n: tcpFlags["syn"]}
	case "icmp type", "icmpv6 type":
		return val{n: uint64(s.icmp)}
	case "icmp code", "icmpv6 code":
		return unknown("the ICMP code")
	case "ct state":
		if !s.ctDone {
			if s.ctState == ctUntracked {
				return val{n: ctUntracked}
			}
			return val{n: ctInvalid} // ahead of conntrack, the packet has no entry
		}
		return val{n: s.ctState}
	case "meta day", "meta hour", "meta time":
		return unknown("the time of day")
	case "meta skuid", "meta skgid":
		if !s.output {
			return broken
		}
		return unknown("the program that sent it")
	case "meta length", "ip length", "ip6 length":
		return unknown("the packet's size")
	}
	if strings.HasPrefix(f, "ct ") {
		if !s.ct {
			return broken // no connection: nft's ct expression stops the line
		}
		switch f {
		case "ct status":
			return val{n: s.ctStatus}
		case "ct mark":
			return val{n: uint64(s.ctMark)}
		case "ct label":
			key := uint64(1) << 63
			if len(s.labels) == 1 {
				for k := range s.labels {
					key = uint64(k)
				}
			}
			return val{n: key}
		case "ct direction":
			return val{n: 0}
		case "ct helper":
			return val{kind: vStr, s: s.helper}
		case "ct zone":
			return val{n: 0}
		case "ct l3proto":
			return w.field("meta nfproto")
		case "ct protocol", "ct original protocol":
			return val{n: uint64(s.proto)}
		case "ct original proto-dst", "ct original proto-src":
			if !hasPorts(s.proto) {
				return broken
			}
			if f == "ct original proto-dst" {
				return val{n: uint64(s.origDpt)}
			}
			return val{n: uint64(s.origSport)}
		case "ct original ip saddr", "ct original ip6 saddr", "ct original saddr":
			return val{kind: vAddr, a: s.origSrc}
		case "ct original ip daddr", "ct original ip6 daddr", "ct original daddr":
			return val{kind: vAddr, a: s.origDst}
		}
		return unknown("the connection's " + strings.TrimPrefix(f, "ct "))
	}
	if strings.HasPrefix(f, "fib ") {
		return w.fib(f)
	}
	switch strings.SplitN(f, " ", 2)[0] {
	case "ether", "vlan", "arp":
		return unknown("the link layer header")
	case "jhash", "symhash":
		return unknown("a hash of the packet")
	case "numgen":
		return unknown("a counter or a random number")
	case "rt":
		return unknown("the route's " + strings.TrimPrefix(f, "rt "))
	case "osf":
		return unknown("the sender's operating system")
	case "socket":
		return unknown("the socket")
	case "ipsec":
		return unknown("the IPsec state")
	case "meta":
		return unknown("the packet's " + strings.TrimPrefix(f, "meta "))
	}
	return unknown(f)
}

// fib is a route lookup, as nft's fib makes one.
func (w *walker) fib(f string) val {
	s := &w.s
	words := strings.Fields(strings.TrimPrefix(f, "fib "))
	res := words[len(words)-1]
	keys := map[string]bool{}
	for _, k := range words[:len(words)-1] {
		keys[k] = true
	}
	a, why := s.dst, s.dstWhy
	if keys["saddr"] {
		a, why = s.src, s.srcWhy
	}
	if why != "" {
		return unknown(why)
	}
	if res == "type" {
		switch {
		case keys["daddr"] && s.toBox, w.isLocal(a):
			return val{kind: vStr, s: "local"}
		case a.IsMulticast():
			return val{kind: vStr, s: "multicast"}
		case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			return val{kind: vStr, s: "broadcast"}
		}
		// The type the route lookup gives it (a subnet's broadcast address, anycast, unicast), as fib reads it.
		if w.env.RouteType != nil {
			var mark uint32
			if keys["mark"] {
				mark = s.mark
			}
			if t := w.env.RouteType(a, mark, ""); t != "" {
				return val{kind: vStr, s: t}
			}
		}
		return val{kind: vStr, s: "?"}
	}
	if res != "oif" && res != "oifname" {
		return unknown("a route lookup's " + res)
	}
	var mark uint32
	if keys["mark"] {
		if s.markWhy != "" {
			return unknown(s.markWhy)
		}
		mark = s.mark
	}
	if keys["daddr"] {
		if s.toBox || w.isLocal(a) {
			return val{kind: vMissing}
		}
		if w.p.Out != "" {
			return val{kind: vStr, s: w.p.Out}
		}
		in := ""
		if keys["iif"] {
			in = s.iif
		}
		if w.env.Route == nil {
			return unknown("the route")
		}
		dev, _, err := w.env.Route(a, s.src, mark, in)
		if err != nil || dev == "" {
			return val{kind: vMissing}
		}
		return val{kind: vStr, s: dev}
	}
	// The route back to the source: a reverse path check.
	// The kernel lets a zero source to the limited broadcast, or a link-local group, past: it is a
	// host asking for an address, which has no route back yet. The result is the interface it came in on.
	if a == netip.AddrFrom4([4]byte{}) && s.dst.Is4() && (s.dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || netip.MustParsePrefix("224.0.0.0/24").Contains(s.dst)) {
		return val{kind: vStr, s: s.iif}
	}
	if w.isLocal(a) {
		return val{kind: vMissing}
	}
	if w.env.Route == nil {
		return unknown("the route back to the source")
	}
	dev, _, err := w.env.Route(a, s.dst, mark, "")
	if err != nil || dev == "" {
		return val{kind: vMissing}
	}
	if keys["iif"] && dev != s.iif {
		return val{kind: vMissing}
	}
	return val{kind: vStr, s: dev}
}

// value is a node's value.
func (w *walker) value(n *node) val {
	switch n.kind {
	case nField:
		return w.field(n.field)
	case nConcat:
		out := val{kind: vConcat}
		for _, p := range n.parts {
			v := w.value(p)
			if v.brk {
				return broken
			}
			out.parts = append(out.parts, v)
		}
		return out
	case nBin:
		ft := typeOf(n.l)
		l := w.valueAs(n.l, ft)
		r := w.valueAs(n.r, ft)
		switch {
		case l.brk || r.brk:
			return broken
		case l.why != "":
			return l
		case r.why != "":
			return r
		}
		if l.kind == vAddr {
			if n.op != "and" && n.op != "&" || r.kind != vAddr {
				return unknown("an address operation the simulator doesn't follow")
			}
			return val{kind: vAddr, a: maskAddr(l.a, r.a)}
		}
		switch n.op {
		case "&", "and":
			return val{n: l.n & r.n}
		case "|", "or":
			return val{n: l.n | r.n}
		case "^", "xor":
			return val{n: l.n ^ r.n}
		case "-":
			return val{n: l.n - r.n}
		case "+":
			return val{n: l.n + r.n}
		case "<<":
			return val{n: l.n << r.n}
		case ">>":
			return val{n: l.n >> r.n}
		}
		return unknown("operator " + n.op)
	}
	return unknown("a constant with no field")
}

// valueAs is a node's value, a constant read as the type ft.
func (w *walker) valueAs(n *node, ft string) val {
	if n.kind == nConst {
		if ft == "addr" {
			a, err := netip.ParseAddr(n.tok)
			if err != nil {
				return unknown("constant " + n.tok)
			}
			return val{kind: vAddr, a: a.Unmap()}
		}
		v, ok := literal(ft, n.tok, n.group)
		if !ok {
			return unknown("constant " + n.tok)
		}
		return v
	}
	return w.value(n)
}

func maskAddr(a, m netip.Addr) netip.Addr {
	ab, mb := a.AsSlice(), m.AsSlice()
	if len(ab) != len(mb) {
		return a
	}
	for i := range ab {
		ab[i] &= mb[i]
	}
	out, _ := netip.AddrFromSlice(ab)
	return out
}

// match evaluates a match item.
func (w *walker) match(it item) (tri, string) {
	v := w.value(it.lhs)
	if v.brk {
		return no, ""
	}
	if v.why != "" && v.kind != vConcat {
		return unk, v.why
	}
	ft := typeOf(it.lhs)
	var r tri
	var why string
	switch {
	case it.rhs.ref != "":
		r, why = w.inNamed(it.rhs.ref, it.lhs, v)
		if it.op == "!=" {
			r = not(r)
		}
		return r, why
	case it.rhs.isSet:
		r, why = w.inElems(it.rhs.set, it.lhs, v, false)
		if it.op == "!=" {
			r = not(r)
		}
		return r, why
	}
	if v.kind == vConcat {
		return unk, "a concatenation compared with one value"
	}
	if ft == "label" {
		n, ok := number(it.rhs.tok)
		if !ok {
			return unk, "label " + it.rhs.tok
		}
		has := w.s.labels[int(n)]
		switch it.op {
		case "!=", "!":
			return triOf(!has), ""
		case "==":
			return triOf(has && len(w.s.labels) == 1), ""
		}
		return triOf(has), ""
	}
	if bitmask(ft) {
		lit, ok := literal(ft, it.rhs.tok, it.rhs.group)
		if !ok {
			return unk, "value " + it.rhs.tok
		}
		switch it.op {
		case "":
			return triOf(v.n&lit.n != 0), ""
		case "==":
			return triOf(v.n == lit.n), ""
		case "!=", "!":
			return triOf(v.n&lit.n == 0), ""
		}
	}
	if it.rhs.group != nil {
		lit, ok := literal(ft, "", it.rhs.group)
		if !ok {
			return unk, "a value the simulator can't read"
		}
		r = triOf(v.n == lit.n)
	} else {
		switch it.op {
		case "<", ">", "<=", ">=":
			lit, ok := literal(ft, it.rhs.tok, nil)
			if !ok || v.kind != vNum {
				return unk, "value " + it.rhs.tok
			}
			return triOf(map[string]bool{"<": v.n < lit.n, ">": v.n > lit.n, "<=": v.n <= lit.n, ">=": v.n >= lit.n}[it.op]), ""
		}
		r, why = atom(ft, v, it.rhs.tok)
	}
	if it.op == "!=" {
		r = not(r)
	}
	return r, why
}

func triOf(b bool) tri {
	if b {
		return yes
	}
	return no
}

func not(r tri) tri {
	switch r {
	case yes:
		return no
	case no:
		return yes
	}
	return unk
}

// atom says whether a known value is a constant: a value, a range or a prefix.
func atom(ft string, v val, tok string) (tri, string) {
	if v.why != "" {
		return unk, v.why
	}
	if tok == "missing" && (ft == "if") {
		return triOf(v.kind == vMissing), ""
	}
	if v.kind == vMissing {
		return no, ""
	}
	switch ft {
	case "if":
		name := unquote(tok)
		if p, ok := strings.CutSuffix(name, "*"); ok {
			return triOf(strings.HasPrefix(v.s, p)), ""
		}
		return triOf(v.s == name), ""
	case "str":
		if strings.Contains(tok, `"-"`) {
			return unk, "a range of text"
		}
		return triOf(v.s == unquote(tok)), ""
	case "fibtype":
		if v.s == "?" {
			if tok == "local" || tok == "multicast" {
				return no, ""
			}
			return unk, "the address's type"
		}
		return triOf(v.s == tok), ""
	case "addr":
		if p, err := netip.ParsePrefix(tok); err == nil {
			return triOf(p.Contains(v.a)), ""
		}
		if a, b, ok := strings.Cut(tok, "-"); ok {
			lo, e1 := netip.ParseAddr(a)
			hi, e2 := netip.ParseAddr(b)
			if e1 != nil || e2 != nil {
				return unk, "range " + tok
			}
			return triOf(!v.a.Less(lo.Unmap()) && !hi.Unmap().Less(v.a)), ""
		}
		a, err := netip.ParseAddr(tok)
		if err != nil {
			return unk, "address " + tok
		}
		return triOf(a.Unmap() == v.a), ""
	}
	// A name with a hyphen in it (ipv6-icmp, echo-request) is a value, not a range.
	lit, ok := literal(ft, tok, nil)
	if !ok {
		if a, b, isRange := strings.Cut(tok, "-"); isRange {
			lo, ok1 := literal(ft, a, nil)
			hi, ok2 := literal(ft, b, nil)
			if ok1 && ok2 {
				return triOf(v.n >= lo.n && v.n <= hi.n), ""
			}
		}
		return unk, "value " + tok
	}
	if bitmask(ft) {
		return triOf(v.n == lit.n), ""
	}
	return triOf(v.n == lit.n), ""
}

// partTypes is the type of each part of a key.
func partTypes(n *node, count int) []string {
	out := make([]string, count)
	if n.kind == nConcat {
		for i := range out {
			if i < len(n.parts) {
				out[i] = typeOf(n.parts[i])
			}
		}
		return out
	}
	for i := range out {
		out[i] = typeOf(n)
	}
	return out
}

// inElems says whether a value is one of a set's elements. first says the elements are a map's, in
// order, and only the first that holds it counts.
func (w *walker) inElems(elems []elem, lhs *node, v val, _ bool) (tri, string) {
	_, r, why := w.findElem(elems, lhs, v)
	return r, why
}

func (w *walker) findElem(elems []elem, lhs *node, v val) (elem, tri, string) {
	parts := []val{v}
	if v.kind == vConcat {
		parts = v.parts
	}
	types := partTypes(lhs, len(parts))
	result, why := no, ""
	for _, e := range elems {
		if len(e.key) != len(parts) {
			continue
		}
		r := yes
		for i, tok := range e.key {
			a, awhy := atom(types[i], parts[i], tok)
			if a == no {
				r = no
				break
			}
			if a == unk {
				r = unk
				if why == "" {
					why = awhy
				}
			}
		}
		if r == yes {
			if result == unk {
				return elem{}, unk, why
			}
			return e, yes, ""
		}
		if r == unk {
			result = unk
		}
	}
	return elem{}, result, why
}

// inNamed says whether a value is in a named set.
func (w *walker) inNamed(name string, lhs *node, v val) (tri, string) {
	set := w.t.sets[name]
	if set == nil {
		return unk, "set " + name + ", which isn't in the table"
	}
	if set.Dyn {
		return unk, dynWhy(name)
	}
	if set.Alias != "" {
		if v.kind != vAddr {
			if v.why != "" {
				return unk, v.why
			}
			return unk, "an alias's set keyed by something other than an address"
		}
		what := "the contents of alias " + set.Alias
		if n, ok := strings.CutPrefix(set.Alias, "="); ok {
			what = "the addresses of " + n
		}
		if w.env.SetHas == nil {
			return unk, what
		}
		has, known := w.env.SetHas(set, v.a)
		if !known {
			return unk, what
		}
		return triOf(has), ""
	}
	return w.inElems(w.t.elems[name], lhs, v, false)
}

// dynWhy says what a set the packet path fills is, in words.
func dynWhy(name string) string {
	switch {
	case name == nft.GateSet:
		return "the takeover gate, which opens once this box has taken over"
	case name == nft.VMACSpeakSet:
		return "the virtual-MAC interfaces of the instances this box is master of"
	case strings.HasPrefix(name, "ld_"):
		alias := strings.TrimPrefix(name, "ld_")
		if i := strings.LastIndex(alias, "_v"); i > 0 {
			alias = alias[:i]
		}
		return "the addresses rules have added to alias " + alias
	case strings.HasPrefix(name, "pcr_"):
		return "how many connections the source opened lately"
	case strings.HasPrefix(name, "pcl_"):
		return "how many connections the source has open"
	case strings.HasPrefix(name, "pcro_"), strings.HasPrefix(name, "pclo_"):
		return "whether the source is being refused already"
	}
	return "a set filled as packets pass"
}

// lookupVmap finds the element a key takes in a verdict map.
func (w *walker) lookupVmap(it item, key val) (elem, tri, string) {
	if key.brk {
		return elem{}, no, ""
	}
	elems := it.vmap
	if it.vmapRef != "" {
		if s := w.t.sets[it.vmapRef]; s == nil || s.Dyn {
			return elem{}, unk, "map " + it.vmapRef
		}
		elems = w.t.elems[it.vmapRef]
	}
	if key.why != "" && key.kind != vConcat {
		return elem{}, unk, key.why
	}
	return w.findElem(elems, it.lhs, key)
}

// nat makes a translation. done says it's made, which ends the chain; miss says a map had nothing
// for the packet, which stops the line.
func (w *walker) nat(n *natStmt, ln Line) (done, miss bool) {
	s := &w.s
	if n.fam == "ip" && s.v6 || n.fam == "ip6" && !s.v6 {
		return false, false // a statement of the other family does nothing
	}
	rec := &NAT{Line: ln, Kind: n.kind}
	switch n.kind {
	case "dnat", "snat":
		dst := n.kind == "dnat"
		cur, curWhy := s.dst, s.dstWhy
		if !dst {
			cur, curWhy = s.src, s.srcWhy
		}
		var to netip.Addr
		port := 0
		switch {
		case n.prefix:
			if curWhy != "" {
				return false, true
			}
			e, ok := prefixMap(n.mapSet, cur)
			if !ok {
				return false, true
			}
			to = e
		case n.byExpr != nil:
			key := w.value(n.byExpr)
			elems := n.mapSet
			if n.mapRef != "" {
				elems = w.t.elems[n.mapRef]
			}
			e, r, _ := w.findElem(elems, n.byExpr, key)
			if r != yes || len(e.val) == 0 {
				return false, true
			}
			a, err := netip.ParseAddr(e.val[0])
			if err != nil {
				return false, true
			}
			to = a
			if len(e.val) > 1 {
				port, _ = strconv.Atoi(e.val[1])
			}
		default:
			a, p, ok := natTarget(n.to)
			if !ok {
				return false, true
			}
			to, port = a, p
		}
		if dst {
			if to.IsValid() {
				s.dst, s.dstWhy = to, ""
			}
			if port > 0 && hasPorts(s.proto) {
				s.dport = port
			}
			s.ctStatus |= stDnat
			w.res.DNAT = rec
		} else {
			if to.IsValid() {
				s.src, s.srcWhy = to, ""
			}
			if port > 0 && hasPorts(s.proto) {
				s.sport = port
			}
			s.ctStatus |= stSnat
			w.res.SNAT = rec
		}
		rec.To, rec.Addr = hostPort(to, port), to
	case "masquerade":
		s.ctStatus |= stSnat
		rec.To = "the address of " + s.oif
		if w.env.IfAddr != nil {
			if a, ok := w.env.IfAddr(s.oif, s.v6); ok {
				s.src, s.srcWhy = a, ""
				rec.To, rec.Addr = a.String(), a
			} else {
				s.srcWhy = "the address masquerade gives it"
			}
		} else {
			s.srcWhy = "the address masquerade gives it"
		}
		w.res.SNAT = rec
	case "redirect":
		s.ctStatus |= stDnat
		s.toBox = true
		if p, ok := portOf(n.ports); ok && hasPorts(s.proto) {
			s.dport = p
		}
		rec.To = "this box"
		if s.output {
			s.dst, s.dstWhy = netip.MustParseAddr("127.0.0.1"), ""
			if s.v6 {
				s.dst = netip.IPv6Loopback()
			}
		} else if w.env.IfAddr != nil {
			if a, ok := w.env.IfAddr(s.iif, s.v6); ok {
				s.dst, s.dstWhy = a, ""
			} else {
				s.dstWhy = "the address a redirect sends it to"
			}
		} else {
			s.dstWhy = "the address a redirect sends it to"
		}
		if hasPorts(s.proto) {
			rec.To += ", port " + strconv.Itoa(s.dport)
		}
		w.res.DNAT = rec
	}
	return true, false
}

func hostPort(a netip.Addr, port int) string {
	switch {
	case !a.IsValid():
		return ":" + strconv.Itoa(port)
	case port == 0:
		return a.String()
	}
	return netip.AddrPortFrom(a, uint16(port)).String()
}

func portOf(s string) (int, bool) {
	s = strings.TrimPrefix(s, ":")
	if a, _, ok := strings.Cut(s, "-"); ok {
		s = a
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// natTarget reads a nat statement's target: an address, a range, with a port or a range of them, or
// only a port.
func natTarget(t string) (netip.Addr, int, bool) {
	port := 0
	addr := t
	if strings.HasPrefix(t, "[") {
		end := strings.Index(t, "]")
		if end < 0 {
			return netip.Addr{}, 0, false
		}
		addr = t[1:end]
		rest := t[end+1:]
		if strings.HasPrefix(rest, "-[") {
			if e := strings.Index(rest, "]"); e >= 0 {
				rest = rest[e+1:]
			}
		}
		if strings.HasPrefix(rest, ":") {
			p, ok := portOf(rest)
			if !ok {
				return netip.Addr{}, 0, false
			}
			port = p
		}
	} else if strings.Count(t, ":") <= 1 {
		if a, p, ok := strings.Cut(t, ":"); ok {
			n, ok := portOf(p)
			if !ok {
				return netip.Addr{}, 0, false
			}
			addr, port = a, n
		}
	}
	if a, _, ok := strings.Cut(addr, "-"); ok {
		addr = a
	}
	if addr == "" {
		return netip.Addr{}, port, port > 0
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return a.Unmap(), port, true
}

// prefixMap is a prefix translation: the host's part kept, the prefix replaced.
func prefixMap(elems []elem, a netip.Addr) (netip.Addr, bool) {
	for _, e := range elems {
		if len(e.key) != 1 || len(e.val) != 1 {
			continue
		}
		from, err1 := netip.ParsePrefix(e.key[0])
		to, err2 := netip.ParsePrefix(e.val[0])
		if err1 != nil || err2 != nil || !from.Contains(a) || from.Bits() != to.Bits() {
			continue
		}
		ab, tb := a.AsSlice(), to.Masked().Addr().AsSlice()
		bits := to.Bits()
		for i := range ab {
			keep := 0
			switch {
			case bits >= (i+1)*8:
				keep = 0xff
			case bits > i*8:
				keep = 0xff << (8 - (bits - i*8)) & 0xff
			}
			ab[i] = tb[i]&byte(keep) | ab[i]&^byte(keep)
		}
		out, _ := netip.AddrFromSlice(ab)
		return out, true
	}
	return netip.Addr{}, false
}

// What a line can change, for an undecided line: does it matter that it might have run.

func lineEffect(l *line) (effect, accept bool, targets []string) {
	if l.err != nil {
		return true, true, nil
	}
	for _, it := range l.items {
		switch it.kind {
		case iStmt:
			effect = effect || it.effect
		case iAssign:
			if assignEffect(it.lhs.field) {
				effect, accept = true, true
			}
		case iNAT:
			effect, accept = true, true
		case iVerdict:
			switch it.verdict {
			case "accept":
				effect, accept = true, true
			case "drop", "reject", "queue":
				effect = true
			case "jump", "goto":
				targets = append(targets, it.target)
			}
		case iVmap:
			for _, e := range it.vmap {
				vi := verdictItem(e.val)
				switch vi.verdict {
				case "accept":
					effect, accept = true, true
				case "drop", "reject":
					effect = true
				case "jump", "goto":
					targets = append(targets, vi.target)
				}
			}
		}
	}
	return effect, accept, targets
}

func (t *Table) chainHasEffect(name string) bool {
	e, _ := t.chainEffect(name, map[string]bool{})
	return e
}

func (t *Table) chainCanAccept(name string) bool {
	_, a := t.chainEffect(name, map[string]bool{})
	return a
}

func (t *Table) chainEffect(name string, seen map[string]bool) (effect, accept bool) {
	if seen[name] {
		return false, false
	}
	seen[name] = true
	for _, l := range t.chains[name] {
		e, a, targets := lineEffect(l)
		effect, accept = effect || e, accept || a
		for _, x := range targets {
			te, ta := t.chainEffect(x, seen)
			effect, accept = effect || te, accept || ta
		}
	}
	return effect, accept
}

func (t *Table) restHasEffect(chain string, from int) bool {
	lines := t.chains[chain]
	for i := from; i < len(lines); i++ {
		e, _, targets := lineEffect(lines[i])
		if e {
			return true
		}
		for _, x := range targets {
			if t.chainHasEffect(x) {
				return true
			}
		}
	}
	return false
}
