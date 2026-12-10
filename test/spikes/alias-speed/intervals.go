package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/google/nftables"
)

// iv is an inclusive range. A sorted, merged []iv is the canonical form of an alias.
type iv struct{ lo, hi netip.Addr }

func parseLine(s string) (iv, error) {
	if i := strings.IndexByte(s, '-'); i > 0 {
		lo, err := netip.ParseAddr(s[:i])
		if err != nil {
			return iv{}, err
		}
		hi, err := netip.ParseAddr(s[i+1:])
		if err != nil {
			return iv{}, err
		}
		return iv{lo, hi}, nil
	}
	if strings.IndexByte(s, '/') > 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return iv{}, err
		}
		return prefixIV(p), nil
	}
	a, err := netip.ParseAddr(s)
	return iv{a, a}, err
}

func prefixIV(p netip.Prefix) iv {
	p = p.Masked()
	lo := p.Addr()
	b := lo.As16()
	bits := p.Bits()
	if lo.Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	hi := netip.AddrFrom16(b)
	if lo.Is4() {
		hi = hi.Unmap()
	}
	return iv{lo, hi}
}

func readList(path string) ([]iv, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []iv
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s == "" || s[0] == '#' {
			continue
		}
		r, err := parseLine(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

func writeList(path string, ivs []iv) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, r := range ivs {
		fmt.Fprintf(w, "%s\n", ivText(r))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

func ivText(r iv) string {
	if r.lo == r.hi {
		return r.lo.String()
	}
	return r.lo.String() + "-" + r.hi.String()
}

// mergeIVs sorts and merges overlapping and adjacent ranges.
func mergeIVs(in []iv) []iv {
	if len(in) == 0 {
		return nil
	}
	slices.SortFunc(in, func(a, b iv) int { return a.lo.Compare(b.lo) })
	out := in[:1]
	for _, r := range in[1:] {
		l := &out[len(out)-1]
		if nx := l.hi.Next(); r.lo.Compare(l.hi) <= 0 || (nx.IsValid() && r.lo == nx) {
			if r.hi.Compare(l.hi) > 0 {
				l.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func loadCanon(path string) ([]iv, error) {
	l, err := readList(path)
	if err != nil {
		return nil, err
	}
	return mergeIVs(l), nil
}

// Element is a kernel set element in interval form: a start key, or an end key that is one past the
// last address in the range and carries the interval-end flag. A range ending at the top of the
// address space has no end element.
type elem struct {
	key netip.Addr
	end bool
}

func keyBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

func ivsToElems(ivs []iv) []elem {
	out := make([]elem, 0, len(ivs)*2)
	for _, r := range ivs {
		out = append(out, elem{r.lo, false})
		if nx := r.hi.Next(); nx.IsValid() {
			out = append(out, elem{nx, true})
		}
	}
	return out
}

func toSetElements(es []elem) []nftables.SetElement {
	out := make([]nftables.SetElement, len(es))
	for i, e := range es {
		out[i] = nftables.SetElement{Key: keyBytes(e.key), IntervalEnd: e.end}
	}
	return out
}

// elemsToIVs turns a kernel dump back into ranges, for checking.
func elemsToIVs(es []elem, family int) ([]iv, error) {
	slices.SortFunc(es, func(a, b elem) int { return a.key.Compare(b.key) })
	var out []iv
	var open bool
	var lo netip.Addr
	for _, e := range es {
		switch {
		case !e.end && open:
			// A start right after a start: the earlier range ran up to this key.
			out = append(out, iv{lo, e.key.Prev()})
			lo = e.key
		case !e.end:
			lo, open = e.key, true
		case open:
			out = append(out, iv{lo, e.key.Prev()})
			open = false
		case e.key.IsUnspecified():
			// nft adds an end element at address zero. It carries no range.
		default:
			return nil, fmt.Errorf("end element %s with no open start", e.key)
		}
	}
	if open {
		top := netip.MustParseAddr("255.255.255.255")
		if family == 6 {
			top = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
		}
		out = append(out, iv{lo, top})
	}
	return out, nil
}

// diffElems is the element-level difference between two canonical generations.
func diffElems(oldI, newI []iv) (del, add []elem) {
	type k = elem
	oe, ne := ivsToElems(oldI), ivsToElems(newI)
	os := make(map[k]struct{}, len(oe))
	for _, e := range oe {
		os[e] = struct{}{}
	}
	ns := make(map[k]struct{}, len(ne))
	for _, e := range ne {
		ns[e] = struct{}{}
		if _, ok := os[e]; !ok {
			add = append(add, e)
		}
	}
	for _, e := range oe {
		if _, ok := ns[e]; !ok {
			del = append(del, e)
		}
	}
	return del, add
}

// diffIVs is the difference by whole range, which is what nft -f delete/add element needs.
func diffIVs(oldI, newI []iv) (del, add []iv) {
	os := make(map[iv]struct{}, len(oldI))
	for _, r := range oldI {
		os[r] = struct{}{}
	}
	ns := make(map[iv]struct{}, len(newI))
	for _, r := range newI {
		ns[r] = struct{}{}
		if _, ok := os[r]; !ok {
			add = append(add, r)
		}
	}
	for _, r := range oldI {
		if _, ok := ns[r]; !ok {
			del = append(del, r)
		}
	}
	return del, add
}

func contains(ivs []iv, a netip.Addr) bool {
	i, _ := slices.BinarySearchFunc(ivs, a, func(r iv, t netip.Addr) int {
		if r.hi.Compare(t) < 0 {
			return -1
		}
		if r.lo.Compare(t) > 0 {
			return 1
		}
		return 0
	})
	return i < len(ivs) && !ivs[i].lo.Less(a) == (ivs[i].lo == a) && ivs[i].lo.Compare(a) <= 0 && ivs[i].hi.Compare(a) >= 0
}

// ---- synthetic data ----

func addN(a netip.Addr, n uint64) netip.Addr {
	b := a.As16()
	for i := 15; i >= 0 && n > 0; i-- {
		v := uint64(b[i]) + (n & 0xff)
		b[i] = byte(v)
		n = (n >> 8) + (v >> 8)
	}
	r := netip.AddrFrom16(b)
	if a.Is4() {
		return r.Unmap()
	}
	return r
}

// Synthetic IPv4 data lives in 240.0.0.0/4 and IPv6 data in 2001:db8::/32, so it is nobody's.
func cmdGen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	profile := fs.String("profile", "sep", "sep: separated fixed-length prefixes; mixed: varied lengths with some adjacent")
	n := fs.Int("n", 1000, "entries")
	family := fs.Int("family", 4, "4 or 6")
	seed := fs.Int64("seed", 1, "seed")
	nomerge := fs.Bool("nomerge", false, "write entries as generated, for nft to merge or not")
	adj := fs.Float64("adj", 0.35, "mixed: chance that an entry touches the one before")
	out := fs.String("out", "", "output file")
	fs.Parse(args)
	rng := rand.New(rand.NewSource(*seed))
	var res []iv
	switch *family {
	case 4:
		res = gen4(*profile, *n, rng, *adj)
	case 6:
		res = gen6(*profile, *n, rng, *adj)
	default:
		return fmt.Errorf("family %d", *family)
	}
	raw := len(res)
	if *nomerge {
		fmt.Printf("raw=%d\n", raw)
		return writeList(*out, res)
	}
	res = mergeIVs(res)
	fmt.Printf("raw=%d merged=%d\n", raw, len(res))
	return writeList(*out, res)
}

// Prefix-length weights: mostly /24, some shorter and longer. Long prefixes are favoured over what
// a routing table has, so that 400,000 entries fit in the reserved /4.
var v4weights = []struct {
	bits, w int
}{{21, 1}, {22, 3}, {23, 6}, {24, 75}, {25, 3}, {26, 3}, {27, 3}, {28, 3}, {30, 1}, {32, 2}}

func pickBits(rng *rand.Rand) int {
	t := 0
	for _, w := range v4weights {
		t += w.w
	}
	x := rng.Intn(t)
	for _, w := range v4weights {
		if x < w.w {
			return w.bits
		}
		x -= w.w
	}
	return 24
}

func gen4(profile string, n int, rng *rand.Rand, adj float64) []iv {
	cur := netip.MustParseAddr("240.0.0.0")
	res := make([]iv, 0, n)
	switch profile {
	case "sep":
		for i := 0; i < n; i++ {
			res = append(res, prefixIV(netip.PrefixFrom(cur, 24)))
			cur = addN(cur, 512)
		}
	default:
		for i := 0; i < n; i++ {
			bits := pickBits(rng)
			size := uint64(1) << (32 - bits)
			// Align up to the prefix size, as a real allocation is.
			v := uint64(cur.As4()[0])<<24 | uint64(cur.As4()[1])<<16 | uint64(cur.As4()[2])<<8 | uint64(cur.As4()[3])
			if r := v % size; r != 0 {
				cur = addN(cur, size-r)
			}
			res = append(res, prefixIV(netip.PrefixFrom(cur, bits)))
			cur = addN(cur, size)
			if rng.Float64() >= adj {
				cur = addN(cur, uint64(1+rng.Intn(2))*256)
			}
		}
	}
	return res
}

func gen6(profile string, n int, rng *rand.Rand, adj float64) []iv {
	cur := netip.MustParseAddr("2001:db8::")
	res := make([]iv, 0, n)
	step := func(bits int, count uint64) {
		// Move on by count blocks of the given length, within the low 96 bits.
		b := cur.As16()
		hi := uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
		lo := uint64(b[8])<<56 | uint64(b[9])<<48 | uint64(b[10])<<40 | uint64(b[11])<<32
		if bits <= 64 {
			hi += count << (64 - bits)
		} else {
			lo += count << (128 - bits)
		}
		b[4], b[5], b[6], b[7] = byte(hi>>24), byte(hi>>16), byte(hi>>8), byte(hi)
		b[8], b[9], b[10], b[11] = byte(lo>>56), byte(lo>>48), byte(lo>>40), byte(lo>>32)
		cur = netip.AddrFrom16(b)
	}
	switch profile {
	case "sep":
		for i := 0; i < n; i++ {
			res = append(res, prefixIV(netip.PrefixFrom(cur, 64)))
			step(64, 2)
		}
	default:
		lens := []int{52, 56, 56, 60, 60, 62, 64, 64, 64, 64, 64, 64, 64}
		for i := 0; i < n; i++ {
			bits := lens[rng.Intn(len(lens))]
			// Align up
			p := netip.PrefixFrom(cur, bits).Masked()
			if p.Addr() != cur {
				cur = p.Addr()
				step(bits, 1)
			}
			res = append(res, prefixIV(netip.PrefixFrom(cur, bits)))
			step(bits, 1)
			if rng.Float64() >= adj {
				step(64, uint64(1+rng.Intn(4)))
			}
		}
	}
	return res
}

// cmdMutate builds the next generation from a list: pct% of ranges are removed, split, extended,
// or joined by a new range, as a database update would do. The output is canonical.
func cmdMutate(args []string) error {
	fs := flag.NewFlagSet("mutate", flag.ExitOnError)
	in := fs.String("in", "", "input list")
	out := fs.String("out", "", "output list")
	pct := fs.Float64("pct", 1, "percent of ranges changed")
	seed := fs.Int64("seed", 7, "seed")
	fs.Parse(args)
	cur, err := loadCanon(*in)
	if err != nil {
		return err
	}
	next := mutate(cur, *pct, rand.New(rand.NewSource(*seed)))
	dEl, aEl := diffElems(cur, next)
	dIV, aIV := diffIVs(cur, next)
	fmt.Printf("old=%d new=%d del_ranges=%d add_ranges=%d del_elems=%d add_elems=%d\n", len(cur), len(next), len(dIV), len(aIV), len(dEl), len(aEl))
	return writeList(*out, next)
}

func mutate(cur []iv, pct float64, rng *rand.Rand) []iv {
	next := make([]iv, 0, len(cur)+len(cur)/50)
	p := pct / 100
	for i, r := range cur {
		if rng.Float64() >= p {
			next = append(next, r)
			continue
		}
		var nx netip.Addr
		if i+1 < len(cur) {
			nx = cur[i+1].lo
		}
		switch rng.Intn(4) {
		case 0: // gone
		case 1: // a hole punched in the middle, if it has one
			if span := ivSpan(r); span >= 3 {
				m := addN(r.lo, span/2)
				next = append(next, iv{r.lo, m.Prev()}, iv{m.Next(), r.hi})
			} else {
				next = append(next, r)
			}
		case 2: // grows into the gap after it, stopping short of the next range
			g := r.hi.Next()
			if nx.IsValid() && g.Next().Less(nx) && g.Next().Next().Less(nx) {
				next = append(next, iv{r.lo, g})
			} else {
				next = append(next, r)
			}
		default: // a new range appears in the gap after it
			g := r.hi.Next().Next()
			if nx.IsValid() && g.Next().Less(nx) {
				next = append(next, r, iv{g, g})
			} else {
				next = append(next, r)
			}
		}
	}
	return mergeIVs(next)
}

func ivSpan(r iv) uint64 {
	a, b := r.lo.As16(), r.hi.As16()
	var x uint64
	for i := 8; i < 16; i++ {
		x = x<<8 | uint64(a[i]^b[i])
	}
	for i := 0; i < 8; i++ {
		if a[i] != b[i] {
			return 1 << 40 // large enough for the callers here
		}
	}
	var la, lb uint64
	for i := 8; i < 16; i++ {
		la = la<<8 | uint64(a[i])
		lb = lb<<8 | uint64(b[i])
	}
	return lb - la
}

// cmdClasses picks probe sources: "in" stays in the set through the update, "out" stays out, "add"
// joins it and "del" leaves it. Half of in and out are the awkward addresses at range boundaries.
func cmdClasses(args []string) error {
	fs := flag.NewFlagSet("classes", flag.ExitOnError)
	oldF := fs.String("old", "", "old list")
	newF := fs.String("new", "", "new list")
	out := fs.String("out", "", "classes file")
	stayout := fs.String("stayout", "", "file with the stay-out sources alone")
	n := fs.Int("n", 1000, "sources per class")
	seed := fs.Int64("seed", 11, "seed")
	changed := fs.Bool("changed", true, "half the stay-in sources from ranges that change")
	fs.Parse(args)
	oldI, err := loadCanon(*oldF)
	if err != nil {
		return err
	}
	newI, err := loadCanon(*newF)
	if err != nil {
		return err
	}
	rng := rand.New(rand.NewSource(*seed))
	type sc struct {
		class string
		a     netip.Addr
	}
	var res []sc
	seen := map[netip.Addr]bool{}
	add := func(cl string, a netip.Addr) {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			res = append(res, sc{cl, a})
		}
	}
	isIn := func(a netip.Addr) (bool, bool) { return contains(oldI, a), contains(newI, a) }
	// Stay-in and stay-out: from boundaries, then from anywhere.
	nin, nout := 0, 0
	// First, addresses that stay in the set although the range around them changes: those ranges are
	// deleted and added again, so they are where a gap would show.
	if *changed {
		_, addR := diffIVs(oldI, newI)
		for _, r := range addR {
			for _, c := range []netip.Addr{r.lo, r.hi, addN(r.lo, ivSpanMask(r)/2)} {
				o, nw := isIn(c)
				if o && nw && !seen[c] && nin < *n/2 {
					add("in", c)
					nin++
				}
			}
		}
		fmt.Printf("in_changed=%d ", nin)
	}
	for t := 0; t < *n*200 && (nin < *n || nout < *n); t++ {
		r := newI[rng.Intn(len(newI))]
		for _, c := range []netip.Addr{r.lo, r.hi, r.hi.Next(), r.lo.Prev(), addN(r.lo, uint64(rng.Intn(1<<16))&ivSpanMask(r))} {
			if !c.IsValid() || seen[c] {
				continue
			}
			o, nw := isIn(c)
			switch {
			case o && nw && nin < *n:
				add("in", c)
				nin++
			case !o && !nw && nout < *n:
				add("out", c)
				nout++
			}
		}
	}
	// Joining and leaving, taken from the difference.
	dIV, aIV := diffIVs(oldI, newI)
	for cl, src := range map[string][]iv{"add": aIV, "del": dIV} {
		cnt := 0
		for t := 0; t < *n*20 && cnt < *n && len(src) > 0; t++ {
			r := src[rng.Intn(len(src))]
			for _, c := range []netip.Addr{r.lo, r.hi, addN(r.lo, uint64(rng.Intn(1<<16))&ivSpanMask(r))} {
				o, nw := isIn(c)
				if seen[c] || cnt >= *n {
					continue
				}
				if (cl == "add" && !o && nw) || (cl == "del" && o && !nw) {
					add(cl, c)
					cnt++
				}
			}
		}
	}
	rng.Shuffle(len(res), func(i, j int) { res[i], res[j] = res[j], res[i] })
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer f.Close()
	g, err := os.Create(*stayout)
	if err != nil {
		return err
	}
	defer g.Close()
	counts := map[string]int{}
	for _, s := range res {
		fmt.Fprintf(f, "%s %s\n", s.class, s.a)
		counts[s.class]++
		if s.class == "out" {
			fmt.Fprintf(g, "%s\n", s.a)
		}
	}
	fmt.Printf("in=%d out=%d add=%d del=%d\n", counts["in"], counts["out"], counts["add"], counts["del"])
	return nil
}

func ivSpanMask(r iv) uint64 {
	s := ivSpan(r)
	m := uint64(0)
	for m < s && m < 1<<16 {
		m = m<<1 | 1
	}
	if m > s {
		m >>= 1
	}
	return m
}

// cmdRender writes an nft -f script from the same lists the netlink path uses.
func cmdRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	op := fs.String("op", "replace", "load, replace, diff, or chunks")
	set := fs.String("set", "big", "set")
	oldF := fs.String("old", "", "old list, for diff")
	newF := fs.String("new", "", "new list")
	out := fs.String("out", "", "output file, or prefix for chunks")
	chunk := fs.Int("chunk", 1000, "chunks: ranges per file")
	nomerge := fs.Bool("nomerge", false, "load, replace: keep entries as listed")
	fs.Parse(args)
	newI, err := loadCanon(*newF)
	if *nomerge {
		newI, err = readList(*newF)
	}
	if err != nil {
		return err
	}
	block := func(w *bufio.Writer, verb string, l []iv) {
		if len(l) == 0 {
			return
		}
		fmt.Fprintf(w, "%s element inet t %s {\n", verb, *set)
		for _, r := range l {
			fmt.Fprintf(w, "%s,\n", ivText(r))
		}
		fmt.Fprintln(w, "}")
	}
	mk := func(path string) (*bufio.Writer, func() error, error) {
		f, err := os.Create(path)
		if err != nil {
			return nil, nil, err
		}
		w := bufio.NewWriter(f)
		return w, func() error {
			if err := w.Flush(); err != nil {
				return err
			}
			return f.Close()
		}, nil
	}
	switch *op {
	case "load", "replace":
		w, cl, err := mk(*out)
		if err != nil {
			return err
		}
		if *op == "replace" {
			fmt.Fprintf(w, "flush set inet t %s\n", *set)
		}
		block(w, "add", newI)
		return cl()
	case "diff":
		oldI, err := loadCanon(*oldF)
		if err != nil {
			return err
		}
		del, add := diffIVs(oldI, newI)
		w, cl, err := mk(*out)
		if err != nil {
			return err
		}
		block(w, "delete", del)
		block(w, "add", add)
		return cl()
	case "chunks":
		// The difference as a series of separate transactions, each delete paired with its adds.
		oldI, err := loadCanon(*oldF)
		if err != nil {
			return err
		}
		del, add := diffIVs(oldI, newI)
		files := 0
		for len(del) > 0 || len(add) > 0 {
			nd, na := min(*chunk, len(del)), min(*chunk, len(add))
			w, cl, err := mk(fmt.Sprintf("%s.%06d", *out, files))
			if err != nil {
				return err
			}
			block(w, "delete", del[:nd])
			block(w, "add", add[:na])
			if err := cl(); err != nil {
				return err
			}
			del, add = del[nd:], add[na:]
			files++
		}
		fmt.Printf("files=%d\n", files)
	}
	return nil
}

func cmdCount(args []string) error {
	for _, p := range args {
		l, err := loadCanon(p)
		if err != nil {
			return err
		}
		fmt.Printf("%s %d\n", p, len(l))
	}
	return nil
}

// diffRangeElems is the difference to send to the kernel: any range that changes at all is deleted
// whole and added again. The element-level difference above is smaller, but the kernel refuses it
// when a range is split: see README.md.
func diffRangeElems(oldI, newI []iv) (del, add []elem) {
	d, a := diffIVs(oldI, newI)
	return ivsToElems(d), ivsToElems(a)
}
