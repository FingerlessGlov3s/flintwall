package fw

import (
	"net/netip"
	"strconv"
	"sort"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A wildcard socket takes a packet for any address of the box, so the listener view tries each one
// Two addresses that nothing in the table can tell apart give the same answer, so one of
// each kind is enough: every address literal, range and set the table holds, and every alias set it
// asks the lookup about, says which addresses are alike. The answers are what trying every
// address gives; TestListenerExposureAgreesWithTryingEveryAddress holds the two together.

// exposureFullProbe turns the grouping off, to try every address. Tests set it.
var exposureFullProbe bool

// tableLiterals is every address, prefix and range written in the table's text, set elements
// included, once.
type tableLiterals struct {
	once    sync.Once
	ranges  []nft.Range
	aliases []string // alias sets the lookup answers for (no contents known to the table)
}

func (t *Compiled) literals() *tableLiterals {
	t.lits.once.Do(func() {
		seen := map[nft.Range]bool{}
		for _, tok := range strings.FieldsFunc(t.Out.Text(), func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == ',' || r == '{' || r == '}' || r == '(' || r == ')' || r == ';' || r == '"'
		}) {
			if !strings.ContainsAny(tok, ".:") {
				continue
			}
			if r, ok := nft.ParseRange(tok); ok && !seen[r] {
				seen[r] = true
				t.lits.ranges = append(t.lits.ranges, r)
			}
		}
		names := map[string]bool{}
		for i := range t.Out.Sets {
			s := &t.Out.Sets[i]
			if _, known := t.Contents[s.Name]; s.Alias != "" && !strings.HasPrefix(s.Alias, "=") && !known && !names[s.Alias] {
				names[s.Alias] = true
				t.lits.aliases = append(t.lits.aliases, s.Alias)
			}
		}
		sort.Strings(t.lits.aliases)
	})
	return &t.lits
}

// dstClasses says which of the box's addresses are alike to the table.
type dstClasses struct {
	key map[netip.Addr]string
}

func newDstClasses(t *Compiled, lk Lookup, w World) *dstClasses {
	lits := t.literals()
	names := make([]string, 0, len(t.Contents))
	for n := range t.Contents {
		names = append(names, n)
	}
	sort.Strings(names)
	cl := &dstClasses{key: map[netip.Addr]string{}}
	for _, addrs := range w.Addrs {
		for _, a := range addrs {
			if _, done := cl.key[a.Addr]; done {
				continue
			}
			var b strings.Builder
			if a.Addr.Is4() {
				b.WriteByte('4')
			} else {
				b.WriteByte('6')
			}
			for i, r := range lits.ranges {
				if r.First.Compare(a.Addr) <= 0 && a.Addr.Compare(r.Last) <= 0 {
					b.WriteString(" r")
					b.WriteString(strconv.Itoa(i))
				}
			}
			for _, n := range names {
				if nft.Contains(t.Contents[n], a.Addr) {
					b.WriteString(" s")
					b.WriteString(n)
				}
			}
			for _, al := range lits.aliases {
				if lk.Alias != nil {
					if ans := lk.Alias(al, a.Addr); ans.Match && !ans.Disabled {
						b.WriteString(" a")
						b.WriteString(al)
					}
				}
			}
			cl.key[a.Addr] = b.String()
		}
	}
	return cl
}


// reps keeps the first address of each class, in the order given.
func (cl *dstClasses) reps(addrs []netip.Addr) []netip.Addr {
	seen := make(map[string]bool, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		k, ok := cl.key[a]
		if !ok { // not an address the classes were made from: tried as it is
			out = append(out, a)
			continue
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	return out
}
