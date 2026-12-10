package nft

import (
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Range is a run of addresses, both ends included.
type Range struct{ First, Last netip.Addr }

// Canonical sorts and merges, so ranges neither overlap nor touch (the spike's rule 2): the kernel
// refuses overlaps in an interval set, and what touches would be two elements doing one's job.
func Canonical(in []Range) []Range {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b Range) int {
		if c := a.First.Compare(b.First); c != 0 {
			return c
		}
		return a.Last.Compare(b.Last)
	})
	n := 0
	for _, r := range out {
		if n > 0 {
			last := &out[n-1]
			next := last.Last.Next()
			if !r.First.Less(last.First) && (r.First.Compare(last.Last) <= 0 || next.IsValid() && next == r.First) {
				if last.Last.Less(r.Last) {
					last.Last = r.Last
				}
				continue
			}
		}
		out[n] = r
		n++
	}
	return out[:n]
}

// ParseRange reads an address, a prefix or a range. Its family is by what was written.
func ParseRange(s string) (Range, bool) {
	_, a, b, ok := schema.SplitAddrMatch(strings.TrimSpace(s))
	if !ok {
		return Range{}, false
	}
	return Range{a, b}, true
}

// CommonBits is how many leading bits a range's two ends share: the longest prefix holding all of it.
func (r Range) CommonBits() int {
	a, b := r.First.AsSlice(), r.Last.AsSlice()
	n := 0
	for i := range a {
		x := a[i] ^ b[i]
		if x == 0 {
			n += 8
			continue
		}
		for x&0x80 == 0 {
			n++
			x <<= 1
		}
		break
	}
	return n
}

// Family gives 4 or 6.
func (r Range) Family() int {
	if r.First.Is4() {
		return 4
	}
	return 6
}

// Diff gives the whole ranges to delete and to add. A range that changes goes and comes back whole,
// as a smaller difference at the element level is refused about 40% of the time (the spike's rule 5).
func Diff(old, new []Range) (del, add []Range) {
	i, j := 0, 0
	for i < len(old) || j < len(new) {
		switch {
		case j == len(new):
			del = append(del, old[i])
			i++
		case i == len(old):
			add = append(add, new[j])
			j++
		case old[i] == new[j]:
			i++
			j++
		case old[i].First.Less(new[j].First) || old[i].First == new[j].First && old[i].Last.Less(new[j].Last):
			del = append(del, old[i])
			i++
		default:
			add = append(add, new[j])
			j++
		}
	}
	return del, add
}

// Contains says whether a sorted, merged list has an address.
func Contains(list []Range, a netip.Addr) bool {
	i, _ := slices.BinarySearchFunc(list, a, func(r Range, t netip.Addr) int {
		if r.Last.Less(t) {
			return -1
		}
		if t.Less(r.First) {
			return 1
		}
		return 0
	})
	return i < len(list) && !a.Less(list[i].First) && !list[i].Last.Less(a)
}

// Text writes a range as nft's listing would take it.
func (r Range) Text() string {
	if r.First == r.Last {
		return r.First.String()
	}
	return r.First.String() + "-" + r.Last.String()
}
