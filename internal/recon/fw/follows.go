package fw

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"

	"flintwall.org/flintwall/internal/compile/nft"
)

// made is what the last apply asked the table to hold, beside the per-object hashes of record: the
// sets, counters and flowtable devices by name, what each alias set was filled with, and a digest of the
// kernel's interfaces and addresses the build read (A-5530). With it a pass tells an op that only follows
// a new build (the kernel still holds what the core last put there) from one that puts back what someone
// changed. A record written before it has none, and then nothing is said to follow: every op stays drift.
type made struct {
	Sets       []string          `json:"sets,omitempty"`
	Counters   []string          `json:"counters,omitempty"`
	Contents   map[string]string `json:"contents,omitempty"`
	Flowtable  []string          `json:"flowtable,omitempty"`
	FTPriority int               `json:"ft-priority,omitempty"`
	World      string            `json:"world,omitempty"`
}

// madeOf is what d asks the table to hold, as made records it.
func madeOf(d *Desired) *made {
	m := &made{Contents: map[string]string{}, World: d.World}
	if d.Out == nil {
		return m
	}
	for i := range d.Out.Sets {
		m.Sets = append(m.Sets, d.Out.Sets[i].Name)
	}
	m.Counters = slices.Clone(d.Out.Counters)
	m.Flowtable = slices.Clone(d.Out.Flowtable)
	m.FTPriority = d.Out.FTPriority
	for n, r := range d.Contents {
		m.Contents[n] = rangesHash(r)
	}
	sort.Strings(m.Sets)
	sort.Strings(m.Counters)
	return m
}

func rangesHash(r []nft.Range) string {
	h := sha256.New()
	for _, x := range nft.Canonical(r) {
		fmt.Fprintf(h, "%s-%s\n", x.First, x.Last)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// digest is a hash of what the build reads from the kernel's interfaces: their MTUs, kinds, parents and
// addresses. Two builds with the same digest read the same interfaces.
func (w World) digest() string {
	h := sha256.New()
	for _, n := range sortedKeys(w.MTU) {
		fmt.Fprintf(h, "m %s %d\n", n, w.MTU[n])
	}
	for _, n := range sortedKeys(w.Kind) {
		fmt.Fprintf(h, "k %s %s\n", n, w.Kind[n])
	}
	for _, n := range sortedKeys(w.Parent) {
		fmt.Fprintf(h, "p %s %s\n", n, w.Parent[n])
	}
	for _, n := range sortedKeys(w.Addrs) {
		as := make([]string, 0, len(w.Addrs[n]))
		for _, a := range w.Addrs[n] {
			as = append(as, fmt.Sprintf("%s/%d %v", a.Addr, a.Bits, a.Global))
		}
		sort.Strings(as)
		fmt.Fprintf(h, "a %s %v\n", n, as)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Why an op follows a new build. The interfaces' words when what the build read of them moved since the
// last apply, which is how a commit that adds an interface, or a boot, reaches the next pass: the build
// runs before the links and addresses are applied, so the pass after them builds what they make (A-5530).
const (
	followsWorld = "the kernel's interfaces or addresses changed since the firewall's last apply, not the table"
	followsBuild = "what the firewall is built from changed since its last apply, not the table"
)

// follower answers, for each op a plan makes, whether the kernel still holds what the last apply left
// there, so the op only follows a build that differs (A-5530). An op on anything the kernel holds
// otherwise than as applied (a chain edited or deleted by hand, a counter or set gone, a flowtable device
// added) is drift, and is never said to follow.
type follower struct {
	d    *Desired
	a    *Actual
	m    *made
	why  string
	full bool
}

func newFollower(d *Desired, a *Actual, full bool) follower {
	f := follower{d: d, a: a, full: full}
	if a != nil {
		f.m = a.Rec.Made
	}
	f.why = followsBuild
	if f.m != nil && f.m.World != d.World {
		f.why = followsWorld
	}
	return f
}

func (f follower) ok() bool { return !f.full && f.m != nil && f.a != nil }

func (f follower) madeSet(n string) bool     { return slices.Contains(f.m.Sets, n) }
func (f follower) madeCounter(n string) bool { return slices.Contains(f.m.Counters, n) }

// newSet: a set the kernel lacks follows only if the last apply never made it.
func (f follower) newSet(n string) bool { return f.ok() && !f.madeSet(n) }

// staticSet: a static set the kernel holds as applied, whose wanted elements changed.
func (f follower) staticSet(n string) bool {
	if !f.ok() {
		return false
	}
	b, have := f.a.Sets[n]
	r, ok := f.a.Rec.Sets[n]
	return have && ok && r.K == b.Hash
}

// fill: an alias set new to this build, or one the kernel holds as it was last filled.
func (f follower) fill(c setChange) bool {
	if !f.ok() {
		return false
	}
	if _, have := f.a.Sets[c.Set]; !have {
		return !f.madeSet(c.Set)
	}
	got, known := f.a.Known[c.Set]
	want, ok := f.m.Contents[c.Set]
	return known && ok && rangesHash(got) == want
}

func (f follower) counter(n string) bool { return f.ok() && !f.madeCounter(n) }

// chain: a chain the kernel holds as applied, or one the last apply never made.
func (f follower) chain(n string) bool {
	if !f.ok() {
		return false
	}
	b, have := f.a.Chains[n]
	r, ok := f.a.Rec.Chains[n]
	if !have {
		return !ok
	}
	return ok && r.K == b.Hash
}

// delChain: a chain the build no longer has, as the last apply left it.
func (f follower) delChain(n string) bool {
	if !f.ok() {
		return false
	}
	b := f.a.Chains[n]
	r, ok := f.a.Rec.Chains[n]
	return ok && r.K == b.Hash
}

func (f follower) delSet(n string) bool {
	if !f.ok() || !f.madeSet(n) {
		return false
	}
	if r, ok := f.a.Rec.Sets[n]; ok {
		return r.K == f.a.Sets[n].Hash
	}
	return true
}

func (f follower) delCounter(n string) bool { return f.ok() && f.madeCounter(n) }

// ftAdd: devices the last apply never put in the flowtable; ftDel: devices it did.
func (f follower) ftAdd(ns []string) bool {
	if !f.ok() {
		return false
	}
	for _, n := range ns {
		if slices.Contains(f.m.Flowtable, n) {
			return false
		}
	}
	return true
}

func (f follower) ftDel(ns []string) bool {
	if !f.ok() {
		return false
	}
	for _, n := range ns {
		if !slices.Contains(f.m.Flowtable, n) {
			return false
		}
	}
	return true
}

func (f follower) ftGone() bool { return f.ok() && len(f.m.Flowtable) > 0 }

func (f follower) ftPrio() bool {
	return f.ok() && f.a.HasFT && f.a.FTPriority == f.m.FTPriority
}

// arp: the arp table as applied with another row wanted, or one the last apply never made.
func (f follower) arp() bool {
	if !f.ok() {
		return false
	}
	r := f.a.Rec.ARP
	if !f.a.ARPExists {
		return r == nil
	}
	return r != nil && f.a.ARPSet && f.a.ARP.Hash != "" && r.K == f.a.ARP.Hash
}

func (f follower) arpGone() bool {
	if !f.ok() {
		return false
	}
	r := f.a.Rec.ARP
	return r != nil && r.K == f.a.ARP.Hash
}
