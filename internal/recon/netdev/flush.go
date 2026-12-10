package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// flush-on-withdraw (A-753): when a check withdraws a route, the connections NATed to the own
// address of an interface the route went by are ended, so applications reconnect by the next way
// out at once rather than waiting for their next packet to find the mapping gone. Only those: a
// connection NATed to an address in a BGP-announced block, or a routed prefix, moves to the backup
// with its address, so it's left alone, and so is everything not source-NATed.

// flushOnWithdraw says whether a route row flushes when a check withdraws it, and whether for every
// NATed flow (all) or only the source-NATed ones (A-1302). What the row says, if it says, or
// else what its check says, if that says: a yes set by hand is A-753's flush of every connection
// NATed to the interface's own addresses, masqueraded too; a no is none. Said by neither, it's the
// default: only flows a source-nat rule translated to an address held on the withdrawn interface,
// as a flow keeps the translation its first packet got and would leave by the next WAN with the
// dead one's address. Masquerade is left to the kernel, which drops its mapping itself.
func flushOnWithdraw(e *schema.Effective, r schema.EffRow) (on, all bool) {
	if v, from := r.Lookup("flush-on-withdraw"); from != schema.FromDefault {
		return v.Bool(), v.Bool()
	}
	if c := r.Get("check").Str(); c != "" {
		if cr, ok := e.Row(routing.Check.Path, c); ok && cr.Enabled() {
			if v, from := cr.Lookup("flush-on-withdraw"); from != schema.FromDefault {
				return v.Bool(), v.Bool()
			}
		}
	}
	return true, false
}

// addrRange is an inclusive range of addresses.
type addrRange struct{ First, Last netip.Addr }

func (r addrRange) contains(a netip.Addr) bool {
	return r.First.Compare(a) <= 0 && a.Compare(r.Last) <= 0
}

// snatTo is every address an enabled source-nat rule translates to: what the default flush is for.
func snatTo(e *schema.Effective) []addrRange {
	var out []addrRange
	for _, r := range e.Config.Rows(fwschema.NATPath) {
		if r.Get("disabled").Bool() || r.Get("action").Str() != "source-nat" {
			continue
		}
		if _, first, last, ok := schema.SplitAddrMatch(r.Get("to-addresses").Str()); ok {
			out = append(out, addrRange{First: first.Unmap(), Last: last.Unmap()})
		}
	}
	return out
}

// onlySNAT keeps the targets a source-nat rule translates to.
func onlySNAT(targets []netip.Addr, to []addrRange) []netip.Addr {
	var out []netip.Addr
	for _, a := range targets {
		if slices.ContainsFunc(to, func(r addrRange) bool { return r.contains(a) }) {
			out = append(out, a)
		}
	}
	return out
}

// natKeep is every prefix whose addresses are never flushed for: what BGP announces, and each
// interface's routed-prefix.
func natKeep(e *schema.Effective) []netip.Prefix {
	var out []netip.Prefix
	for p := range Announced(e) {
		out = append(out, p)
	}
	for _, r := range ipfam.SettingsIfRows(e.Config) {
		if r.Get("disabled").Bool() {
			continue
		}
		for _, it := range r.Get("routed-prefix").Items() {
			if p, err := netip.ParsePrefix(it.Str()); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return slices.Compact(out)
}

// flushDevices is the interfaces a route the kernel has goes by, once each.
func flushDevices(got *KernelRoute) []string {
	var out []string
	for _, h := range got.Hops {
		if h.Dev != "" && !slices.Contains(out, h.Dev) {
			out = append(out, h.Dev)
		}
	}
	sort.Strings(out)
	return out
}

// flushTargets is which of an interface's addresses a flush ends connections for: its own global
// addresses of the withdrawn route's family, less any in a kept prefix. The other family's route has
// a check of its own.
func flushTargets(addrs []netip.Addr, keep []netip.Prefix, fam int) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if familyInt(a) != fam || !a.IsGlobalUnicast() || slices.ContainsFunc(keep, func(p netip.Prefix) bool { return p.Contains(a) }) || slices.Contains(out, a) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// natedTo says whether a connection is ended by a flush for these addresses: source-NATed, with its
// reply going to one of them, which is what NAT made of its source.
func natedTo(srcNAT bool, replyDst netip.Addr, targets []netip.Addr) bool {
	return srcNAT && slices.Contains(targets, replyDst.Unmap())
}

// flushRecord is what the last flush for a route did, for its status.
type flushRecord struct {
	At    time.Time
	Addrs []netip.Addr
	// What is what the run's selectors picked, by way out (A-1751).
	What  []string
	Count int
	Err   string
}

// The flush runs after the commit (A-1215): a withdrawal asks for one, and the commit goes on. Each
// route has at most one run at a time, and one more waiting: a withdrawal while a run goes asks for
// another after it, and any more before that starts join the one waiting, so none is lost and none
// runs twice. A run's progress is in the route's status while it goes, and what it did, or how it
// failed, after; a failed run is an alarm until a later run for that route does its job.

// flushJob is what one withdrawal asks to be flushed: the addresses, or why they couldn't be read.
type flushJob struct {
	Addrs []netip.Addr
	// Sels are the flows picked by way out, for a withdrawal or a default coming back (A-1751).
	Sels []flowSel
	Err  error
}

// join adds a later withdrawal's ask to one still waiting.
func (j *flushJob) join(o flushJob) {
	for _, a := range o.Addrs {
		if !slices.Contains(j.Addrs, a) {
			j.Addrs = append(j.Addrs, a)
		}
	}
	for _, s := range o.Sels {
		if !slices.ContainsFunc(j.Sels, func(x flowSel) bool { return x.What == s.What }) {
			j.Sels = append(j.Sels, s)
		}
	}
	if o.Err != nil {
		j.Err = errors.Join(j.Err, o.Err)
	}
}

// flushProgress is how far a run has got: flows looked at of those the dump gave, and ended.
type flushProgress struct{ Read, Total, Ended int }

// flushKill ends the flows source-NATed to targets, telling progress how far it has got as it goes.
type flushKill func(ctx context.Context, targets []netip.Addr, progress func(flushProgress)) (int, error)

// flushRunDeadline is the most one run takes. Off the commit's path it can take its time: a million
// flows is about 10 s, as measured (A-1215), and a run that runs out says so.
var flushRunDeadline = 60 * time.Second

// flushRoute is one route's flushes.
type flushRoute struct {
	running  bool
	progress flushProgress
	waiting  *flushJob
	last     *flushRecord
	runs     int // started, for the tests
}

// flushQueue runs the flushes of every route.
type flushQueue struct {
	mu     sync.Mutex
	routes map[string]*flushRoute
	kill   flushKill
	move   flushMove
	now    func() time.Time
	// done is told when a run ends, so a pass raises or clears its alarm. Nil is no one.
	done func(key string)
	wg   sync.WaitGroup
}

// onDone sets who is told when a run ends.
func (q *flushQueue) onDone(f func(key string)) {
	q.mu.Lock()
	q.done = f
	q.mu.Unlock()
}

// ask asks for a flush for a route: now, if none is running for it, or after the one that is.
func (q *flushQueue) ask(key string, job flushJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.routes == nil {
		q.routes = map[string]*flushRoute{}
	}
	r := q.routes[key]
	if r == nil {
		r = &flushRoute{}
		q.routes[key] = r
	}
	if r.running {
		if r.waiting == nil {
			r.waiting = &flushJob{}
		}
		r.waiting.join(job)
		return
	}
	q.startLocked(key, r, job)
}

func (q *flushQueue) startLocked(key string, r *flushRoute, job flushJob) {
	r.running, r.progress = true, flushProgress{}
	r.runs++
	q.wg.Add(1)
	go q.run(key, r, job)
}

func (q *flushQueue) run(key string, r *flushRoute, job flushJob) {
	defer q.wg.Done()
	now := time.Now
	if q.now != nil {
		now = q.now
	}
	rec := flushRecord{At: now(), Addrs: job.Addrs}
	for _, s := range job.Sels {
		rec.What = append(rec.What, s.What)
	}
	var errs []error
	if job.Err != nil {
		errs = append(errs, job.Err)
	}
	if len(job.Addrs) > 0 && q.kill != nil {
		ctx, cancel := context.WithTimeout(context.Background(), flushRunDeadline)
		n, err := q.kill(ctx, job.Addrs, func(p flushProgress) {
			q.mu.Lock()
			r.progress = p
			q.mu.Unlock()
		})
		cancel()
		rec.Count = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(job.Sels) > 0 && q.move != nil {
		ctx, cancel := context.WithTimeout(context.Background(), flushRunDeadline)
		n, err := q.move(ctx, job.Sels, func(p flushProgress) {
			q.mu.Lock()
			r.progress = p
			q.mu.Unlock()
		})
		cancel()
		rec.Count += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		rec.Err = err.Error()
	}
	q.mu.Lock()
	r.last, r.running = &rec, false
	if r.waiting != nil {
		next := *r.waiting
		r.waiting = nil
		q.startLocked(key, r, next)
	}
	done := q.done
	q.mu.Unlock()
	if done != nil {
		done(key)
	}
}

// status is a route's flush, for its status: the state, how far a run has got, and the last run.
func (q *flushQueue) status(key string) (state, progress string, last *flushRecord) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.routes[key]
	if r == nil {
		return "none", "", nil
	}
	if r.running {
		state = "running"
		if r.waiting != nil {
			state = "running, another queued"
		}
		p := r.progress
		return state, fmt.Sprintf("%d of %d flows looked at, %d ended", p.Read, p.Total, p.Ended), r.last
	}
	switch {
	case r.last == nil:
		return "none", "", nil
	case r.last.Err != "":
		return "failed", "", r.last
	}
	return "done", "", r.last
}

// flushFailedHold is how long a failed run's alarm is kept when nothing runs for the route again.
const flushFailedHold = 24 * time.Hour

// retain drops the record of each idle route that is no longer wanted, and a failure older than hold,
// so an alarm for a route with no later run ends, and the queue's records don't grow. A route
// that is running or waiting is kept.
func (q *flushQueue) retain(wanted map[string]bool, hold time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now
	if q.now != nil {
		now = q.now
	}
	for key, r := range q.routes {
		if r.running || r.waiting != nil {
			continue
		}
		if !wanted[key] || (r.last != nil && r.last.Err != "" && now().Sub(r.last.At) > hold) {
			delete(q.routes, key)
		}
	}
}

// failed is each route whose last run failed, with that run, for its alarm.
func (q *flushQueue) failed() map[string]flushRecord {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := map[string]flushRecord{}
	for k, r := range q.routes {
		if r.last != nil && r.last.Err != "" {
			out[k] = *r.last
		}
	}
	return out
}

func (f flushRecord) String() string {
	var a []string
	for _, x := range f.Addrs {
		a = append(a, x.String())
	}
	for _, w := range f.What {
		a = append(a, "flows "+w)
	}
	s := fmt.Sprintf("%s, %d for %s", f.At.UTC().Format(time.RFC3339), f.Count, strings.Join(a, ", "))
	if len(a) == 0 {
		s = f.At.UTC().Format(time.RFC3339) + ", no address to flush for"
	}
	if f.Err != "" {
		s += ": " + f.Err
	}
	return s
}

// WAN failover ends every flow that can no longer work, both ways (FLUSH-2, A-1751). A flow keeps
// what its first packet got: the translation, made by a NAT, netmap or NPTv6 rule on the way out it
// took then, or none, for a provider's prefix used inside as it is. When that way out goes, or a
// default comes back and the flow would now leave by another, it would leave with a source that
// belongs to the other WAN. Ending it makes its next packet a new flow, which routes the way it
// should and takes that way's translation. Masquerade is left to the kernel, which drops a mapping
// whose way out changed (nf_nat_oif_changed), as T-MWAN-4 measured.

// wayOutRule is a NAT, netmap or NPTv6 rule tied to a way out: what it translates to, on the
// interfaces it's gated to. Picked by the gate, not the address, so a translation to a prefix or a
// provider address that isn't on the interface is caught (A-1751).
type wayOutRule struct {
	Name   string
	Devs   []string // its out-interface, or every interface of its out-zones
	Fam    int
	Ranges []addrRange // what a flow it translated has as its reply's destination
}

// wayOutRules is every enabled source-nat, netmap on the source and nptv6 rule gated to interfaces:
// by out-interface (a negated one gates nothing), or by out-zone, all of whose interfaces it then
// leaves by. An NPTv6 rule's outside prefix is the effective one, a pool's followed.
func wayOutRules(e *schema.Effective) []wayOutRule {
	var out []wayOutRule
	for _, r := range e.Rows(fwschema.NATPath) {
		if !r.Enabled() {
			continue
		}
		var to string
		switch r.Get("action").Str() {
		case "source-nat":
			to = r.Get("to-addresses").Str()
		case "netmap":
			if r.Get("src-address").IsZero() {
				continue // a netmap of the destination translates what comes in
			}
			to = r.Get("to-addresses").Str()
		case "nptv6":
			to = r.Get("outside-prefix").Str()
		default:
			continue
		}
		_, first, last, ok := schema.SplitAddrMatch(to)
		if !ok {
			continue
		}
		w := wayOutRule{Name: r.Get("name").Str(), Fam: familyInt(first.Unmap()), Ranges: []addrRange{{First: first.Unmap(), Last: last.Unmap()}}}
		if w.Name == "" {
			w.Name = r.ID
		}
		if v := r.Get("out-interface").Str(); v != "" && !strings.HasPrefix(v, "!") {
			w.Devs = append(w.Devs, v)
		}
		for _, z := range r.Get("out-zone").Items() {
			w.Devs = append(w.Devs, fwschema.ZoneInterfaces(e.Config, z.Str())...)
		}
		if len(w.Devs) == 0 {
			continue // ungated: not tied to a way out, which W-FW-70 says when its address is a WAN's
		}
		sort.Strings(w.Devs)
		w.Devs = slices.Compact(w.Devs)
		out = append(out, w)
	}
	return out
}

// routedPrefixes is each interface's provider prefixes: its routed-prefix, and what its DHCPv6
// client holds by delegation (the delegation's null route in the layer). A provider's prefix may be
// used inside with no translation, and then works by that interface alone.
func routedPrefixes(e *schema.Effective) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for _, r := range ipfam.EffSettingsIfRows(e) {
		if !r.Enabled() {
			continue
		}
		for _, it := range r.Get("routed-prefix").Items() {
			if p, err := netip.ParsePrefix(it.Str()); err == nil {
				out[r.Get("interface").Str()] = append(out[r.Get("interface").Str()], p.Masked())
			}
		}
	}
	for _, r := range ipfam.EffRoutes(e) {
		iface, ok := strings.CutPrefix(r.Owner, "/ipv6/dhcp-client ")
		if !ok || !r.Get("type").IsWord("unreachable") {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil && !slices.Contains(out[iface], p.Masked()) {
			out[iface] = append(out[iface], p.Masked())
		}
	}
	return out
}

// flowSel picks flows for a run: translated ones by what their reply goes to, or untranslated ones by
// their source. With Lookup, a flow is ended only if the kernel's route for it now leaves by none of
// Stay, which is a move back; without, every flow picked is, which is a withdrawal.
type flowSel struct {
	What     string // for status
	NAT      bool
	Ranges   []addrRange
	Prefixes []netip.Prefix
	Lookup   bool
	Stay     []string
	// Unpinned is a withdrawal's routed prefix: the run waits for the rule that sends it by its WAN to
	// go, which the rules take out in the same pass after the routes, so a flow's next packet finds the
	// next WAN, not the dead one (A-1751).
	Unpinned bool
}

func (s flowSel) picks(srcNAT bool, origSrc, replyDst netip.Addr) bool {
	if s.NAT != srcNAT {
		return false
	}
	if s.NAT {
		replyDst = replyDst.Unmap()
		return slices.ContainsFunc(s.Ranges, func(r addrRange) bool { return r.contains(replyDst) })
	}
	origSrc = origSrc.Unmap()
	return slices.ContainsFunc(s.Prefixes, func(p netip.Prefix) bool { return p.Contains(origSrc) })
}

// kept says whether an address range or prefix is in a BGP-announced block: valid by every WAN, so a
// flow using it fails over as it is (A-1302).
func keptBy(keep []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(keep, func(p netip.Prefix) bool { return p.Contains(a) })
}

// withdrawSels is what a withdrawal of a route by devs, of family fam, ends: flows translated by a
// rule gated only to those interfaces, and untranslated flows from their routed prefixes, less what's
// in a BGP-announced block.
func withdrawSels(devs []string, fam int, rules []wayOutRule, routed map[string][]netip.Prefix, keep []netip.Prefix) []flowSel {
	var out []flowSel
	for _, w := range rules {
		if w.Fam != fam || !allIn(w.Devs, devs) || keptBy(keep, w.Ranges[0].First) {
			continue
		}
		out = append(out, flowSel{What: "translated by NAT rule " + w.Name, NAT: true, Ranges: w.Ranges})
	}
	for _, d := range devs {
		for _, p := range routed[d] {
			if familyInt(p.Addr()) != fam || keptBy(keep, p.Addr()) {
				continue
			}
			out = append(out, flowSel{What: "from " + p.String() + ", " + d + "'s provider prefix, untranslated", Prefixes: []netip.Prefix{p}, Unpinned: true})
		}
	}
	return out
}

// returnSels is what a default coming back by devs, of family fam, ends: flows translated by a rule
// gated to other interfaces, or from another interface's routed prefix untranslated, that the kernel
// would now send another way than theirs.
func returnSels(devs []string, fam int, rules []wayOutRule, routed map[string][]netip.Prefix, keep []netip.Prefix) []flowSel {
	var out []flowSel
	for _, w := range rules {
		if w.Fam != fam || anyIn(w.Devs, devs) || keptBy(keep, w.Ranges[0].First) {
			continue
		}
		out = append(out, flowSel{What: "translated by NAT rule " + w.Name + " that would now leave another way", NAT: true, Ranges: w.Ranges, Lookup: true, Stay: w.Devs})
	}
	names := make([]string, 0, len(routed))
	for d := range routed {
		names = append(names, d)
	}
	sort.Strings(names)
	for _, d := range names {
		if slices.Contains(devs, d) {
			continue
		}
		for _, p := range routed[d] {
			if familyInt(p.Addr()) != fam || keptBy(keep, p.Addr()) {
				continue
			}
			out = append(out, flowSel{What: "from " + p.String() + ", " + d + "'s provider prefix, untranslated, that would now leave another way", Prefixes: []netip.Prefix{p}, Lookup: true, Stay: []string{d}})
		}
	}
	return out
}

func allIn(xs, set []string) bool {
	for _, x := range xs {
		if !slices.Contains(set, x) {
			return false
		}
	}
	return len(xs) > 0
}

func anyIn(xs, set []string) bool {
	return slices.ContainsFunc(xs, func(x string) bool { return slices.Contains(set, x) })
}

// flushMove ends the flows sels pick, as killNATedVia does for addresses.
type flushMove func(ctx context.Context, sels []flowSel, progress func(flushProgress)) (int, error)

// rangePrefixes is the fewest prefixes that cover an address range exactly.
func rangePrefixes(r addrRange) []netip.Prefix {
	var out []netip.Prefix
	a := r.First
	for a.IsValid() && a.Compare(r.Last) <= 0 {
		bits := a.BitLen()
		// The widest prefix starting at a that ends at or before Last.
		for bits > 0 {
			p := netip.PrefixFrom(a, bits-1)
			if p.Masked().Addr() != a || lastOf(p).Compare(r.Last) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		next := lastOf(p).Next()
		if !next.IsValid() {
			break
		}
		a = next
	}
	return out
}

// lastOf is a prefix's last address.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// maxWayCache is how many route answers, and how many source interfaces, a move back keeps. Past it
// a lookup is made again for a key not held: a miss costs a lookup, and the table can't grow with
// the flow count (A-2290).
const maxWayCache = 4096

// wayKey is one route question: the answer depends on the source, the destination and the mark.
// It is a flat key, so a question costs one map entry and not an inner map as well.
type wayKey struct {
	src, dst netip.Addr
	mark     uint32
}

type wayAnswer struct {
	dev string
	ok  bool
}

type wayIn struct {
	dev   string
	local bool
}

// wayCache holds what a move back has asked, for the run. What it holds already stays, and a new
// key is refused when it is full (internal/bounded).
type wayCache struct {
	max   int
	seen  map[wayKey]wayAnswer
	iif   map[netip.Addr]wayIn
	drops bounded.Drops
}

func newWayCache(max int) *wayCache {
	return &wayCache{max: max, seen: map[wayKey]wayAnswer{}, iif: map[netip.Addr]wayIn{}}
}

func (c *wayCache) answer(k wayKey) (wayAnswer, bool) { a, ok := c.seen[k]; return a, ok }

func (c *wayCache) keep(k wayKey, a wayAnswer) {
	if !bounded.Room(c.seen, k, c.max, nil) {
		c.drops.Add()
		return
	}
	c.seen[k] = a
}

func (c *wayCache) source(src netip.Addr) (wayIn, bool) { d, ok := c.iif[src]; return d, ok }

func (c *wayCache) keepSource(src netip.Addr, d wayIn) {
	if !bounded.Room(c.iif, src, c.max, nil) {
		c.drops.Add()
		return
	}
	c.iif[src] = d
}
