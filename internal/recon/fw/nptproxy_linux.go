//go:build linux

package fw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/store"
)

// nptProxy is proxy-ndp for nptv6 rows (A-173). The kernel answers neighbour discovery only for exact
// addresses, never a prefix, so it keeps one proxy entry on out-interface for each outside address a
// connection translated by such a row uses: from conntrack's events, and a dump when the rows change
// or the listener starts. An entry stays for its row's hold after the last connection that used it, so
// a host that has just talked out can still be reached back, a host the row always answers for has
// one with no connection at all (A-339), and each goes when its row does. It only touches entries
// it made: a record of them is kept in the firewall's state directory (A-3728), so an entry an earlier
// process made is removed at start when no row wants it, with no row on that interface or none at all,
// and one an operator added by hand is not in the record and is never touched.
type nptProxy struct {
	log func(msg string, args ...any)

	mu    sync.Mutex
	rules []nft.NPTProxy
	conns map[uint32]proxyKey
	refs  map[proxyKey]int
	idle  map[proxyKey]time.Time
	have  map[proxyKey]bool
	// mine is the record: every entry this proxy has made and not yet removed, kept in dir.
	mine   map[proxyKey]bool
	dir    *store.Dir
	synced bool // a pass has run, so the first Set always runs one, rows or none
	cancel context.CancelFunc
	// done is closed when the event loop the last cancel belongs to has returned: a cancel only asks it to
	// stop, and a resync under way still finishes.
	done chan struct{}
	err  string
	// kick asks the event loop for a resync, so the walk never runs beside the events.
	kick chan struct{}
	// pending is the outside addresses new connections need an entry for, made in a batch with one write
	// of the record ahead of them (flushPending), not one write of the whole record each.
	pending map[proxyKey]bool
	// setAside is the file an unreadable record was moved to: entries an earlier process made may be in
	// the kernel with no name, and the alarm stands while the file does. Empty when none.
	setAside string

	max        int // the cap on the entries; 0 is nptProxyMax
	refusedCap int // the cap of the row that last refused an address
	// readErr is why the record could not be read at start, said while setAside is there.
	readErr string
	// saves counts the record's writes, for the tests.
	saves int
	gate  bounded.Gate
	drops bounded.Drops
}

// nptRecordFile is the record of the entries the proxy made, in the firewall's state directory.
const nptRecordFile = "proxy-ndp.json"

// nptRecord is that file: an entry is an interface and an address.
type nptRecord struct {
	Entries []nptRecordEntry `json:"entries,omitempty"`
}

type nptRecordEntry struct {
	Iface string `json:"iface"`
	Addr  string `json:"addr"`
}

// newNPTProxy makes the proxy and reads its record from dir; a nil dir keeps none (tests).
func newNPTProxy(log func(string, ...any), dir *store.Dir) *nptProxy {
	n := &nptProxy{log: log, dir: dir, kick: make(chan struct{}, 1), conns: map[uint32]proxyKey{}, refs: map[proxyKey]int{}, idle: map[proxyKey]time.Time{}, have: map[proxyKey]bool{}, mine: map[proxyKey]bool{}, pending: map[proxyKey]bool{}}
	if dir != nil {
		var rec nptRecord
		if _, err := dir.Load(nptRecordFile, &rec); err != nil {
			// Nothing is removed that the record does not name, so a record that can't be read leaves
			// what an earlier process made where it is. It is set aside, never written over, and the alarm
			// stands while it is there, whatever the passes do (A-4066).
			n.setAside = nptRecordFile + ".unreadable"
			if rerr := os.Rename(filepath.Join(dir.Path(), nptRecordFile), filepath.Join(dir.Path(), n.setAside)); rerr != nil {
				n.setAside = nptRecordFile
				n.readErr = fmt.Errorf("the record of proxy-ndp entries can't be read (%v), nor set aside (%v)", err, rerr).Error()
			} else {
				n.readErr = fmt.Sprintf("the record of proxy-ndp entries made before this start can't be read (%v), so entries an earlier process made may be in the kernel with no name, and are never removed; the record is kept as %s, and this stands until that file is removed", err, filepath.Join(dir.Path(), n.setAside))
			}
		}
		for _, e := range rec.Entries {
			if a, err := netip.ParseAddr(e.Addr); err == nil {
				n.mine[proxyKey{e.Iface, a}] = true
			}
		}
	}
	return n
}

// saveMineLocked writes the record, under the lock. It is written before an entry is made and after one
// is removed, so a crash between leaves a name for an entry that may not exist, which is harmless, and
// never an entry with no name.
func (n *nptProxy) saveMineLocked() {
	if n.dir == nil {
		return
	}
	rec := nptRecord{}
	for k := range n.mine {
		rec.Entries = append(rec.Entries, nptRecordEntry{k.iface, k.addr.String()})
	}
	slices.SortFunc(rec.Entries, func(a, b nptRecordEntry) int {
		if c := strings.Compare(a.Iface, b.Iface); c != 0 {
			return c
		}
		return strings.Compare(a.Addr, b.Addr)
	})
	n.saves++
	if err := n.dir.Save(nptRecordFile, rec); err != nil && n.log != nil {
		n.log("nptv6 proxy-ndp", "error", fmt.Errorf("writing the record of proxy-ndp entries: %w", err))
	}
}

// record names k in the record, before it is made.
func (n *nptProxy) record(k proxyKey) { n.recordAll([]proxyKey{k}) }

// recordAll names every key in the record with one write, before any of them is made.
func (n *nptProxy) recordAll(keys []proxyKey) {
	n.mu.Lock()
	defer n.mu.Unlock()
	changed := false
	for _, k := range keys {
		if !n.mine[k] {
			n.mine[k] = true
			changed = true
		}
	}
	if changed {
		n.saveMineLocked()
	}
}

// Set takes the rows a commit compiled. With none, the listener stops and every entry made goes.
func (n *nptProxy) Set(rules []nft.NPTProxy) {
	n.mu.Lock()
	same := slices.EqualFunc(n.rules, rules, nft.NPTProxy.Equal)
	n.rules = slices.Clone(rules)
	running := n.cancel != nil
	first := !n.synced
	n.mu.Unlock()
	// The first call always runs a pass, rows or none: an entry an earlier process made is removed
	// when no row wants it, and with no rows at all nothing else would look.
	if same && (running || len(rules) == 0) && !first {
		return
	}
	if len(rules) == 0 {
		n.mu.Lock()
		if n.cancel != nil {
			n.cancel()
			n.cancel = nil
		}
		n.conns, n.refs, n.idle = map[uint32]proxyKey{}, map[proxyKey]int{}, map[proxyKey]time.Time{}
		n.mu.Unlock()
		n.sync()
		return
	}
	if !running {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		n.mu.Lock()
		n.cancel, n.done = cancel, done
		n.mu.Unlock()
		go func() {
			defer close(done)
			n.run(ctx)
		}()
		return // run dumps first
	}
	// The event loop does it: a walk beside the events loses the count of a connection made during it
	// and keeps one that ended.
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

// keyFor is the outside address a connection uses, if one of the rows translated it: the reply's
// destination for one from inside, and the original destination for one from outside.
func (n *nptProxy) keyFor(orig, reply tuple) (proxyKey, bool) { return nptKeyFor(n.rules, orig, reply) }

func nptKeyFor(rules []nft.NPTProxy, orig, reply tuple) (proxyKey, bool) {
	for _, r := range rules {
		switch {
		case orig.src.Is6() && r.Inside.Contains(orig.src) && r.Outside.Contains(reply.dst):
			return proxyKey{r.Iface, reply.dst}, true
		case orig.dst.Is6() && r.Outside.Contains(orig.dst) && r.Inside.Contains(reply.src):
			return proxyKey{r.Iface, orig.dst}, true
		}
	}
	return proxyKey{}, false
}

func (n *nptProxy) add(id uint32, orig, reply tuple) {
	n.mu.Lock()
	k, ok := n.keyFor(orig, reply)
	if ok {
		if _, dup := n.conns[id]; !dup {
			if n.room(k) {
				n.conns[id] = k
				n.refs[k]++
				delete(n.idle, k)
			} else {
				ok = false
			}
		}
	}
	if ok && !n.have[k] {
		// the one entry, not a pass over the whole table, made with the others of this burst
		n.pending[k] = true
	}
	n.mu.Unlock()
}

// flushPending makes the entries new connections need: the record is written once for the batch, then
// each entry is made, so a name is on disk before its entry and a burst of new outside addresses is one
// write, not one write of the whole record each (A-4066).
func (n *nptProxy) flushPending() {
	n.mu.Lock()
	if len(n.pending) == 0 {
		n.mu.Unlock()
		return
	}
	keys := make([]proxyKey, 0, len(n.pending))
	for k := range n.pending {
		if !n.have[k] {
			keys = append(keys, k)
		}
	}
	clear(n.pending)
	n.mu.Unlock()
	if len(keys) == 0 {
		return
	}
	n.recordAll(keys)
	var errs []error
	for _, k := range keys {
		if err := proxySet(k, true); err != nil {
			errs = append(errs, err)
			continue
		}
		n.mu.Lock()
		n.have[k] = true
		n.mu.Unlock()
	}
	if len(errs) > 0 {
		n.setErr(errors.Join(errs...))
	}
}

// room is nptRoom for k, under the lock. A refusal keeps the cap that refused, which the alarm names.
func (n *nptProxy) room(k proxyKey) bool {
	if nptRoom(n.rules, n.refs, n.idle, k, n.limit(), time.Now(), &n.gate, &n.drops) {
		return true
	}
	n.refusedCap, _ = nptCapFor(n.rules, k, n.limit())
	return false
}

func (n *nptProxy) limit() int {
	if n.max != 0 {
		return n.max
	}
	return nptProxyMax
}

func (n *nptProxy) remove(id uint32) {
	n.mu.Lock()
	k, ok := n.conns[id]
	if ok {
		delete(n.conns, id)
		if n.refs[k]--; n.refs[k] <= 0 {
			delete(n.refs, k)
			n.idle[k] = time.Now()
		}
	}
	n.mu.Unlock()
}

// nptWalk walks conntrack's table a batch at a time, as the connection view does (A-817).
var nptWalk = walkFlows

// resync rebuilds the counts from conntrack's table, walking it and keeping only the connections a
// row translated, which the proxy's own cap bounds: a full table is never held, as a flood that
// overflows the event socket, which starts this again, is also a full table.
func (n *nptProxy) resync() {
	n.mu.Lock()
	rules := slices.Clone(n.rules)
	n.mu.Unlock()
	// Each kept connection is an id and the index of its key: the keys are few, the connections many.
	type kept struct{ id, key uint32 }
	var seen []kept
	var keys []proxyKey
	var index map[proxyKey]uint32
	var err error
	// A walk the kernel marked interrupted may have missed a connection, whose entry would then go: it
	// is walked again, up to walkTries.
	for try := 0; try < walkTries; try++ {
		seen, keys, index = seen[:0], keys[:0], map[proxyKey]uint32{}
		err = nptWalk(func(f *conntrack.Flow) bool {
			o, r := flowTuples(f)
			if k, ok := nptKeyFor(rules, o, r); ok {
				i, ok := index[k]
				if !ok {
					i = uint32(len(keys))
					index[k], keys = i, append(keys, k)
				}
				seen = append(seen, kept{f.ID, i})
			}
			return true
		})
		if !errors.Is(err, errCTDumpInterrupted) {
			break
		}
	}
	if err != nil {
		n.setErr(err)
		return
	}
	n.mu.Lock()
	old := n.refs
	n.conns, n.refs = map[uint32]proxyKey{}, map[proxyKey]int{}
	for _, c := range seen {
		if k := keys[c.key]; n.room(k) {
			n.conns[c.id] = k
			n.refs[k]++
			delete(n.idle, k)
		}
	}
	now := time.Now()
	for k := range old {
		if n.refs[k] == 0 {
			if _, ok := n.idle[k]; !ok {
				n.idle[k] = now
			}
		}
	}
	n.mu.Unlock()
	n.sync()
}

// wantLocked is what should have an entry now.
func (n *nptProxy) wantLocked(now time.Time) map[proxyKey]bool {
	return nptWanted(n.rules, n.refs, n.idle, now)
}

// sync makes the kernel's proxy entries what's wanted, adding and removing only its own: those in the
// record. What the kernel has is the truth, not what was last asked of it: it drops a device's proxy
// entries when the device goes down, and a previous process's stay. An entry in the record
// that no row wants goes, whether or not any row is on its interface (A-3728); one not in the record is
// an operator's and is left alone, inside a row's prefix or out of it.
func (n *nptProxy) sync() {
	n.mu.Lock()
	rules := slices.Clone(n.rules)
	ifaces := nptIfaces(rules)
	for k := range n.mine {
		if !slices.Contains(ifaces, k.iface) {
			ifaces = append(ifaces, k.iface)
		}
	}
	n.mu.Unlock()
	slices.Sort(ifaces)
	if len(ifaces) > 0 {
		if kernel, err := proxyList(ifaces); err == nil {
			n.mu.Lock()
			n.have = map[proxyKey]bool{}
			for k := range kernel {
				if n.mine[k] {
					n.have[k] = true
				}
			}
			n.mu.Unlock()
		} else {
			n.setErr(fmt.Errorf("reading the kernel's proxy entries: %w", err))
		}
	}
	n.mu.Lock()
	n.synced = true
	want := n.wantLocked(time.Now())
	var add, del []proxyKey
	for k := range want {
		if !n.have[k] {
			add = append(add, k)
		}
	}
	// Whatever the record names that nothing wants goes, held or not: a name with no entry is cleared.
	gone := map[proxyKey]bool{}
	for k := range n.have {
		gone[k] = true
	}
	for k := range n.mine {
		gone[k] = true
	}
	for k := range gone {
		if !want[k] {
			del = append(del, k)
		}
	}
	n.mu.Unlock()
	var errs []error
	n.recordAll(add)
	for _, k := range add {
		if err := proxySet(k, true); err != nil {
			errs = append(errs, err)
			continue
		}
		n.mu.Lock()
		n.have[k] = true
		n.mu.Unlock()
	}
	removed := false
	for _, k := range del {
		if err := proxySet(k, false); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
			continue
		}
		n.mu.Lock()
		delete(n.have, k)
		if n.mine[k] {
			delete(n.mine, k)
			removed = true
		}
		n.mu.Unlock()
	}
	// One write after the pass's removals: a crash before it leaves a name with no entry, which is harmless.
	if removed {
		n.mu.Lock()
		n.saveMineLocked()
		n.mu.Unlock()
	}
	n.setErr(errors.Join(errs...))
}

// proxySet and proxyList are where the proxy touches the kernel; tests replace them.
var (
	proxySet  = proxyEntry
	proxyList = listProxy
)

// nptIfaces is the interfaces the rows proxy on, sorted.
func nptIfaces(rules []nft.NPTProxy) []string {
	var out []string
	for _, r := range rules {
		if !slices.Contains(out, r.Iface) {
			out = append(out, r.Iface)
		}
	}
	slices.Sort(out)
	return out
}

// listProxy reads the kernel's IPv6 proxy entries on the named interfaces. An interface that is not
// there has none.
func listProxy(ifaces []string) (map[proxyKey]bool, error) {
	out := map[proxyKey]bool{}
	for _, name := range ifaces {
		l, err := netlink.LinkByName(name)
		if err != nil {
			continue
		}
		// The proxy table is a dump of its own: NeighList answers with the neighbour cache only.
		ns, err := netlink.NeighProxyList(l.Attrs().Index, unix.AF_INET6)
		if err != nil {
			return nil, err
		}
		for _, e := range ns {
			if e.Flags&netlink.NTF_PROXY == 0 {
				continue
			}
			if a, ok := netip.AddrFromSlice(e.IP); ok {
				out[proxyKey{name, a.Unmap()}] = true
			}
		}
	}
	return out, nil
}

func proxyEntry(k proxyKey, add bool) error {
	l, err := netlink.LinkByName(k.iface)
	if err != nil {
		if add {
			return fmt.Errorf("%s isn't here, so %s waits: %w", k.iface, k.addr, err)
		}
		return nil // Its interface went, and the entry with it
	}
	e := &netlink.Neigh{LinkIndex: l.Attrs().Index, IP: net.IP(k.addr.AsSlice()), Family: unix.AF_INET6, Flags: netlink.NTF_PROXY, State: netlink.NUD_PERMANENT}
	if add {
		return netlink.NeighSet(e)
	}
	return netlink.NeighDel(e)
}

func (n *nptProxy) setErr(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.err = ""
		return
	}
	if n.err != err.Error() && n.log != nil {
		n.log("nptv6 proxy-ndp", "error", err)
	}
	n.err = err.Error()
}

// alarmCap is the cap the alarm names: the one of the row that last refused an address.
func (n *nptProxy) alarmCap() int {
	if n.refusedCap > 0 {
		return n.refusedCap
	}
	return n.limit()
}

// Alerts says when an entry couldn't be made or removed.
func (n *nptProxy) Alerts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	if n.err != "" {
		out = append(out, n.err)
	}
	if n.readErr != "" && n.dir != nil {
		if _, err := os.Stat(filepath.Join(n.dir.Path(), n.setAside)); err == nil {
			out = append(out, n.readErr)
		}
	}
	if s := n.drops.Say("outside addresses", nptDropDetail(n.alarmCap())); s != "" {
		out = append(out, s)
	}
	return out
}

// Entries lists what it holds now, for the status of a row.
func (n *nptProxy) Entries() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for k := range n.have {
		out = append(out, k.addr.String()+" on "+k.iface)
	}
	slices.Sort(out)
	return out
}

// run listens to conntrack's new and ended connections, dumping first so nothing between is missed,
// and lets idle entries go. A failure starts it again.
func (n *nptProxy) run(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	wait := nptRestartMin
	for ctx.Err() == nil {
		started := time.Now()
		err := n.listen(ctx, tick.C)
		if ctx.Err() != nil {
			return
		}
		// The listener ends when its socket overflows, which a flood does, and each start walks the
		// table: so the wait doubles while it keeps ending soon, and the entries lag until it holds.
		wait = nptNextWait(wait, time.Since(started))
		n.setErr(fmt.Errorf("conntrack events for proxy-ndp: %w; the proxy's entries may lag, and it starts again in %s", err, wait))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (n *nptProxy) listen(ctx context.Context, tick <-chan time.Time) error {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(socketBuffer)
	ev := make(chan conntrack.Event, 4096)
	errCh, err := conn.Listen(ev, 1, []netfilter.NetlinkGroup{netfilter.GroupCTNew, netfilter.GroupCTDestroy})
	if err != nil {
		return err
	}
	n.resync()
	flushed := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-errCh:
			if e != nil {
				return e
			}
		case <-n.kick:
			n.resync()
		case <-tick:
			n.sync()
		case e := <-ev:
			if e.Flow == nil {
				continue
			}
			switch e.Type {
			case conntrack.EventNew:
				o, r := flowTuples(e.Flow)
				n.add(e.Flow.ID, o, r)
			case conntrack.EventDestroy:
				n.remove(e.Flow.ID)
			}
			// The entries a burst needs are made once the queue is drained, or every flushEvery while it
			// never is, each batch with one write of the record.
			if len(ev) == 0 || time.Since(flushed) >= nptFlushEvery {
				n.flushPending()
				flushed = time.Now()
			}
		}
	}
}

// nptFlushEvery bounds how long a new outside address waits for its entry while events keep coming.
const nptFlushEvery = 200 * time.Millisecond
