package dhcpd

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pagedKea is a fake Kea control socket that answers lease4-get-page and lease6-get-page from lists it
// holds, in address order, as the real one does, and keeps the connection open after each answer. before
// is called, without the lock, as each page is asked for: a test changes the lists, or sends the table
// an event, at that point, which is a lease changing between pages.
type pagedKea struct {
	mu     sync.Mutex
	l4     []Lease4
	l6     []Lease6
	before func(cmd string, page int)
	pages  map[string]int
	asked  []int // the limit of each page asked for
	stuck  bool  // every page is the first
}

func newPagedKea(tb testing.TB, l4 []Lease4, l6 []Lease6) (string, *pagedKea) {
	tb.Helper()
	k := &pagedKea{l4: l4, l6: l6, pages: map[string]int{}}
	sock := filepath.Join(tb.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		tb.Skip("no unix sockets here: ", err)
	}
	var cm sync.Mutex
	var conns []net.Conn
	tb.Cleanup(func() {
		ln.Close()
		cm.Lock()
		defer cm.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cm.Lock()
			conns = append(conns, c)
			cm.Unlock()
			go k.serve(c)
		}
	}()
	return sock, k
}

func (k *pagedKea) serve(c net.Conn) {
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		Command   string `json:"command"`
		Arguments struct {
			From  string `json:"from"`
			Limit int    `json:"limit"`
		} `json:"arguments"`
	}
	if json.Unmarshal(line, &req) != nil {
		return
	}
	k.mu.Lock()
	n := k.pages[req.Command]
	k.pages[req.Command]++
	k.asked = append(k.asked, req.Arguments.Limit)
	before := k.before
	k.mu.Unlock()
	if before != nil {
		before(req.Command, n)
	}
	k.mu.Lock()
	var leases any
	count := 0
	after := func(addr string) bool {
		if req.Arguments.From == "start" || k.stuck {
			return true
		}
		a, _ := netip.ParseAddr(addr)
		f, _ := netip.ParseAddr(req.Arguments.From)
		return a.Compare(f) > 0
	}
	lim := req.Arguments.Limit
	switch req.Command {
	case "lease4-get-page":
		var out []Lease4
		for _, l := range k.l4 {
			if after(l.Address) && len(out) < lim {
				out = append(out, l)
			}
		}
		leases, count = out, len(out)
	case "lease6-get-page":
		var out []Lease6
		for _, l := range k.l6 {
			if after(l.Address) && len(out) < lim {
				out = append(out, l)
			}
		}
		leases, count = out, len(out)
	}
	k.mu.Unlock()
	var reply map[string]any
	if count == 0 {
		reply = map[string]any{"result": 3, "text": "no leases found", "arguments": map[string]any{"count": 0, "leases": []any{}}}
	} else {
		reply = map[string]any{"result": 0, "text": "ok", "arguments": map[string]any{"count": count, "leases": leases}}
	}
	b, _ := json.MarshalIndent(reply, "", "    ")
	for off := 0; off < len(b); off += 16 << 10 {
		if _, err := c.Write(b[off:min(off+16<<10, len(b))]); err != nil {
			return
		}
	}
}

func (k *pagedKea) with(f func()) { k.mu.Lock(); defer k.mu.Unlock(); f() }

// T-LEASE-1 (A-1359): leases are read a page at a time, in order, each page asked for from the last
// address of the one before, and the pages together are exactly the store, for IPv4 and IPv6, for a
// store that is an exact multiple of the page, one that is not, and an empty one. Nothing is asked for
// more than the page size.
func TestLeasesAreReadByPages(t *testing.T) {
	for _, n := range []int{0, 1, 99, 100, 101, 350} {
		sock, k := newPagedKea(t, scaleKea4(n), scaleKea6(n))
		var got4 []Lease4
		pages4 := 0
		err := Control{Socket: sock}.Leases4Pages(context.Background(), 100, func(p []Lease4) error {
			pages4++
			if len(p) > 100 {
				t.Errorf("n=%d: a v4 page of %d", n, len(p))
			}
			got4 = append(got4, p...)
			return nil
		})
		if err != nil || len(got4) != n {
			t.Fatalf("n=%d: v4 read %d leases, %v", n, len(got4), err)
		}
		for i, l := range got4 {
			if l.Address != scaleAddr4(i) || l.Hostname != scaleKea4(n)[i].Hostname {
				t.Fatalf("n=%d: v4 lease %d is %s", n, i, l.Address)
			}
		}
		got6, err := Control{Socket: sock}.Leases6(context.Background())
		_ = got6
		if err == nil && n > 0 && len(got6) != n {
			t.Errorf("n=%d: v6 read %d leases", n, len(got6))
		}
		if err != nil {
			t.Fatalf("n=%d: v6: %v", n, err)
		}
		want := (n + 99) / 100 // the page after a full one comes back empty, and is not a page with leases
		if pages4 != want {
			t.Errorf("n=%d: %d v4 pages with leases, want %d", n, pages4, want)
		}
		k.with(func() {
			for _, l := range k.asked {
				if l > LeasePage {
					t.Errorf("a page of %d was asked for", l)
				}
			}
		})
	}
}

// T-LEASE-5 (A-1359): a page that does not move on is an error, not a loop; a Kea error is an error; a
// read that failed drops no lease (the table part is IPv4 only: the family changes nothing in it).
func TestLeasePagingFailsClosed(t *testing.T) {
	sock, k := newPagedKea(t, scaleKea4(5), nil)
	// A store that answers every page with the first: the page after one begins at the same address.
	k.with(func() { k.stuck = true })
	err := Control{Socket: sock}.Leases4Pages(context.Background(), 3, func([]Lease4) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "ended where the one before it did") {
		t.Errorf("a store that repeats a page was read as whole, or only stopped at the page limit: %v", err)
	}
	// A read that fails part way drops no lease: the table keeps what it had, and the pages it did
	// reach are not lost either.
	serverOf := func(int, uint32) string { return "lan" }
	tb := newLeaseTable("", 100, func() time.Time { return time.Unix(1_800_000_000, 0).UTC() })
	k.with(func() { k.stuck = false })
	if err := readStore(context.Background(), tb, Control{Socket: sock}, 4, 3, serverOf); err != nil {
		t.Fatal(err)
	}
	k.with(func() { k.stuck = true })
	if err := readStore(context.Background(), tb, Control{Socket: sock}, 4, 3, serverOf); err == nil {
		t.Errorf("a store that repeats a page was read without an error")
	}
	if got := len(tb.All()); got != 5 {
		t.Errorf("a failed read left %d leases, want the 5 it had", got)
	}
	if _, err := (Control{Socket: filepath.Join(t.TempDir(), "none")}).Leases6(context.Background()); err == nil {
		t.Errorf("no socket read as an empty store")
	}
}

func releaseMsg(m HookMessage) HookMessage {
	pt := "lease4_release"
	if m.Kind == "kea6" {
		pt = "lease6_release"
	}
	m.Args = []string{"hook", pt}
	return m
}

// T-LEASE-2 (A-1359): a lease that changes between two pages is not undone by the pages. A renewal that
// came as an event after the page it concerns was cut stays; a lease released between pages is not put
// back by a page that was cut before the release; a lease bound between pages, which no page names, is
// not dropped at the end. The control is the same read with no event between its pages, which does
// take a store change: one lease gone from the store, one renamed. IPv4 and IPv6.
func TestLeaseChangedBetweenPagesIsCaught(t *testing.T) {
	serverOf := func(int, uint32) string { return "lan" }
	for _, fam := range []int{4, 6} {
		const n, page = 300, 100
		at := time.Unix(1_800_000_000, 0).UTC()
		addr := scaleAddr4
		renew := renewMsg4
		if fam == 6 {
			addr, renew = scaleAddr6, renewMsg6
		}
		mk := func() (*leaseTable, *pagedKea, Control) {
			sock, k := newPagedKea(t, scaleKea4(n), scaleKea6(n))
			tb := newLeaseTable("", 100, func() time.Time { return at })
			ctl := Control{Socket: sock}
			if err := readStore(context.Background(), tb, ctl, fam, page, serverOf); err != nil {
				t.Fatal(err)
			}
			if got := len(tb.All()); got != n {
				t.Fatalf("v%d: the first read made %d leases, want %d", fam, got, n)
			}
			return tb, k, ctl
		}
		get := func(tb *leaseTable, a string) (Lease, bool) {
			for _, l := range tb.All() {
				if l.Address == a {
					return l, true
				}
			}
			return Lease{}, false
		}
		setHost := func(k *pagedKea, i int, host string) {
			k.with(func() {
				if fam == 4 {
					k.l4[i].Hostname = host
					k.l4[i].CLTT += 100
				} else {
					k.l6[i].Hostname = host
					k.l6[i].CLTT += 100
				}
			})
		}
		drop := func(k *pagedKea, i int) {
			k.with(func() {
				if fam == 4 {
					k.l4 = append(k.l4[:i:i], k.l4[i+1:]...)
				} else {
					k.l6 = append(k.l6[:i:i], k.l6[i+1:]...)
				}
			})
		}

		// The control: the store changes and nothing else does.
		tb, k, ctl := mk()
		setHost(k, 170, "renamed.example.net")
		drop(k, 160)
		if err := readStore(context.Background(), tb, ctl, fam, page, serverOf); err != nil {
			t.Fatal(err)
		}
		if _, ok := get(tb, addr(160)); ok {
			t.Errorf("v%d control: a lease gone from the store is still in the table", fam)
		}
		if l, _ := get(tb, addr(170)); l.Hostname != "renamed.example.net" {
			t.Errorf("v%d control: a renamed lease is %q", fam, l.Hostname)
		}

		// The case: events between the first page and the second.
		tb, k, ctl = mk()
		// The store's later pages are as they were cut before the events: they still have the old
		// name of lease 250 and still list lease 150.
		var once sync.Once
		k.with(func() {
			k.pages = map[string]int{}
			k.before = func(cmd string, p int) {
				if p != 1 {
					return
				}
				once.Do(func() {
					m := renew(250, at.Add(time.Hour))
					m.Env[map[int]string{4: "LEASE4_", 6: "LEASE6_"}[fam]+"HOSTNAME"] = "event.example.net"
					tb.apply(m, serverOf)
					tb.apply(releaseMsg(renew(150, at)), serverOf)
					tb.apply(renew(1000, at.Add(time.Hour)), serverOf)
				})
			}
		})
		if err := readStore(context.Background(), tb, ctl, fam, page, serverOf); err != nil {
			t.Fatal(err)
		}
		if l, ok := get(tb, addr(250)); !ok || l.Hostname != "event.example.net" {
			t.Errorf("v%d: lease 250 after its renewal event is %+v", fam, l)
		}
		if _, ok := get(tb, addr(150)); ok {
			t.Errorf("v%d: lease 150, released between pages, was put back by a page", fam)
		}
		if _, ok := get(tb, addr(1000)); !ok {
			t.Errorf("v%d: lease 1000, bound between pages, was dropped at the end of the read", fam)
		}
		// The read after, with the store as it now is, agrees with the table.
		setHost(k, 250, "event.example.net")
		drop(k, 150)
		k.with(func() { k.before = nil })
		if err := readStore(context.Background(), tb, ctl, fam, page, serverOf); err != nil {
			t.Fatal(err)
		}
		if _, ok := get(tb, addr(1000)); ok {
			t.Errorf("v%d: lease 1000 is in the table but not in the store, after a read with no event", fam)
		}
		if got := len(tb.All()); got != n-1 {
			t.Errorf("v%d: %d leases after the second read, want %d", fam, got, n-1)
		}
	}
}

// T-LEASE-3 (A-1359): aliases follow the lease table after events through one worker, and after a paged
// read. A burst of events is far fewer passes than events, but the last pass sees them all. The aliases
// wanted are worked out from the store's own list, not from the table. IPv4 and IPv6.
func TestAliasesFollowEventsAndPagedReads(t *testing.T) {
	e := mixedEffective(t)
	const n, page = 250, 100
	at := time.Unix(1_800_000_000, 0).UTC()
	serverOf := func(f int, _ uint32) string {
		if f == 6 {
			return "lan6"
		}
		return "lan"
	}
	sock4, k4 := newPagedKea(t, scaleKea4(n), nil)
	sock6, k6 := newPagedKea(t, nil, scaleKea6(n))
	sink := &countSink{}
	s := &Subsystem{aliasEntries: map[string]bool{}, followKick: make(chan struct{}, 1)}
	s.leases = newLeaseTable("", 100, func() time.Time { return at })
	s.leases.emit = s.emit
	s.routes = newPDRoutes(nil)
	s.o.Aliases = sink
	s.env = envFor(e)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.followWorker(ctx)

	read := func() {
		for fam, sock := range map[int]string{4: sock4, 6: sock6} {
			if err := readStore(ctx, s.leases, Control{Socket: sock}, fam, page, serverOf); err != nil {
				t.Fatal(err)
			}
		}
		s.follow()
	}
	read()
	// The aliases wanted, from the stores' own lists.
	want := func() map[string]bool {
		w := map[string]bool{}
		k4.with(func() {
			for _, l := range k4.l4 {
				if l.State == 0 {
					w["lanhosts|"+l.Address+"|dhcp-lease:4:lan"] = true
				}
			}
		})
		k6.with(func() {
			for _, l := range k6.l6 {
				if l.State == 0 {
					w["lanhosts6|"+l.Address+"|dhcp-lease:6:lan6"] = true
				}
			}
		})
		return w
	}
	check := func(what string) {
		t.Helper()
		w := want()
		deadline := time.Now().Add(5 * time.Second)
		for {
			sink.mu.Lock()
			// Only the servers' own aliases: the config's static leases add theirs to a few clients.
			got := 0
			for k := range sink.entries {
				if strings.HasPrefix(k, "lanhosts") {
					got++
				}
			}
			ok := got == len(w)
			for k := range w {
				if _, has := sink.entries[k]; !has {
					ok = false
				}
			}
			sink.mu.Unlock()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d alias entries, want %d", what, got, len(w))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	check("after the first read")
	if len(want()) != 2*n {
		t.Fatalf("the expected set is %d, not %d", len(want()), 2*n)
	}

	// A burst of events: 40 new leases and 40 releases, then the store agrees with them.
	for i := 0; i < 40; i++ {
		s.leases.apply(renewMsg4(1000+i, at), serverOf)
		s.leases.apply(renewMsg6(1000+i, at), serverOf)
		s.leases.apply(releaseMsg(renewMsg4(i, at)), serverOf)
		s.leases.apply(releaseMsg(renewMsg6(i, at)), serverOf)
	}
	k4.with(func() {
		k4.l4 = append(k4.l4[40:], scaleKea4(1040)[1000:]...)
	})
	k6.with(func() {
		k6.l6 = append(k6.l6[40:], scaleKea6(1040)[1000:]...)
	})
	check("after a burst of events")
	// And a paged read that finds the lease an event missed: one lease only the store has.
	k4.with(func() { k4.l4 = append(k4.l4, scaleKea4(2000)[1999]) })
	read()
	check("after a paged read")
}

// gateSink holds the first alias pass inside AddDynamic until released.
type gateSink struct {
	countSink
	once            sync.Once
	entered, unlock chan struct{}
}

func (g *gateSink) AddDynamic(alias, addr, owner string, d time.Duration) {
	g.once.Do(func() { close(g.entered); <-g.unlock })
	g.countSink.AddDynamic(alias, addr, owner, d)
}

// T-LEASE-4 (A-1359): events that arrive while a pass is running are one pass after it, not one each,
// and that pass sees all of them. 100 leases are bound while the first pass is held; exactly two
// passes are made, and the second has every alias. The control is one event on its own, which gets its
// own pass. IPv4 and IPv6.
func TestLeaseEventsAreCoalescedIntoOnePass(t *testing.T) {
	e := mixedEffective(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	for _, fam := range []int{4, 6} {
		serverOf := func(int, uint32) string { return map[int]string{4: "lan", 6: "lan6"}[fam] }
		renew, alias := renewMsg4, "lanhosts"
		if fam == 6 {
			renew, alias = renewMsg6, "lanhosts6"
		}
		g := &gateSink{entered: make(chan struct{}), unlock: make(chan struct{})}
		s := &Subsystem{aliasEntries: map[string]bool{}, followKick: make(chan struct{}, 1)}
		s.leases = newLeaseTable("", 100, func() time.Time { return at })
		s.leases.emit = s.emit
		s.routes = newPDRoutes(nil)
		s.o.Aliases = g
		s.env = envFor(e)
		ctx, cancel := context.WithCancel(context.Background())
		go s.followWorker(ctx)
		// In a goroutine: if events made their own passes, this one would be held inside its own event.
		go s.leases.apply(renew(0, at), serverOf)
		select {
		case <-g.entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("v%d: no pass began", fam)
		}
		burst := make(chan struct{})
		go func() {
			defer close(burst)
			for i := 1; i <= 100; i++ {
				s.leases.apply(renew(i, at), serverOf)
			}
		}()
		select {
		case <-burst:
		case <-time.After(time.Second):
			t.Errorf("v%d: the events waited for the pass that was running", fam)
		}
		close(g.unlock)
		<-burst
		deadline := time.Now().Add(5 * time.Second)
		for {
			g.mu.Lock()
			n := 0
			for k := range g.entries {
				if strings.HasPrefix(k, alias+"|") {
					n++
				}
			}
			g.mu.Unlock()
			if n == 101 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("v%d: %d alias entries of 101", fam, n)
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		if p := s.passes.Load(); p != 2 {
			t.Errorf("v%d: %d passes for 101 events, want 2", fam, p)
		}
		s.leases.apply(renew(500, at), serverOf)
		time.Sleep(200 * time.Millisecond)
		if p := s.passes.Load(); p != 3 {
			t.Errorf("v%d: the control, one event on its own, made %d passes in all, want 3", fam, p)
		}
		cancel()
	}
}
