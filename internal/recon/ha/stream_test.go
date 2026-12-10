package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/replica"
)

// fakeStream records what the adapters put on the stream.
type fakeStream struct {
	mu    sync.Mutex
	sent  []string
	sinks map[string]replica.Sink
	held  map[string][]replica.Entry
}

func newFakeStream() *fakeStream {
	return &fakeStream{sinks: map[string]replica.Sink{}, held: map[string][]replica.Entry{}}
}

func (f *fakeStream) Put(class, key string, value []byte, expires time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, fmt.Sprintf("put %s %s %s", class, key, expires.Format(time.TimeOnly)))
}
func (f *fakeStream) Remove(class, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, "remove "+class+" "+key)
}
func (f *fakeStream) Handle(class string, s replica.Sink) { f.sinks[class] = s }
func (f *fakeStream) Held(class string) []replica.Entry   { return f.held[class] }
func (f *fakeStream) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.sent
	f.sent = nil
	sort.Strings(out)
	return out
}

type fakeWAN struct {
	files map[string]wanValue
	put   []string
}

func (f *fakeWAN) WANLease(iface string, fam int) ([]byte, time.Time, bool) {
	v, ok := f.files[fmt.Sprintf("%d/%s", fam, iface)]
	return v.Data, v.At, ok
}
func (f *fakeWAN) PutWANLease(iface string, fam int, data []byte, at time.Time) (bool, error) {
	f.put = append(f.put, fmt.Sprintf("put %d/%s %s %s", fam, iface, data, at.Format(time.TimeOnly)))
	return true, nil
}
func (f *fakeWAN) RemoveWANLease(iface string, fam int) error {
	f.put = append(f.put, fmt.Sprintf("remove %d/%s", fam, iface))
	return nil
}

// fakeNft answers nft's listings from a map of set to elements, and records what's added.
type fakeNft struct {
	sets      map[string][]string // set name to its JSON elements
	added     []string
	noDestroy bool // an nft that doesn't know destroy
}

func (n *fakeNft) exec(_ context.Context, name string, args ...string) (string, error) {
	if name != "nft" {
		return "", nil
	}
	switch {
	case slices.Equal(args, []string{"-j", "list", "sets", "inet"}):
		var objs []string
		names := []string{}
		for s := range n.sets {
			names = append(names, s)
		}
		sort.Strings(names)
		for _, s := range names {
			objs = append(objs, fmt.Sprintf(`{"set":{"family":"inet","table":"flintwall","name":%q}}`, s))
		}
		objs = append(objs, `{"set":{"family":"inet","table":"other","name":"ld_x_v4"}}`)
		return `{"nftables":[{"metainfo":{"json_schema_version":1}},` + strings.Join(objs, ",") + `]}`, nil
	case len(args) == 6 && args[1] == "list" && args[2] == "set":
		if args[4] != "flintwall" {
			return "", fmt.Errorf("asked for table %s", args[4])
		}
		return fmt.Sprintf(`{"nftables":[{"set":{"family":"inet","table":"flintwall","name":%q,"elem":[%s]}}]}`, args[5], strings.Join(n.sets[args[5]], ",")), nil
	case len(args) == 1:
		n.added = append(n.added, args[0])
		if n.noDestroy && strings.HasPrefix(args[0], "destroy ") {
			return "Error: syntax error, unexpected destroy", errors.New("exit status 1")
		}
		return "", nil
	}
	return "", fmt.Errorf("unexpected nft %v", args)
}

func streamWorld(t *testing.T) (*world, *fakeStream, *fakeWAN, *fakeNft) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ip/dhcp-client:wan0", "/ipv6/dhcp-client:wan0", "/ipv6/nd:lan0"}}).Effective(t))
	st, wan, nft := newFakeStream(), &fakeWAN{files: map[string]wanValue{}}, &fakeNft{sets: map[string][]string{}}
	w.s.o.Exec = nft.exec
	w.s.SetStream(st, wan, "nft")
	return w, st, wan, nft
}

func (w *world) takeOver(ctx context.Context) {
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
}

// On the active: each active-only DHCP client's lease file on both families, and each entry rules
// added to a set on both families with its expiry, are sent; a refreshed timeout is sent again, an
// unchanged one isn't, and one that's gone is removed. A DHCP client off the active-only list (wan1)
// and a set in another table are the controls, never sent (A-394, A-398).
func TestStreamFromTheActive(t *testing.T) {
	w, st, wan, nft := streamWorld(t)
	ctx := context.Background()
	at := w.now.Add(-time.Hour)
	wan.files["4/wan0"] = wanValue{Data: []byte("v4"), At: at}
	wan.files["6/wan0"] = wanValue{Data: []byte("v6"), At: at}
	wan.files["4/wan1"] = wanValue{Data: []byte("other"), At: at}
	nft.sets["ld_blocked_v4"] = []string{`{"elem":{"val":"192.0.2.9","timeout":3600,"expires":600}}`}
	nft.sets["ld_blocked_v6"] = []string{`{"elem":{"val":"2001:db8::9","timeout":3600,"expires":1200}}`, `"2001:db8::10"`}
	// A standby sends nothing of its own.
	w.s.Poll(ctx)
	if got := st.take(); len(got) != 0 {
		t.Fatalf("a standby sent %v", got)
	}
	w.s.Publish(ClassLease4, "192.0.2.50", []byte("x"), time.Time{}, false)
	if got := st.take(); len(got) != 0 {
		t.Fatalf("a standby published %v", got)
	}
	w.takeOver(ctx)
	w.advance(streamEvery)
	w.s.Poll(ctx)
	want := []string{
		"put alias-entry ld_blocked_v4|192.0.2.9 12:10:05",
		"put alias-entry ld_blocked_v6|2001:db8::10 00:00:00",
		"put alias-entry ld_blocked_v6|2001:db8::9 12:20:05",
		"put wan-lease 4/wan0 00:00:00",
		"put wan-lease 6/wan0 00:00:00",
	}
	if got := st.take(); !slices.Equal(got, want) {
		t.Fatalf("from the active:\n got %v\nwant %v", got, want)
	}
	w.s.Publish(ClassLease6, "2001:db8:1:100::/56", []byte("x"), time.Time{}, false)
	w.s.Publish(ClassLease4, "192.0.2.50", nil, time.Time{}, true)
	if got := st.take(); !slices.Equal(got, []string{"put dhcp6-lease 2001:db8:1:100::/56 00:00:00", "remove dhcp4-lease 192.0.2.50"}) {
		t.Fatalf("published leases: %v", got)
	}
	// Five seconds on: the IPv4 entry's timeout was refreshed, the IPv6 one ran down as it should,
	// the plain IPv6 entry went, and only the IPv6 lease file changed.
	w.advance(streamEvery)
	nft.sets["ld_blocked_v4"] = []string{`{"elem":{"val":"192.0.2.9","timeout":3600,"expires":3600}}`}
	nft.sets["ld_blocked_v6"] = []string{`{"elem":{"val":"2001:db8::9","timeout":3600,"expires":1195}}`}
	wan.files["6/wan0"] = wanValue{Data: []byte("v6 renewed"), At: w.now}
	w.s.Poll(ctx)
	want = []string{
		"put alias-entry ld_blocked_v4|192.0.2.9 13:00:10",
		"put wan-lease 6/wan0 00:00:00",
		"remove alias-entry ld_blocked_v6|2001:db8::10",
	}
	if got := st.take(); !slices.Equal(got, want) {
		t.Fatalf("changes:\n got %v\nwant %v", got, want)
	}
	// Within streamEvery nothing is read again.
	w.s.Poll(ctx)
	if got := st.take(); len(got) != 0 {
		t.Errorf("read again too soon: %v", got)
	}
}

// On the standby: the peer's entries go into this box's sets with what's left of their timeouts,
// on both families, and after a reload empties a set the entries it lacks are added again while the
// one it still has is the control. The peer's lease files go to dhcpcd's directory for active-only
// clients only. What the peer names is checked before nft or the filesystem sees it.
func TestStreamIntoTheStandby(t *testing.T) {
	w, st, wan, nft := streamWorld(t)
	ctx := context.Background()
	alias, lease := st.sinks[ClassAlias], st.sinks[ClassWANLease]
	if alias == nil || lease == nil {
		t.Fatal("no sinks registered")
	}
	exp := w.now.Add(10 * time.Minute)
	for _, k := range []string{"ld_blocked_v4|192.0.2.9", "ld_blocked_v6|2001:db8::9"} {
		if err := alias.Put(ctx, replica.Entry{Class: ClassAlias, Key: k, Expires: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := alias.Put(ctx, replica.Entry{Class: ClassAlias, Key: "ld_blocked_v4|192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"add element inet flintwall ld_blocked_v4 { 192.0.2.9 timeout 600s }",
		"add element inet flintwall ld_blocked_v6 { 2001:db8::9 timeout 600s }",
		"add element inet flintwall ld_blocked_v4 { 192.0.2.10 }",
	}
	if !slices.Equal(nft.added, want) {
		t.Fatalf("added:\n got %v\nwant %v", nft.added, want)
	}
	for _, bad := range []string{"ld_blocked_v4|192.0.2.9 } ; flush ruleset ; add element inet flintwall ld_blocked_v4 { 192.0.2.1",
		"ld_blocked_v4|2001:db8::9", "l_trusted_v4|192.0.2.9", "ld_blocked_v6|fe80::1%eth0", "ld_blocked_v4"} {
		if err := alias.Put(ctx, replica.Entry{Class: ClassAlias, Key: bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if len(nft.added) != 3 {
		t.Fatalf("nft was given %v", nft.added[3:])
	}
	nft.added = nil
	// A reload emptied the IPv4 set; the IPv6 one still has its entry.
	st.held[ClassAlias] = []replica.Entry{{Class: ClassAlias, Key: "ld_blocked_v4|192.0.2.9", Expires: exp}, {Class: ClassAlias, Key: "ld_blocked_v6|2001:db8::9", Expires: exp}}
	nft.sets["ld_blocked_v4"] = nil
	nft.sets["ld_blocked_v6"] = []string{`{"elem":{"val":"2001:db8::9","timeout":3600,"expires":600}}`}
	w.s.Poll(ctx)
	if !slices.Equal(nft.added, []string{"add element inet flintwall ld_blocked_v4 { 192.0.2.9 timeout 600s }"}) {
		t.Errorf("after a reload: %v", nft.added)
	}
	if got := st.take(); len(got) != 0 {
		t.Errorf("the standby sent %v", got)
	}
	// Lease files.
	v, _ := json.Marshal(wanValue{Iface: "wan0", Family: 6, At: w.now, Data: []byte("v6")})
	if err := lease.Put(ctx, replica.Entry{Class: ClassWANLease, Key: "6/wan0", Value: v}); err != nil {
		t.Fatal(err)
	}
	if err := lease.Delete(ctx, replica.Entry{Class: ClassWANLease, Key: "4/wan0"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"4/wan1", "4/../../etc/x", "6/lan0"} {
		if err := lease.Put(ctx, replica.Entry{Class: ClassWANLease, Key: bad, Value: v}); err == nil {
			t.Errorf("a lease for %q was taken", bad)
		}
	}
	if !slices.Equal(wan.put, []string{"put 6/wan0 v6 12:00:00", "remove 4/wan0"}) {
		t.Errorf("lease files: %v", wan.put)
	}
}

// The peer's alias entries go into the sets a few nft commands at a time, not one process for
// each. 3,000 entries (half IPv4, half IPv6) are a handful of calls and every address is in exactly one
// of them; a bad key in the run is reported and the rest still go in; the poll's re-add after a reload
// is the same. Before the fix this was 3,000 calls.
func TestStreamIntoTheStandbyIsBatched(t *testing.T) {
	w, st, _, nft := streamWorld(t)
	ctx := context.Background()
	alias := st.sinks[ClassAlias].(replica.BatchSink)
	exp := w.now.Add(10 * time.Minute)
	want := map[string]bool{}
	var es []replica.Entry
	for i := 0; i < 3000; i++ {
		var key, addr string
		if i%2 == 0 {
			addr = fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
			key = "ld_blocked_v4|" + addr
		} else {
			addr = fmt.Sprintf("2001:db8:%x::%x", i>>8, i&255)
			key = "ld_blocked_v6|" + addr
		}
		want[netip.MustParseAddr(addr).String()] = true
		es = append(es, replica.Entry{Class: ClassAlias, Key: key, Expires: exp})
	}
	bad := replica.Entry{Class: ClassAlias, Key: "ld_blocked_v4|2001:db8::9"}
	err := alias.PutAll(ctx, append([]replica.Entry{bad}, es...))
	if err == nil {
		t.Error("a key of the wrong family in the run wasn't reported")
	}
	if len(nft.added) > 8 {
		t.Errorf("%d nft calls for 3000 entries", len(nft.added))
	}
	got := map[string]int{}
	for _, c := range nft.added {
		if !strings.HasPrefix(c, "add element inet flintwall ld_blocked_v") || !strings.Contains(c, " timeout 600s") {
			t.Fatalf("unexpected command %.80s", c)
		}
		inner := c[strings.Index(c, "{")+1 : strings.LastIndex(c, "}")]
		for _, el := range strings.Split(inner, ",") {
			a := strings.Fields(el)[0]
			got[a]++
			if (strings.Contains(c, "ld_blocked_v4") && strings.Contains(a, ":")) || (strings.Contains(c, "ld_blocked_v6") && !strings.Contains(a, ":")) {
				t.Errorf("%s went into the wrong family's set", a)
			}
		}
	}
	for a := range want {
		if got[a] != 1 {
			t.Fatalf("%s was added %d times", a, got[a])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d addresses added, want %d", len(got), len(want))
	}
	// After a reload emptied both sets, the poll puts the lot back in a few calls.
	nft.added = nil
	st.held[ClassAlias] = es
	nft.sets["ld_blocked_v4"], nft.sets["ld_blocked_v6"] = nil, nil
	w.s.Poll(ctx)
	if len(nft.added) == 0 || len(nft.added) > 8 {
		t.Errorf("the re-add took %d calls", len(nft.added))
	}
}

// Removals go as destroy, a few calls for a run. An nft that doesn't know destroy gets a delete for
// each entry (the control: every entry is still removed), and any other failure is reported once for the
// chunk and does not become a call for each entry.
func TestStreamRemovalsAreBatched(t *testing.T) {
	for _, noDestroy := range []bool{false, true} {
		_, st, _, nft := streamWorld(t)
		nft.noDestroy = noDestroy
		var es []replica.Entry
		for i := 0; i < 600; i++ {
			es = append(es, replica.Entry{Class: ClassAlias, Key: fmt.Sprintf("ld_blocked_v6|2001:db8::%x", i+1), Deleted: true})
		}
		if err := st.sinks[ClassAlias].(replica.BatchSink).DeleteAll(context.Background(), es); err != nil {
			t.Fatal(err)
		}
		destroys, deletes := 0, 0
		for _, c := range nft.added {
			switch {
			case strings.HasPrefix(c, "destroy "):
				destroys++
			case strings.HasPrefix(c, "delete "):
				deletes++
			}
		}
		if !noDestroy && (destroys != 2 || deletes != 0) {
			t.Errorf("destroy %d, delete %d; want 2 destroys (600 entries, chunks of 512)", destroys, deletes)
		}
		if noDestroy && deletes != 600 {
			t.Errorf("without destroy: %d deletes, want 600", deletes)
		}
	}
}

// A-4603: with no pair configured, the sets rules add to are not listed every 5 s, as nothing would be
// sent or put back; with a pair (the control) they are, on the same poll.
func TestStreamListsNoSetsWithNoPair(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		rows hatest.Rows
		want bool
	}{{"no pair", hatest.Rows{}, false}, {"a pair", hatest.Pair(), true}} {
		w := newWorld(t, t.TempDir())
		w.commit(t, c.rows.Effective(t))
		st, wan, nft := newFakeStream(), &fakeWAN{files: map[string]wanValue{}}, &fakeNft{sets: map[string][]string{"ld_blocked_v4": {`"192.0.2.9"`}, "ld_blocked_v6": {`"2001:db8::9"`}}}
		listed := 0
		w.s.o.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "nft" && len(args) > 1 && args[1] == "list" {
				listed++
			}
			return nft.exec(ctx, name, args...)
		}
		w.s.SetStream(st, wan, "nft")
		w.advance(streamEvery)
		w.s.Poll(ctx)
		if got := listed > 0; got != c.want {
			t.Errorf("%s: the sets were listed %d times", c.name, listed)
		}
	}
}
