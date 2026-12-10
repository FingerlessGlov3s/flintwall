package fw

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// aliasLab is a host alias with one entry row naming a host, a resolver the test controls and a clock it
// moves, as the three tests below need.
type aliasLab struct {
	t     *testing.T
	root  string
	now   atomic.Int64
	fail  atomic.Bool
	hosts atomic.Value // map[string]string: the IPv4 each name answers with; the IPv6 is 2001:db8::<last octet>
}

func newAliasLab(t *testing.T) *aliasLab {
	l := &aliasLab{t: t, root: t.TempDir()}
	l.now.Store(time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC).UnixNano())
	l.hosts.Store(map[string]string{})
	return l
}

func (l *aliasLab) clock() time.Time { return time.Unix(0, l.now.Load()).UTC() }
func (l *aliasLab) advance(d time.Duration) { l.now.Add(int64(d)) }

func (l *aliasLab) lookup(_ context.Context, network, host string) ([]netip.Addr, error) {
	if l.fail.Load() {
		return nil, errors.New("no resolver")
	}
	last, ok := l.hosts.Load().(map[string]string)[host]
	if !ok {
		return nil, errors.New("no such name")
	}
	if network == "ip4" {
		return []netip.Addr{netip.MustParseAddr("192.0.2." + last)}, nil
	}
	return []netip.Addr{netip.MustParseAddr("2001:db8::" + last)}, nil
}

func (l *aliasLab) open() *Firewall {
	f, err := New(Options{Root: l.root, Lookup: l.lookup, Now: l.clock})
	if err != nil {
		l.t.Fatal(err)
	}
	f.Aliases.retry = time.Millisecond
	return f
}

func (l *aliasLab) config(host string, extra map[string]any) *schema.Effective {
	row := map[string]any{"alias": "blocked", "address": host}
	for k, v := range extra {
		row[k] = v
	}
	return effectiveOf(l.t, map[string][]map[string]any{
		fwschema.ZonePath:  {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
		fwschema.AliasPath: {{"name": "blocked", "type": "host"}},
		fwschema.EntryPath: {row},
	})
}

// pass runs refresh passes, a minute apart on the test's clock, until stop says so (up to 40 passes).
func (l *aliasLab) pass(f *Firewall, e *schema.Effective, stop func() bool) bool {
	for i := 0; i < 40; i++ {
		f.Aliases.Refresh(context.Background(), e.Config, func() {})
		time.Sleep(15 * time.Millisecond)
		if stop() {
			return true
		}
		l.advance(time.Minute)
	}
	return stop()
}

func contentsOf(f *Firewall, e *schema.Effective) (v4, v6 []string) {
	a, b := f.Aliases.Contents(e.Config, "blocked")
	for _, r := range a {
		v4 = append(v4, r.First.String())
	}
	for _, r := range b {
		v6 = append(v6, r.First.String())
	}
	return
}

// A name whose kept answer ran out reads as unanswered after a restart too: the alias is
// unavailable, not available and empty. The control is the same alias before the answer ran out.
func TestHostnameKeptAnswerRunOutStaysUnresolvedAcrossARestart(t *testing.T) {
	l := newAliasLab(t)
	l.hosts.Store(map[string]string{"kept.example.test": "7"})
	e := l.config("kept.example.test", map[string]any{"fqdn-keep-on-failure": "0s", "fqdn-min-ttl": "1s"})
	f := l.open()
	if !l.pass(f, e, func() bool { v4, v6 := contentsOf(f, e); return len(v4) == 1 && len(v6) == 1 }) {
		t.Fatal("the name never resolved")
	}
	if st := f.Aliases.State(e.Config, "blocked"); st.Unavailable {
		t.Fatalf("control: an answered name is unavailable: %+v", st)
	}
	l.fail.Store(true)
	if !l.pass(f, e, func() bool { return f.Aliases.State(e.Config, "blocked").Unavailable }) {
		t.Fatal("the answer never ran out")
	}
	f2 := l.open() // a restart, the resolver still down
	if st := f2.Aliases.State(e.Config, "blocked"); !st.Unavailable || len(st.Unresolved) != 1 {
		t.Errorf("after a restart the name whose answer ran out reads as answered with nothing: %+v", st)
	}
}

// An entry row changed to another name uses none of the old name's addresses at once, and the
// new name is looked up on the next pass, not at the old name's next lookup. The control: before the
// change the row's addresses are the old name's.
func TestEntryRowChangedToAnotherNameDropsTheOldAnswerAtOnce(t *testing.T) {
	l := newAliasLab(t)
	l.hosts.Store(map[string]string{"old.example.test": "7", "new.example.test": "8"})
	e := l.config("old.example.test", map[string]any{"fqdn-min-ttl": "24h"})
	f := l.open()
	if !l.pass(f, e, func() bool { v4, _ := contentsOf(f, e); return len(v4) == 1 }) {
		t.Fatal("the name never resolved")
	}
	if v4, v6 := contentsOf(f, e); v4[0] != "192.0.2.7" || v6[0] != "2001:db8::7" {
		t.Fatalf("control: %v %v", v4, v6)
	}
	var id string
	for _, r := range e.Config.Rows(fwschema.EntryPath) {
		id = r.ID
	}
	row, _ := e.Config.Row(fwschema.EntryPath, id)
	v, err := e.Registry.Object(fwschema.EntryPath).Field("address").Type.Normalize("new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	b := e.Config.Edit()
	b.Put(fwschema.EntryPath, row.With("address", v))
	e2 := &schema.Effective{Registry: e.Registry, Config: b.Done(), IDs: e.IDs}
	if v4, v6 := contentsOf(f, e2); len(v4)+len(v6) != 0 {
		t.Errorf("the new name holds the old name's addresses: %v %v", v4, v6)
	}
	// One pass later (not the old name's 24 hour wait) the new name has been looked up.
	f.Aliases.Refresh(context.Background(), e2.Config, func() {})
	if !l.pass(f, e2, func() bool { v4, _ := contentsOf(f, e2); return len(v4) == 1 }) {
		t.Fatal("the new name was not looked up")
	}
	if v4, _ := contentsOf(f, e2); v4[0] != "192.0.2.8" {
		t.Errorf("the new name's answer: %v", v4)
	}
}

// Status reads of one listing share one held view, so listing rows does not build it (and
// empty the alias cache) for each row. The control: with a published row the view is a new config, and
// another Effective gets its own.
func TestHeldViewIsBuiltOncePerEffective(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	l := newAliasLab(t)
	e := l.config("a.example.test", nil)
	var id string
	for _, r := range e.Config.Rows(fwschema.EntryPath) {
		id = r.ID
	}
	row, _ := e.Config.Row(fwschema.EntryPath, id)
	e.Managed.Rows = map[schema.RowKey]schema.Row{{Path: fwschema.EntryPath, ID: id}: row.With("disabled", schema.Bool.Example())}
	lst := &fwListing{s: f}
	a, b := lst.config(e), lst.config(e)
	if a == e.Config {
		t.Fatal("control: a managed row should make a held view of its own")
	}
	if a != b {
		t.Error("the held view was built again for the same Effective")
	}
	e2 := l.config("a.example.test", nil)
	e2.Managed = e.Managed
	if lst.config(e2) == a {
		t.Error("another Effective got the first one's held view")
	}
}

// Two status listings at once, each with an Effective of its own, build the held view once
// each, however their rows interleave. With a one-entry cache in the firewall, each row took it from the
// other listing: here about 40 builds for 2 listings of 20 rows. The control is one listing alone.
func TestTwoListingsAtOnceBuildTheHeldViewOnceEach(t *testing.T) {
	f, e, _ := listingRig(t, 3, 20, 0)
	var id string
	for _, r := range e.Config.Rows(fwschema.RulePath) {
		id = r.ID
	}
	row, _ := e.Config.Row(fwschema.RulePath, id)
	e.Managed.Rows = map[schema.RowKey]schema.Row{{Path: fwschema.RulePath, ID: id}: row.With("disabled", schema.Bool.Example())}
	e2 := *e
	rows1, rows2 := e.Rows(fwschema.RulePath), e2.Rows(fwschema.RulePath)
	if len(rows1) < 20 || len(rows1) != len(rows2) {
		t.Fatalf("%d and %d rows", len(rows1), len(rows2))
	}
	l1, l2 := &fwListing{s: f}, &fwListing{s: f}
	ctx := context.Background()
	for i := range rows1 {
		if _, err := f.rowStatusIn(ctx, rows1[i], l1); err != nil {
			t.Fatal(err)
		}
		if _, err := f.rowStatusIn(ctx, rows2[i], l2); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.heldBuilds.Load(); n != 2 {
		t.Errorf("two interleaved listings built the held view %d times, want 2", n)
	}
	before := f.heldBuilds.Load()
	f.StatusRows(ctx, fwschema.RulePath, rows1)
	if n := f.heldBuilds.Load() - before; n != 1 {
		t.Errorf("a listing alone built the held view %d times, want 1", n)
	}
}
