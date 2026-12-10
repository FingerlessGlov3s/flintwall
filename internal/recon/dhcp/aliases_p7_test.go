package dhcp

import (
	"io"
	"log/slog"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// expiringSink holds alias entries the way the firewall's aliases do: an entry has the end it was
// last added with, and is gone once the clock passes it (an independent model of Refresh).
type expiringSink struct {
	now     func() time.Time
	entries map[string]time.Time // "owner|alias|address" -> end
}

func (e *expiringSink) AddDynamic(alias, address, owner string, timeout time.Duration) {
	e.entries[owner+"|"+alias+"|"+address] = e.now().Add(timeout)
}
func (e *expiringSink) FlushOwner(owner string) int {
	n := 0
	for k := range e.entries {
		if strings.HasPrefix(k, owner+"|") {
			delete(e.entries, k)
			n++
		}
	}
	return n
}
func (e *expiringSink) live() []string {
	var out []string
	for k, end := range e.entries {
		if e.now().Before(end) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func aliasRig(t *testing.T) (*Subsystem, *expiringSink, *time.Time) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	rt := wan.New(effective(t, nil).Registry, log, now)
	cl, err := NewClients(rt, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	sink := &expiringSink{now: now, entries: map[string]time.Time{}}
	s := &Subsystem{Clients: cl, aliases: sink, rt: rt}
	s.last = Desired{Instances: map[string]Instance{
		Key("wan0", 6): {Key: Key("wan0", 6), Iface: "wan0", Fam: 6, Aliases: []string{"delegated"}},
	}}
	return s, sink, &clock
}

// A renewal moves the end of the valid lifetime, and the alias entry follows it. Without
// that the entry lapsed at the end of the first lifetime while the delegation was held. The control
// is a delegation that is not renewed, whose entry does lapse with it.
func TestRenewedDelegationStaysInItsAliases(t *testing.T) {
	for _, renew := range []bool{true, false} {
		s, sink, clock := aliasRig(t)
		bind := func() {
			s.Clients.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)}) // valid 7200
		}
		bind()
		s.syncAliases(*clock)
		if got := sink.live(); len(got) != 1 {
			t.Fatalf("renew=%v: right after the bind the alias holds %v", renew, got)
		}
		// Five hours, a renewal on every hour when renewing.
		for h := 1; h <= 5; h++ {
			*clock = clock.Add(time.Hour)
			if renew {
				bind()
			}
			s.syncAliases(*clock)
		}
		got := sink.live()
		if renew && len(got) != 1 {
			t.Errorf("renewed hourly: the delegation is held, but the alias holds %v", got)
		}
		if !renew && len(got) != 0 {
			t.Errorf("not renewed: the delegation ended two hours in, but the alias holds %v", got)
		}
	}
}

// A client that leaves the config takes its entries with it at once. Control: the client
// kept keeps them.
func TestRemovedClientsAliasEntriesGoAtOnce(t *testing.T) {
	s, sink, clock := aliasRig(t)
	s.Clients.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
	s.syncAliases(*clock)
	s.syncAliases(*clock)
	if len(sink.live()) != 1 {
		t.Fatalf("control: the kept client's entry is missing: %v", sink.live())
	}
	s.last = Desired{}
	s.syncAliases(*clock)
	if got := sink.live(); len(got) != 0 {
		t.Errorf("the client is gone and its entries stay: %v", got)
	}
}

// A renewal that carries an address and no usable prefix leaves the held delegation as it
// is, with the end it had, and the lease does not lose it. The control is a reply with another good
// prefix, which replaces it and moves the old one to the deprecated list.
func TestAReplyWithNoPrefixKeepsTheHeldDelegation(t *testing.T) {
	s, _, clock := aliasRig(t)
	key := Key("wan0", 6)
	s.Clients.Hook(hook.Message{Owner: key, Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
	first, _ := s.Clients.Snapshot(key)
	_, wantEnd := first.L6.PrefixEnds()
	*clock = clock.Add(30 * time.Minute)
	s.Clients.Hook(hook.Message{Owner: key, Env: reply6("2001:db8:ff::5", "", 0)})
	cl, _ := s.Clients.Snapshot(key)
	if cl.L6 == nil || cl.L6.Prefix.String() != "2001:db8:100::/56" {
		t.Fatalf("the held delegation is gone after a reply with no prefix: %+v", cl.L6)
	}
	if _, end := cl.L6.PrefixEnds(); !end.Equal(wantEnd) {
		t.Errorf("the held prefix's valid lifetime now ends %v, want the original %v", end, wantEnd)
	}
	if len(cl.Previous) != 0 {
		t.Errorf("a kept prefix is on the deprecated list: %v", cl.Previous)
	}
	// Control: another good prefix replaces it.
	s.Clients.Hook(hook.Message{Owner: key, Env: reply6("2001:db8:ff::5", "2001:db8:200::", 56)})
	cl, _ = s.Clients.Snapshot(key)
	if cl.L6.Prefix.String() != "2001:db8:200::/56" || len(cl.Previous) != 1 || cl.Previous[0].Prefix.String() != "2001:db8:100::/56" {
		t.Errorf("a new prefix did not replace the old one into Previous: %v %v", cl.L6.Prefix, cl.Previous)
	}
}

// opSink records each call, so a step that empties the alias is seen even when the entry is back
// when the call ends.
type opSink struct {
	expiringSink
	ops []string
}

func (o *opSink) AddDynamic(alias, address, owner string, timeout time.Duration) {
	o.ops = append(o.ops, "add "+alias+" "+address)
	o.expiringSink.AddDynamic(alias, address, owner, timeout)
}
func (o *opSink) FlushOwner(owner string) int {
	o.ops = append(o.ops, "flush")
	return o.expiringSink.FlushOwner(owner)
}

// A renewal that moves only the end replaces the entry in place and never flushes, so the alias
// is never without the prefix between two steps. The control is a renewal with another prefix, which does
// flush the old one and add the new. IPv6.
func TestARenewalReplacesTheAliasEntryInPlace(t *testing.T) {
	s, base, clock := aliasRig(t)
	sink := &opSink{expiringSink: *base}
	sink.expiringSink.now = func() time.Time { return *clock }
	s.aliases = sink
	key := Key("wan0", 6)
	bind := func(prefix string) {
		s.Clients.Hook(hook.Message{Owner: key, Env: reply6("2001:db8:ff::5", prefix, 56)})
	}
	bind("2001:db8:100::")
	s.syncAliases(*clock)
	if got := strings.Join(sink.ops, ","); got != "flush,add delegated 2001:db8:100::/56" && got != "add delegated 2001:db8:100::/56" {
		t.Fatalf("the first sync did %q", got)
	}
	sink.ops = nil
	*clock = clock.Add(time.Hour)
	bind("2001:db8:100::")
	s.syncAliases(*clock)
	if got := strings.Join(sink.ops, ","); got != "add delegated 2001:db8:100::/56" {
		t.Errorf("a renewal of the same prefix did %q, want one add and no flush", got)
	}
	if len(sink.live()) != 1 {
		t.Errorf("the alias holds %v", sink.live())
	}
	sink.ops = nil
	*clock = clock.Add(time.Hour)
	bind("2001:db8:200::")
	s.syncAliases(*clock)
	if got := strings.Join(sink.ops, ","); got != "flush,add delegated 2001:db8:200::/56" {
		t.Errorf("a renewal with another prefix did %q, want a flush and an add", got)
	}
}
