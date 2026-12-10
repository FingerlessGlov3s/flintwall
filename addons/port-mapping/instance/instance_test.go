package instance

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

type fakeBox struct {
	entries    map[string]table.Mapping
	n          int
	refuse     bool // Publish refuses the port
	transient  bool // Publish fails for a reason that is not the port
	noWithdraw bool // Withdraw fails (rate limited, busy)
	announced  int
	last       Report
}

func (b *fakeBox) Publish(_ context.Context, m table.Mapping) (string, error) {
	if b.transient {
		return "", errors.New("write-rate")
	}
	if b.refuse {
		return "", PortRefused{errors.New("conflict")}
	}
	b.n++
	id := fmt.Sprint("E", b.n)
	b.entries[id] = m
	return id, nil
}
func (b *fakeBox) Withdraw(_ context.Context, id string) error {
	if b.noWithdraw {
		return errors.New("write-rate")
	}
	delete(b.entries, id)
	return nil
}
func (b *fakeBox) Announce()                          { b.announced++ }
func (b *fakeBox) Report(_ context.Context, r Report) { b.last = r }

var (
	dev  = netip.MustParseAddr("192.0.2.20")
	dev6 = netip.MustParseAddr("2001:db8:1::20")
	wan  = netip.MustParseAddr("203.0.113.1")
)

func setup(now *time.Time, st State) (*Instance, *fakeBox) {
	s := table.Defaults()
	s.IPv6Pinholes = true
	s.Served = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	b := &fakeBox{entries: map[string]table.Mapping{}}
	return New(s, false, "c1", b, st, func() time.Time { return *now }), b
}

func req(src netip.Addr, port uint16, life time.Duration) table.Request {
	return table.Request{Proto: "tcp", Source: src, Internal: src, InternalPort: port, Lifetime: life}
}

// A mapping is published once, refreshed without publishing again, and withdrawn on delete; a
// pinhole too; one the box refuses is refused to the device and its port counted as taken.
func TestPublishing(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	in.Step(context.Background(), wan, []netip.Addr{dev, dev6}, nil)
	if _, c := in.Map(req(dev, 6881, time.Hour)); c != table.OK || len(b.entries) != 1 {
		t.Fatalf("%v %v", c, b.entries)
	}
	in.Map(req(dev, 6881, time.Hour))
	if b.n != 1 {
		t.Fatal("a refresh published again")
	}
	in.Map(req(dev6, 8443, time.Hour))
	if len(b.entries) != 2 {
		t.Fatalf("pinhole: %v", b.entries)
	}
	in.Step(context.Background(), wan, []netip.Addr{dev, dev6}, nil)
	if b.last.Mappings != 1 || b.last.Pinholes != 1 || b.last.State != "serving" {
		t.Fatalf("report %+v", b.last)
	}
	in.Map(req(dev, 6881, 0))
	if len(b.entries) != 1 {
		t.Fatalf("delete: %v", b.entries)
	}
	b.refuse = true
	if _, c := in.Map(req(dev, 7000, time.Hour)); c != table.CannotProvide {
		t.Fatalf("refused by the box: %v", c)
	}
	b.refuse = false
	if m, c := in.Map(req(dev, 7000, time.Hour)); c != table.OK || m.ExternalPort == 7000 {
		t.Fatalf("after a refusal the port is taken: %v %d", c, m.ExternalPort)
	}
}

// A new WAN address starts a new epoch and announces; the same address again doesn't. A private
// one is refused; no address at all too.
func TestEpochAndExternal(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	in.Step(context.Background(), wan, nil, nil)
	now = now.Add(time.Hour)
	in.Step(context.Background(), wan, nil, nil)
	if in.Epoch() != 3600 || b.announced != 0 {
		t.Fatalf("epoch %d, announced %d", in.Epoch(), b.announced)
	}
	in.Step(context.Background(), netip.MustParseAddr("203.0.113.2"), nil, nil)
	if in.Epoch() != 0 || b.announced != 1 {
		t.Fatalf("after a change: epoch %d, announced %d", in.Epoch(), b.announced)
	}
	in.Step(context.Background(), netip.MustParseAddr("100.64.0.5"), nil, nil)
	if _, c := in.External(); c != table.NetworkFailure || b.last.State != "private-external" {
		t.Fatalf("private: %v %+v", c, b.last)
	}
	in.Step(context.Background(), netip.Addr{}, nil, nil)
	if _, c := in.External(); c != table.NetworkFailure || b.last.State != "no-external-address" {
		t.Fatalf("none: %v %+v", c, b.last)
	}
}

// Expiry and a device gone withdraw entries; a restart from saved state keeps mappings and epoch;
// Release withdraws everything.
func TestExpiryRestartRelease(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	var saved State
	in.Changed = func(s State) { saved = s }
	in.Step(context.Background(), wan, []netip.Addr{dev}, nil)
	in.Map(req(dev, 6881, 150*time.Second))
	in.Map(req(dev, 6882, time.Hour))
	now = now.Add(3 * time.Minute)
	in.Step(context.Background(), wan, []netip.Addr{dev}, nil)
	if len(b.entries) != 1 {
		t.Fatalf("expiry: %v", b.entries)
	}
	in2, _ := setup(&now, saved)
	in2.box = b
	if len(in2.tbl.Mappings) != 1 || in2.Epoch() != 180 {
		t.Fatalf("restart: %d mappings, epoch %d", len(in2.tbl.Mappings), in2.Epoch())
	}
	in2.Release(context.Background())
	if len(b.entries) != 0 {
		t.Fatalf("release: %v", b.entries)
	}
}

// With the neighbour table not known (the event connection down), a device isn't counted gone;
// once it's known and the device isn't in it for stale-after, its mapping goes.
func TestStaleNeedsTheNeighbourTable(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	in.Step(context.Background(), wan, nil, nil)
	in.Map(req(dev, 6881, time.Hour))
	for i := 0; i < 3; i++ {
		now = now.Add(6 * time.Minute)
		in.Step(context.Background(), wan, nil, nil)
	}
	if len(b.entries) != 1 {
		t.Fatal("a mapping went with the neighbour table unknown")
	}
	for i := 0; i < 2; i++ {
		now = now.Add(6 * time.Minute)
		in.Step(context.Background(), wan, []netip.Addr{}, nil)
	}
	if len(b.entries) != 0 {
		t.Fatal("a device gone from the neighbour table kept its mapping")
	}
}

// A withdraw the box refuses is not forgotten: the entry is owed, kept across a restart, retried at
// each step until it goes, and counted against the total meanwhile. The control is a withdraw that
// succeeds straight away, which owes nothing.
func TestRefusedWithdrawIsRetried(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	var saved State
	in.Changed = func(s State) { saved = s }
	ctx := context.Background()
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	in.Map(req(dev, 6881, time.Hour))
	in.Map(req(dev6, 8443, time.Hour))
	in.Map(req(dev, 6881, 0)) // control: accepted
	if len(b.entries) != 1 || len(in.State().Owed) != 0 {
		t.Fatalf("control: entries %v owed %v", b.entries, in.State().Owed)
	}
	b.noWithdraw = true
	in.Map(req(dev6, 8443, 0)) // refused: the entry stays in the box
	if len(b.entries) != 1 || len(in.State().Owed) != 1 || len(saved.Owed) != 1 {
		t.Fatalf("a refused withdraw was forgotten: entries %v owed %v saved %v", b.entries, in.State().Owed, saved.Owed)
	}
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if len(b.entries) != 1 || !strings.Contains(b.last.Message, "could not be withdrawn") {
		t.Fatalf("still refused: %v %+v", b.entries, b.last)
	}
	// A restart from the saved state still owes it.
	in2, _ := setup(&now, saved)
	in2.box = b
	b.noWithdraw = false
	in2.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if len(b.entries) != 0 || len(in2.State().Owed) != 0 {
		t.Fatalf("the owed withdraw was not retried: %v %v", b.entries, in2.State().Owed)
	}
}

// What is owed counts against max-total, so a refused withdraw does not make room.
func TestOwedCountsAgainstTotal(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	in.Settings(func(s *table.Settings) { s.MaxTotal = 2 })
	in.Step(context.Background(), wan, []netip.Addr{dev}, nil)
	in.Map(req(dev, 6881, time.Hour))
	in.Map(req(dev, 6882, time.Hour))
	b.noWithdraw = true
	in.Map(req(dev, 6881, 0))
	b.noWithdraw = false
	if _, c := in.Map(req(dev, 6883, time.Hour)); c != table.NoResources {
		t.Fatalf("an owed entry made room: %v", c)
	}
	in.Step(context.Background(), wan, []netip.Addr{dev}, nil)
	if _, c := in.Map(req(dev, 6883, time.Hour)); c != table.OK {
		t.Fatalf("after the retry: %v", c)
	}
}

// A publish the box refuses for a reason that is not the port (a rate limit) does not mark the port
// taken; one it refuses for the port does. IPv6 pinholes take the same path.
func TestTransientRefusalLeavesThePortFree(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setup(&now, State{})
	in.Step(context.Background(), wan, []netip.Addr{dev, dev6}, nil)
	b.transient = true
	if _, c := in.Map(req(dev, 7000, time.Hour)); c != table.NoResources {
		t.Fatalf("transient: %v", c)
	}
	if _, c := in.Map(req(dev6, 7001, time.Hour)); c != table.NoResources {
		t.Fatalf("transient v6: %v", c)
	}
	b.transient = false
	if m, c := in.Map(req(dev, 7000, time.Hour)); c != table.OK || m.ExternalPort != 7000 {
		t.Fatalf("the port was marked taken by a rate refusal: %v %d", c, m.ExternalPort)
	}
	if m, c := in.Map(req(dev6, 7001, time.Hour)); c != table.OK || m.ExternalPort != 7001 {
		t.Fatalf("v6: %v %d", c, m.ExternalPort)
	}
	// Control: a refusal about the port does mark it.
	b.refuse = true
	in.Map(req(dev, 7100, time.Hour))
	b.refuse = false
	if m, _ := in.Map(req(dev, 7100, time.Hour)); m.ExternalPort == 7100 {
		t.Fatal("a refusal about the port left it free")
	}
}

// clashBox is the core's own rule for the port map: a second entry for a port in the map is refused
// as the port's (E-FW-56), whoever holds the first. It is the independent policy for the tests below.
type clashBox struct{ fakeBox }

func (b *clashBox) Publish(ctx context.Context, m table.Mapping) (string, error) {
	for _, e := range b.entries {
		if e.Proto == m.Proto && e.ExternalPort == m.ExternalPort {
			return "", PortRefused{errors.New("taken")}
		}
	}
	return b.fakeBox.Publish(ctx, m)
}

func setupClash(now *time.Time) (*Instance, *clashBox) {
	in, fb := setup(now, State{})
	b := &clashBox{fakeBox: *fb}
	b.entries = map[string]table.Mapping{}
	in.box = b
	return in, b
}

// A withdraw the box refused (the addon's write rate spent) leaves the entry in the port map; a device
// asking for the same port then meets the addon's own entry. That is not the port's refusal: the port
// is free once the owed withdraw goes, for both families, and the request itself is served by retrying
// the withdraw first.
func TestOwnOwedEntryIsNotThePortsRefusal(t *testing.T) {
	for _, d := range []netip.Addr{dev, dev6} {
		now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
		in, b := setupClash(&now)
		ctx := context.Background()
		in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
		other := netip.MustParseAddr("192.0.2.21")
		if d.Is6() {
			other = netip.MustParseAddr("2001:db8:1::21")
		}
		in.Step(ctx, wan, []netip.Addr{dev, dev6, other}, nil)
		if m, c := in.Map(req(d, 6881, time.Hour)); c != table.OK || m.ExternalPort != 6881 {
			t.Fatalf("%v: first map %v %d", d, c, m.ExternalPort)
		}
		b.noWithdraw = true
		in.Map(req(d, 6881, 0)) // the withdraw meets an empty bucket and is owed
		if len(in.State().Owed) != 1 {
			t.Fatalf("%v: owed %v", d, in.State().Owed)
		}
		// Still refusing: the second device is not served now, but the port must not be burned.
		if _, c := in.Map(req(other, 6881, time.Hour)); c == table.OK {
			t.Fatalf("%v: served while the entry is still in the map", d)
		}
		b.noWithdraw = false
		if m, c := in.Map(req(other, 6881, time.Hour)); c != table.OK || m.ExternalPort != 6881 {
			t.Fatalf("%v: the port stayed taken after the owed withdraw could go: %v %d", d, c, m.ExternalPort)
		}
		if len(in.State().Owed) != 0 {
			t.Fatalf("%v: still owed %v", d, in.State().Owed)
		}
	}
}

// A refusal for a clash with an entry that is not the instance's (an operator's static entry) is the
// port's, and holds; it ends after a while, and at once when the instance's own withdraw goes through,
// so a static entry the operator removes frees the port. Controls: before the end it holds, and a
// port taken by the settings (the box's own listener) never expires.
func TestRefusedPortIsFreedWhenTheReasonGoes(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setupClash(&now)
	ctx := context.Background()
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	in.Settings(func(s *table.Settings) { s.Taken = map[string]bool{"tcp/22": true} })
	b.entries["S1"] = table.Mapping{Proto: "tcp", ExternalPort: 7200}
	if _, c := in.Map(req(dev, 7200, time.Hour)); c != table.CannotProvide {
		t.Fatalf("refusal: %v", c)
	}
	if m, _ := in.Map(req(dev6, 7200, time.Hour)); m.ExternalPort == 7200 {
		t.Fatal("control: the refused port was offered at once")
	}
	delete(b.entries, "S1") // the operator removes the static entry
	now = now.Add(RefusalHold + time.Second)
	if m, c := in.Map(req(dev6, 7200, time.Hour)); c != table.OK || m.ExternalPort != 7200 {
		t.Fatalf("the port stayed refused after the reason went: %v %d", c, m.ExternalPort)
	}
	if m, _ := in.Map(req(dev, 22, time.Hour)); m.ExternalPort == 22 {
		t.Fatal("a port taken by the settings was freed")
	}
}

// The two ends of a refusal the test above does not reach. With the reason gone (the static entry
// removed) and the clock still inside the hold, the port stays refused, which is the hold. And with the clock
// inside the hold, a withdraw of the instance's own that goes through frees the port at once. The controls are
// each other: the first holds until the second frees it.
func TestRefusedPortHoldsUntilTheEndOrAWithdrawGoesThrough(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	in, b := setupClash(&now)
	ctx := context.Background()
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	b.entries["S1"] = table.Mapping{Proto: "tcp", ExternalPort: 7200}
	if _, c := in.Map(req(dev, 7200, time.Hour)); c != table.CannotProvide {
		t.Fatalf("refusal: %v", c)
	}
	delete(b.entries, "S1") // the reason is gone, and the clock is still inside the hold
	now = now.Add(RefusalHold / 2)
	if m, _ := in.Map(req(dev6, 7200, time.Hour)); m.ExternalPort == 7200 {
		t.Fatal("the port was offered inside the hold with nothing but the reason gone")
	}
	// A withdraw of the instance's own goes through, still inside the hold.
	if m, c := in.Map(req(dev6, 6881, time.Hour)); c != table.OK || m.ExternalPort != 6881 {
		t.Fatalf("an ordinary mapping: %v %d", c, m.ExternalPort)
	}
	in.Map(req(dev6, 6881, 0))
	if m, c := in.Map(req(dev6, 7200, time.Hour)); c != table.OK || m.ExternalPort != 7200 {
		t.Errorf("a withdraw went through and the port is still held: %v %d", c, m.ExternalPort)
	}
}

// Mappings and an epoch read back from a state saved while the clock was ahead end within the
// longest lifetime from now, not when the clock catches up; a mapping inside it keeps its own end (the
// control).
func TestSavedStateFromAClockThatWasAhead(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ahead := now.Add(2 * 365 * 24 * time.Hour)
	s := table.Defaults()
	st := State{EpochStart: ahead, Mappings: map[string]*table.Mapping{
		"udp 192.0.2.20:1":       {Proto: "udp", Internal: dev, InternalPort: 1, ExternalPort: 1, Expires: ahead},
		"udp [2001:db8:1::20]:2": {Proto: "udp", Internal: dev6, InternalPort: 2, ExternalPort: 2, Expires: ahead},
		"udp 192.0.2.20:3":       {Proto: "udp", Internal: dev, InternalPort: 3, ExternalPort: 3, Expires: now.Add(time.Minute)},
	}}
	in := New(s, false, "c", &fakeBox{}, st, func() time.Time { return now })
	for k, m := range in.State().Mappings {
		want := now.Add(s.MaxLifetime)
		if k == "udp 192.0.2.20:3" {
			want = now.Add(time.Minute)
		}
		if !m.Expires.Equal(want) {
			t.Errorf("%s ends %v, want %v", k, m.Expires, want)
		}
	}
	if in.Epoch() != 0 {
		t.Errorf("the epoch is %d seconds, from a start that was in the future", in.Epoch())
	}
}

// The standby box of a pair makes no entry and says so, for IPv4 mappings and IPv6 pinholes alike; a
// delete is still taken. Going passive withdraws what the box held; becoming active again makes a new
// epoch and announces it, and mappings work (the control: the same requests on an active box).
func TestPassiveInstanceMakesNoEntries(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	in, b := setup(&now, State{})
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if _, c := in.Map(req(dev, 6881, time.Hour)); c != table.OK || len(b.entries) != 1 {
		t.Fatalf("control, IPv4: %v %v", c, b.entries)
	}
	if _, c := in.Map(req(dev6, 8443, time.Hour)); c != table.OK || len(b.entries) != 2 {
		t.Fatalf("control, IPv6: %v %v", c, b.entries)
	}

	in.SetActive(ctx, false)
	if len(b.entries) != 0 || len(in.Of(dev)) != 0 || len(in.Of(dev6)) != 0 {
		t.Fatalf("going passive left entries %v and mappings %v %v", b.entries, in.Of(dev), in.Of(dev6))
	}
	for _, src := range []netip.Addr{dev, dev6} {
		if _, c := in.Map(req(src, 7000, time.Hour)); c == table.OK || len(b.entries) != 0 {
			t.Fatalf("passive took a mapping for %v: %v %v", src, c, b.entries)
		}
	}
	if _, c := in.Map(req(dev, 7000, 0)); c != table.OK {
		t.Errorf("a delete was refused on the standby: %v", c)
	}
	if _, c := in.External(); c == table.OK {
		t.Error("the standby gives an external address")
	}
	before := b.announced
	now = now.Add(time.Minute)
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if b.last.State != "standby" || b.announced != before {
		t.Fatalf("standby report %+v, announced %d -> %d", b.last, before, b.announced)
	}
	// Its WAN address changing makes no announcement either: a standby has nothing to tell the LAN.
	in.Step(ctx, netip.MustParseAddr("203.0.113.9"), []netip.Addr{dev, dev6}, nil)
	if b.announced != before {
		t.Fatalf("the standby announced a new external address: %d -> %d", before, b.announced)
	}

	now = now.Add(time.Hour)
	epoch := in.Epoch()
	in.SetActive(ctx, true)
	in.SetActive(ctx, true) // again: nothing more
	if b.announced != before+1 || in.Epoch() >= epoch {
		t.Fatalf("taking over: announced %d, epoch %d -> %d", b.announced, epoch, in.Epoch())
	}
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if _, c := in.Map(req(dev, 6881, time.Hour)); c != table.OK || len(b.entries) != 1 || b.last.State != "serving" {
		t.Fatalf("after taking over: %v %v %+v", c, b.entries, b.last)
	}
}

// An entry the box would not withdraw when the box went passive stays owed, and is retried.
func TestPassiveKeepsWhatCouldNotBeWithdrawn(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	in, b := setup(&now, State{})
	in.Step(ctx, wan, []netip.Addr{dev}, nil)
	in.Map(req(dev, 6881, time.Hour))
	b.noWithdraw = true
	in.SetActive(ctx, false)
	if len(in.Held()) != 1 {
		t.Fatalf("held %v", in.Held())
	}
	b.noWithdraw = false
	in.Step(ctx, wan, []netip.Addr{dev}, nil)
	if len(in.Held()) != 0 || len(b.entries) != 0 {
		t.Fatalf("still held %v %v", in.Held(), b.entries)
	}
}

// A mapping on a port the box then comes to listen on is ended with its entry at the next
// Settings, and the report says so once. The other mapping stays (the control). Both families.
func TestMappingOnAPortTheBoxTakesIsEnded(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	in, b := setup(&now, State{})
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	for _, d := range []netip.Addr{dev, dev6} {
		for _, p := range []uint16{7000, 7001} {
			if _, c := in.Map(req(d, p, time.Hour)); c != table.OK {
				t.Fatalf("%v %d: %v", d, p, c)
			}
		}
	}
	if len(b.entries) != 4 {
		t.Fatalf("setup %v", b.entries)
	}
	in.Settings(func(s *table.Settings) { s.Taken = map[string]bool{"tcp/7000": true} })
	if len(b.entries) != 2 || len(in.Of(dev)) != 1 || len(in.Of(dev6)) != 1 {
		t.Fatalf("entries %v, mappings %v %v", b.entries, in.Of(dev), in.Of(dev6))
	}
	for _, m := range b.entries {
		if m.ExternalPort != 7001 {
			t.Fatalf("the wrong entry went: %v", b.entries)
		}
	}
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if !strings.Contains(b.last.Message, "tcp 7000 for 192.0.2.20") || !strings.Contains(b.last.Message, "tcp 7000 for 2001:db8:1::20") {
		t.Fatalf("report %q", b.last.Message)
	}
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	if strings.Contains(b.last.Message, "7000") {
		t.Fatalf("said twice: %q", b.last.Message)
	}
}

// A held instance ends nothing, taken port or not, until the role is heard.
func TestHeldInstanceEndsNothing(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	in, b := setup(&now, State{})
	in.Step(ctx, wan, []netip.Addr{dev}, nil)
	in.Map(req(dev, 7000, time.Hour))
	in.Hold()
	in.Settings(func(s *table.Settings) { s.Taken = map[string]bool{"tcp/7000": true} })
	if _, c := in.Map(req(dev, 7002, time.Hour)); c == table.OK {
		t.Fatal("a held instance took a mapping")
	}
	now = now.Add(time.Hour)
	epoch := in.Epoch()
	if len(b.entries) != 1 || len(in.Of(dev)) != 1 || epoch < 3600 {
		t.Fatalf("held: %v, epoch %d", b.entries, epoch)
	}
	in.SetActive(ctx, true)
	if in.Epoch() != epoch || len(b.entries) != 1 {
		t.Fatalf("after the role: epoch %v->%v, %v", epoch, in.Epoch(), b.entries)
	}
	in.Settings(func(s *table.Settings) { s.Taken = map[string]bool{"tcp/7000": true} })
	if len(b.entries) != 0 {
		t.Fatalf("active again: %v", b.entries)
	}
}

// A refresh of a mapping whose port the box has come to listen on, met before any pass has swept the
// table (the instance was held), ends the mapping and withdraws its entry, and the device is told it cannot
// have the port. The control is a refresh of a port nothing holds.
func TestARefreshOfATakenPortWithdrawsItsEntry(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	in, b := setup(&now, State{})
	in.Step(ctx, wan, []netip.Addr{dev, dev6}, nil)
	for _, d := range []netip.Addr{dev, dev6} {
		in.Map(req(d, 7000, time.Hour))
		in.Map(req(d, 7001, time.Hour))
	}
	in.Hold()
	in.Settings(func(s *table.Settings) { s.Taken = map[string]bool{"tcp/7000": true} })
	in.SetActive(ctx, true)
	if len(b.entries) != 4 {
		t.Fatalf("the sweep ran while held: %v", b.entries)
	}
	for _, d := range []netip.Addr{dev, dev6} {
		if _, c := in.Map(req(d, 7001, time.Hour)); c != table.OK {
			t.Fatalf("control, a refresh of a free port, %v: %v", d, c)
		}
		if _, c := in.Map(req(d, 7000, time.Hour)); c != table.CannotProvide {
			t.Fatalf("a refresh of a taken port, %v: %v", d, c)
		}
	}
	if len(b.entries) != 2 {
		t.Fatalf("the entries of the taken port stayed: %v", b.entries)
	}
	for _, m := range b.entries {
		if m.ExternalPort != 7001 {
			t.Fatalf("the wrong entry stayed: %v", b.entries)
		}
	}
}

// A mapping saved with no entry (the box was down when it was made) is not published while the instance is
// held, and is once the role is heard and it is active (the control).
func TestHeldInstanceDoesNotPublishASavedMapping(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	m := table.Mapping{Proto: "tcp", Internal: dev, InternalPort: 6881, ExternalPort: 6881, Expires: now.Add(time.Hour)}
	in, b := setup(&now, State{Mappings: map[string]*table.Mapping{m.Key(): &m}})
	in.Hold()
	in.Step(ctx, wan, []netip.Addr{dev}, nil)
	if len(b.entries) != 0 {
		t.Fatalf("a held instance published: %v", b.entries)
	}
	in.SetActive(ctx, true)
	in.Step(ctx, wan, []netip.Addr{dev}, nil)
	if len(b.entries) != 1 {
		t.Fatalf("control: the active instance did not publish: %v", b.entries)
	}
}
