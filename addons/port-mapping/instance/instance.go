// Package instance is one port-mapping instance: its table, the external address it reports and
// the epoch, and its mappings published into the port map it's granted, through a Box tests
// replace. It's what the NAT-PMP and PCP handlers ask (wire.Mapper), and what the addon steps.
package instance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"net/netip"
	"sync"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// Box is what an instance does on the box.
type Box interface {
	// Publish puts a mapping in the instance's port map and returns the entry's id.
	Publish(ctx context.Context, m table.Mapping) (string, error)
	// Withdraw takes an entry out.
	Withdraw(ctx context.Context, id string) error
	// Announce tells the served interfaces the epoch reset (NAT-PMP's and PCP's announcements).
	Announce()
	Report(ctx context.Context, r Report)
}

// Report is the instance row's status.
type Report struct {
	State    string // serving, no-external-address, private-external, standby
	External string
	Epoch    uint32
	Mappings int
	Pinholes int
	Message  string
}

// State is what's kept across a restart.
type State struct {
	Config     string                    `json:"config"`
	EpochStart time.Time                 `json:"epoch-start"`
	External   string                    `json:"external,omitempty"`
	Mappings   map[string]*table.Mapping `json:"mappings,omitempty"`
	// Owed are the ids of entries the box would not withdraw: they are still in the port map, so they
	// are retried at each step and count against the instance's total until the box says they are gone.
	Owed []string `json:"owed,omitempty"`
}

// PortRefused wraps a Publish error that is about the port itself (the entry conflicts with another or
// is not valid), as opposed to a rate limit, a busy box or a transport failure. Only this marks a port
// as taken.
type PortRefused struct{ Err error }

func (e PortRefused) Error() string { return e.Err.Error() }
func (e PortRefused) Unwrap() error { return e.Err }

// Instance is one.
type Instance struct {
	mu           sync.Mutex
	tbl          *table.Table
	box          Box
	st           State
	allowPrivate bool
	ext          netip.Addr
	extCode      table.Code
	now          func() time.Time
	// Changed is told the state each time it changes, to keep it.
	Changed func(State)
	// Uncertain is called when a publish failed for a cause that is not the port's, such as the
	// client giving up on a request the box went on to apply: the entry may exist with no mapping
	// holding it, so the box's list is looked at.
	Uncertain func()
	// refused are the ports the box refused as the port's, until when. They are held in the table's
	// Taken set for RefusalHold, not for good: the reason may go (an operator removes the
	// entry in the way) and a refusal can be a clash with the instance's own owed entry.
	refused map[string]time.Time
	// passive is set on the box that is not the active one of its pair: it serves the protocols but takes no
	// mapping, so no port map entry is made there.
	passive bool
	// held is set from the start until the box's role is heard (Hold): nothing is made, and nothing is
	// withdrawn or forgotten either, as a restart of the addon on the active box must keep every mapping
	// The first SetActive ends it.
	held bool
	// ended says what the last Settings ended because the box's own listener came to the port: it goes
	// in the next report.
	ended []string
}

// RefusalHold is how long a port the box refused stays out of reach. A port a refusal would hold for
// good is one any device could burn, by arranging the refusal.
const RefusalHold = 30 * time.Second

// New makes an instance from its settings and saved state. A saved state from another config keeps
// its mappings, which are still published, and the epoch.
func New(s table.Settings, allowPrivate bool, config string, box Box, st State, now func() time.Time) *Instance {
	t := table.New(s)
	if st.Mappings != nil {
		t.Mappings = st.Mappings
		// A mapping saved while the clock was ahead would outlive its lifetime by the size of the step: no
		// lifetime ends later than the longest one granted from now.
		for _, m := range t.Mappings {
			if latest := now().Add(s.MaxLifetime); m.Expires.After(latest) {
				m.Expires = latest
			}
		}
	}
	if st.EpochStart.After(now()) {
		st.EpochStart = now()
	}
	st.Mappings = t.Mappings
	st.Config = config
	in := &Instance{tbl: t, box: box, st: st, allowPrivate: allowPrivate, now: now, extCode: table.NetworkFailure}
	if st.EpochStart.IsZero() {
		in.st.EpochStart = now()
	}
	return in
}

// SetActive says whether the box may add port map entries: false on the standby box of an HA pair. Going
// passive withdraws every entry (an entry the box would not withdraw stays owed) and takes no new
// mapping; becoming active again starts a new epoch and announces it, as the mappings a standby never
// held, and those the active box's devices made, are for clients to make again (RFC 6886 3.6, RFC 6887 8.5).
func (in *Instance) SetActive(ctx context.Context, active bool) {
	in.mu.Lock()
	if in.held {
		// The role is heard at last. The active box goes on where it was, with the same epoch and its
		// entries; a standby box withdraws, as it would have.
		in.held, in.passive = false, false
		if active {
			in.mu.Unlock()
			return
		}
	}
	if active != in.passive {
		in.mu.Unlock()
		return
	}
	in.passive = !active
	announce := false
	if in.passive {
		in.ext, in.extCode = netip.Addr{}, table.NetworkFailure
		for k, m := range in.tbl.Mappings {
			if m.Published != "" {
				in.withdraw(ctx, m.Published)
			}
			delete(in.tbl.Mappings, k)
		}
	} else {
		in.st.EpochStart = in.now()
		announce = true
	}
	in.changed()
	in.mu.Unlock()
	if announce {
		in.box.Announce()
	}
}

// Hold makes the instance quiet until the box's role is heard: it makes no entry and ends none. Called
// before the first SetActive of an instance made while the role is not known.
func (in *Instance) Hold() {
	in.mu.Lock()
	in.held, in.passive = true, true
	in.mu.Unlock()
}

// State is the state now, to carry over a config change.
func (in *Instance) State() State {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.st
}

// Settings replaces the table's settings, as the served prefixes and taken ports change.
func (in *Instance) Settings(f func(*table.Settings)) {
	in.mu.Lock()
	defer in.mu.Unlock()
	// f rebuilds the settings' set from its sources and carries the old one over; the refusals still
	// held are put back, and the ended ones go.
	f(&in.tbl.S)
	in.holdRefused()
	if in.held {
		return
	}
	// A mapping on a port that is now taken is ended with its entry, and the status says so for this pass.
	for _, m := range in.tbl.EndTaken() {
		if m.Published != "" {
			in.withdraw(context.Background(), m.Published)
		}
		in.ended = append(in.ended, fmt.Sprintf("%s %d for %s", m.Proto, m.ExternalPort, m.Internal))
		in.changed()
	}
}

// holdRefused puts the refusals still within their hold back in Taken and forgets the rest.
func (in *Instance) holdRefused() {
	now := in.now()
	for k, until := range in.refused {
		if !now.Before(until) {
			delete(in.refused, k)
			delete(in.tbl.S.Taken, k)
			continue
		}
		if in.tbl.S.Taken == nil {
			in.tbl.S.Taken = map[string]bool{}
		}
		in.tbl.S.Taken[k] = true
	}
}

// forgetRefused frees every refused port: the box's map just changed, and the reason may be gone.
func (in *Instance) forgetRefused() {
	for k := range in.refused {
		delete(in.tbl.S.Taken, k)
	}
	in.refused = nil
}

func (in *Instance) changed() {
	if in.Changed != nil {
		in.Changed(in.st)
	}
}

// Now is the instance's clock.
func (in *Instance) Now() time.Time { return in.now() }

// Epoch is seconds since the mapping state began (RFC 6886 3.6, RFC 6887 8.5).
func (in *Instance) Epoch() uint32 {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.epochLocked()
}

func (in *Instance) epochLocked() uint32 {
	d := in.now().Sub(in.st.EpochStart)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Second)
}

// External is the address mappings are reached on, or why there's none usable.
func (in *Instance) External() (netip.Addr, table.Code) {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.ext, in.extCode
}

// Map makes, refreshes or deletes a mapping, and publishes or withdraws its port map entry. A
// mapping the box won't take is refused and forgotten, and its port counted as taken.
func (in *Instance) Map(r table.Request) (table.Mapping, table.Code) {
	in.mu.Lock()
	defer in.mu.Unlock()
	ctx := context.Background()
	if in.passive && r.Lifetime > 0 {
		return table.Mapping{}, table.NetworkFailure // the standby box makes no entry
	}
	key := table.Mapping{Proto: r.Proto, Internal: r.Internal, InternalPort: r.InternalPort}.Key()
	before, had := in.tbl.Mappings[key]
	if !had && r.Lifetime > 0 && in.tbl.S.MaxTotal > 0 && len(in.tbl.Mappings)+len(in.st.Owed) >= in.tbl.S.MaxTotal {
		// Entries the box would not withdraw still count, so a refused withdraw is not free room.
		return table.Mapping{}, table.NoResources
	}
	in.holdRefused()
	var oldID string
	if had {
		oldID = before.Published
	}
	m, c := in.tbl.Map(r, in.now())
	if c != table.OK {
		if _, still := in.tbl.Mappings[key]; had && !still {
			// The table ended it (a refresh of a port that is now taken): its entry goes too.
			if oldID != "" {
				in.withdraw(ctx, oldID)
			}
			in.changed()
		}
		return m, c
	}
	defer in.changed()
	if r.Lifetime == 0 {
		if had && oldID != "" {
			in.withdraw(ctx, oldID)
		}
		return m, c
	}
	if had && oldID != "" {
		return m, c // a refresh: the entry is there
	}
	// An entry still owed a withdraw is in the box's map and may be what the publish would clash
	// with: let it go first, when the box will take it now.
	if len(in.st.Owed) > 0 { // retry first
		in.retryOwed(ctx)
	}
	id, err := in.box.Publish(ctx, m)
	if err != nil {
		delete(in.tbl.Mappings, key)
		var pr PortRefused
		if !errors.As(err, &pr) {
			// Not about the port: the port stays free and the device may ask again. The publish may
			// still have landed, so the box's list is checked soon.
			if in.Uncertain != nil {
				in.Uncertain()
			}
			return table.Mapping{}, table.NoResources
		}
		// The clash may be the instance's own entry, owed a withdraw: that is not the port's.
		if len(in.st.Owed) > 0 { // the clash may be our own
			return table.Mapping{}, table.NoResources
		}
		k := fmt.Sprintf("%s/%d", m.Proto, m.ExternalPort)
		if in.refused == nil {
			in.refused = map[string]time.Time{}
		}
		in.refused[k] = in.now().Add(RefusalHold)
		in.holdRefused()
		return table.Mapping{}, table.CannotProvide
	}
	in.tbl.Mappings[key].Published = id
	m.Published = id
	return m, c
}

// DeleteAll removes a device's mappings of a protocol.
func (in *Instance) DeleteAll(dev netip.Addr, proto, nonce string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, m := range in.tbl.DeleteAll(dev, proto, nonce) {
		if m.Published != "" {
			in.withdraw(context.Background(), m.Published)
		}
	}
	in.changed()
}

// Of lists a device's own mappings.
func (in *Instance) Of(dev netip.Addr) []table.Mapping {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.tbl.Of(dev)
}

// Step looks at the instance once: the WAN's address (a change resets the epoch and announces),
// what's expired or gone with its device, and the status.
func (in *Instance) Step(ctx context.Context, wan netip.Addr, neighbours []netip.Addr, leases map[string]bool) {
	in.mu.Lock()
	now := in.now()
	rep := Report{}
	switch {
	case !wan.IsValid():
		in.ext, in.extCode = netip.Addr{}, table.NetworkFailure
		rep.State, rep.Message = "no-external-address", "the WAN has no IPv4 address now, so IPv4 mappings are refused"
	case private(wan) && !in.allowPrivate:
		in.ext, in.extCode = wan, table.NetworkFailure
		rep.State, rep.Message = "private-external", wan.String()+" is a private address, behind another NAT: a mapping here opens nothing from outside, so they're refused unless allow-private-external"
	default:
		in.ext, in.extCode = wan, table.OK
		rep.State = "serving"
	}
	if in.passive {
		in.ext, in.extCode = netip.Addr{}, table.NetworkFailure
		rep.State, rep.Message = "standby", "this box is not the active box of its pair, so it makes no mappings; the active box does"
		if in.held {
			rep.Message = "the box's role in its pair has not been heard yet, so no mapping is made and none is ended until it is"
		}
	}
	announce := false
	if wan.IsValid() && in.st.External != wan.String() {
		if in.st.External != "" {
			// RFC 6886 3.2.1 and RFC 6887 8.5: a new external address starts a new epoch, so
			// clients map again.
			in.st.EpochStart = now
			announce = true
		}
		in.st.External = wan.String()
		in.changed()
	}
	if neighbours == nil {
		in.tbl.Touch(now) // not known: nothing is stale for it
	} else {
		in.tbl.Seen(neighbours, now)
	}
	in.retryOwed(ctx)
	gone := in.tbl.Expire(now, leases)
	for _, m := range gone {
		if m.Published != "" {
			in.withdraw(ctx, m.Published)
		}
	}
	if len(gone) > 0 {
		in.changed()
	}
	// A mapping whose entry didn't go in (the box was down at the time) is published now.
	for _, m := range in.tbl.Mappings {
		if m.Published == "" && !in.held {
			if id, err := in.box.Publish(ctx, *m); err == nil {
				m.Published = id
				in.changed()
			}
		}
	}
	for _, m := range in.tbl.Mappings {
		if m.Internal.Is6() {
			rep.Pinholes++
		} else {
			rep.Mappings++
		}
	}
	rep.External, rep.Epoch = in.st.External, in.epochLocked()
	passive := in.passive
	if len(in.ended) > 0 {
		msg := "ended because the box now listens on the port: " + strings.Join(in.ended, ", ")
		if rep.Message != "" {
			msg = rep.Message + "; " + msg
		}
		rep.Message = msg
		in.ended = nil
	}
	if n := len(in.st.Owed); n > 0 {
		msg := fmt.Sprintf("%d port map entries could not be withdrawn and are being retried", n)
		if rep.Message != "" {
			msg = rep.Message + "; " + msg
		}
		rep.Message = msg
	}
	in.mu.Unlock()
	if announce && !passive {
		in.box.Announce()
	}
	in.box.Report(ctx, rep)
}

// Release withdraws every entry, as when the instance's row goes or is disabled.
func (in *Instance) Release(ctx context.Context) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for k, m := range in.tbl.Mappings {
		if m.Published != "" {
			in.withdraw(ctx, m.Published)
		}
		delete(in.tbl.Mappings, k)
	}
	in.changed()
}

func private(a netip.Addr) bool {
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return true
		}
	}
	return false
}

// withdraw takes an entry out of the port map. One the box would not withdraw (over its write rate,
// busy, restarting) is kept in Owed, not forgotten: it is still in the kernel's map, with no lifetime.
func (in *Instance) withdraw(ctx context.Context, id string) {
	err := in.box.Withdraw(ctx, id)
	if err == nil {
		in.forgetRefused()
	}
	if err != nil {
		for _, o := range in.st.Owed {
			if o == id {
				return
			}
		}
		in.st.Owed = append(in.st.Owed, id)
		in.changed()
	}
}

// retryOwed tries the entries owed a withdraw again, and forgets the ones the box has withdrawn (or
// no longer has).
func (in *Instance) retryOwed(ctx context.Context) {
	if len(in.st.Owed) == 0 {
		return
	}
	// The first failure ends the pass: a box that is refusing refuses the rest, and each try spends the
	// addon's write rate.
	var left []string
	failed := false
	for _, id := range in.st.Owed {
		if failed || in.box.Withdraw(ctx, id) != nil {
			failed = true
			left = append(left, id)
		}
	}
	if len(left) != len(in.st.Owed) {
		in.forgetRefused()
		in.st.Owed = left
		in.changed()
	}
}

// Held is the id of every port map entry the instance accounts for: the mappings it has published and
// the withdraws it still owes. An entry of the addon's in the box's port map that no instance holds is
// an orphan (A-2490). It waits for a Map in progress, which holds the lock from publishing an entry
// until it has recorded its id.
func (in *Instance) Held() []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := append([]string(nil), in.st.Owed...)
	for _, m := range in.tbl.Mappings {
		if m.Published != "" {
			out = append(out, m.Published)
		}
	}
	return out
}
