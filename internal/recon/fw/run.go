package fw

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Run is everything the firewall does outside a commit, until ctx ends: following feeds, hostnames,
// prefixes and databases, reading the connection log, and pruning it.
func (s *Firewall) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.Conns.Listen(ctx)
	}()
	groupCtx, stopGroup := context.WithCancel(ctx) //nolint
	group := -1
	defer func() { stopGroup(); wg.Wait() }()

	dirty := make(chan struct{}, 1)
	kick := func() {
		select {
		case dirty <- struct{}{}:
		default:
		}
	}
	second := time.NewTicker(time.Second)
	defer second.Stop()
	fast := time.NewTicker(100 * time.Millisecond)
	defer fast.Stop()
	hour := time.NewTicker(time.Hour)
	defer hour.Stop()
	audit := time.NewTicker(5 * time.Minute)
	defer audit.Stop()
	var auditing atomic.Bool
	groupOnce := func() {
		env := s.environment(ctx)
		if env == nil {
			return
		}
		e := env.Running()
		if e == nil {
			return
		}
		c := e.Config
		s.limits(c, env.Revision())
		s.Aliases.Refresh(ctx, c, kick)
		if g := int(fwschema.Get(&fwschema.Settings, fwschema.Singleton(c, fwschema.SetPath), "log-group").Int()); g != group && s.o.RecentLog == nil {
			stopGroup()
			groupCtx, stopGroup = context.WithCancel(ctx)
			group = g
			wg.Add(1)
			go func(ctx context.Context, g int) {
				defer wg.Done()
				for ctx.Err() == nil {
					if err := s.Conns.ListenGroup(ctx, uint16(g)); err != nil && ctx.Err() == nil {
						s.log.Warn("the firewall's log group", "group", g, "error", err)
					}
					sleep(ctx, 2*time.Second)
				}
			}(groupCtx, g)
		}
	}
	groupOnce()
	for {
		select {
		case <-ctx.Done():
			s.Conns.Shutdown()
			return
		case <-audit.C:
			if auditing.CompareAndSwap(false, true) {
				go func() {
					defer auditing.Store(false)
					s.auditLargeSets(kick)
				}()
			}
		case <-fast.C:
			s.Conns.Tick()
		case <-hour.C:
			s.Conns.Prune()
		case <-dirty:
			s.push(ctx)
		case <-second.C:
			groupOnce()
			if s.zoneMoved() {
				if env := s.environment(ctx); env != nil && env.Reconcile != nil {
					if err := env.Reconcile(ctx, "the time zone's offset changed, so rows using time are written again"); err != nil && ctx.Err() == nil {
						s.log.Warn("reconcile after the zone's offset changed", "error", err)
					}
				}
			}
		}
	}
}

func (s *Firewall) limits(c *schema.Config, rev int) {
	row := fwschema.Singleton(c, fwschema.SetPath)
	ret, _ := schema.ParseDuration(fwschema.Get(&fwschema.Settings, row, "connection-log-retention").Str())
	quota := fwschema.Get(&fwschema.Settings, row, "connection-log-quota").Int()
	s.Conns.SetLimits(time.Duration(ret), quota, rev)
	on := fwschema.Get(&fwschema.Settings, row, "connection-log").Bool()
	s.mu.Lock()
	if s.logging != nil {
		on = *s.logging
	}
	s.mu.Unlock()
	s.Conns.SetEnabled(on)
}

// setLogging starts or stops the connection log's readers for what an apply loads (A-790).
func (s *Firewall) setLogging(on bool) {
	s.mu.Lock()
	s.logging = &on
	s.mu.Unlock()
	s.Conns.SetEnabled(on)
}

// push brings the kernel up to date when an alias's data has changed. It's the engine's own pass, under
// its lock, so it can't land in the middle of a commit, and it works from what's running: the sets and
// any rule that has to change go together. A failure raises the reconcile alarm, and the next try is
// the next change or the engine's own timer.
func (s *Firewall) push(ctx context.Context) {
	env := s.environment(ctx)
	if env == nil || env.Reconcile == nil {
		return
	}
	if err := env.Reconcile(ctx, "an alias's data changed"); err != nil && ctx.Err() == nil {
		s.log.Warn("reconcile after an alias changed", "error", err)
	}
}

// ReturnDropped reads how many replies an interface's table had no way back for.
func (s *Firewall) ReturnDropped(ctx context.Context, iface string) uint64 {
	v, err := s.counterValues(ctx)
	if err != nil {
		return 0
	}
	return v["return_dropped_"+iface][0]
}

// WANGuardDropped reads how many packets the WAN guard dropped for leaving by another WAN with a
// source that belongs to this one (A-1751).
func (s *Firewall) WANGuardDropped(ctx context.Context, iface string) uint64 {
	v, err := s.counterValues(ctx)
	if err != nil {
		return 0
	}
	return v[nft.WANGuardCounter(iface)][0]
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// zonesChanged are the numbers of the zones whose set of interfaces this apply writes or deletes.
func zonesChanged(data *opData) []uint32 {
	var names []string
	for _, set := range data.static {
		if z, ok := strings.CutPrefix(set.Name, "z_"); ok {
			names = append(names, z)
		}
	}
	for _, n := range data.delSets {
		if z, ok := strings.CutPrefix(n, "z_"); ok {
			names = append(names, z)
		}
	}
	var out []uint32
	for _, z := range names {
		n, ok := data.d.Out.ZoneNums[z]
		if !ok && data.prev != nil {
			n, ok = data.prev.Out.ZoneNums[z] // a zone that's going away has no number in the new table
		}
		if ok && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// purgeOffloaded ends what's offloaded in a pair whose chain just changed. An offloaded packet skips
// every rule, so it'd never see the change, and a flow that's gone is evaluated again from its next
// packet. Only the pairs that changed are touched, so a commit elsewhere leaves offload alone.
//
// Nothing can be offloaded where the table had no flowtable, so conntrack isn't read at all then; and
// where it had one, only the offloaded entries are read, the kernel filtering on the offload bit. A
// whole-table read on every commit took 3.3 s and 1.75 GB of the core's memory with 890,000 entries
// (A-816).
func (s *Firewall) purgeOffloaded(data *opData) {
	if data.a == nil || !data.a.HasFT {
		return
	}
	var changed []uint32
	marks := data.d.Out.PairMarks
	var was map[string]uint32
	if data.prev != nil {
		was = data.prev.Out.PairMarks
	}
	note := func(name string) {
		m, ok := marks[name]
		if !ok {
			m, ok = was[name] // A zone or a pair that's going away has no number in the new table
		}
		if ok && !slices.Contains(changed, m) {
			changed = append(changed, m)
		}
	}
	for _, ch := range data.chains {
		note(ch.Name)
	}
	for _, n := range data.delChains {
		note(n)
	}
	// A zone whose interfaces changed has new dispatch chains and a new zone set, and no pair chain: its
	// offloaded flows were let through under the old membership. Of the pairs that name it,
	// only the flows of the interfaces that moved end, as the records the packet path keeps say
	// which interfaces each flow uses; a flow with no record ends too (A-2104). The mark names the
	// zones by number.
	var zoned []uint32
	for _, n := range zonesChanged(data) {
		for _, pairs := range []map[string]uint32{marks, was} {
			for _, m := range pairs {
				from, to := m>>fwschema.CTFromShift&fwschema.SelfZone, m>>fwschema.CTToShift&fwschema.SelfZone
				if (from == n || to == n) && !slices.Contains(changed, m) && !slices.Contains(zoned, m) {
					zoned = append(zoned, m)
				}
			}
		}
	}
	if len(changed) == 0 && len(zoned) == 0 {
		return
	}
	end := offloadEnd{All: changed, Tally: map[string]int{}}
	var prevOut *nft.Output
	if data.prev != nil {
		prevOut = data.prev.Out
	}
	var why string
	if moved, ok := movedInterfaces(prevOut, data.d.Out); len(zoned) > 0 && ok && len(moved) > 0 {
		recs, err := readOffloadRecords(s)
		if err != nil {
			why = "the records of which interfaces each flow uses couldn't be read (" + err.Error() + "), so every offloaded flow of the changed zones ended"
		}
		end.Zones, end.Moved, end.Records = zoned, moved, recs
	} else {
		// Nothing says which interfaces moved: every flow of the changed zones ends, as before A-2104.
		end.All = append(end.All, zoned...)
	}
	const alarm = "alias-set-wrong:offload"
	n, err := endOffloaded(end)
	if err != nil {
		s.Aliases.setAlert(alarm, "a pair changed, and an offloaded flow in it couldn't be ended, so it may still skip the new rules: "+err.Error())
		// The apply is recorded as done, so nothing else would ask again: each pass retries until it works.
		// A purge already waiting is joined, not replaced, by ending every offloaded flow.
		s.mu.Lock()
		if s.pendingEnd != nil {
			end = offloadEnd{Every: true}
		}
		s.pendingEnd = &end
		s.mu.Unlock()
		return
	}
	if why != "" {
		s.log.Warn("purging offloaded flows: " + why)
	}
	if n > 0 || len(end.Zones) > 0 {
		s.log.Info("purged offloaded flows, as their pair changed or an interface moved zone", "flows", n, "moved", slices.Sorted(maps.Keys(end.Moved)),
			"pair-changed", end.Tally["pair"], "moved-interface", end.Tally["moved"], "no-record", end.Tally["no-record"], "records-unread", end.Tally["records-unread"], "kept", end.Tally["kept"])
	}
	s.mu.Lock()
	waiting := s.pendingEnd != nil
	s.mu.Unlock()
	if !waiting { // an earlier purge that failed still waits for its retry, and its alarm with it
		s.Aliases.clearAlert(alarm)
	}
}

// retryPurge tries again an offloaded-flow purge that failed (the alarm says so), on each pass until it
// ends the flows, and then lets the alarm go.
func (s *Firewall) retryPurge() {
	s.mu.Lock()
	end := s.pendingEnd
	s.mu.Unlock()
	if end == nil {
		return
	}
	n, err := endOffloaded(*end)
	if err != nil {
		s.Aliases.setAlert("alias-set-wrong:offload", "a pair changed, and an offloaded flow in it couldn't be ended, so it may still skip the new rules: "+err.Error())
		return
	}
	s.mu.Lock()
	if s.pendingEnd == end {
		s.pendingEnd = nil
	}
	s.mu.Unlock()
	s.log.Info("purged offloaded flows on a retry, as an earlier purge failed", "flows", n)
	s.Aliases.clearAlert("alias-set-wrong:offload")
}

// Settle implements recon.Settler: what the running config removed from the aliases (a feed's data, the
// dynamic entries of an alias that is gone, the kept answers of a name no row holds) is destroyed only
// once the commit that removed it is final, so a confirm that lapses brings them back (A-2952).
func (s *Firewall) Settle(ctx context.Context) error {
	env := s.environment(ctx)
	if env == nil {
		return nil
	}
	e := env.Running()
	if e == nil {
		return nil
	}
	s.Aliases.Settle(e.Config)
	return nil
}

var _ recon.Settler = (*Firewall)(nil)
