package netdev

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/state"
	"flintwall.org/flintwall/internal/wan"
)

// A default learned from router advertisements, health-checked (CHECK-RA-1, A-1750). The kernel keeps
// the default it learns while advertisements come, and no check can take it out. With ra-default-check
// on an interface's settings, accept_ra_defrtr is off there, Flintwall hears the advertisements itself,
// and puts a route of its own in the dynamic layer: ::/0 by the advertising router, with the check, for
// as long as the advertised router lifetime. The check withdraws it like any checked default, and
// failover's flush and the WAN guard treat it like any other.

// raRouter is one router heard advertising a default on an interface.
type raRouter struct {
	Addr     netip.Addr // its link-local address, the advertisement's source
	Lifetime time.Duration
	Pref     string // high, medium or low (RFC 4191)
	Heard    time.Time
}

// live says whether a router's default still stands at now.
func (r raRouter) live(now time.Time) bool {
	return r.Lifetime > 0 && now.Before(r.Heard.Add(r.Lifetime))
}

// raHeard is every router heard on each interface, and which interfaces want one.
type raHeard struct {
	mu      sync.Mutex
	routers map[string]map[netip.Addr]raRouter
	// asked is when a solicitation last went out on an interface, wanted those that want a router.
	asked  map[string]time.Time
	wanted map[string]bool
	// drops are the routers turned away because an interface held raMaxRouters already, and gate
	// limits the passes a flood of new sources asks for (A-2011).
	drops bounded.Drops
	gate  bounded.Gate
	// failed is a router whose default was given up on, because the check stayed down while it was the
	// one published: it is not tried again at its next advertisement, which a router with a dead upstream
	// goes on sending, but when its hold has run out. The hold doubles at each give-up in a row, to
	// raHoldMax, and a router whose check came up is forgotten (A-3407). since is when an
	// interface's published router began to be.
	failed map[string]map[netip.Addr]raGiveUp
	since  map[string]raSince
	// extra is how long longer an interface's router is tried, for a check that follows the router: it
	// starts again on the new router's path, and needs its own recovery time before it can be up (A-3729).
	extra map[string]time.Duration
	// listenErr is why the listener has no socket, or empty.
	listenErr string
}

// raGiveUp is the time a router's default was given up on and how long it is left alone for.
type raGiveUp struct {
	At   time.Time
	Hold time.Duration
}

// raHoldMin is how long a router is left alone after its default was first given up on, and raHoldMax
// the most the hold doubles to.
const (
	raHoldMin = 2 * time.Minute
	raHoldMax = 30 * time.Minute
)

type raSince struct {
	Addr netip.Addr
	At   time.Time
}

// raTryFor is how long a router's default is tried before a check that stays down gives it up.
const raTryFor = 30 * time.Second

// raMaxRouters is the most routers kept for one interface. A segment has a handful; the limit is
// what a forged flood can fill, however many sources it uses.
const raMaxRouters = 16

// raPassEvery is the least time between the passes one interface's advertisements ask for.
const raPassEvery = time.Second

// isWanted says whether an interface asked for a router, so an advertisement on any other is
// dropped before it costs anything.
func (h *raHeard) isWanted(iface string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.wanted[iface]
}

// hear records an advertisement, and says whether the default it gives changed: a router new, gone
// to a lifetime of 0, or of a new lifetime or preference. A refresh of the same is no change.
func (h *raHeard) hear(iface string, r raRouter) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.routers == nil {
		h.routers = map[string]map[netip.Addr]raRouter{}
	}
	if h.routers[iface] == nil {
		h.routers[iface] = map[netip.Addr]raRouter{}
	}
	old, had := h.routers[iface][r.Addr]
	if !had && r.Lifetime != 0 && !bounded.Room(h.routers[iface], r.Addr, raMaxRouters, func(x raRouter) bool { return !x.live(r.Heard) }) {
		h.drops.Add()
		return false
	}
	if r.Lifetime == 0 {
		delete(h.routers[iface], r.Addr)
		h.pruneFailedLocked(iface, r.Heard)
		return had && old.live(r.Heard)
	}
	h.routers[iface][r.Addr] = r
	h.pruneFailedLocked(iface, r.Heard) // one the room made for this router may have held a given-up one
	return !had || !old.live(r.Heard) || old.Lifetime != r.Lifetime || old.Pref != r.Pref
}

// expire forgets the routers whose lifetime has run out by now, and says whether any had.
func (h *raHeard) expire(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	gone := false
	for _, rs := range h.routers {
		for a, r := range rs {
			if !r.live(now) {
				delete(rs, a)
				gone = true
			}
		}
	}
	for iface := range h.failed {
		h.pruneFailedLocked(iface, now)
	}
	return gone
}

// pruneFailedLocked forgets the routers given up on that are no longer kept and whose hold is over, so the
// list is as long as the routers and the holds are, and forged advertisements from changing sources
// can't grow it for ever. A router that is not kept but still held stays held until the hold
// ends, which is what A-3407 asks of a router that stopped advertising and came back.
func (h *raHeard) pruneFailedLocked(iface string, now time.Time) {
	for a, g := range h.failed[iface] {
		if _, kept := h.routers[iface][a]; !kept && !now.Before(g.At.Add(g.Hold)) {
			delete(h.failed[iface], a)
		}
	}
	if len(h.failed[iface]) == 0 {
		delete(h.failed, iface)
	}
}

var prefRank = map[string]int{"high": 0, "medium": 1, "low": 2}

// best is the router an interface's default goes by at now: the highest preference, then the lowest
// address, so a second router's refresh doesn't move it. A router whose default the check gave up on is
// passed over for its hold, as long as another is live; with none other it is still the one. Its own
// advertisements do not end the hold: a router whose upstream is dead goes on advertising.
func (h *raHeard) best(iface string, now time.Time) (raRouter, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bestLocked(iface, now)
}

func (h *raHeard) bestLocked(iface string, now time.Time) (raRouter, bool) {
	var out, fresh []raRouter
	for _, r := range h.routers[iface] {
		if r.live(now) {
			out = append(out, r)
			if g, gaveUp := h.failed[iface][r.Addr]; !gaveUp || !now.Before(g.At.Add(g.Hold)) {
				fresh = append(fresh, r)
			}
		}
	}
	if len(fresh) > 0 {
		out = fresh
	}
	if len(out) == 0 {
		return raRouter{}, false
	}
	slices.SortFunc(out, func(a, b raRouter) int {
		if d := prefRank[a.Pref] - prefRank[b.Pref]; d != 0 {
			return d
		}
		return a.Addr.Compare(b.Addr)
	})
	return out[0], true
}

// observe is told, at each pass, whether the check of an interface's advertised default is down. A router
// published while the check stays down for raTryFor is given up on, so the next
// live router is tried: the kernel's own handling, which this replaces, moves to a reachable router.
func (h *raHeard) observe(iface string, down bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur, ok := h.bestLocked(iface, now)
	if h.since == nil {
		h.since = map[string]raSince{}
	}
	if !ok || !down {
		delete(h.since, iface)
		if ok && !down {
			// The check is up by the router published: whatever it was held for is over, and the next
			// give-up of it starts the hold afresh.
			delete(h.failed[iface], cur.Addr)
		}
		return
	}
	// since is when the check was first seen down with this router published.
	if s, there := h.since[iface]; !there || s.Addr != cur.Addr {
		h.since[iface] = raSince{cur.Addr, now}
		return
	}
	if now.Sub(h.since[iface].At) < raTryFor+h.extra[iface] {
		return
	}
	if h.failed == nil {
		h.failed = map[string]map[netip.Addr]raGiveUp{}
	}
	if h.failed[iface] == nil {
		h.failed[iface] = map[netip.Addr]raGiveUp{}
	}
	hold := raHoldMin
	if g, again := h.failed[iface][cur.Addr]; again {
		hold = min(g.Hold*2, raHoldMax)
	}
	h.failed[iface][cur.Addr] = raGiveUp{At: now, Hold: hold}
	delete(h.since, iface)
}

// follow sets the time a router is tried beyond raTryFor, for each interface with a check that follows
// the router.
func (h *raHeard) follow(extra map[string]time.Duration) {
	h.mu.Lock()
	h.extra = extra
	h.mu.Unlock()
}

// want says which interfaces want a router, for the listener's solicitations.
func (h *raHeard) want(ifaces map[string]bool) {
	h.mu.Lock()
	h.wanted = ifaces
	h.mu.Unlock()
}

// toSolicit is each wanted interface with no live router, not asked within every.
func (h *raHeard) toSolicit(now time.Time, every time.Duration) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.asked == nil {
		h.asked = map[string]time.Time{}
	}
	var out []string
	for iface := range h.wanted {
		live := false
		for _, r := range h.routers[iface] {
			live = live || r.live(now)
		}
		if live || now.Sub(h.asked[iface]) < every {
			continue
		}
		h.asked[iface] = now
		out = append(out, iface)
	}
	slices.Sort(out)
	return out
}

// RAOwner is who the managed copy of an interface's advertised default is published by.
func RAOwner(iface string) string {
	return ipcfg.SettingsInterface6.Path + " " + iface + " router advertisements"
}

// raRow is one row for the layer.
type raRow struct {
	Path, ID, Owner string
	Fields          map[string]any
}

// raDefaultRows is what the layer gets: for each enabled settings row with ra-default-check, the
// default by the best router heard on its interface, with the check and the distance. Pure.
func raDefaultRows(e *schema.Effective, best func(iface string) (raRouter, bool)) (rows []raRow, wanted map[string]bool) {
	wanted = map[string]bool{}
	for _, r := range e.Rows(ipcfg.SettingsInterface6.Path) {
		c := r.Get("ra-default-check").Str()
		if !r.Enabled() || c == "" {
			continue
		}
		iface := r.Get("interface").Str()
		wanted[iface] = true
		rt, ok := best(iface)
		if !ok {
			continue
		}
		rows = append(rows, raRow{Path: ipfam.Route6, ID: "ra6-" + r.ID + "-default", Owner: RAOwner(iface), Fields: map[string]any{
			"dst-address": "::/0", "gateway": []any{rt.Addr.WithZone("").String() + "%" + iface}, "distance": r.Get("ra-default-distance").Int(), "check": c}})
	}
	return rows, wanted
}

// raSet is a value the router the default goes by gives to a check that follows it.
type raSet struct {
	CheckID, Field, Value string
}

// raFollow is what a check that follows the current router (gateway or target of current-router) is
// given: for each enabled settings row with ra-default-check naming such a check on that interface,
// the router the default goes by now, as its gateway or target (A-3729). With no router heard it gives
// nothing, and the check keeps the word, which is a path with no way out. extra is the time each such
// interface's router is tried beyond raTryFor: the check starts afresh on the new router's path, so it
// needs its own recovery. Pure.
func raFollow(e *schema.Effective, best func(iface string) (raRouter, bool)) (sets []raSet, extra map[string]time.Duration) {
	extra = map[string]time.Duration{}
	for _, r := range e.Rows(ipcfg.SettingsInterface6.Path) {
		id := r.Get("ra-default-check").Str()
		if !r.Enabled() || id == "" {
			continue
		}
		iface := r.Get("interface").Str()
		cr, ok := e.Row(routing.Check.Path, id)
		if !ok || cr.Get("source-interface").Str() != iface {
			continue
		}
		gw, target := cr.Get("gateway").IsWord(routing.CheckCurrentRouter), routing.CheckFollowsRouter(cr.Get("target"))
		if !gw && !target {
			continue
		}
		recover := time.Duration(cr.Get("recover-threshold").Int()) * durationOf(cr.Get("interval"))
		extra[iface] = max(extra[iface], recover+durationOf(cr.Get("timeout"))+durationOf(cr.Get("interval")))
		rt, ok := best(iface)
		if !ok {
			continue
		}
		addr := rt.Addr.WithZone("").String()
		if gw {
			sets = append(sets, raSet{id, "gateway", addr})
		}
		if target {
			sets = append(sets, raSet{id, "target", addr})
		}
	}
	return sets, extra
}

// Contribute implements wan.Contributor: the checked copies of advertised defaults (A-1750).
func (k *Kernel) Contribute(b *wan.Build) {
	e := &schema.Effective{Registry: b.Registry(), Config: b.Config}
	states := k.checks.states()
	best := func(iface string) (raRouter, bool) { return k.ra.best(iface, b.Now) }
	sets, extra := raFollow(e, best)
	// The listener and the give-up clock follow the running config alone: a dry run that removes
	// ra-default-check must not make the listener drop advertisements (A-4004).
	if b.Running {
		k.ra.follow(extra)
	}
	for _, s := range sets {
		b.Set(routing.Check.Path, s.CheckID, RAOwner(ownerIface(e, s.CheckID)), s.Field, s.Value)
	}
	for _, r := range e.Rows(ipcfg.SettingsInterface6.Path) {
		if c := r.Get("ra-default-check").Str(); b.Running && r.Enabled() && c != "" {
			k.ra.observe(r.Get("interface").Str(), states[c] == "down", b.Now)
		}
	}
	rows, wanted := raDefaultRows(e, best)
	if b.Running {
		k.ra.want(wanted)
	}
	for _, r := range rows {
		b.Row(r.Path, r.ID, r.Owner, r.Fields)
	}
}

// raListenBackoff is the wait after the first failed open of the listener's socket, which doubles to
// raListenBackoffMax.
const (
	raListenBackoff    = 5 * time.Second
	raListenBackoffMax = 5 * time.Minute
)

// keepListening runs serve until ctx ends, and again after it fails to start, with a wait that doubles. The
// failure is kept for the alarm and said once as a change, and cleared when a socket opens.
func (k *Kernel) keepListening(ctx context.Context, send func(state.Change), wait func(context.Context, time.Duration) bool,
	serve func(context.Context, func(state.Change), func()) error) {
	d := raListenBackoff
	for ctx.Err() == nil {
		err := serve(ctx, send, func() {
			if k.ra.setListen("") {
				send(state.Change{What: "router advertisements can be heard again"})
			}
			d = raListenBackoff
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil && k.ra.setListen(err.Error()) {
			send(state.Change{What: "router advertisements can't be heard: " + err.Error()})
		}
		if !wait(ctx, d) {
			return
		}
		d = min(d*2, raListenBackoffMax)
	}
}

// listenReason is why the listener has no socket, or empty.
func (h *raHeard) listenReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.listenErr
}

// setListen keeps why the listener has no socket, or "" when it has, and says whether that changed.
func (h *raHeard) setListen(why string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	was := h.listenErr
	h.listenErr = why
	return was != why
}

// listenAlerts is the alarm for a listener with no socket while an interface wants a router: with it the
// interface has no default from advertisements, which the status alone would only call "none heard".
func (h *raHeard) listenAlerts() []recon.Alert {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listenErr == "" || len(h.wanted) == 0 {
		return nil
	}
	return []recon.Alert{{Kind: "ra-listener", Severity: "warning",
		Detail: "Router advertisements cannot be heard (" + h.listenErr + "), so an interface with ra-default-check has no default from them. It is tried again, with a growing wait"}}
}

// raStatus is ra-default-router: the router an interface's checked default goes by now, or that there
// is none.
func (k *Kernel) raStatus(row schema.EffRow, now time.Time) string {
	if row.Get("ra-default-check").IsZero() {
		return ""
	}
	r, ok := k.ra.best(row.Get("interface").Str(), now)
	if !ok {
		out := "none heard: no advertisement with a router lifetime above 0 is current"
		if why := k.ra.listenReason(); why != "" {
			return "none heard: the listener has no socket (" + why + ")"
		}
		if d := k.ra.drops.Say("advertisements from further routers", fmt.Sprintf("at most %d routers for an interface", raMaxRouters)); d != "" {
			out += "; " + d
		}
		return out
	}
	left := r.Heard.Add(r.Lifetime).Sub(now).Round(time.Second)
	out := fmt.Sprintf("%s, preference %s, router lifetime %s, %s left", r.Addr.WithZone(""), r.Pref, r.Lifetime, left)
	if d := k.ra.drops.Say("advertisements from further routers", fmt.Sprintf("at most %d routers for an interface", raMaxRouters)); d != "" {
		out += "; " + d
	}
	return out
}

// parseRA reads what a default needs from an advertisement: the router lifetime, and the
// preference, RFC 4191's, where the reserved value is medium.
func parseRA(b []byte, src netip.Addr, now time.Time) raRouter {
	r := raRouter{Addr: src, Lifetime: time.Duration(binary.BigEndian.Uint16(b[6:8])) * time.Second, Heard: now, Pref: "medium"}
	switch (b[5] >> 3) & 3 {
	case 1:
		r.Pref = "high"
	case 3:
		r.Pref = "low"
	}
	return r
}

// ownerIface is the interface whose settings name a check as ra-default-check.
func ownerIface(e *schema.Effective, check string) string {
	for _, r := range e.Rows(ipcfg.SettingsInterface6.Path) {
		if r.Enabled() && r.Get("ra-default-check").Str() == check {
			return r.Get("interface").Str()
		}
	}
	return ""
}
