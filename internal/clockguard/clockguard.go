// Package clockguard is the one rule for every cut the wall clock decides: a retention counted in days, a file's
// age, a log kept for a period. The wall clock can be wrong in ways nothing else can see: a hand set, a time
// source that is wrong, a box that was switched on with the clock years out. A cut that trusts it removes what
// the operator kept in one pass, and the clock being put back returns nothing.
//
// The guard does two things. It watches the wall clock against a clock that does not step, and a forward step of
// more than Bound holds every age-based cut until the clock is put back or Hold has passed. And a pass that
// would remove most of what a place holds is refused whatever the reason, as the clock is the likeliest one.
// Whoever is refused is listed (Reasons), and the core raises an alarm from the list: nothing is silent.
package clockguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBound is the forward step the guard ignores: a time source's own corrections are far smaller.
const DefaultBound = 15 * time.Minute

// DefaultHold is how long a forward step holds the cuts when the clock is not put back. A day is time for the
// alarm to be seen; after it the new time is taken as the time.
const DefaultHold = 24 * time.Hour

// DefaultAccept is how long the one-pass cap may refuse the same place before the refusal is accepted: a box
// whose clock was wrong when it was installed, and is right now, has most of a place expired for good, and a cap
// that never gave way would hold it for ever. A week is time for the alarm to be seen and the clock checked.
const DefaultAccept = 7 * 24 * time.Hour

// Guard watches one clock. The zero value is not usable: use New or NewReal.
type Guard struct {
	// Wall is the clock that decides ages, Mono one that does not step (time passed since some start).
	wall func() time.Time
	mono func() time.Duration
	// Bound and Hold are DefaultBound and DefaultHold; tests may change them before the first use.
	Bound, Hold time.Duration
	// Accept is DefaultAccept: a cap refusal that has stood this long on the same place is accepted. It is
	// counted on the clock that does not step, so a clock set forward cannot bring it nearer. With a store
	// (SetStore) the count survives a restart of the process: within one boot by the boot clock, after a
	// reboot by the wall clock, which is the only one that ran while the box was off (A-3654).
	Accept time.Duration

	mu        sync.Mutex
	seen      bool
	lastWall  time.Time
	lastMono  time.Duration
	held      bool
	heldSince time.Duration
	ahead     time.Duration // the step still in force while held
	withheld  map[string]string
	trust     func() bool
	// The hold is stored (A-4080): why it was made, whether it began before this process's boot-time
	// look (carried: the clock was found far ahead of the last time it was known right, or a hold from before a
	// restart that a boot's check of the clock can end), and the record the store keeps of it. stamp reads the
	// last time the clock was known right; started says Start has looked at it.
	stamp   func() (time.Time, bool)
	started bool
	carried bool
	why     string
	hold    *holdRec
	// heldPath is a file that exists while the cuts are held, for a process that has no guard of its own (the
	// log daemon), and heldWritten is what it was last made to say.
	heldPath    string
	heldWritten bool
	// capSince is when the cap first refused a place, and it stays while the refusals go on; lift is the places
	// an operator lifted the cap for, once; accepted is a place whose refusal was accepted, with the time it was.
	capSince map[string]time.Duration
	lift     map[string]bool
	accepted map[string]acceptedCut

	// The store: where each place was first refused, so the count survives a restart (A-3654).
	store     string
	legacy    string // an older file read at SetStore, removed once the store is written
	boot      func() (string, float64, bool)
	recs      map[string]placeRec
	dirty     bool
	readNote  string // why the store could not be read at SetStore: kept for the process's life
	writeNote string // why the last write failed, until one works
}

// placeRec is one place's first refusal as the store keeps it: the wall time, and the boot id with the boot
// clock second, which are what a restart in the same boot counts by.
type placeRec struct {
	First     time.Time `json:"first-refused"`
	BootID    string    `json:"boot-id,omitempty"`
	BootClock float64   `json:"boot-clock"`
}

// holdRec is the hold a forward step of the clock made, as the store keeps it, so a restart of the core, or a
// reboot, does not forget it. Base is the wall clock less the boot clock, in seconds, before the step: a
// restart in the same boot finds how far ahead the clock still is from it, and a clock put back ends the hold.
type holdRec struct {
	Since     time.Time `json:"since"`
	BootID    string    `json:"boot-id,omitempty"`
	BootClock float64   `json:"boot-clock"`
	Base      float64   `json:"base,omitempty"`
	HasBase   bool      `json:"has-base,omitempty"`
	AheadSec  float64   `json:"ahead-seconds"`
	Carried   bool      `json:"carried,omitempty"`
	Why       string    `json:"why,omitempty"`
}

type storeFile struct {
	Places map[string]placeRec `json:"places"`
	Hold   *holdRec            `json:"hold,omitempty"`
}

// BootNow reads this boot's id and the boot clock (CLOCK_BOOTTIME, which /proc/uptime shows): the clock the
// kernel keeps across a step of the wall clock. It says false where there is none, and the wall clock counts.
func BootNow() (string, float64, bool) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(b))
	if err != nil || id == "" {
		return "", 0, false
	}
	u, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "", 0, false
	}
	f := strings.Fields(string(u))
	if len(f) == 0 {
		return "", 0, false
	}
	clk, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return "", 0, false
	}
	return id, clk, true
}

// acceptedCut is a refusal that stood for Accept and was let through, kept for the alarm to say so.
type acceptedCut struct {
	text string
	at   time.Duration
}

// NotesFor is how long the alarm keeps saying a refusal was accepted.
const NotesFor = 24 * time.Hour

// SetTrust gives the guard the answer to "has this boot's clock been checked against a time source". The
// core sets it for the process's guard from a mark the image's boot writes.
func (g *Guard) SetTrust(f func() bool) {
	g.mu.Lock()
	g.trust = f
	g.mu.Unlock()
}

// Trusted is whether the clock has been checked against a time source. A guard with no answer set trusts it.
func (g *Guard) Trusted() bool {
	g.mu.Lock()
	f := g.trust
	g.mu.Unlock()
	return f == nil || f()
}

// New makes a guard on the given clocks. The elapsed clock must not move when the wall clock is set.
func New(wall func() time.Time, elapsed func() time.Duration) *Guard {
	return &Guard{wall: wall, mono: elapsed, Bound: DefaultBound, Hold: DefaultHold, Accept: DefaultAccept, withheld: map[string]string{},
		capSince: map[string]time.Duration{}, lift: map[string]bool{}, accepted: map[string]acceptedCut{},
		boot: BootNow, recs: map[string]placeRec{}}
}

// NewReal makes a guard on the system clock, with the monotonic reading time.Now carries as the clock that does
// not step.
func NewReal() *Guard {
	start := time.Now()
	return New(time.Now, func() time.Duration { return time.Since(start) })
}

// Shared is the process's guard on the system clock. The core's housekeeping looks at it every tick, and every
// age-based cut in the process asks it.
var Shared = NewReal()

// TooMuch is whether a pass that would remove expired of total at once is more than a pass should: more than
// half of what a place holds says more about the clock than about the contents.
func TooMuch(expired, total int) bool { return expired*2 > total }

// Check looks at the clocks. It is cheap, and is called often enough that a step is seen soon after it is made:
// the first call after a start only takes a reading.
func (g *Guard) Check() {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	g.checkLocked()
}

func (g *Guard) checkLocked() {
	w, m := g.wall().Round(0), g.mono()
	if !g.seen {
		g.seen, g.lastWall, g.lastMono = true, w, m
		return
	}
	step := w.Sub(g.lastWall) - (m - g.lastMono)
	g.lastWall, g.lastMono = w, m
	if g.held {
		g.ahead += step
		switch {
		case g.ahead <= g.Bound || m-g.heldSince >= g.Hold:
			g.releaseLocked()
		case g.carried && step > g.Bound:
			// A new step while a hold from before the start is in force: it is a step this process saw, and
			// a clock an operator has just set is not made right by that (it marks the boot's clock checked).
			g.holdLocked(w, m, step, false, "")
		case g.carried && g.trustedLocked():
			// The boot's clock has been checked against a time source (or an operator set it) since the
			// hold was found: it was the box's start that made the clock look ahead.
			g.releaseLocked()
		}
		return
	}
	if step > g.Bound {
		g.holdLocked(w, m, step, false, "")
	}
}

// trustedLocked is Trusted for a caller that holds the lock: the trust function is the core's and does not
// call back into the guard.
func (g *Guard) trustedLocked() bool { return g.trust == nil || g.trust() }

// holdLocked starts, or restarts, the hold: ahead is how far the clock is in front, carried says it began before
// this look (the clock was found ahead at the start), why is the text for a hold that has its own.
func (g *Guard) holdLocked(w time.Time, m, ahead time.Duration, carried bool, why string) {
	g.held, g.heldSince, g.ahead, g.carried, g.why = true, m, ahead, carried, why
	r := &holdRec{Since: w.UTC(), AheadSec: ahead.Seconds(), Carried: carried, Why: why}
	if id, clk, ok := g.boot(); ok {
		r.BootID, r.BootClock = id, clk
		r.Base, r.HasBase = float64(w.Unix())+float64(w.Nanosecond())/1e9-clk-ahead.Seconds(), true
	}
	g.hold = r
	g.dirty = true
}

// releaseLocked ends the hold and forgets its record.
func (g *Guard) releaseLocked() {
	g.held, g.ahead, g.carried, g.why = false, 0, false, ""
	if g.hold != nil {
		g.hold = nil
		g.dirty = true
	}
}

// SetStamp gives the guard the last time the clock was known to be right (the clock subsystem's stamp, which
// only a clock something checked is written to), for Start.
func (g *Guard) SetStamp(f func() (time.Time, bool)) {
	g.mu.Lock()
	g.stamp = f
	g.mu.Unlock()
}

// Start looks once, when the process starts, at what a restart could have hidden: a clock far ahead of the last
// time it was known right (a step made before the core ran, or a hand set followed by a restart) while the
// boot's clock has not been checked against a time source. The cuts are held then until the clock is checked,
// or Hold has passed, whichever is first; the alarm says which (A-4080). A hold the store gave back is kept and
// this adds none. SetStore calls it; a guard with no store and a stamp calls it itself.
func (g *Guard) Start() {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	g.checkLocked()
	g.startLocked()
}

func (g *Guard) startLocked() {
	if g.started {
		return
	}
	g.started = true
	g.checkLocked()
	if g.held || g.stamp == nil || g.trustedLocked() {
		return
	}
	st, ok := g.stamp()
	if !ok {
		return
	}
	// How far ahead of the stamp the clock may honestly be: the box was up since the boot began, and a hardware
	// clock or a floor puts it back at the stamp. Anything more is a clock nothing has checked.
	var up time.Duration
	if _, clk, ok := g.boot(); ok {
		up = time.Duration(clk * float64(time.Second))
	}
	if ahead := g.lastWall.Sub(st) - up; ahead > g.Bound {
		g.holdLocked(g.lastWall, g.mono(), ahead, true, fmt.Sprintf("the clock is ahead of the last time it was known to be right by %s, and has not been checked against a time source since the box started, so nothing is removed by age until it is, or %s have passed", ahead.Round(time.Minute), g.Hold))
	}
}

// Held is whether a forward step is holding the cuts, and by how much the clock is ahead.
func (g *Guard) Held() (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	g.checkLocked()
	return g.held, g.ahead
}

// Allow is asked by a place that is about to cut by age: kind names the place, expired is how many of its total
// items the age rule would remove. It answers whether to go on. A refusal is remembered under kind, with the
// reason, until the place is asked again and may cut or has nothing to cut.
func (g *Guard) Allow(kind string, expired, total int) bool {
	return g.AllowFrom(kind, expired, total, 1)
}

// AllowFrom is Allow with the one-pass cap applied only to a place that holds at least capFrom items: a place of
// a few items can lose most of them in an honest pass. A forward step holds the cut whatever the size.
func (g *Guard) AllowFrom(kind string, expired, total, capFrom int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	g.checkLocked()
	if expired <= 0 {
		g.clearLocked(kind)
		return true
	}
	switch {
	case g.held:
		// A forward step is not the cap: the count of the cap's refusal starts again when it is the cap.
		g.dropCapLocked(kind)
		g.withheld[kind] = g.heldText()
	case total >= capFrom && TooMuch(expired, total):
		now := g.mono()
		since, ok := g.capSince[kind]
		if !ok {
			since = now
			g.capSince[kind] = since
			g.recs[kind] = g.recNow(0)
			g.dirty = true
		}
		switch {
		case g.lift[kind]:
			delete(g.lift, kind)
			g.accept(kind, now, fmt.Sprintf("an operator lifted the refusal of an age cut that would remove %d of %d at once, and it went ahead", expired, total))
			return true
		case g.Accept > 0 && now-since >= g.Accept && g.trustedLocked():
			g.accept(kind, now, fmt.Sprintf("an age cut that would remove %d of %d at once was refused for %s on the same place, and is accepted now: the clock may have been wrong when what is kept was written, and is right now, so the cut went ahead", expired, total, days(g.Accept)))
			return true
		}
		if g.Accept > 0 && now-since >= g.Accept {
			// The wait is over by the clock the count uses, and the boot's clock has been checked by nobody: a
			// clock that came up a week ahead would complete it (A-4080).
			g.withheld[kind] = fmt.Sprintf("an age cut would remove %d of %d at once, which the clock may explain, and the refusal has stood for %s, but the clock has not been checked against a time source since the box started, so it is not accepted yet; the release-retention action lets it through", expired, total, days(g.Accept))
			return false
		}
		g.withheld[kind] = fmt.Sprintf("an age cut would remove %d of %d at once, which the clock may explain, so nothing is removed by age; it is accepted if it stands for %s, or sooner by the release-retention action", expired, total, days(g.Accept))
	default:
		g.clearLocked(kind)
		return true
	}
	return false
}

// heldText is why the cuts are held, for the alarm.
func (g *Guard) heldText() string {
	if g.why != "" {
		return g.why
	}
	return fmt.Sprintf("the clock moved forward by %s, so nothing is removed by age until it is put back or %s have passed", g.ahead.Round(time.Second), g.Hold)
}

// days says a duration in whole days when it is one.
func days(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	}
	return d.Round(time.Second).String()
}

// accept lets a place's cut go ahead and keeps the reason for the alarm.
func (g *Guard) accept(kind string, now time.Duration, text string) {
	delete(g.withheld, kind)
	g.dropCapLocked(kind)
	g.accepted[kind] = acceptedCut{text: text, at: now}
}

// clearLocked forgets everything held about a place that may cut, or has nothing to cut. An accepted note stays
// until it has been said for NotesFor, so the alarm outlives the pass that made the cut.
func (g *Guard) clearLocked(kind string) {
	delete(g.withheld, kind)
	g.dropCapLocked(kind)
	delete(g.lift, kind)
}

// dropCapLocked forgets when a place was first refused, in memory and in the store.
func (g *Guard) dropCapLocked(kind string) {
	delete(g.capSince, kind)
	if _, ok := g.recs[kind]; ok {
		delete(g.recs, kind)
		g.dirty = true
	}
}

// recNow is the record of a refusal that began carried ago, read on the clocks now.
func (g *Guard) recNow(carried time.Duration) placeRec {
	r := placeRec{First: g.wall().Round(0).Add(-carried).UTC()}
	if id, clk, ok := g.boot(); ok {
		r.BootID, r.BootClock = id, clk-carried.Seconds()
	}
	return r
}

// SetStore gives the guard a file to keep the time each place was first refused in, and reads what an earlier
// run left. A refusal found there counts from when it began: by the boot clock when the file is from this
// boot, by the wall clock when it is from another (the box was off, and the wall clock is all that ran). The
// file's own time is then taken over by this boot, so what follows is counted on clocks that do not step.
// A file that cannot be read starts every count again now, and says so (StoreNote), as a guard that
// forgot would otherwise be a guard that quietly never accepts.
//
// legacy is where an earlier version kept the file (CGS-1, A-3790: the config root, which a snapshot restore rolls
// back). When path is absent and a legacy file is there, it is read, written to path, and removed once that write
// succeeded, so a box that already has a count keeps it.
func (g *Guard) SetStore(path string, legacy ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	defer g.startLocked() // after the store is read, and before it is written
	g.checkLocked()
	g.store = path
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		for _, old := range legacy {
			if old == "" || old == path {
				continue
			}
			if d, e := os.ReadFile(old); e == nil || !errors.Is(e, fs.ErrNotExist) {
				data, err = d, e
				g.legacy = old
				g.dirty = true // written to the new place by the flush below
				break
			}
		}
		if g.legacy == "" {
			return
		}
	}
	var f storeFile
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	if err != nil {
		g.readNote = fmt.Sprintf("the clock guard's record of when each place was first refused could not be read (%v), so every count of how long a place has been refused begins again now.", err)
		g.dirty = true // the next write replaces what could not be read
		g.legacy = ""  // an old file that could not be read is left where it is
		return
	}
	now := g.mono()
	id, clk, bootOK := g.boot()
	for kind, r := range f.Places {
		var carried time.Duration
		if bootOK && r.BootID != "" && r.BootID == id {
			carried = time.Duration((clk - r.BootClock) * float64(time.Second))
		} else {
			carried = g.wall().Sub(r.First)
		}
		if carried < 0 {
			carried = 0
		}
		g.capSince[kind] = now - carried
		g.recs[kind] = g.recNow(carried)
		g.dirty = true
	}
	g.restoreHoldLocked(f.Hold, now, id, clk, bootOK)
}

// restoreHoldLocked gives back the hold the store kept. In the same boot it is counted by the boot clock, and
// ends when the clock is found put back (the wall clock less the boot clock is what it was before the step)
// or Hold has passed. After a reboot the boot clock started again and nothing says how far ahead the clock was:
// the hold is carried, and lasts until the boot's clock has been checked against a time source or Hold of this
// boot has passed.
func (g *Guard) restoreHoldLocked(r *holdRec, now time.Duration, id string, clk float64, bootOK bool) {
	if r == nil {
		return
	}
	w := g.wall().Round(0)
	if bootOK && r.BootID != "" && r.BootID == id {
		elapsed := time.Duration((clk - r.BootClock) * float64(time.Second))
		if elapsed < 0 {
			elapsed = 0
		}
		ahead := time.Duration(r.AheadSec * float64(time.Second))
		if r.HasBase {
			ahead = time.Duration((float64(w.Unix()) + float64(w.Nanosecond())/1e9 - clk - r.Base) * float64(time.Second))
		}
		if elapsed >= g.Hold || ahead <= g.Bound || (r.Carried && g.trustedLocked()) {
			g.dirty = true // the record is dropped
			return
		}
		g.held, g.heldSince, g.ahead, g.carried, g.why = true, now-elapsed, ahead, r.Carried, r.Why
		g.hold = r
		return
	}
	// Another boot, or no boot clock: the wall clock saw the hold begin and the box has been off since.
	if g.trustedLocked() {
		g.dirty = true
		return
	}
	why := fmt.Sprintf("the clock moved forward by %s before the box was restarted, and has not been checked against a time source since, so nothing is removed by age until it is, or %s have passed", time.Duration(r.AheadSec*float64(time.Second)).Round(time.Second), g.Hold)
	g.holdLocked(w, now, time.Duration(r.AheadSec*float64(time.Second)), true, why)
}

// StoreNote is why the store could not be read or written, or "" when it is in order. The core says it in the
// retention alarm while a refusal is being counted.
func (g *Guard) StoreNote() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.TrimSpace(g.readNote + " " + g.writeNote)
}

// flushLocked writes the store when a place or the hold was added, changed or dropped, and makes or removes the
// held file to match.
func (g *Guard) flushLocked() {
	g.syncHeldFileLocked()
	if g.store == "" || !g.dirty {
		return
	}
	g.dirty = false
	data, err := json.MarshalIndent(storeFile{Places: g.recs, Hold: g.hold}, "", " ")
	if err == nil {
		err = os.MkdirAll(filepath.Dir(g.store), 0o700)
	}
	if err == nil {
		tmp := g.store + ".new"
		if err = os.WriteFile(tmp, data, 0o600); err == nil {
			err = os.Rename(tmp, g.store)
		}
	}
	if err != nil {
		g.writeNote = fmt.Sprintf("the clock guard's record of when each place was first refused and of a hold on the clock could not be written (%v), so a restart of the core begins every count again and forgets a hold", err)
		g.dirty = true
		return
	}
	g.writeNote = ""
	if g.legacy != "" {
		_ = os.Remove(g.legacy)
		g.legacy = ""
	}
}

// SetHeldFile names a file that exists while the cuts are held, for the log daemon, which cuts by age in a
// process of its own and has no guard: it reads the file before each cut (A-4080). It is made and removed by
// the guard, on the volatile state directory, so a reboot starts without it and the hold's own record (the store)
// puts it back.
func (g *Guard) SetHeldFile(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.heldPath = path
	g.heldWritten = !g.held // forces the first write
	g.syncHeldFileLocked()
}

func (g *Guard) syncHeldFileLocked() {
	if g.heldPath == "" || g.heldWritten == g.held {
		return
	}
	var err error
	if g.held {
		if err = os.MkdirAll(filepath.Dir(g.heldPath), 0o755); err == nil {
			err = os.WriteFile(g.heldPath, []byte(g.heldText()+"\n"), 0o644)
		}
	} else if err = os.Remove(g.heldPath); errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err == nil {
		g.heldWritten = g.held
	}
}

// LiftOnce lets the places the one-pass cap refuses now make their cut at their next pass, once: the places a
// forward step holds are not lifted, as the clock is what is wrong there. It returns the places lifted, sorted.
func (g *Guard) LiftOnce() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checkLocked()
	var out []string
	for kind := range g.capSince {
		if _, refused := g.withheld[kind]; refused && !g.held {
			g.lift[kind] = true
			out = append(out, kind)
		}
	}
	sort.Strings(out)
	return out
}

// Notes lists the places whose refusal was accepted lately, one string each ("kind: what happened"), sorted, for
// the alarm to say so. A note is kept for NotesFor.
func (g *Guard) Notes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.mono()
	out := make([]string, 0, len(g.accepted))
	for k, a := range g.accepted {
		if now-a.at >= NotesFor {
			delete(g.accepted, k)
			continue
		}
		out = append(out, k+": "+a.text)
	}
	sort.Strings(out)
	return out
}

// Reasons lists each place that was refused and why, sorted, one string each ("kind: reason"). Empty when
// every cut is going ahead.
func (g *Guard) Reasons() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.withheld))
	for k, v := range g.withheld {
		out = append(out, k+": "+v)
	}
	sort.Strings(out)
	return out
}

// Forget drops a place's refusal: the place is gone, or switched its retention off.
func (g *Guard) Forget(kind string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.flushLocked()
	g.clearLocked(kind)
	delete(g.accepted, kind)
}
