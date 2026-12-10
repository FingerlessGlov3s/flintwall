// Package engine is the dynamic DNS addon's logic for one record, apart from the box and the
// protocols, so it runs in tests on a fake clock: which addresses the record should hold, when to
// send them (on a change, no more than once per min-interval, and again every refresh), what to do
// with each answer (stop on a fatal one until the config changes, back off on a server's trouble),
// and what the authoritative servers answer now (the M9 audit's "Dynamic DNS addon" rows).
package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Settings are one record's, from its row.
type Settings struct {
	Hostname   string
	V4, V6     []Source
	IncludeULA bool
	// OnLoss is keep (leave the last addresses in DNS) or remove (delete the family's set).
	OnLoss string
	// CanRemove says the protocol can delete a set, which only RFC 2136 can.
	CanRemove     bool
	MinInterval   time.Duration
	Refresh       time.Duration
	CheckInterval time.Duration
	// Verify asks the authoritative servers what they answer, for status.
	Verify bool
	// Config identifies the record's settings: when it changes, a stop is cleared and the record
	// is sent again, as the operator has changed something.
	Config string
	// CheckKey is what the web sources' answers depend on, the check URL and whether plain HTTP is
	// allowed: an answer kept under another one is not the new URL's answer.
	CheckKey string
}

// Defaults are the audit's: min-interval 60 s, refresh 25 days, a check every 5 minutes.
func Defaults() Settings {
	return Settings{OnLoss: "keep", MinInterval: time.Minute, Refresh: 25 * 24 * time.Hour, CheckInterval: 5 * time.Minute, Verify: true}
}

// Backoff after a server's trouble (911, dnserr, SERVFAIL, no answer): from 5 minutes, doubling,
// to an hour.
const (
	BackoffMin = 5 * time.Minute
	BackoffMax = time.Hour
)

// Box is what the engine reads from the box.
type Box interface {
	// Addresses are an interface's addresses, as the kernel has them.
	Addresses(ctx context.Context, iface string) ([]KernelAddr, error)
	// PoolPrefix is an IPv6 pool's prefix now, invalid while it has none.
	PoolPrefix(ctx context.Context, pool string) (netip.Prefix, error)
	// Alias is a dynamic-ipv6-host alias's addresses now.
	Alias(ctx context.Context, name string) ([]netip.Addr, error)
	// Web asks the check URL, from local, what address the request came from.
	Web(ctx context.Context, local netip.Addr, ipv6 bool) (netip.Addr, error)
	// Report is the record's status.
	Report(ctx context.Context, r Report)
}

// Update is what a protocol sends.
type Update struct {
	Hostname string
	V4, V6   []netip.Addr
	// Touch4 and Touch6 say which families are written. An empty touched family deletes its set.
	Touch4, Touch6 bool
	// Local4 and Local6 are where the update leaves from, by the family the server is reached
	// on, so it goes out the interface whose address it publishes. Unset leaves it to routing.
	Local4, Local6 netip.Addr
}

// Outcome is what an answer means.
type Outcome int

const (
	// OK: the server took it (good, nochg, NOERROR, a success status).
	OK Outcome = iota
	// Retry: the server's trouble or no answer. Back off and try again.
	Retry
	// Fatal: the server refuses this record (badauth, nohost, notfqdn, abuse, NOTAUTH, BADSIG, a
	// 401). Sending again would only get it blocked, so it stops until its config changes.
	Fatal
)

// Result is a protocol's answer.
type Result struct {
	Outcome Outcome
	Message string
	// Dropped are addresses the protocol couldn't send, such as a second address to a dyndns2
	// service that takes one.
	Dropped []netip.Addr
}

// Sender is one protocol.
type Sender interface {
	Send(ctx context.Context, u Update) Result
}

// Checker asks the name's authoritative servers what they answer.
type Checker interface {
	Lookup(ctx context.Context, hostname string) ([]netip.Addr, error)
}

// stepBack takes a saved time that is after now as now, and a wait that is longer than the backoff it came
// from as that backoff: the clock was ahead when the state was written, and is right now, so the update
// made then must not hold back every later one until the clock catches up.
func (st *State) stepBack(now time.Time) {
	if st.LastAttempt.After(now) {
		st.LastAttempt = now
	}
	if st.LastSuccess.After(now) {
		st.LastSuccess = now
	}
	if limit := now.Add(max(st.Backoff, 0)); st.NextTry.After(limit) {
		st.NextTry = limit
	}
}

// State is what's kept across a restart, in the addon's /data.
type State struct {
	Config      string               `json:"config"`
	Sent4       []string             `json:"sent4,omitempty"`
	Sent6       []string             `json:"sent6,omitempty"`
	LastAttempt time.Time            `json:"last-attempt,omitzero"`
	LastSuccess time.Time            `json:"last-success,omitzero"`
	Backoff     time.Duration        `json:"backoff,omitempty"`
	NextTry     time.Time            `json:"next-try,omitzero"`
	Stopped     string               `json:"stopped,omitempty"`
	LastResult  string               `json:"last-result,omitempty"`
	Dropped     []string             `json:"dropped,omitempty"`
	FirstSeen   map[string]time.Time `json:"first-seen,omitempty"`
	Web         map[string]WebSeen   `json:"web,omitempty"`
	WebKey      string               `json:"web-key,omitempty"`
	// Standby is set while the box is known not to publish, and kept: a restart on the box that
	// became active meanwhile sends again, as the other box may have changed DNS.
	Standby bool `json:"standby,omitempty"`
}

// WebSeen is a web source's last answer.
type WebSeen struct {
	Addr string    `json:"addr"`
	At   time.Time `json:"at"`
}

// Report is the record's status.
type Report struct {
	// State is ok, waiting (a change held for min-interval), backoff, stopped, no-address or
	// error (a source couldn't be read, so nothing is sent rather than half the set).
	State      string
	IPv4, IPv6 []string
	LastUpdate time.Time
	LastResult string
	NextTry    time.Time
	Message    string
	Dropped    []string
	DNS        []string
	// DNSMatch is yes, no, or unknown (not checked, or the check failed).
	DNSMatch string
	Notes    []string
}

// Engine runs one record.
type Engine struct {
	s     Settings
	box   Box
	send  Sender
	check Checker
	st    State
	force bool
	fresh bool
	// takeover says the box just became the one that publishes: what it sent before says nothing of
	// what DNS holds now, as the other box may have changed it since.
	takeover bool
	dns   []string
	dnsAt time.Time
	dnsOK bool
	dnsEr string
	// Changed is told the state each time it changes, to keep it.
	Changed func(State)
}

// New makes an engine from saved state, which may be empty.
func New(s Settings, box Box, send Sender, check Checker, st State) *Engine {
	return &Engine{s: s, box: box, send: send, check: check, st: st}
}

// State is the state now.
func (e *Engine) State() State { return e.st }

// UpdateNow sends at the next step whatever the timers say, and clears a stop: the operator's
// update-now action.
func (e *Engine) UpdateNow() { e.force = true }

// Takeover is told when the box becomes the one that publishes (the active box of a pair). What it last
// sent is forgotten, so the next step sends its addresses, within min-interval and any backoff; a
// stop stays, as it is about the record's config.
func (e *Engine) Takeover() { e.takeover = true }

// MarkStandby is told each pass while the box is known not to publish, so the state kept says so; the
// next step that publishes sends again, even after a restart. A box whose role has not been heard yet is
// not marked: a restart on the box that was active changes nothing it sent.
func (e *Engine) MarkStandby() {
	if !e.st.Standby {
		e.st.Standby = true
		e.changed()
	}
}

// Invalidate makes web sources ask again at the next step, as when an interface's address changed.
func (e *Engine) Invalidate() { e.fresh = true }

func (e *Engine) changed() {
	if e.Changed != nil {
		e.Changed(e.st)
	}
}

func strs(a []netip.Addr) []string {
	out := []string{}
	for _, x := range a {
		out = append(out, x.String())
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Step looks at the record once.
func (e *Engine) Step(ctx context.Context, now time.Time) {
	if e.st.Config != e.s.Config {
		// The kept web answers go with the check URL they were asked of, and no other.
		web := e.st.Web
		if e.st.WebKey != e.s.CheckKey {
			web = nil
		}
		e.st = State{Config: e.s.Config, FirstSeen: e.st.FirstSeen, Web: web, WebKey: e.s.CheckKey}
		e.changed()
	}
	if e.takeover || e.st.Standby {
		e.takeover, e.st.Standby = false, false
		e.st.Sent4, e.st.Sent6, e.st.LastSuccess = nil, nil, time.Time{}
		e.changed()
	}
	force := e.force
	e.force = false
	if force && e.st.Stopped != "" {
		e.st.Stopped = ""
		e.changed()
	}
	e.st.stepBack(now)
	rep := Report{IPv4: e.st.Sent4, IPv6: e.st.Sent6, LastUpdate: e.st.LastSuccess, LastResult: e.st.LastResult, Dropped: e.st.Dropped}
	defer func() {
		e.verify(ctx, now, &rep)
		e.box.Report(ctx, rep)
	}()
	if e.st.Stopped != "" {
		rep.State, rep.Message = "stopped", "stopped after "+e.st.Stopped+": it won't send again until its config changes or update-now is run"
		return
	}
	g, err := e.gather(ctx, now)
	rep.Notes = g.notes
	if err != nil {
		rep.State, rep.Message = "error", err.Error()
		return
	}
	touch4 := len(e.s.V4) > 0 && (len(g.v4) > 0 || e.s.OnLoss == "remove" && e.s.CanRemove)
	touch6 := len(e.s.V6) > 0 && (len(g.v6) > 0 || e.s.OnLoss == "remove" && e.s.CanRemove)
	if !touch4 && !touch6 {
		rep.State, rep.Message = "no-address", "no source has an address to publish, so DNS keeps what it has"
		return
	}
	w4, w6 := strs(g.v4), strs(g.v6)
	differs := touch4 && !slices.Equal(w4, e.st.Sent4) || touch6 && !slices.Equal(w6, e.st.Sent6)
	refresh := e.st.LastSuccess.IsZero() || now.Sub(e.st.LastSuccess) >= e.s.Refresh
	switch {
	case !differs && !refresh && !force:
		rep.State = "ok"
		return
	case !force && now.Before(e.st.NextTry):
		rep.State, rep.NextTry = "backoff", e.st.NextTry
		rep.Message = "waiting after " + e.st.LastResult
		return
	case !force && !e.st.LastAttempt.IsZero() && now.Sub(e.st.LastAttempt) < e.s.MinInterval:
		rep.State, rep.NextTry = "waiting", e.st.LastAttempt.Add(e.s.MinInterval)
		rep.Message = "a change waits for min-interval"
		return
	}
	u := Update{Hostname: e.s.Hostname, Touch4: touch4, Touch6: touch6, Local4: g.local4, Local6: g.local6}
	if touch4 {
		u.V4 = g.v4
	}
	if touch6 {
		u.V6 = g.v6
	}
	r := e.send.Send(ctx, u)
	e.st.LastAttempt = now
	e.st.LastResult = r.Message
	switch r.Outcome {
	case OK:
		if touch4 {
			e.st.Sent4 = w4
		}
		if touch6 {
			e.st.Sent6 = w6
		}
		e.st.LastSuccess, e.st.Backoff, e.st.NextTry = now, 0, time.Time{}
		e.st.Dropped = strs(r.Dropped)
		if len(r.Dropped) == 0 {
			e.st.Dropped = nil
		}
		e.dnsAt = time.Time{} // look again now
		rep.State = "ok"
	case Retry:
		e.st.Backoff = min(max(2*e.st.Backoff, BackoffMin), BackoffMax)
		e.st.NextTry = now.Add(e.st.Backoff)
		rep.State, rep.NextTry, rep.Message = "backoff", e.st.NextTry, "the server had trouble: "+r.Message
	default:
		e.st.Stopped = r.Message
		rep.State = "stopped"
		rep.Message = "stopped after " + r.Message + ": it won't send again until its config changes or update-now is run"
	}
	e.changed()
	rep.IPv4, rep.IPv6, rep.LastUpdate, rep.LastResult, rep.Dropped = e.st.Sent4, e.st.Sent6, e.st.LastSuccess, e.st.LastResult, e.st.Dropped
}

type gathered struct {
	v4, v6         []netip.Addr
	local4, local6 netip.Addr
	notes          []string
}

// gather reads every source. Any source that can't be read is an error for the whole record, as
// sending the rest would take that source's address out of DNS; a source with no address now
// gives none, which is what's true.
func (e *Engine) gather(ctx context.Context, now time.Time) (gathered, error) {
	var g gathered
	if e.st.FirstSeen == nil {
		e.st.FirstSeen = map[string]time.Time{}
	}
	seen := map[string]bool{}
	ifaces := map[string][]KernelAddr{}
	addrsOf := func(n string) ([]KernelAddr, error) {
		if a, ok := ifaces[n]; ok {
			return a, nil
		}
		a, err := e.box.Addresses(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("reading %s's addresses: %w", n, err)
		}
		ifaces[n] = a
		return a, nil
	}
	fresh := e.fresh
	e.fresh = false
	for _, fam := range []bool{false, true} {
		srcs, out, local := e.s.V4, &g.v4, &g.local4
		if fam {
			srcs, out, local = e.s.V6, &g.v6, &g.local6
		}
		for _, src := range srcs {
			var got []netip.Addr
			switch src.Kind {
			case "literal":
				got = []netip.Addr{src.Addr}
			case "interface", "pool", "web":
				as, err := addrsOf(src.Interface)
				if err != nil {
					return g, err
				}
				var within netip.Prefix
				if src.Kind == "pool" {
					if within, err = e.box.PoolPrefix(ctx, src.Pool); err != nil {
						return g, fmt.Errorf("reading pool %s: %w", src.Pool, err)
					}
					if !within.IsValid() {
						g.notes = append(g.notes, src.String()+": the pool has no prefix now")
						continue
					}
				}
				a, ok := Choose(as, fam, e.s.IncludeULA, within, e.st.FirstSeen, now)
				if !ok {
					g.notes = append(g.notes, src.String()+": no usable address on the interface now")
					continue
				}
				if !(*local).IsValid() {
					*local = a
				}
				if src.Kind != "web" {
					got = []netip.Addr{a}
					if Private(a) {
						g.notes = append(g.notes, src.String()+": "+a.String()+" is a private address, which nothing outside reaches; web:"+src.Interface+" learns the address from outside")
					}
					break
				}
				key := src.Interface + map[bool]string{false: "/4", true: "/6"}[fam]
				w, ok := e.st.Web[key]
				if fresh || !ok || now.Sub(w.At) >= e.s.CheckInterval || w.At.After(now) {
					wa, err := e.box.Web(ctx, a, fam)
					if err != nil {
						return g, fmt.Errorf("%s: asking the check URL: %w", src, err)
					}
					if wa.Is6() != fam || wa.Is4In6() {
						return g, fmt.Errorf("%s: the check URL answered %s, of the other family", src, wa)
					}
					if !Public(wa) {
						return g, fmt.Errorf("%s: the check URL answered %s, which isn't a public address, so it isn't published", src, wa)
					}
					if e.st.Web == nil {
						e.st.Web = map[string]WebSeen{}
					}
					w = WebSeen{Addr: wa.String(), At: now}
					e.st.Web[key] = w
				}
				wa, err := netip.ParseAddr(w.Addr)
				if err != nil {
					return g, fmt.Errorf("%s: kept address %q: %w", src, w.Addr, err)
				}
				got = []netip.Addr{wa}
			case "alias":
				as, err := e.box.Alias(ctx, src.Alias)
				if err != nil {
					return g, fmt.Errorf("reading alias %s: %w", src.Alias, err)
				}
				if len(as) == 0 {
					g.notes = append(g.notes, src.String()+": the alias has no address now")
				}
				got = as
			}
			for _, a := range got {
				if !seen[a.String()] {
					seen[a.String()] = true
					*out = append(*out, a)
				}
			}
		}
	}
	// Forget addresses gone for a day, so the map doesn't grow without end.
	for k, t := range e.st.FirstSeen {
		if now.Sub(t) > 24*time.Hour {
			still := false
			for _, as := range ifaces {
				for _, a := range as {
					if a.Prefix.Addr().String() == k {
						still = true
					}
				}
			}
			if !still {
				delete(e.st.FirstSeen, k)
			}
		}
	}
	return g, nil
}

// verify asks the authoritative servers, no more than once per check-interval, or straight after
// an update, and compares their answer with what was sent, for the families the record publishes.
func (e *Engine) verify(ctx context.Context, now time.Time, rep *Report) {
	rep.DNSMatch = "unknown"
	if !e.s.Verify || e.check == nil {
		return
	}
	if e.dnsAt.IsZero() || now.Sub(e.dnsAt) >= e.s.CheckInterval || e.dnsAt.After(now) {
		e.dnsAt = now
		got, err := e.check.Lookup(ctx, e.s.Hostname)
		e.dnsOK, e.dnsEr = err == nil, ""
		if err != nil {
			e.dnsEr = err.Error()
		}
		e.dns = nil
		for _, a := range got {
			if a.Is4() && len(e.s.V4) > 0 || a.Is6() && len(e.s.V6) > 0 {
				e.dns = append(e.dns, a.String())
			}
		}
		sort.Strings(e.dns)
	}
	if !e.dnsOK {
		rep.Notes = append(rep.Notes, "asking the authoritative servers: "+e.dnsEr)
		return
	}
	rep.DNS = e.dns
	want := append(append([]string{}, e.st.Sent4...), e.st.Sent6...)
	sort.Strings(want)
	if e.st.LastSuccess.IsZero() {
		return
	}
	rep.DNSMatch = "no"
	if slices.Equal(want, e.dns) {
		rep.DNSMatch = "yes"
	} else {
		rep.Notes = append(rep.Notes, "the authoritative servers answer "+strings.Join(nonEmpty(e.dns), ", ")+", not what was sent")
	}
}

func nonEmpty(s []string) []string {
	if len(s) == 0 {
		return []string{"nothing"}
	}
	return s
}
