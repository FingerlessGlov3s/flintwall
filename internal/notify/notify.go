// Package notify sends the box's alarms by mail (A-325, A-1504): each destination chooses alarms by
// severity and by source, flapping is joined into one message per digest window, and mail that cannot be
// sent waits in a queue and is tried again.
package notify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/store"
)

// Event is one alarm event, as the core reports it.
type Event struct {
	Kind     string
	Severity string
	Source   string
	Detail   string
	// Raised is true for a raise or a change of severity, false for a clear.
	Raised bool
	Time   time.Time
}

// Destination is one row of /system/notification.
type Destination struct {
	Name        string
	Enabled     bool
	Server      string
	Port        int
	Security    string // tls, starttls, none
	CheckCert   bool
	User        string
	Password    string // resolved when sending, never kept in config
	PasswordRef string
	From        string
	To          []string
	MinSeverity string
	Sources     []string // empty is all
	Digest      time.Duration
	SrcAddress  string
	// AllowLocal lets the sender connect to the box itself (A-3600).
	AllowLocal bool
}

// Wants says whether the destination wants an event: its severity is at or above the minimum, and the
// source is one it lists (or it lists none).
func (d Destination) Wants(e Event) bool {
	if !d.Enabled || alarm.Rank(e.Severity) < alarm.Rank(d.MinSeverity) {
		return false
	}
	if len(d.Sources) == 0 {
		return true
	}
	for _, s := range d.Sources {
		if s == e.Source {
			return true
		}
	}
	return false
}

// Message is one mail to send.
type Message struct {
	Subject string
	Body    string
}

// Sender delivers a message to a destination.
type Sender func(ctx context.Context, d Destination, m Message) error

type window struct {
	opened time.Time
	// state is the last event per kind in the window, and was says whether the destination already knew
	// the alarm as raised when the window opened.
	last map[string]Event
	was  map[string]bool
}

// Notifier collects events per destination, joins them by digest window, and sends.
type Notifier struct {
	mu      sync.Mutex
	dests   map[string]Destination
	wins    map[string]*window
	known   map[string]map[string]bool // destination -> kinds it was told are raised
	queue   map[string][]Message
	retryAt map[string]time.Time
	fails   map[string]int
	status  map[string]Status
	send    Sender
	now     func() time.Time
	// MaxQueue bounds a destination's queue; the oldest message goes first, and is counted.
	MaxQueue int
	dropped  map[string]int

	// state keeps the queue and what each destination was told across a restart (Persist).
	state  *store.Dir
	replay []Event
	dirty  bool // the queue or what was told changed since it was saved
	// OnError is told when the state can't be saved, so it isn't silent: mail still goes, but a restart
	// would lose what waits.
	OnError func(error)
}

const stateFile = "notify-state.json"

// saved is what survives a restart: the mail waiting for a destination and the alarms each one has
// been told are raised. Windows that were open are not kept: Replay brings back what they held.
type saved struct {
	Queue map[string][]Message       `json:"queue,omitempty"`
	Known map[string]map[string]bool `json:"known,omitempty"`
}

// Persist keeps the notifier's queue and what its destinations were told in dir, reading what an
// earlier run left. The queue is by destination name and waits for SetDestinations to name them.
func (n *Notifier) Persist(dir *store.Dir) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	var sv saved
	if _, err := dir.Load(stateFile, &sv); err != nil {
		return fmt.Errorf("the alarm mail queue can't be read: %w", err)
	}
	for k, q := range sv.Queue {
		n.queue[k] = q
	}
	for k, m := range sv.Known {
		n.known[k] = m
	}
	n.state = dir
	return nil
}

// save writes the state, with n.mu held.
func (n *Notifier) save() {
	if n.state == nil || !n.dirty {
		return
	}
	n.dirty = false
	sv := saved{Queue: map[string][]Message{}, Known: map[string]map[string]bool{}}
	for k, q := range n.queue {
		if len(q) > 0 {
			sv.Queue[k] = q
		}
	}
	for k, m := range n.known {
		if len(m) > 0 {
			sv.Known[k] = m
		}
	}
	if err := n.state.Save(stateFile, sv); err != nil && n.OnError != nil {
		n.OnError(fmt.Errorf("the alarm mail queue can't be saved: %w", err))
	}
}

// Replay hands the notifier the alarms that are raised now, once, after a start: they were loaded
// from disk and never passed the hook, so one raised before a restart and still raised after it was
// never mailed. A destination that was already told of one is not told again. They are added as
// destinations come, so it can be called before SetDestinations.
func (n *Notifier) Replay(events []Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.replay = events
	if len(n.dests) > 0 {
		n.runReplay()
	}
}

func (n *Notifier) runReplay() {
	for _, e := range n.replay {
		n.add(e, true)
	}
	n.replay = nil
}

// Status is a destination's state, for the status view.
type Status struct {
	Queued    int
	LastSent  time.Time
	LastError string
	Dropped   int
}

// New returns a notifier.
func New(send Sender, now func() time.Time) *Notifier {
	if now == nil {
		now = time.Now
	}
	return &Notifier{dests: map[string]Destination{}, wins: map[string]*window{}, known: map[string]map[string]bool{}, queue: map[string][]Message{},
		retryAt: map[string]time.Time{}, fails: map[string]int{}, status: map[string]Status{}, send: send, now: now, MaxQueue: 1000, dropped: map[string]int{}}
}

// SetDestinations replaces the destinations. A destination that went has its window and queue dropped.
func (n *Notifier) SetDestinations(ds []Destination) {
	n.mu.Lock()
	defer n.mu.Unlock()
	next := map[string]Destination{}
	for _, d := range ds {
		next[d.Name] = d
	}
	// What was loaded from disk at start names destinations too: a name the new set lacks is dropped
	// whether or not the previous set had it.
	gone := map[string]bool{}
	for name := range n.dests {
		gone[name] = true
	}
	for _, m := range []map[string]bool{keysOf(n.queue), keysOf(n.known), keysOf(n.wins)} {
		for name := range m {
			gone[name] = true
		}
	}
	for name := range gone {
		if _, ok := next[name]; !ok {
			delete(n.wins, name)
			delete(n.queue, name)
			delete(n.known, name)
			delete(n.status, name)
			// A destination of this name added later starts clean, not behind the old one's back-off.
			delete(n.retryAt, name)
			delete(n.fails, name)
			delete(n.dropped, name)
			n.dirty = true
		}
	}
	n.dests = next
	if n.replay != nil && len(next) > 0 {
		n.runReplay()
	}
	n.save()
}

// Add takes an event for every destination that wants it.
func (n *Notifier) Add(e Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.add(e, false)
}

// add is Add with the lock held. A replayed event skips a destination that was told the alarm is raised.
func (n *Notifier) add(e Event, replayed bool) {
	for name, d := range n.dests {
		if replayed && n.known[name][e.Kind] {
			continue
		}
		if !d.Wants(e) {
			// A clear of an alarm the destination was told about is wanted even if the severity it had
			// last is under the minimum now: the destination heard of the raise.
			if e.Raised || !n.known[name][e.Kind] {
				continue
			}
		}
		w := n.wins[name]
		if w == nil {
			w = &window{opened: e.Time, last: map[string]Event{}, was: map[string]bool{}}
			if w.opened.IsZero() {
				w.opened = n.now()
			}
			n.wins[name] = w
		}
		if _, seen := w.last[e.Kind]; !seen {
			w.was[e.Kind] = n.known[name][e.Kind]
		}
		w.last[e.Kind] = e
	}
}

// Digest builds the message for a window, and says whether there is anything to send. An alarm that was
// raised and cleared inside the window, and that the destination had not been told of, is nothing.
func Digest(name string, last map[string]Event, was map[string]bool) (Message, bool) {
	kinds := make([]string, 0, len(last))
	for k := range last {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool {
		a, b := last[kinds[i]], last[kinds[j]]
		if ra, rb := alarm.Rank(a.Severity), alarm.Rank(b.Severity); ra != rb && a.Raised && b.Raised {
			return ra > rb
		}
		return kinds[i] < kinds[j]
	})
	var raised, cleared []string
	for _, k := range kinds {
		e := last[k]
		switch {
		case e.Raised:
			raised = append(raised, fmt.Sprintf("  %s [%s] %s", k, e.Severity, e.Detail))
		case was[k]:
			cleared = append(cleared, "  "+k)
		}
	}
	if len(raised) == 0 && len(cleared) == 0 {
		return Message{}, false
	}
	var b strings.Builder
	if len(raised) > 0 {
		fmt.Fprintf(&b, "Raised or changed:\n%s\n", strings.Join(raised, "\n"))
	}
	if len(cleared) > 0 {
		fmt.Fprintf(&b, "Cleared:\n%s\n", strings.Join(cleared, "\n"))
	}
	subject := fmt.Sprintf("%d alarms", len(raised)+len(cleared))
	if len(raised)+len(cleared) == 1 {
		k := ""
		for _, kk := range kinds {
			if last[kk].Raised || was[kk] {
				k = kk
			}
		}
		verb := "cleared"
		if last[k].Raised {
			verb = last[k].Severity
		}
		subject = k + " " + verb
	}
	return Message{Subject: "[" + name + "] " + subject, Body: b.String()}, true
}

// Flush closes the windows that have run their digest, queues their messages and tries every queue that
// is due. It returns when the sends have been tried.
func (n *Notifier) Flush(ctx context.Context) {
	n.mu.Lock()
	now := n.now()
	for name, w := range n.wins {
		d, ok := n.dests[name]
		if !ok || now.Sub(w.opened) < d.Digest {
			continue
		}
		delete(n.wins, name)
		msg, any := Digest(name, w.last, w.was)
		if n.known[name] == nil {
			n.known[name] = map[string]bool{}
		}
		n.dirty = true
		for k, e := range w.last {
			n.known[name][k] = e.Raised
			if !e.Raised {
				delete(n.known[name], k)
			}
		}
		if !any {
			continue
		}
		q := append(n.queue[name], msg)
		if n.MaxQueue > 0 && len(q) > n.MaxQueue {
			n.dropped[name] += len(q) - n.MaxQueue
			q = q[len(q)-n.MaxQueue:]
		}
		n.queue[name] = q
	}
	n.save()
	type job struct {
		d Destination
		m Message
	}
	var jobs []job
	for name, q := range n.queue {
		if len(q) == 0 || now.Before(n.retryAt[name]) {
			continue
		}
		d, ok := n.dests[name]
		if !ok {
			continue // mail for a destination the config does not have waits for none
		}
		jobs = append(jobs, job{d, q[0]})
	}
	n.mu.Unlock()
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].d.Name < jobs[j].d.Name })
	for _, j := range jobs {
		err := n.send(ctx, j.d, j.m)
		n.mu.Lock()
		st := n.status[j.d.Name]
		if err != nil {
			n.fails[j.d.Name]++
			back := time.Minute << min(n.fails[j.d.Name]-1, 6) // 1 minute, doubling, to about an hour
			n.retryAt[j.d.Name] = n.now().Add(back)
			st.LastError = err.Error()
		} else {
			n.fails[j.d.Name] = 0
			delete(n.retryAt, j.d.Name)
			st.LastSent, st.LastError = n.now(), ""
			if q := n.queue[j.d.Name]; len(q) > 0 {
				n.queue[j.d.Name] = q[1:]
				n.dirty = true
			}
		}
		n.status[j.d.Name] = st
		n.save()
		n.mu.Unlock()
	}
}

// Status is a destination's state.
func (n *Notifier) Status(name string) Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.status[name]
	st.Queued, st.Dropped = len(n.queue[name]), n.dropped[name]
	return st
}

// SendNow sends one message straight away, for the test action, with the destination's own settings.
func (n *Notifier) SendNow(ctx context.Context, d Destination, m Message) error {
	return n.send(ctx, d, m)
}

// Run flushes every 15 seconds until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.Flush(ctx)
		}
	}
}

func keysOf[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
