package replica

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/bounded"
)

// Entry is one object of runtime state on the second stream (settings/ha.md, Addon-managed runtime
// state): a DHCP lease, a DHCP client WAN's lease, an alias entry a rule added. It isn't config, so
// it's in no commit and a rollback doesn't touch it. Last write wins by revision, and a
// delete is a tombstone, so it can't be undone by an older write arriving late.
type Entry struct {
	Class    string    `json:"class"` // dhcp4-lease, dhcp6-lease, wan-lease, alias-entry, or an addon's
	Key      string    `json:"key"`
	Value    []byte    `json:"value,omitempty"`
	Epoch    int       `json:"epoch"`
	Revision int64     `json:"rev"`
	Deleted  bool      `json:"deleted,omitempty"`
	Expires  time.Time `json:"expires,omitempty"` // an alias entry's timeout, a lease's end: gone after this anywhere
	// Timed and LeftMS are what the peer reads in place of Expires: the time left when it was sent, which the
	// receiver counts from its own clock. An end read on another box's clock is wrong by the difference of
	// the two clocks, and a standby ahead of its peer dropped live leases. Expires stays on the wire
	// for a peer that predates these.
	Timed  bool  `json:"timed,omitempty"`
	LeftMS int64 `json:"left-ms,omitempty"`
}

// newer orders two writes of one key by revision alone. Each box's counter passes every revision it has made
// or seen and the clock (A-650), so the later write is the higher. The config's epoch is the config's fence,
// and promote-config raises it on one box only: ordering by it first made the other box's later writes lose
// until it adopted the epoch, which it never does with config-sync off (A-3444).
func newer(a, b Entry) bool {
	return a.Revision > b.Revision
}

// Sink takes what the peer sent, for one class: the HA subsystem's adapters write leases into Kea's
// store before it starts, alias entries into their sets, and so on. Each is idempotent.
type Sink interface {
	Put(ctx context.Context, e Entry) error
	Delete(ctx context.Context, e Entry) error
}

// Runtime is the runtime stream's state on one box: what it holds by class and key, what's still to
// send, and acks for deletes, which a revocation waits for (runtime-delete-ack-timeout).
type Runtime struct {
	mu     sync.Mutex
	now    func() time.Time
	held   map[string]Entry     // class/key
	tombAt map[string]time.Time // when a tombstone was made or received (see pruneLocked)
	// received marks the tombstones the peer sent: this box has no one to resend them to, so they
	// go after keepGoneReceived. A tombstone made here stays until acked or keepGone.
	received map[string]bool
	pending  []Entry
	rev      int64
	epoch    func() int
	acks     map[string]chan struct{}
	sinks    map[string]Sink
	lagged   map[string]int // entries queued by class
	// unkept counts, by class, entries the stream turned away or dropped because a table was full
	// Shown beside the lag in status.
	unkept map[string]int
	sentAt time.Time
	sent   int
	// resend is set when something that should be sent was not queued (the queue was full, or sending
	// was off): once the queue has drained, everything held is queued again, so nothing is lost for good.
	resend bool
	// sweep limits how often a full held table is walked for entries that have lapsed.
	sweep bounded.Sweep[string, Entry]
	// Rate is runtime-rate: entries a second at most, so a burst of alias entries can't crowd out
	// config or heartbeats.
	Rate int
}

// NewRuntime starts an empty stream.
func NewRuntime(epoch func() int, now func() time.Time) *Runtime {
	if now == nil {
		now = time.Now
	}
	return &Runtime{now: now, epoch: epoch, held: map[string]Entry{}, tombAt: map[string]time.Time{}, received: map[string]bool{}, acks: map[string]chan struct{}{}, sinks: map[string]Sink{}, lagged: map[string]int{}, unkept: map[string]int{}, Rate: 1000}
}

// nextLocked is the revision of a local write: past every revision this box has made or seen, and
// no lower than the clock in nanoseconds, so a box that restarts doesn't begin below what it wrote
// before. Each box counts on its own and the epoch doesn't move at a failover, so without the
// revisions seen from the peer a new active's writes could lose to its peer's older ones (A-650).
func (r *Runtime) nextLocked() int64 {
	r.rev++
	if n := r.now().UnixNano(); n > r.rev {
		r.rev = n
	}
	return r.rev
}

// Handle registers the sink for a class.
func (r *Runtime) Handle(class string, s Sink) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sinks[class] = s
}

func id(e Entry) string { return e.Class + "/" + e.Key }

// The stream's tables are fed from the network (a flood of new sources makes new alias entries, and
// the peer's stream is the same), so each has a limit (A-2050). A new key that finds the
// table full after the lapsed ones are cleared is turned away and counted; what is held was heard
// first and stays.
var (
	maxHeld    = 1 << 20 // entries held, live and tombstones together (variables for tests)
	maxPending = 1 << 19 // entries waiting to be sent
)

// roomLocked says whether key may be held, clearing what has lapsed first.
func (r *Runtime) roomLocked(class, key string) bool {
	now := r.now()
	ok := r.sweep.Room(r.held, class+"/"+key, maxHeld, now, time.Second, func(e Entry) bool { return r.lapsedLocked(e, now) })
	if !ok {
		r.unkept[class]++
	}
	return ok
}

// lapsedLocked is an entry that nothing needs any more: a tombstone past the time a late older
// write could still arrive, or an entry past its own end.
func (r *Runtime) lapsedLocked(e Entry, now time.Time) bool {
	if e.Deleted {
		at, ok := r.tombAt[id(e)]
		return ok && now.Sub(at) >= keepGoneReceived
	}
	return !e.Expires.IsZero() && now.Sub(e.Expires) >= keepGoneReceived
}

// queueLocked adds to the send queue. Nothing is queued while sending is off (the entry is held, and
// the resend flag brings it later). Past maxPending a quarter of the queue's oldest is let go in one
// step, by moving the start of the slice, so a full queue costs nothing extra for each put; the
// resend flag brings back what was let go once the queue has drained.
func (r *Runtime) queueLocked(e Entry) {
	if r.Rate <= 0 {
		r.resend = true
		return
	}
	r.pending = append(r.pending, e)
	r.lagged[e.Class]++
	if len(r.pending) > maxPending {
		drop := len(r.pending) - maxPending
		if q := maxPending / 4; drop < q {
			drop = q
		}
		for _, d := range r.pending[:drop] {
			r.lagged[d.Class]--
		}
		r.pending = r.pending[drop:]
		r.resend = true
	}
}

// Put records a local change and queues it for the peer.
func (r *Runtime) Put(class, key string, value []byte, expires time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.roomLocked(class, key) {
		return
	}
	e := Entry{Class: class, Key: key, Value: value, Epoch: r.epoch(), Revision: r.nextLocked(), Expires: expires}
	r.held[id(e)] = e
	r.queueLocked(e)
}

// ErrNoAck is a delete the standby didn't acknowledge in time: the revocation stands here, and the
// window it was valid there is what the operator accepts (settings/ha.md, Revocation lag).
var ErrNoAck = errors.New("the standby didn't acknowledge the delete in time")

// Delete records a local delete, queues its tombstone, and waits up to timeout for the peer's ack.
func (r *Runtime) Delete(ctx context.Context, class, key string, timeout time.Duration) error {
	r.mu.Lock()
	e := r.tombstoneLocked(class, key)
	ch := make(chan struct{})
	k := ackKey(e)
	r.acks[k] = ch
	r.mu.Unlock()
	// Whichever way the wait ends nothing stays registered; a late ack finds no waiter and only
	// drops the tombstone.
	defer func() {
		r.mu.Lock()
		delete(r.acks, k)
		r.mu.Unlock()
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return ErrNoAck
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Remove records a local delete that isn't a revocation, such as a lease that ended or an alias
// entry that timed out, and queues its tombstone without waiting for the peer. Nothing held, or a
// tombstone already, sends nothing.
func (r *Runtime) Remove(class, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.held[class+"/"+key]; !ok || cur.Deleted {
		return
	}
	r.tombstoneLocked(class, key)
}

func (r *Runtime) tombstoneLocked(class, key string) Entry {
	e := Entry{Class: class, Key: key, Epoch: r.epoch(), Revision: r.nextLocked(), Deleted: true}
	r.held[id(e)] = e // a tombstone replaces the key's own entry: never a new key
	r.tombAt[id(e)] = r.now()
	r.queueLocked(e)
	return e
}

func ackKey(e Entry) string {
	return id(e) + "@" + strconv.Itoa(e.Epoch) + "." + strconv.FormatInt(e.Revision, 10)
}

// SetRate takes runtime-rate and runtime-state-sync: with it off, nothing is sent.
func (r *Runtime) SetRate(rate int, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !on {
		rate = 0
	}
	if rate >= 0 {
		r.Rate = rate
	}
}

// keepGone is how long a tombstone, and an entry past its end, are kept in case the peer was away
// when they happened. A peer away for longer keeps what it had until its own expiry, which
// every class has (a lease's end, an alias entry's timeout). A revocation's tombstone goes sooner,
// once the peer has acked it.
const keepGone = 24 * time.Hour

// keepGoneReceived is how long a tombstone the peer sent, and an entry past its end, are kept: long
// enough that an older write on the same stream can't bring a removed key back, which is minutes.
// The peer's own copy of a tombstone is what covers a standby that was away.
const keepGoneReceived = 10 * time.Minute

// pruneLocked drops tombstones and expired entries older than keepGone.
func (r *Runtime) pruneLocked(now time.Time) {
	for k, e := range r.held {
		if !e.Deleted {
			delete(r.tombAt, k)
			delete(r.received, k)
		}
		switch {
		case e.Deleted:
			at, ok := r.tombAt[k]
			switch {
			case !ok:
				r.tombAt[k] = now // not seen made or received: counted from now
			case r.received[k] && now.Sub(at) >= keepGoneReceived, now.Sub(at) >= keepGone:
				delete(r.held, k)
				delete(r.tombAt, k)
				delete(r.received, k)
			}
		case !e.Expires.IsZero() && now.Sub(e.Expires) >= keepGoneReceived:
			delete(r.held, k)
			delete(r.tombAt, k)
		}
	}
}

// Take is what may be sent now, within the rate.
func (r *Runtime) Take() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneLocked(now)
	if now.Sub(r.sentAt) >= time.Second {
		r.sentAt, r.sent = now, 0
	}
	if r.resend && r.Rate > 0 && len(r.pending) == 0 {
		r.resendLocked(now)
	}
	n := r.Rate - r.sent
	if n <= 0 || len(r.pending) == 0 {
		return nil
	}
	if n > len(r.pending) {
		n = len(r.pending)
	}
	out := append([]Entry(nil), r.pending[:n]...)
	r.pending = r.pending[n:]
	r.sent += n
	for i, e := range out {
		r.lagged[e.Class]--
		if !e.Deleted && !e.Expires.IsZero() {
			out[i].Timed, out[i].LeftMS = true, e.Expires.Sub(now).Milliseconds()
		}
	}
	return out
}

// Resend queues everything held again, for a peer that has just connected: what it missed while
// it was away, with the tombstones, so its deletes catch up too.
func (r *Runtime) Resend() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resendLocked(r.now())
}

func (r *Runtime) resendLocked(now time.Time) {
	r.resend = false
	r.pruneLocked(now)
	keys := make([]string, 0, len(r.held))
	for k := range r.held {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	r.pending = r.pending[:0]
	r.lagged = map[string]int{}
	for _, k := range keys {
		r.pending = append(r.pending, r.held[k])
		r.lagged[r.held[k].Class]++
	}
}

// BatchSink is a Sink that can take a run of entries in one go: a sink whose Put costs a process
// or a round trip (the firewall's sets) applies a message's entries as one transaction a set
// Receive uses it for runs of the same kind in the order they arrived.
type BatchSink interface {
	Sink
	PutAll(ctx context.Context, es []Entry) error
	DeleteAll(ctx context.Context, es []Entry) error
}

// action is one entry that applies: a put, or a delete (a tombstone, or an entry already past its end).
type action struct {
	e   Entry
	del bool
	// ack is the delete the peer waits for, which is sent once the sink has applied it (S-8).
	ack string
}

// Receive applies what the peer sent: older than what's held is ignored, an expired entry is
// dropped, and each that applies goes to its class's sink. It returns the deletes to acknowledge:
// a delete is acknowledged once its sink has applied it, not before, and not when the sink refused it
// (a revocation then reports no ack, which is the truth). A class with no sink has nothing to apply,
// and its deletes are acknowledged.
func (r *Runtime) Receive(ctx context.Context, es []Entry) ([]string, error) {
	var acks []string
	var errs []error
	var todo []action
	r.mu.Lock()
	now := r.now()
	for _, e := range es {
		if e.Timed {
			// The end is counted from this box's clock.
			e.Expires, e.Timed, e.LeftMS = now.Add(time.Duration(e.LeftMS)*time.Millisecond), false, 0
		}
		cur, ok := r.held[id(e)]
		stale := ok && !newer(e, cur)
		if e.Revision > r.rev {
			r.rev = e.Revision
		}
		if !stale && !ok && !r.roomLocked(e.Class, e.Key) {
			continue // a new key with no room: not kept, not applied, counted
		}
		if !stale {
			r.held[id(e)] = e
			if e.Deleted {
				r.tombAt[id(e)] = now
				r.received[id(e)] = true
			} else {
				delete(r.tombAt, id(e))
				delete(r.received, id(e))
			}
		}
		sink := r.sinks[e.Class]
		if sink == nil {
			if e.Deleted {
				acks = append(acks, ackKey(e))
			}
			continue
		}
		if stale {
			if e.Deleted {
				acks = append(acks, ackKey(e))
			}
			continue
		}
		a := action{e: e, del: e.Deleted || (!e.Expires.IsZero() && !e.Expires.After(now))}
		if e.Deleted {
			a.ack = ackKey(e)
		}
		todo = append(todo, a)
	}
	sinks := make(map[string]Sink, len(r.sinks))
	for k, v := range r.sinks {
		sinks[k] = v
	}
	r.mu.Unlock()
	// Runs of the same class and kind, in order.
	for i := 0; i < len(todo); {
		j := i + 1
		for j < len(todo) && todo[j].e.Class == todo[i].e.Class && todo[j].del == todo[i].del {
			j++
		}
		run := todo[i:j]
		i = j
		sink := sinks[run[0].e.Class]
		var err error
		if bs, ok := sink.(BatchSink); ok && len(run) > 1 {
			batch := make([]Entry, len(run))
			for n, a := range run {
				batch[n] = a.e
			}
			if run[0].del {
				err = bs.DeleteAll(ctx, batch)
			} else {
				err = bs.PutAll(ctx, batch)
			}
			if err != nil {
				errs = append(errs, err)
			} else {
				for _, a := range run {
					if a.ack != "" {
						acks = append(acks, a.ack)
					}
				}
			}
			continue
		}
		for _, a := range run {
			if a.del {
				err = sink.Delete(ctx, a.e)
			} else {
				err = sink.Put(ctx, a.e)
			}
			if err != nil {
				errs = append(errs, err)
			} else if a.ack != "" {
				acks = append(acks, a.ack)
			}
		}
	}
	return acks, errors.Join(errs...)
}

// Acked takes the peer's acks for deletes.
func (r *Runtime) Acked(keys []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range keys {
		if ch, ok := r.acks[k]; ok {
			close(ch)
			delete(r.acks, k)
		}
		// The peer has the tombstone: nothing is left to tell it.
		if i := strings.LastIndex(k, "@"); i > 0 {
			if e, ok := r.held[k[:i]]; ok && e.Deleted && ackKey(e) == k {
				delete(r.held, k[:i])
				delete(r.tombAt, k[:i])
				delete(r.received, k[:i])
			}
		}
	}
}

// Lag is how many entries of each class wait to be sent: runtime-state-lag.
func (r *Runtime) Lag() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int{}
	for k, v := range r.lagged {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// noteUnkept counts entries the replicator turned away because its apply queue was full.
func (r *Runtime) noteUnkept(es []Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range es {
		r.unkept[e.Class]++
	}
}

// Unkept is how many entries of each class were turned away or dropped for want of room since start.
func (r *Runtime) Unkept() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int{}
	for k, v := range r.unkept {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// Held returns what's held for a class, live entries only, for a takeover to write in.
func (r *Runtime) Held(class string) []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Entry
	now := r.now()
	for _, e := range r.held {
		if e.Class == class && !e.Deleted && (e.Expires.IsZero() || e.Expires.After(now)) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
