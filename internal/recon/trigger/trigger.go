// Package trigger is the reconciler's subsystem for /system/trigger: a commit loads the triggers'
// definitions, and a loop feeds the box's status to the evaluator in internal/trigger, holds
// objects through overlay claims on their disabled field while a trigger is active, and runs the
// one-shot actions on each change: webhook (sent as flintwall-notify), log, alarm,
// kill-connections and addon-event (stage 11 of the M9 plan).
package trigger

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	tr "flintwall.org/flintwall/internal/trigger"
)

// Core is what the loop needs of the engine.
type Core interface {
	Running() (int, *schema.Config)
	RowStatus(ctx context.Context, a commit.Actor, path, selector string) (map[string]any, error)
	ViewRows(ctx context.Context, a commit.Actor, path string, query map[string]string) ([]map[string]any, error)
	ManagedWrite(ctx context.Context, a commit.Actor, path, selector string, fields map[string]any) (*commit.ManagedResult, error)
	RunAction(ctx context.Context, a commit.Actor, path, selector, name string, args map[string]any) (map[string]any, error)
	RaiseAlarm(kind, detail string)
	Secrets() *store.Secrets
}

// Options are the subsystem's.
type Options struct {
	// Core gives the engine, nil until it runs.
	Core func() Core
	// Dir keeps the webhook queue and when each trigger last activated and cleared.
	Dir    string
	Sender tr.Sender
	// AddonEvent hands an addon-event action's string to the addons subscribed to it.
	AddonEvent func(trigger, action, event string)
	// Standby reports this box as an HA standby, where one-shot actions don't fire. Nil is active.
	Standby func() bool
	Now     func() time.Time
	Log     *slog.Logger
	// Interval is how often every trigger is evaluated. Zero is a second.
	Interval time.Duration
}

// cond is a condition as loaded.
type cond struct {
	tr.Condition
	path, name string // the object split, name empty for a route
	dst, table string // a route condition's
}

// shot is a one-shot action as loaded.
type shot struct {
	ID, When, Type string
	F              map[string]string
	Headers        []string
	Match          []string
	// Insecure is verify-tls=no, and Local is allow-local: booleans, which a string read gives as empty.
	Insecure, Local bool
}

// hold is an enable or disable action as loaded, with the row it names.
type hold struct {
	Object, Path, ID string
	Enable           bool
}

// def is one trigger as loaded.
type def struct {
	T     tr.Trigger
	Conds []cond
	Holds []hold
	Shots []shot
}

// State is every trigger's definition, by name.
type State map[string]def

// Subsystem is the trigger subsystem.
type Subsystem struct {
	o     Options
	queue *tr.Queue

	mu      sync.Mutex
	want    State
	loaded  State
	ev      *tr.Evaluator
	written map[string]string // trigger|path/id -> the disabled value written, "" for none
	results map[string]string // action id -> last run and result
	// lastActive is when Step last read this box as not standby.
	lastActive time.Time
	poke       chan struct{}
	wake       chan struct{} // the loop asks the sender to look at the queue
	sendMu     sync.Mutex    // one send of the queue at a time, whoever asks
}

// New makes the subsystem. The queue and the kept times are read from Dir.
func New(o Options) (*Subsystem, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	// Made if needed, and cleared of temporary files a crash left, as the queue and the times are
	// written as every state file is.
	if _, err := store.OpenDir(o.Dir); err != nil {
		return nil, err
	}
	q, err := tr.OpenQueue(o.Dir + "/webhook-queue.json")
	if err != nil {
		return nil, err
	}
	if why := q.Broken(); why != "" {
		o.Log.Error(why, "topic", "trigger")
	}
	s := &Subsystem{o: o, queue: q, ev: tr.New(o.Now()), written: map[string]string{}, results: map[string]string{}, poke: make(chan struct{}, 1), wake: make(chan struct{}, 1)}
	var kept map[string][2]time.Time
	if b, err := os.ReadFile(o.Dir + "/times.json"); err == nil {
		if err := json.Unmarshal(b, &kept); err != nil {
			// Only when each trigger last went on and off, shown in status: not worth stopping for.
			o.Log.Warn("the triggers' last on and off times didn't parse, so they start unknown", "topic", "trigger", "error", err)
		}
		for n, t := range kept {
			s.ev.Restore(n, t[0], t[1])
		}
	}
	return s, nil
}

// QueueBroken is the alarm kind for a webhook queue file that didn't parse at start, and was set
// aside. It stays raised until cleared: the deliveries it held are gone either way.
const QueueBroken = "trigger-queue-broken"

// Alerts implements recon.Alerter: the queue file that was set aside at start, if one was.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	if why := s.queue.Broken(); why != "" {
		return []recon.Alert{{Kind: QueueBroken, Detail: why}}
	}
	return nil
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "trigger" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

func pdur(s string) time.Duration {
	d, _ := schema.ParseDuration(s)
	return d
}

func num(v schema.Value) *float64 {
	if v.IsZero() {
		return nil
	}
	s := v.Str()
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return &f
	}
	if d, err := schema.ParseDuration(s); err == nil {
		f := d.Seconds()
		return &f
	}
	return nil
}

// canon makes yes and true one value, and no and false another, as status can say either.
func canon(s string) string {
	neg, v := "", s
	if strings.HasPrefix(v, "!") {
		neg, v = "!", v[1:]
	}
	switch strings.ToLower(v) {
	case "true", "yes":
		return neg + "yes"
	case "false", "no":
		return neg + "no"
	}
	return s
}

// Desired implements recon.Subsystem: pure, from the config.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	cfg := e.Config
	out := State{}
	names := map[string]string{}
	for _, r := range cfg.Rows(system.TriggerPath) {
		get := func(n string) schema.Value { return field(r, n) }
		name := r.Get("name").Str()
		names[r.ID] = name
		out[name] = def{T: tr.Trigger{Name: name, Disabled: get("disabled").Bool(), MatchAll: get("match").Str() == "all",
			ActivateAfter: dur(get("activate-after")), ClearAfter: dur(get("clear-after")), BootGrace: dur(get("boot-grace")),
			FireAtBoot: get("fire-at-boot").Bool(), MaxChangesPerHour: int(get("max-changes-per-hour").Int())}}
	}
	conds := cfg.Rows(system.TriggerConditionPath)
	sort.Slice(conds, func(i, j int) bool { return conds[i].ID < conds[j].ID })
	for _, r := range conds {
		name, ok := names[r.Get("trigger").Str()]
		if !ok || r.Get("disabled").Bool() {
			continue
		}
		d := out[name]
		obj := r.Get("object").Str()
		c := cond{Condition: tr.Condition{ID: r.ID, Object: obj, Field: r.Get("field").Str(), State: canon(r.Get("state").Str()),
			Above: num(r.Get("above")), Below: num(r.Get("below")), ClearAbove: num(r.Get("clear-above")), ClearBelow: num(r.Get("clear-below"))}}
		c.path, c.name = system.SplitObject(obj)
		if c.Field == "" && !system.IsRoutePath(c.path) && e.Registry != nil {
			// The field the commit's check resolved, from the object's schema: never whichever of
			// state, status or running a reading happens to hold. An ethernet port the kernel doesn't
			// have reads only running and present, and was read as running=no, which isn't no-link,
			// so a no-link trigger cleared while the port was gone (the lab's flapping).
			if o := e.Registry.Object(c.path); o != nil {
				c.Field = system.DefaultWatchField(o)
			}
		}
		if system.IsRoutePath(c.path) {
			c.dst, c.table = r.Get("dst-address").Str(), field(r, "routing-table").Str()
			c.State = r.Get("via-interface").Str()
		}
		d.Conds = append(d.Conds, c)
		d.T.Conditions = append(d.T.Conditions, c.Condition)
		out[name] = d
	}
	acts := cfg.Rows(system.TriggerActionPath)
	sort.Slice(acts, func(i, j int) bool { return acts[i].ID < acts[j].ID })
	for _, r := range acts {
		name, ok := names[r.Get("trigger").Str()]
		if !ok || r.Get("disabled").Bool() {
			continue
		}
		d := out[name]
		typ := r.Get("type").Str()
		if typ == "enable" || typ == "disable" {
			if p, id, ok := system.ResolveRow(cfg, r.Get("object").Str()); ok {
				d.Holds = append(d.Holds, hold{Object: r.Get("object").Str(), Path: p, ID: id, Enable: typ == "enable"})
			}
		} else {
			sh := shot{ID: r.ID, When: r.Get("when").Str(), Type: typ, F: map[string]string{}}
			for _, n := range []string{"url", "method", "auth", "hmac-secret", "body", "content-type", "timeout", "retry-for", "message", "level", "event"} {
				sh.F[n] = field(r, n).Str()
			}
			sh.Insecure, sh.Local = !field(r, "verify-tls").Bool(), field(r, "allow-local").Bool()
			for _, h := range r.Get("headers").Items() {
				sh.Headers = append(sh.Headers, h.Str())
			}
			for _, m := range r.Get("connection-match").Items() {
				sh.Match = append(sh.Match, m.Str())
			}
			d.Shots = append(d.Shots, sh)
		}
		out[name] = d
	}
	return out, nil
}

// field is a row's value with the schema's default applied.
func field(r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	for _, o := range system.TriggerObjects {
		if f := o.Field(name); f != nil && f.Default != nil {
			if v, err := f.Type.Normalize(f.Default); err == nil {
				return v
			}
		}
	}
	return schema.Value{}
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded == nil {
		return State{}, nil
	}
	return s.loaded, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d, _ := desired.(State)
	a, _ := actual.(State)
	s.mu.Lock()
	s.want = d
	s.mu.Unlock()
	var ops []recon.Op
	for _, n := range names(d, a) {
		w, want := d[n]
		h, has := a[n]
		switch {
		case want && !has:
			ops = append(ops, recon.Op{Kind: "load", Object: "trigger/" + n, Impact: schema.Live})
		case !want && has:
			ops = append(ops, recon.Op{Kind: "unload", Object: "trigger/" + n, Impact: schema.Live, Remove: true})
		case !reflect.DeepEqual(w, h):
			ops = append(ops, recon.Op{Kind: "reload", Object: "trigger/" + n, Impact: schema.Live})
		}
	}
	return ops
}

func names(a, b State) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem: the loop takes the new definitions at once. What a removed
// trigger held goes with its claim, which the managed layer drops with the row.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	s.mu.Lock()
	next := State{}
	for k, v := range s.want {
		next[k] = v
	}
	for k := range s.loaded {
		if _, ok := next[k]; !ok {
			s.ev.Forget(k)
			for w := range s.written {
				if strings.HasPrefix(w, k+"|") {
					delete(s.written, w)
				}
			}
		}
	}
	s.loaded = next
	s.mu.Unlock()
	s.Poke()
	return nil
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.(State)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recon.Drift
	for _, n := range names(d, s.loaded) {
		if !reflect.DeepEqual(d[n], s.loaded[n]) {
			out = append(out, recon.Drift{Object: "trigger/" + n, Want: "loaded", Got: "not as committed"})
		}
	}
	return out
}

// Poke makes the loop look now, as when status changed.
func (s *Subsystem) Poke() {
	select {
	case s.poke <- struct{}{}:
	default:
	}
}

// Run is the loop: every trigger evaluated each Interval and when poked, and the webhook queue
// sent, until ctx ends.
func (s *Subsystem) Run(ctx context.Context) {
	every := s.o.Interval
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	// The webhook queue is sent from a goroutine of its own: a receiver that doesn't answer holds a
	// send for its timeouts, and the loop that evaluates every trigger and writes the holds must not
	// wait on the network, as it is when the WAN is down that a hold matters most.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		st := time.NewTicker(every)
		defer st.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-st.C:
			case <-s.wake:
			}
			s.SendDue(ctx)
		}
	}()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.poke:
		}
		s.Step(ctx)
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Subsystem) core() Core {
	if s.o.Core == nil {
		return nil
	}
	return s.o.Core()
}

// read gives a condition's reading. An object that isn't there is absent, as is a route with no
// active route for its destination; any other failure to read is absent too, and logged, as the
// condition can't be known to be anything else.
func (s *Subsystem) read(ctx context.Context, c Core, cd cond) tr.Reading {
	if system.IsRoutePath(cd.path) {
		// Only this destination in this table is asked for: the whole table, every second for every
		// condition, is a million rows on a box that has a full one.
		table := cd.table
		if table == "" {
			table = "main"
		}
		rows, err := c.ViewRows(ctx, commit.SystemReader, cd.path, map[string]string{"dst-address": cd.dst, "table": table})
		if err != nil {
			return tr.Reading{Unread: "the routes could not be read"}
		}
		for _, r := range rows {
			table := fmt.Sprint(r["routing-table"])
			if t, ok := r["table"]; ok && table == "<nil>" {
				table = fmt.Sprint(t)
			}
			if fmt.Sprint(r["dst-address"]) != cd.dst || (table != cd.table && !(cd.table == "main" && table == "<nil>")) {
				continue
			}
			if canon(fmt.Sprint(r["active"])) != "yes" {
				continue
			}
			// Every next hop's interface, so via-interface is true for any of them. A view that
			// gives no list has the one interface.
			set := []string{fmt.Sprint(r["immediate-interface"])}
			switch l := r["hop-interfaces"].(type) {
			case []string:
				set = l
			case []any:
				set = set[:0]
				for _, v := range l {
					set = append(set, fmt.Sprint(v))
				}
			}
			if len(set) == 0 {
				set = []string{""} // a route with no interface (a blackhole) is via none
			}
			return tr.Reading{Value: strings.Join(set, ","), Set: set}
		}
		return tr.Reading{Absent: true}
	}
	// The row the commit's check found, by id: a name the API can't select by, such as a
	// WireGuard peer's (keyed by its public key), read as absent on the lab and the trigger never
	// saw the handshake's age.
	sel := cd.name
	if _, cfg := c.Running(); cfg != nil {
		if _, id, ok := system.ResolveRow(cfg, cd.Object); ok {
			sel = id
		}
	}
	st, err := c.RowStatus(ctx, commit.SystemReader, cd.path, sel)
	if err != nil {
		// A row that is not there is absent. Any other failure is a value that could not be read, which holds
		// the condition where it was and says why (A-4033).
		if commit.IsNotFound(err) {
			return tr.Reading{Absent: true}
		}
		return tr.Reading{Unread: "the status could not be read"}
	}
	f := cd.Field
	if f == "" {
		f = "state"
		for _, n := range []string{"state", "status", "running"} {
			if _, ok := st[n]; ok {
				f = n
				break
			}
		}
	}
	v, ok := st[f]
	if !ok || v == nil {
		// A value the core removed for not fitting its declared type was read and was wrong: held, with why.
		if faults, _ := st["status-faults"].([]string); slices.Contains(faults, f) {
			return tr.Reading{Unread: "the value did not fit its declared type"}
		}
		// Otherwise the row is there and the field is not: a port the kernel does not have, a session that is
		// not up. That stays absent, as a trigger on a port that went away needs.
		return tr.Reading{Absent: true}
	}
	return tr.Reading{Value: canon(fmt.Sprint(v))}
}

func actor(trigger string) commit.Actor {
	o := system.TriggerOwner(trigger)
	return commit.Actor{User: o, Via: "trigger", Owner: o}
}

// Step evaluates every trigger once, fires what changed, and writes the holds.
func (s *Subsystem) Step(ctx context.Context) {
	c := s.core()
	if c == nil {
		return
	}
	now := s.o.Now()
	s.mu.Lock()
	defs := s.loaded
	s.mu.Unlock()
	var fired []tr.Change
	for _, n := range names(defs, nil) {
		d := defs[n]
		readings := map[string]tr.Reading{}
		for _, cd := range d.Conds {
			readings[cd.ID] = s.read(ctx, c, cd)
		}
		s.mu.Lock()
		changes := s.ev.Step(d.T, func(cd tr.Condition) tr.Reading { return readings[cd.ID] }, now)
		s.mu.Unlock()
		fired = append(fired, changes...)
	}
	if len(fired) > 0 {
		s.keepTimes(now)
	}
	standby := s.o.Standby != nil && s.o.Standby()
	s.mu.Lock()
	if !standby {
		s.lastActive = now
	}
	recentlyActive := !s.lastActive.IsZero() && now.Sub(s.lastActive) <= activeWindow
	s.mu.Unlock()
	for _, ch := range fired {
		s.o.Log.Log(ctx, changeLevel(ch), "trigger "+ch.Trigger+": "+string(ch.From)+" to "+string(ch.To), "topic", "trigger", "trigger", ch.Trigger, "reason", ch.Reason)
		if ch.To == tr.HeldByLimit {
			c.RaiseAlarm("trigger.limit", ch.Trigger+" changed state too often and is held: "+ch.Reason)
		}
		if ch.Fire == "" {
			continue
		}
		for _, sh := range defs[ch.Trigger].Shots {
			if sh.When != ch.Fire {
				continue
			}
			if !standby || runsOnStandby(sh.Type, recentlyActive) {
				s.run(ctx, c, defs[ch.Trigger], sh, ch)
				continue
			}
			// Said in the action's own status, not dropped without a word (A-3158).
			s.record(sh.ID, "skipped: this box is standby")
			s.o.Log.Info("trigger "+ch.Trigger+" "+sh.Type+": skipped, this box is standby", "topic", "trigger", "action", sh.ID)
		}
	}
	s.writeHolds(ctx, c, defs)
}

// writeHolds puts each hold's value in the managed layer: the trigger's value while it's active,
// none once clear. Where two active triggers disagree, disable wins (15-triggers.md, Safety) and
// only the winner writes. A trigger still in boot-grace leaves what it held as it was.
func (s *Subsystem) writeHolds(ctx context.Context, c Core, defs State) {
	type want struct {
		trigger string
		h       hold
		value   string
	}
	var all []want
	s.mu.Lock()
	byObj := map[string][]want{}
	for _, n := range names(defs, nil) {
		d := defs[n]
		if s.ev.Status(n, s.o.Now()).State == tr.Unknown {
			continue
		}
		active := !d.T.Disabled && s.ev.IsActive(n)
		for _, h := range d.Holds {
			w := want{trigger: n, h: h}
			if active {
				w.value = strconv.FormatBool(!h.Enable)
			}
			byObj[h.Path+"/"+h.ID] = append(byObj[h.Path+"/"+h.ID], w)
		}
	}
	for _, list := range byObj {
		disable := slices.ContainsFunc(list, func(w want) bool { return w.value == "true" })
		winner := ""
		for _, w := range list {
			if w.value != "" && winner == "" && (w.value == "true") == disable {
				winner = w.trigger
			}
		}
		for _, w := range list {
			if w.trigger != winner {
				w.value = ""
			}
			all = append(all, w)
		}
	}
	written := map[string]string{}
	for k, v := range s.written {
		written[k] = v
	}
	s.mu.Unlock()
	for _, w := range all {
		key := w.trigger + "|" + w.h.Path + "/" + w.h.ID
		if have, ok := written[key]; ok && have == w.value {
			continue
		}
		var v any
		if w.value != "" {
			v = w.value == "true"
		}
		if _, err := c.ManagedWrite(ctx, actor(w.trigger), w.h.Path, w.h.ID, map[string]any{"disabled": v}); err != nil {
			s.o.Log.Error("trigger "+w.trigger+" couldn't hold "+w.h.Object, "topic", "trigger", "error", err)
			continue
		}
		s.mu.Lock()
		s.written[key] = w.value
		s.mu.Unlock()
	}
}

func (s *Subsystem) keepTimes(now time.Time) {
	s.mu.Lock()
	kept := map[string][2]time.Time{}
	for n := range s.loaded {
		st := s.ev.Status(n, now)
		kept[n] = [2]time.Time{st.LastOn, st.LastOff}
	}
	s.mu.Unlock()
	b, _ := json.Marshal(kept)
	if err := store.WriteAtomic(s.o.Dir+"/times.json", b, 0o600); err != nil {
		s.o.Log.Warn("the triggers' last on and off times weren't saved", "topic", "trigger", "error", err)
	}
}

func identity(cfg *schema.Config) string {
	for _, r := range cfg.Rows("/system/identity") {
		if n := r.Get("name").Str(); n != "" {
			return n
		}
	}
	return "flintwall"
}

// activeWindow is how long after it last read active a box counts as having been active when a trigger
// changed: a box failing over reads standby within a second or two of the condition that made it, and
// its webhook for the change is the one that would otherwise go unsent.
const activeWindow = 10 * time.Second

// runsOnStandby says whether a one-shot action of this type runs on a standby (A-3158): log and alarm are
// local, so they run on any box; outward actions are the active box's, except that a box that was
// active when the trigger changed still sends its webhook.
func runsOnStandby(typ string, recentlyActive bool) bool {
	switch typ {
	case "log", "alarm":
		return true
	case "webhook":
		return recentlyActive
	}
	return false
}

// run carries out one one-shot action, and records how it went.
func (s *Subsystem) run(ctx context.Context, c Core, d def, sh shot, ch tr.Change) {
	_, cfg := c.Running()
	state := "active"
	if ch.Fire == "on-clear" {
		state = "clear"
	}
	msg := sh.F["message"]
	if msg == "" {
		msg = fmt.Sprintf("trigger %s is %s: %s", d.T.Name, state, ch.Reason)
	}
	result := "done"
	switch sh.Type {
	case "log":
		level := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "notice": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[sh.F["level"]]
		s.o.Log.Log(ctx, level, msg, "topic", "trigger", "trigger", d.T.Name)
	case "alarm":
		c.RaiseAlarm("trigger", msg)
	case "addon-event":
		if s.o.AddonEvent != nil {
			s.o.AddonEvent(d.T.Name, sh.ID, sh.F["event"])
		} else {
			result = "no addons"
		}
	case "kill-connections":
		args := map[string]any{"confirm": true}
		for _, m := range sh.Match {
			k, v, _ := strings.Cut(m, "=")
			args[k] = v
		}
		out, err := c.RunAction(ctx, commit.Actor{User: system.TriggerOwner(d.T.Name), Via: "trigger", Perms: map[commit.Perm]bool{commit.PermCommit: true}}, "/firewall/connection", "", "kill", args)
		if err != nil {
			result = "failed: " + err.Error()
		} else {
			result = fmt.Sprintf("killed %v", out["killed"])
		}
	case "webhook":
		f := tr.Fields{Identity: identity(cfg), Trigger: d.T.Name, State: state, Time: ch.Time, Conditions: ch.Reason}
		body := tr.DefaultBody(f)
		if sh.F["body"] != "" {
			body = tr.Body(sh.F["body"], sh.F["content-type"], f)
		}
		headers := map[string]string{"Content-Type": sh.F["content-type"]}
		for _, h := range sh.Headers {
			k, v, _ := strings.Cut(h, ": ")
			headers[k] = v
		}
		del := tr.Delivery{ID: tr.NewID(), Trigger: d.T.Name, Action: sh.ID, URL: sh.F["url"], Method: sh.F["method"], Headers: headers, Body: body,
			Created: ch.Time, Deadline: ch.Time.Add(pdur(sh.F["retry-for"])), Next: ch.Time,
			Timeout: pdur(sh.F["timeout"]), Insecure: sh.Insecure, AllowLocal: sh.Local,
			AuthRef: sh.F["auth"], HMACRef: sh.F["hmac-secret"]}
		was := s.queue.Dropped()
		if err := s.queue.Add(del); err != nil {
			result = "couldn't queue: " + err.Error()
		} else {
			result = "queued " + del.ID
			if n := s.queue.Dropped() - was; n > 0 {
				result += fmt.Sprintf(" (the oldest %d waiting for this trigger dropped: its receiver has been down too long)", n)
				s.o.Log.Warn("webhooks dropped: the queue for a trigger is full", "topic", "trigger", "trigger", d.T.Name, "dropped", n)
			}
		}
	}
	s.mu.Lock()
	s.results[sh.ID] = s.o.Now().UTC().Format(time.RFC3339) + " " + result
	s.mu.Unlock()
	s.o.Log.Info("trigger "+d.T.Name+" "+sh.Type+": "+result, "topic", "trigger", "action", sh.ID)
}

// SendDue tries every delivery whose time has come, oldest first per trigger.
func (s *Subsystem) SendDue(ctx context.Context) {
	c := s.core()
	if c == nil || s.o.Sender == nil {
		return
	}
	// One send of the queue at a time: the fire action sends from its request's goroutine while the
	// loop's sender may be inside this, and both would take the same due delivery.
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	now := s.o.Now()
	due, expired, err := s.queue.Due(now)
	if err != nil {
		s.o.Log.Error("the webhook queue", "topic", "trigger", "error", err)
		return
	}
	for _, d := range expired {
		s.o.Log.Error("a webhook gave up after retry-for", "topic", "trigger", "trigger", d.Trigger, "delivery", d.ID, "last", d.Last)
		s.record(d.Action, "gave up: "+d.Last)
	}
	for _, d := range due {
		req := tr.Request{URL: d.URL, Method: d.Method, Headers: map[string]string{}, Body: d.Body, Timeout: d.Timeout, Insecure: d.Insecure, AllowLocal: d.AllowLocal}
		for k, v := range d.Headers {
			req.Headers[k] = v
		}
		req.Headers[tr.HeaderDelivery] = d.ID
		// A secret that can't be read fails the attempt: sending without it would go out
		// unauthenticated or unsigned. The delivery stays queued and is tried again later.
		if err := addSecrets(c, d, &req, now); err != nil {
			msg := "secret unreadable: " + err.Error()
			if qerr := s.queue.Done(d.ID, false, msg, s.o.Now()); qerr != nil {
				s.o.Log.Error("the webhook queue", "topic", "trigger", "error", qerr)
			}
			s.o.Log.Error("a webhook wasn't sent: its secret can't be read", "topic", "trigger", "trigger", d.Trigger, "delivery", d.ID,
				"attempt", d.Attempts+1, "error", err, "next-attempt-in", tr.Backoff(d.Attempts+1).String())
			c.RaiseAlarm("trigger.secret", "a webhook for trigger "+d.Trigger+" wasn't sent: "+msg)
			s.record(d.Action, msg)
			continue
		}
		res := s.o.Sender.Send(ctx, req)
		if err := s.queue.Done(d.ID, res.OK(), res.String(), s.o.Now()); err != nil {
			s.o.Log.Error("the webhook queue", "topic", "trigger", "error", err)
		}
		if res.OK() {
			s.o.Log.Info("a webhook was delivered", "topic", "trigger", "trigger", d.Trigger, "delivery", d.ID, "attempt", d.Attempts+1, "result", res.String())
		} else {
			// Each failed attempt is logged with the next, so a delivery that waits in the queue
			// says why (the lab's queued-deliveries stayed 2 with nothing in the log).
			s.o.Log.Warn("a webhook attempt failed", "topic", "trigger", "trigger", d.Trigger, "delivery", d.ID, "attempt", d.Attempts+1,
				"result", res.String(), "next-attempt-in", tr.Backoff(d.Attempts+1).String())
		}
		s.record(d.Action, res.String())
	}
}

// addSecrets adds the Authorization header and the signature a delivery asks for. It fails if a
// secret it names can't be read.
func addSecrets(c Core, d tr.Delivery, req *tr.Request, now time.Time) error {
	if d.AuthRef == "" && d.HMACRef == "" {
		return nil
	}
	sec := c.Secrets()
	if sec == nil {
		return fmt.Errorf("no secret store")
	}
	if d.AuthRef != "" {
		b, err := sec.Get(d.AuthRef)
		if err != nil {
			return fmt.Errorf("auth: %w", err)
		}
		req.Headers["Authorization"] = string(b)
	}
	if d.HMACRef != "" {
		b, err := sec.Get(d.HMACRef)
		if err != nil {
			return fmt.Errorf("hmac-secret: %w", err)
		}
		req.Headers[tr.HeaderTimestamp] = strconv.FormatInt(now.Unix(), 10)
		req.Headers[tr.HeaderSignature] = tr.Sign(b, now, d.Body)
	}
	return nil
}

func (s *Subsystem) record(action, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results[action] = s.o.Now().UTC().Format(time.RFC3339) + " " + result
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.TriggerPath, system.TriggerActionPath}
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if row.Path() == system.TriggerActionPath {
		last, result, _ := strings.Cut(s.results[row.ID], " ")
		return map[string]any{"last-run": last, "last-result": result, "deliveries-pending": s.queue.PendingAction(row.ID)}, nil
	}
	name := row.Get("name").Str()
	st := s.ev.Status(name, s.o.Now())
	var matched, held []string
	for _, m := range st.Matched {
		if !strings.HasPrefix(m, "\x00") {
			matched = append(matched, m)
		}
	}
	for k, v := range s.written {
		if strings.HasPrefix(k, name+"|") && v != "" {
			how := "enabled"
			if v == "true" {
				how = "disabled"
			}
			held = append(held, strings.TrimPrefix(k, name+"|")+" "+how)
		}
	}
	sort.Strings(held)
	when := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	return map[string]any{"state": string(st.State), "since": when(st.Since), "matched-conditions": strings.Join(matched, ","),
		"unread-conditions": strings.Join(st.Unread, ", "), "last-activated": when(st.LastOn), "last-cleared": when(st.LastOff), "changes-last-hour": strconv.Itoa(st.Changes),
		"objects-held": strings.Join(held, ", "), "queued-deliveries": strconv.Itoa(s.queue.Pending(name))}, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.TriggerPath} }

// Action implements recon.ActionSource: test and fire.
func (s *Subsystem) Action(ctx context.Context, _ string, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-TRIG-1", "%s needs a trigger", name)
	}
	c := s.core()
	if c == nil {
		return nil, recon.Unavailable("E-TRIG-2", "the engine isn't running yet")
	}
	tname := row.Get("name").Str()
	s.mu.Lock()
	d, ok := s.loaded[tname]
	s.mu.Unlock()
	if !ok {
		return nil, recon.Refused("E-TRIG-3", "trigger %s isn't loaded", tname)
	}
	switch name {
	case "test":
		var conds []map[string]any
		trueN := 0
		for _, cd := range d.Conds {
			r := s.read(ctx, c, cd)
			m := tr.Matches(cd.Condition, r, false)
			if m {
				trueN++
			}
			v := r.Value
			if r.Absent {
				v = "absent"
			}
			// The reading is the core's read of another object: given only to a caller who may read that
			// object. Whether the condition is true is the trigger's own, which the caller reads.
			if env := recon.ActionEnvFrom(ctx); env == nil || env.MayRead == nil || !env.MayRead(objectPath(cd.Object)) {
				v = "withheld"
			}
			conds = append(conds, map[string]any{"condition": cd.ID, "object": cd.Object, "reading": v, "true": m})
		}
		would := trueN > 0
		if d.T.MatchAll {
			would = trueN == len(d.Conds)
		}
		var holds []string
		for _, h := range d.Holds {
			how := "disabled"
			if h.Enable {
				how = "enabled"
			}
			holds = append(holds, h.Object+" held "+how)
		}
		var shots []string
		for _, sh := range d.Shots {
			shots = append(shots, sh.When+" "+sh.Type+" ("+sh.ID+")")
		}
		s.mu.Lock()
		st := s.ev.Status(tname, s.o.Now())
		s.mu.Unlock()
		return map[string]any{"state": string(st.State), "conditions": conds, "would-be-active": would,
			"while-active": holds, "one-shot": shots}, nil
	case "fire":
		id, _ := args["action"].(string)
		for _, sh := range d.Shots {
			if sh.ID == id {
				s.run(ctx, c, d, sh, tr.Change{Trigger: tname, To: tr.Active, Fire: "on-activate", Reason: "fired by hand", Time: s.o.Now()})
				s.SendDue(ctx)
				s.mu.Lock()
				res := s.results[id]
				s.mu.Unlock()
				return map[string]any{"result": res}, nil
			}
		}
		return nil, recon.BadArg("action", "E-TRIG-4", "trigger %s has no one-shot action %s", tname, id)
	}
	return nil, recon.ErrNoAction
}

// Enqueue adds a delivery that isn't a trigger's, such as an addon's notify (A-717), to the same
// queue, sent by the same sender as flintwall-notify.
func (s *Subsystem) Enqueue(d tr.Delivery) error { return s.queue.Add(d) }

// Pending is how many deliveries wait under one key: a trigger's name, or addon:<name>.
func (s *Subsystem) Pending(key string) int { return s.queue.Pending(key) }

// objectPath is the object path a condition watches.
func objectPath(object string) string { p, _ := system.SplitObject(object); return p }

// changeLevel is the log level of a trigger's change of state (A-5438). A trigger's first state, from
// unknown (a new trigger, a restart, the end of boot-grace), is how it starts, not news: info. Every
// later change, and being held for changing too often, is a warning, as before.
func changeLevel(ch tr.Change) slog.Level {
	if ch.From == tr.Unknown && ch.To != tr.HeldByLimit {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}
