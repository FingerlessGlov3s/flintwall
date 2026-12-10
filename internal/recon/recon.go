// Package recon is the reconciler framework: one small interface per kernel or
// daemon area, and one dependency graph that orders every apply.
package recon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/schema"
)

// State is what a subsystem wants or finds. Its concrete type belongs to the
// subsystem, which is the only code that looks inside: the framework only passes it
// from Desired or Actual to Plan and Verify.
type State any

// Ref names an object within a subsystem.
type Ref struct {
	Subsystem string `json:"subsystem"`
	Object    string `json:"object"`
}

// Op is one change. Ops are what the preview shows and what Apply performs, so the
// preview can't describe something other than what happens.
type Op struct {
	Subsystem string        `json:"subsystem"` // filled in by the framework
	Kind      string        `json:"kind"`      // create, update, remove, flap, recreate, restart...
	Object    string        `json:"object"`    // what's changing, in the kernel's terms
	Detail    string        `json:"detail,omitempty"`
	Impact    schema.Impact `json:"impact"`
	// Remove sends the op through the reverse pass: created in fail-closed order,
	// removed in reverse.
	Remove bool `json:"remove,omitempty"`
	// Independent marks a removal that stands on its own: nothing in the forward pass makes way for
	// it, such as a route a check has withdrawn. When the forward pass fails, the independent
	// removals still run, so one object the kernel refuses can't keep a dead path in use.
	Independent bool `json:"independent,omitempty"`
	// Because is set on a derived op: one no row asked for by name, such as a
	// terminal blackhole, or a route that has to come back after its tunnel is
	// recreated. It names what caused it, so nothing has a hidden effect (R-28).
	Because string `json:"because,omitempty"`
	// Follows says the op is the plan following something that moves by design, such as a route a health check
	// lets back in, and not drift put back: a pass logs it at info, not as a warning (A-5405).
	Follows string `json:"follows,omitempty"`
	// Destroys lists objects in later subsystems that vanish when this op runs,
	// the way recreating a tunnel deletes the routes through it (R-02).
	Destroys []Ref `json:"destroys,omitempty"`
	// Makes lists objects in later subsystems that this op makes possible, such as an
	// interface that addresses can now go on, which those subsystems can plan for even
	// though the kernel has no sign of it yet. It reaches them the way Destroys does.
	Makes []Ref `json:"-"`
	// Scope is the wider thing this op's object belongs to, such as the interface an
	// address is on. A Destroys ref can name the scope, when the op doing the destroying
	// can't know each object: "everything on this interface".
	Scope string `json:"-"`
	// Data is the subsystem's own payload. Never shown, and holding secret
	// references at most: values are resolved inside Apply.
	Data any `json:"-"`
}

func (o Op) String() string {
	s := o.Subsystem + ": " + o.Kind + " " + o.Object
	if o.Detail != "" {
		s += " (" + o.Detail + ")"
	}
	return s + " [" + o.Impact.String() + "]"
}

// Drift is a difference between what should be there and what is.
type Drift struct {
	Subsystem string `json:"subsystem"` // filled in by the framework
	Object    string `json:"object"`
	Field     string `json:"field,omitempty"`
	Want      string `json:"want"`
	Got       string `json:"got"`
	// MustHold items revert a commit when wrong: routes, terminal blackholes,
	// rules, the firewall, tunnel state. Other drift is reported, never silent.
	MustHold bool `json:"must-hold"`
	// Follows says the difference is something that moves by design and that the next pass follows, such as a
	// health check that changed state between the apply and the read-back: never must-hold, still reported, and
	// logged at info, not as a warning (A-5405).
	Follows string `json:"follows,omitempty"`
}

func (d Drift) String() string {
	return fmt.Sprintf("%s: %s %s: want %s, got %s", d.Subsystem, d.Object, d.Field, d.Want, d.Got)
}

// Subsystem manages one kernel or daemon area.
type Subsystem interface {
	Name() string
	DependsOn() []string
	// Desired is pure: tests, previews and dry runs use the same code as a real
	// apply (R-05). It sees secret references, not values.
	Desired(*schema.Effective) (State, error)
	// Actual reads the kernel or daemon. It reports only what this subsystem owns,
	// so routes from another writer can never appear in a plan to be removed.
	Actual(context.Context) (State, error)
	// Plan is pure, and returns only differences (R-01). With a nil actual it
	// returns everything: the full, non-differential apply used when a revert fails.
	Plan(desired, actual State) []Op
	// Check runs daemon validators on what would be applied, changing nothing.
	Check(context.Context, []Op) error
	// Apply makes the changes. It's idempotent, because a crash can re-run it.
	Apply(context.Context, []Op) error
	// Verify reads back and compares: success means it's there, not that we asked.
	Verify(context.Context, State) []Drift
}

// Failsafer is implemented by a subsystem with a last-resort state for when
// reverting has failed, such as a minimal firewall that keeps management reachable.
type Failsafer interface {
	Failsafe(context.Context) error
}

// FailsafeLeaver is a Failsafer whose last-resort state outlives the failsafe table unless undone: the
// HA subsystem's fault of every instance (A-3948). The engine calls LeaveFailsafe when the failsafe
// alarm clears, after an applied commit or a boot that restored the running revision.
type FailsafeLeaver interface {
	LeaveFailsafe(context.Context)
}

// FailsAlone is implemented by a subsystem whose failure at a restore (every boot and every revert)
// is its own, so it doesn't take the whole box to its failsafe state (M13-8): an optional component
// such as the containers. At a restore the engine holds such a subsystem closed, with an alarm, and
// restores the rest. A commit's apply still fails, and reverts, on it as on any other. Nothing may
// depend on it, so the rest can always be restored without it: NewGraph refuses one that something
// does. The firewall, interfaces, routes and the rest don't implement it, and a failure in any of
// them at a restore is still the whole box's failsafe state.
type FailsAlone interface {
	FailsAlone() bool
	// HoldClosed stops what the subsystem runs, after its apply failed at a restore, so nothing of
	// it is left half made. It may be called with the subsystem in any state.
	HoldClosed(ctx context.Context) error
}

// Settler is implemented by a subsystem that keeps what a removal would destroy until the commit that
// removed it is final: not while a confirm timer may still revert it (A-2952). The engine calls Settle
// when a commit has no confirm pending, once it is confirmed, and after a clean reconcile pass.
type Settler interface {
	Settle(ctx context.Context) error
}

// Pender is a subsystem that keeps removals until a commit is final and is told, while one is still open, that it
// is: a confirm timer or safe mode that has not ended. Safe mode has no time bound, so what the subsystem
// holds for it must not be let go for age while it is held.
type Pender interface {
	Pending(ctx context.Context) error
}

// Pending tells each such subsystem that a commit is still open. The failures are not acted on: the next
// tick says it again.
func (g *Graph) Pending(ctx context.Context) {
	for _, s := range g.order {
		if p, ok := s.(Pender); ok {
			_ = p.Pending(ctx)
		}
	}
}

// Settle tells each subsystem that keeps removals that what it removed is final. It returns the
// failures by subsystem; a failed settle is tried again at the next chance.
func (g *Graph) Settle(ctx context.Context) map[string]error {
	var out map[string]error
	for _, s := range g.order {
		if st, ok := s.(Settler); ok {
			if err := st.Settle(ctx); err != nil {
				if out == nil {
					out = map[string]error{}
				}
				out[s.Name()] = err
			}
		}
	}
	return out
}

func failsAlone(s Subsystem) (FailsAlone, bool) {
	f, ok := s.(FailsAlone)
	if !ok || !f.FailsAlone() {
		return nil, false
	}
	return f, true
}

// FailsAloneNamed reports whether a subsystem fails alone.
func (g *Graph) FailsAloneNamed(name string) bool {
	for _, s := range g.order {
		if s.Name() == name {
			_, ok := failsAlone(s)
			return ok
		}
	}
	return false
}

// HoldClosed holds a subsystem that fails alone closed.
func (g *Graph) HoldClosed(ctx context.Context, name string) error {
	f, ok := failsAlone(g.byName(name))
	if !ok {
		return fmt.Errorf("recon: %s doesn't fail alone", name)
	}
	return f.HoldClosed(ctx)
}

// SessionPath is how an operator's session reaches the box: from where, to which of the box's
// addresses and ports, and how it logged in, password or publickey. The lockout check asks each
// subsystem whether a commit would stop it working (W-FW-38).
type SessionPath struct {
	Source netip.AddrPort
	Local  netip.AddrPort
	Auth   string
	// Via is the channel the session came in by: ssh, web or api. The service a commit could cut is
	// the one that channel uses.
	Via string
}

// LockoutChecker is implemented by a subsystem that can tell whether a config would stop a
// session reaching the box that the config before it let through. It answers why, or nothing,
// and says nothing when it can't be sure: it's a warning, not a guess.
type LockoutChecker interface {
	Lockout(running, next *schema.Config, s SessionPath) string
}

// Lockout asks each subsystem that can, in order.
func (g *Graph) Lockout(running, next *schema.Config, s SessionPath) []string {
	var out []string
	for _, sub := range g.order {
		if l, ok := sub.(LockoutChecker); ok {
			if why := l.Lockout(running, next, s); why != "" {
				out = append(out, why)
			}
		}
	}
	return out
}

// Cascader is implemented by a subsystem whose objects can vanish because of ops
// in a subsystem it depends on. Without returns actual minus those objects, so Plan
// lists what must be remade, and the preview shows it. Pure.
type Cascader interface {
	Without(actual State, gone []string) State
}

// Graph orders subsystems. There's one per daemon: nothing can apply out of order
// because nothing else decides the order (R-02).
type Graph struct {
	order []Subsystem
	// after is each subsystem's direct followers: those that depend on it and those it is
	// Before. A reconcile pass skips every follower of a subsystem that failed, directly or not.
	after map[string][]string
}

// NewGraph checks dependencies and works out the order. A cycle or an unknown name
// is a programming error that stops the daemon starting.
func NewGraph(subs ...Subsystem) (*Graph, error) {
	byName := map[string]Subsystem{}
	for _, s := range subs {
		if _, dup := byName[s.Name()]; dup {
			return nil, fmt.Errorf("recon: subsystem %s registered twice", s.Name())
		}
		byName[s.Name()] = s
	}
	pending := map[string]int{}
	users := map[string][]string{}
	for _, s := range subs {
		if p, ok := s.(Preceder); ok {
			for _, later := range p.Before() {
				if _, known := byName[later]; known {
					pending[later]++
					users[s.Name()] = append(users[s.Name()], later)
				}
			}
		}
	}
	for _, s := range subs {
		for _, d := range s.DependsOn() {
			if _, ok := byName[d]; !ok {
				return nil, fmt.Errorf("recon: subsystem %s depends on unknown %s", s.Name(), d)
			}
			if _, alone := failsAlone(byName[d]); alone {
				return nil, fmt.Errorf("recon: subsystem %s depends on %s, which fails alone", s.Name(), d)
			}
			pending[s.Name()]++
			users[d] = append(users[d], s.Name())
		}
	}
	// Kahn's algorithm, taking the lowest name first so the order is the same on
	// every run and every box.
	var ready []string
	for _, s := range subs {
		if pending[s.Name()] == 0 {
			ready = append(ready, s.Name())
		}
	}
	g := &Graph{after: users}
	for len(ready) > 0 {
		sort.Strings(ready)
		name := ready[0]
		ready = ready[1:]
		g.order = append(g.order, byName[name])
		for _, u := range users[name] {
			pending[u]--
			if pending[u] == 0 {
				ready = append(ready, u)
			}
		}
	}
	if len(g.order) != len(subs) {
		var stuck []string
		for name, n := range pending {
			if n > 0 {
				stuck = append(stuck, name)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("recon: dependency cycle among %s", strings.Join(stuck, ", "))
	}
	return g, nil
}

// Order returns subsystem names in apply order.
func (g *Graph) Order() []string {
	out := make([]string, len(g.order))
	for i, s := range g.order {
		out[i] = s.Name()
	}
	return out
}

// Step is one subsystem's share of a plan.
type Step struct {
	Subsystem string `json:"subsystem"`
	Ops       []Op   `json:"ops"`
}

// Plan is an ordered set of changes.
type Plan struct {
	Steps []Step `json:"steps"`
}

// Ops returns every op, forward pass then reverse pass: the order they'll run in.
func (p Plan) Ops() []Op {
	var out []Op
	for _, s := range p.Steps {
		for _, o := range s.Ops {
			if !o.Remove {
				out = append(out, o)
			}
		}
	}
	for _, s := range slices.Backward(p.Steps) {
		for _, o := range s.Ops {
			if o.Remove {
				out = append(out, o)
			}
		}
	}
	return out
}

// Empty reports whether nothing would change.
func (p Plan) Empty() bool { return len(p.Steps) == 0 }

// States holds one State per subsystem.
type States map[string]State

// Compile runs Desired for every subsystem. It's pure, as Desired is.
func (g *Graph) Compile(e *schema.Effective) (States, error) {
	out := make(States, len(g.order))
	for _, s := range g.order {
		d, err := s.Desired(e)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", s.Name(), err)
		}
		out[s.Name()] = d
	}
	return out, nil
}

// ReadActual reads every subsystem's state.
func (g *Graph) ReadActual(ctx context.Context) (States, error) {
	out := make(States, len(g.order))
	for _, s := range g.order {
		t0 := time.Now()
		a, err := s.Actual(ctx)
		timed(ctx, "actual", s.Name(), t0)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.Name(), err)
		}
		out[s.Name()] = a
	}
	return out, nil
}

// MakePlan builds the plan. A subsystem with nothing to do has no step, so it's
// not touched at all. Pure. With a nil actual, it plans a full apply.
func (g *Graph) MakePlan(desired, actual States) Plan {
	var p Plan
	gone := map[string][]string{}
	cause := map[Ref]string{}
	for _, s := range g.order {
		name := s.Name()
		var a State
		if actual != nil {
			a = actual[name]
			if c, ok := s.(Cascader); ok && len(gone[name]) > 0 {
				a = c.Without(a, gone[name])
			}
		}
		ops := s.Plan(desired[name], a)
		if len(ops) == 0 {
			continue
		}
		ops = slices.Clone(ops)
		for i := range ops {
			ops[i].Subsystem = name
			why, ok := cause[Ref{Subsystem: name, Object: ops[i].Object}]
			if !ok && ops[i].Scope != "" {
				why, ok = cause[Ref{Subsystem: name, Object: ops[i].Scope}]
			}
			if ok && ops[i].Because == "" {
				ops[i].Because = why
			}
			for _, d := range ops[i].Makes {
				gone[d.Subsystem] = append(gone[d.Subsystem], d.Object)
			}
			for _, d := range ops[i].Destroys {
				gone[d.Subsystem] = append(gone[d.Subsystem], d.Object)
				cause[d] = ops[i].Kind + " " + ops[i].Object + " destroys it"
			}
		}
		p.Steps = append(p.Steps, Step{Subsystem: name, Ops: ops})
	}
	return p
}

// Check runs daemon validators for subsystems that have changes.
func (g *Graph) Check(ctx context.Context, p Plan) error {
	for _, step := range p.Steps {
		if err := g.byName(step.Subsystem).Check(ctx, step.Ops); err != nil {
			return &StepError{Subsystem: step.Subsystem, Step: "check", Err: err}
		}
	}
	return nil
}

// Sensitive is an error whose text may quote what an actor wrote or what that pointed at, such as a
// daemon's check of custom config. Redacted is the same refusal without those words, for an actor
// who may not read them (A-2060).
type Sensitive interface {
	error
	Redacted() error
}

// Redact returns err as an actor without the permission to read its detail may see it: a Sensitive
// error in the chain becomes its Redacted form, wrapped as it was, and anything else is unchanged.
func Redact(err error) error {
	var se *StepError
	if errors.As(err, &se) {
		if s, ok := se.Err.(Sensitive); ok {
			return &StepError{Subsystem: se.Subsystem, Step: se.Step, Err: s.Redacted()}
		}
		return err
	}
	var s Sensitive
	if errors.As(err, &s) {
		return s.Redacted()
	}
	return err
}

// StepError says which subsystem and step failed.
type StepError struct {
	Subsystem string
	Step      string
	Err       error
}

func (e *StepError) Error() string { return e.Step + " " + e.Subsystem + ": " + e.Err.Error() }
func (e *StepError) Unwrap() error { return e.Err }

// Probe is called at named points during an apply. Production leaves it nil. The
// crash tests use it to kill the process at exactly that point.
type Probe func(point string)

// Apply runs a plan: creations and changes in dependency order, then removals in
// reverse order. The new is in place before the old goes, and nothing is removed
// while something that depends on it remains (R-02). It is a commit's apply: the first failure
// ends it, so the engine can revert.
func (g *Graph) Apply(ctx context.Context, p Plan, probe Probe) error {
	_, err := g.apply(ctx, p, probe, stopAtFailure)
	return err
}

// ApplyRestore is Apply as a restore runs it (M13-8): a subsystem that fails alone and whose apply
// fails is set aside, its remaining ops skipped, and the rest of the plan carries on. What was set
// aside comes back by name with its error, for the engine to hold closed. A failure anywhere else
// ends the apply, as Apply's does.
func (g *Graph) ApplyRestore(ctx context.Context, p Plan, probe Probe) (map[string]error, error) {
	return g.apply(ctx, p, probe, isolateAlone)
}

// applyMode is how an apply meets a failure. A commit's and a restore's stop at the first one, so
// the engine reverts or goes to the failsafe state with nothing more changed. A reconcile pass has
// nothing to revert to: it carries on past the failure, so one refusal that persists can't hold back
// every other subsystem's repair (A-1358, A-1470).
type applyMode int

const (
	// stopAtFailure is a commit's apply: any failure ends it.
	stopAtFailure applyMode = iota
	// isolateAlone is a restore's: one that fails alone is set aside, any other failure ends it.
	isolateAlone
	// carryOn is a reconcile pass's: one that fails alone is set aside, and any other failure skips
	// only what follows the subsystem that failed.
	carryOn
)

// stepRunner returns the function that applies one subsystem's share of one pass, shared by every
// mode so the probe points, timing and handling of what fails alone are the same in each. A
// subsystem set aside in alone runs nothing more.
func (g *Graph) stepRunner(ctx context.Context, probe Probe, alone map[string]error, mode applyMode) func(name, pass string, ops []Op) error {
	if probe == nil {
		probe = func(string) {}
	}
	return func(name, pass string, ops []Op) error {
		if len(ops) == 0 {
			return nil
		}
		if _, out := alone[name]; out {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return &StepError{Subsystem: name, Step: "apply", Err: err}
		}
		probe("apply:" + pass + ":" + name + ":before")
		sub := g.byName(name)
		t0 := time.Now()
		err := sub.Apply(ctx, ops)
		timed(ctx, "apply", name, t0)
		if err != nil {
			if _, ok := failsAlone(sub); ok && mode != stopAtFailure {
				alone[name] = &StepError{Subsystem: name, Step: "apply", Err: err}
				return nil
			}
			return &StepError{Subsystem: name, Step: "apply", Err: err}
		}
		probe("apply:" + pass + ":" + name + ":after")
		return nil
	}
}

func forwardOps(s Step) []Op {
	var ops []Op
	for _, o := range s.Ops {
		if !o.Remove {
			ops = append(ops, o)
		}
	}
	return ops
}

func reverseOps(s Step) []Op {
	var ops []Op
	for _, o := range s.Ops {
		if o.Remove {
			ops = append(ops, o)
		}
	}
	return ops
}

// apply is a commit's or a restore's apply: it stops at the first failure that isn't set aside.
func (g *Graph) apply(ctx context.Context, p Plan, probe Probe, mode applyMode) (map[string]error, error) {
	alone := map[string]error{}
	run := g.stepRunner(ctx, probe, alone, mode)
	prog := progressFrom(ctx)
	if prog != nil {
		prog.PassStart()
	}
	for _, step := range p.Steps {
		if err := run(step.Subsystem, "forward", forwardOps(step)); err != nil {
			return alone, g.independentAfter(p, err, run)
		}
		if prog != nil {
			prog.Passed(step.Subsystem, alone[step.Subsystem])
		}
	}
	if prog != nil {
		prog.PassEnd()
	}
	for _, step := range slices.Backward(p.Steps) {
		if err := run(step.Subsystem, "reverse", reverseOps(step)); err != nil {
			return alone, err
		}
	}
	return alone, nil
}

// Skip is part of a reconcile pass that didn't run because a subsystem it follows, or one that
// follows it, failed. A pass says each one: what was skipped is never simply absent.
type Skip struct {
	Subsystem string `json:"subsystem"`
	// Pass is forward (creations and changes) or reverse (removals).
	Pass string `json:"pass"`
	Ops  int    `json:"ops"`
	// Because is the subsystem whose failure it waits for, or empty when the pass ran out of time.
	Because string `json:"because,omitempty"`
	Why     string `json:"why"`
}

func (s Skip) String() string {
	what := plural(s.Ops, "change")
	if s.Pass == "reverse" {
		what = plural(s.Ops, "removal")
	}
	return s.Subsystem + " skipped " + what + ": " + s.Why
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// PassError is a reconcile pass that didn't apply whole: every subsystem that failed, in the order
// it failed, and every part skipped because of one. Its text lists them all, for the alarm.
type PassError struct {
	Failed  []*StepError
	Skipped []Skip
}

func (e *PassError) Error() string {
	var parts []string
	for _, f := range e.Failed {
		parts = append(parts, f.Error())
	}
	for _, s := range e.Skipped {
		parts = append(parts, s.String())
	}
	head := plural(len(e.Failed), "subsystem") + " failed"
	if len(e.Skipped) > 0 {
		head += ", " + plural(len(e.Skipped), "part") + " skipped"
	}
	return head + ": " + strings.Join(parts, "; ")
}

// Unwrap gives the failures, so errors.As finds the first StepError.
func (e *PassError) Unwrap() []error {
	out := make([]error, len(e.Failed))
	for i, f := range e.Failed {
		out[i] = f
	}
	return out
}

// ApplyReconcile is the apply a reconcile pass runs. A subsystem that fails alone is set aside as at
// a restore. Any other failure doesn't end the pass: what follows the subsystem that failed (by
// DependsOn, by Before, or because its ops make or destroy something there) is skipped, its
// independent removals apart, and the removals in what comes ahead of it wait, as they may
// still be in use; everything else is applied. A failure is a *PassError naming every failure and
// every skip. A commit never comes here: it stops at the first failure and reverts (Apply).
func (g *Graph) ApplyReconcile(ctx context.Context, p Plan, probe Probe) (map[string]error, error) {
	alone := map[string]error{}
	run := g.stepRunner(ctx, probe, alone, carryOn)
	pe := &PassError{}
	// blocked is what follows a failure, with the failure; held is what comes ahead of one, whose
	// removals that don't stand alone wait.
	blocked := map[string]string{}
	held := map[string]string{}
	fail := func(err error, step Step) {
		var se *StepError
		if !errors.As(err, &se) {
			se = &StepError{Subsystem: step.Subsystem, Step: "apply", Err: err}
		}
		pe.Failed = append(pe.Failed, se)
		name := step.Subsystem
		roots := []string{name}
		for _, o := range step.Ops {
			for _, r := range slices.Concat(o.Makes, o.Destroys) {
				if r.Subsystem != name {
					roots = append(roots, r.Subsystem)
				}
			}
		}
		for _, f := range slices.Concat(roots[1:], g.followers(roots...)) {
			if _, ok := blocked[f]; !ok && f != name {
				blocked[f] = name
			}
		}
		if _, ok := held[name]; !ok {
			held[name] = name
		}
		for _, l := range g.leaders(name) {
			if _, ok := held[l]; !ok {
				held[l] = name
			}
		}
	}
	var ended error
	skip := func(name, pass string, n int, because, why string) {
		if n > 0 {
			pe.Skipped = append(pe.Skipped, Skip{Subsystem: name, Pass: pass, Ops: n, Because: because, Why: why})
		}
	}
	timeUp := func(name, pass string, n int) {
		skip(name, pass, n, "", "the pass ran out of time: "+ended.Error())
	}
	prog := progressFrom(ctx)
	if prog != nil {
		prog.PassStart()
	}
	for _, step := range p.Steps {
		name, ops := step.Subsystem, forwardOps(step)
		if ended == nil && len(ops) > 0 {
			ended = ctx.Err()
		}
		switch by, isBlocked := blocked[name]; {
		case ended != nil:
			timeUp(name, "forward", len(ops))
		case isBlocked:
			skip(name, "forward", len(ops), by, "it follows "+by+", which failed")
		default:
			if err := run(name, "forward", ops); err != nil {
				fail(err, step)
				continue
			}
			if prog != nil {
				prog.Passed(name, alone[name])
			}
		}
	}
	if prog != nil {
		prog.PassEnd()
	}
	for _, step := range slices.Backward(p.Steps) {
		name, ops := step.Subsystem, reverseOps(step)
		if len(ops) == 0 {
			continue
		}
		if ended == nil {
			ended = ctx.Err()
		}
		if ended != nil {
			timeUp(name, "reverse", len(ops))
			continue
		}
		by, isBlocked := blocked[name]
		heldBy, isHeld := held[name]
		if !isBlocked && !isHeld {
			if err := run(name, "reverse", ops); err != nil {
				fail(err, step)
			}
			continue
		}
		var indep, rest []Op
		for _, o := range ops {
			if o.Independent {
				indep = append(indep, o)
			} else {
				rest = append(rest, o)
			}
		}
		if err := run(name, "reverse", indep); err != nil {
			fail(err, step)
		}
		switch {
		case isBlocked:
			skip(name, "reverse", len(rest), by, "it follows "+by+", which failed")
		case heldBy == name:
			skip(name, "reverse", len(rest), name, "they make way for its own changes, which failed")
		default:
			skip(name, "reverse", len(rest), heldBy, "they may still be in use by "+heldBy+", which failed")
		}
	}
	if len(pe.Failed) == 0 && len(pe.Skipped) == 0 {
		return alone, nil
	}
	if len(pe.Failed) == 0 {
		// Only skips: the pass ran out of time before a step it could have failed.
		pe.Failed = append(pe.Failed, &StepError{Subsystem: pe.Skipped[0].Subsystem, Step: "apply", Err: ended})
	}
	return alone, pe
}

// followers is every subsystem after the given ones in the graph, directly or not.
func (g *Graph) followers(names ...string) []string {
	seen := map[string]bool{}
	queue := slices.Clone(names)
	var out []string
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, f := range g.after[n] {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
				queue = append(queue, f)
			}
		}
	}
	return out
}

// leaders is every subsystem the given one comes after, directly or not.
func (g *Graph) leaders(name string) []string {
	before := map[string][]string{}
	for from, tos := range g.after {
		for _, to := range tos {
			before[to] = append(before[to], from)
		}
	}
	seen := map[string]bool{}
	queue := []string{name}
	var out []string
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, l := range before[n] {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
				queue = append(queue, l)
			}
		}
	}
	return out
}

// independentAfter runs a plan's independent removals, in reverse order, after the forward pass
// failed with failed, and returns that failure with any of theirs. The rest of the plan is left:
// what makes way for something the forward pass didn't make can't go yet.
func (g *Graph) independentAfter(p Plan, failed error, run func(name, pass string, ops []Op) error) error {
	errs := []error{failed}
	for _, step := range slices.Backward(p.Steps) {
		var ops []Op
		for _, o := range step.Ops {
			if o.Remove && o.Independent {
				ops = append(ops, o)
			}
		}
		if err := run(step.Subsystem, "reverse", ops); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 1 {
		return failed
	}
	return errors.Join(errs...)
}

// Verify reads everything back. It covers every subsystem, not just the ones a
// plan touched, because a cascade can remove something in a subsystem with no ops.
func (g *Graph) Verify(ctx context.Context, desired States) []Drift {
	var out []Drift
	for _, s := range g.order {
		t0 := time.Now()
		for _, d := range s.Verify(ctx, desired[s.Name()]) {
			d.Subsystem = s.Name()
			out = append(out, d)
		}
		timed(ctx, "verify", s.Name(), t0)
	}
	return out
}

// ReadVerifier is a subsystem whose Verify is a read of the kernel and a comparison, and that can make
// the comparison against a read already made (A-4601). A reconcile pass that applied nothing has just
// read every subsystem for its plan, so reading each again to verify doubled the pass's cost for no
// new truth: VerifyRead gets the pass's own read instead. It must report what Verify would have
// reported from that read, and do anything else Verify does.
type ReadVerifier interface {
	VerifyRead(ctx context.Context, desired, actual State) []Drift
}

// VerifyPass is Verify for a reconcile pass, given what the pass read and planned. With nothing planned,
// nothing was applied, so a subsystem that is a ReadVerifier is verified against the pass's read of it,
// from moments before, and not read again. With anything planned every subsystem is read back, as
// Verify does: an apply in one can change another (a cascade), and what was applied is checked by a
// read made after it.
func (g *Graph) VerifyPass(ctx context.Context, desired, actual States, p Plan) []Drift {
	if !p.Empty() || actual == nil {
		return g.Verify(ctx, desired)
	}
	var out []Drift
	for _, s := range g.order {
		t0 := time.Now()
		var drift []Drift
		if rv, ok := s.(ReadVerifier); ok && actual[s.Name()] != nil {
			drift = rv.VerifyRead(ctx, desired[s.Name()], actual[s.Name()])
		} else {
			drift = s.Verify(ctx, desired[s.Name()])
		}
		for _, d := range drift {
			d.Subsystem = s.Name()
			out = append(out, d)
		}
		timed(ctx, "verify", s.Name(), t0)
	}
	return out
}

// StatusSource is implemented by a subsystem that reports live status for rows of
// the paths it owns. Status is never stored: it's read when asked for, from the kernel.
type StatusSource interface {
	StatusPaths() []string
	Status(ctx context.Context, row schema.EffRow) (map[string]any, error)
}

// ListStatusSource is a StatusSource that can answer a listing: the status of many rows of one
// path in one call, so what the rows share (a dump of a kernel table, a daemon's protocol list, a
// tool's output) is read once for the listing rather than once a row (A-2930). It is optional: a
// source without it is asked a row at a time.
type ListStatusSource interface {
	StatusSource
	// StatusRows answers rows, all of path, with exactly one RowStatus for each, in the same
	// order. A row that can't be read has its own Err; the others still answer.
	StatusRows(ctx context.Context, path string, rows []schema.EffRow) []RowStatus
}

// RowStatus is one row's answer in a listing: its status, or why it has none.
type RowStatus struct {
	Status map[string]any
	Err    error
}

// RowStatus reads a row's live status. A path with no status source has none to give.
func (g *Graph) RowStatus(ctx context.Context, path string, row schema.EffRow) (map[string]any, error) {
	if src := g.statusSource(path); src != nil {
		return src.Status(ctx, row)
	}
	return map[string]any{}, nil
}

// StatusRows reads the live status of rows of one path, one answer for each row in order. A
// source with a listing hook is asked once; any other a row at a time, as RowStatus would. A
// hook that answers the wrong number of rows fails every row, as which answer is whose is
// unknown.
func (g *Graph) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []RowStatus {
	out := make([]RowStatus, len(rows))
	src := g.statusSource(path)
	if src == nil {
		for i := range out {
			out[i].Status = map[string]any{}
		}
		return out
	}
	if ls, ok := src.(ListStatusSource); ok {
		got := ls.StatusRows(ctx, path, rows)
		if len(got) == len(rows) {
			return got
		}
		err := fmt.Errorf("status of %s: %d answers for %d rows", path, len(got), len(rows))
		for i := range out {
			out[i].Err = err
		}
		return out
	}
	for i, r := range rows {
		if err := ctx.Err(); err != nil {
			out[i].Err = err
			continue
		}
		out[i].Status, out[i].Err = src.Status(ctx, r)
	}
	return out
}

func (g *Graph) statusSource(path string) StatusSource {
	for _, s := range g.order {
		if src, ok := s.(StatusSource); ok && slices.Contains(src.StatusPaths(), path) {
			return src
		}
	}
	return nil
}

// Failsafe puts every subsystem that has one into its last-resort state.
func (g *Graph) Failsafe(ctx context.Context) error {
	var errs []error
	for _, s := range g.order {
		if f, ok := s.(Failsafer); ok {
			if err := f.Failsafe(ctx); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", s.Name(), err))
			}
		}
	}
	return errors.Join(errs...)
}

// LeaveFailsafe tells every subsystem whose failsafe state has to be undone that the box has left it.
func (g *Graph) LeaveFailsafe(ctx context.Context) {
	for _, s := range g.order {
		if f, ok := s.(FailsafeLeaver); ok {
			f.LeaveFailsafe(ctx)
		}
	}
}

func (g *Graph) byName(name string) Subsystem {
	for _, s := range g.order {
		if s.Name() == name {
			return s
		}
	}
	panic("recon: unknown subsystem " + name)
}

// Preparer is implemented by a subsystem that has to fetch something before compile, such
// as a hostname's address. Desired stays pure: it reads what Prepare left behind.
type Preparer interface {
	Prepare(ctx context.Context, e *schema.Effective)
}

// Prepare runs every subsystem's Prepare.
func (g *Graph) Prepare(ctx context.Context, e *schema.Effective) {
	for _, s := range g.order {
		if p, ok := s.(Preparer); ok {
			p.Prepare(ctx, e)
		}
	}
}

// ForeignReporter is implemented by a subsystem that can see things in the kernel nobody
// here made. They're shown under /system/drift, and left alone.
type ForeignReporter interface {
	Foreign(ctx context.Context, desired State) []Drift
}

// Foreign lists what every subsystem can see that isn't Flintwall's.
func (g *Graph) Foreign(ctx context.Context, desired States) []Drift {
	var out []Drift
	for _, s := range g.order {
		if f, ok := s.(ForeignReporter); ok {
			for _, d := range f.Foreign(ctx, desired[s.Name()]) {
				d.Subsystem = s.Name()
				out = append(out, d)
			}
		}
	}
	return out
}

// Alert is a condition an operator has to hear about, though nothing failed. The engine
// raises one as an alarm while it's reported, and clears it when it isn't.
type Alert struct {
	Kind   string
	Detail string
	// Severity is info, warning, error or critical, or empty for an alert that does not say, which
	// /system/health reads as error (A-1397).
	Severity string
	// Hold lists kind prefixes this alert keeps raised. A subsystem that could not read its backend
	// says so with an alert of its own, and holds the alarms it raised before: the engine keeps them,
	// marked as not read since, instead of clearing what it can no longer see (A-1417).
	Hold []string
}

// HoldOnly is the alert of a source that could not be read and has nothing of its own to raise: it
// keeps the alarms with these prefixes as they are, marked as not read since. A failed read is never
// a reading of "nothing wrong".
func HoldOnly(prefixes ...string) Alert { return Alert{Hold: prefixes} }

// Alerter is implemented by a subsystem that can have such a condition.
type Alerter interface {
	Alerts(ctx context.Context, desired State) []Alert
}

// AlertsSlowAfter is how long one subsystem's Alerts may take before it is itself an alarm.
const AlertsSlowAfter = 10 * time.Second

// CheckCausePrefix starts the cause of a pass that a health check's change of state called for: the
// routes and peers that follow the check move as planned, which is no drift to warn of (N2).
const CheckCausePrefix = "check "

type followsKey struct{}

// WithFollows marks a pass called for by something that changed by design, such as a WAN client that bound a lease
// and published its address, gateway and settings: what the pass changes is the plan following it, logged at info,
// not drift put back (A-5406). why names it in the log.
func WithFollows(ctx context.Context, why string) context.Context {
	return context.WithValue(ctx, followsKey{}, why)
}

// FollowsFrom is what WithFollows put on the context, or empty.
func FollowsFrom(ctx context.Context) string {
	s, _ := ctx.Value(followsKey{}).(string)
	return s
}

// Alerts collects every subsystem's alerts. A subsystem that took longer than slow (AlertsSlowAfter
// when it is zero) to answer adds health-slow:<name>, so a part of the box that stalls is seen
// rather than just late (A-1417).
func (g *Graph) Alerts(ctx context.Context, desired States) []Alert {
	return g.AlertsWithin(ctx, desired, 0)
}

// AlertsWithin is Alerts with the slow limit given, for tests.
func (g *Graph) AlertsWithin(ctx context.Context, desired States, slow time.Duration) []Alert {
	if slow <= 0 {
		slow = AlertsSlowAfter
	}
	var out []Alert
	for _, s := range g.order {
		if a, ok := s.(Alerter); ok {
			t0 := time.Now()
			out = append(out, a.Alerts(ctx, desired[s.Name()])...)
			timed(ctx, "alerts", s.Name(), t0)
			if took := time.Since(t0); took > slow {
				out = append(out, Alert{Kind: "health-slow:" + s.Name(), Severity: "warning",
					Detail: fmt.Sprintf("%s took %s to report its alarms, more than %s", s.Name(), took.Round(time.Millisecond), slow)})
			}
		}
	}
	return out
}

// AuditRecord is something that happened outside the core, such as a root login a login
// helper recorded with the core perhaps down, for the audit log.
type AuditRecord struct {
	Time                                     time.Time
	Event, User, Via, Source, Result, Detail string
}

// AuditSource is implemented by a subsystem that has such records. TakeAudit returns those
// waiting, and done, which the engine calls once they're in the audit log, so they're never
// lost, and at worst repeated after a crash between the two.
type AuditSource interface {
	TakeAudit() (records []AuditRecord, done func() error, err error)
}

// AuditBatch is one subsystem's waiting records.
type AuditBatch struct {
	Subsystem string
	Records   []AuditRecord
	Done      func() error
	Err       error
}

// TakeAudit collects every subsystem's waiting records.
func (g *Graph) TakeAudit() []AuditBatch {
	var out []AuditBatch
	for _, s := range g.order {
		if a, ok := s.(AuditSource); ok {
			recs, done, err := a.TakeAudit()
			if err != nil || len(recs) > 0 {
				out = append(out, AuditBatch{Subsystem: s.Name(), Records: recs, Done: done, Err: err})
			}
		}
	}
	return out
}

// ViewSource is implemented by a subsystem that answers for a read-only view: rows that
// come from the kernel rather than from the config.
type ViewSource interface {
	ViewPaths() []string
	View(ctx context.Context, path string, query map[string]string) ([]map[string]any, error)
}

// View reads a view's rows. The second result says whether any subsystem answers for it.
func (g *Graph) View(ctx context.Context, path string, query map[string]string) ([]map[string]any, bool, error) {
	for _, s := range g.order {
		if v, ok := s.(ViewSource); ok && slices.Contains(v.ViewPaths(), path) {
			rows, err := v.View(ctx, path, query)
			return rows, true, err
		}
	}
	return nil, false, nil
}

// ActionSource is implemented by a subsystem that carries out actions on rows of its
// paths. The row is nil for an action on the whole path.
type ActionSource interface {
	ActionPaths() []string
	Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error)
}

// ErrViewTooBig is in a view's error when what it was asked for is more than it answers at once, such
// as a connection table of millions with no filter: the caller's to narrow, not a failure (A-817).
var ErrViewTooBig = errors.New("more than this view answers at once")

// ErrViewChanging is in a view's error when what it reads kept changing under the read, or took longer than
// the view waits, so no consistent answer was made: the caller tries again (ROUTE-READ-CHURN-1, A-2838).
var ErrViewChanging = errors.New("what this view reads is changing")

// ErrNoAction says no subsystem carries this action out.
var ErrNoAction = errors.New("this action isn't carried out by anything yet")

// Action runs an action.
func (g *Graph) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	for _, s := range g.order {
		if a, ok := s.(ActionSource); ok && slices.Contains(a.ActionPaths(), path) {
			// A subsystem that doesn't do this action says so, and the next with the path is asked:
			// /routing/table has the kernel's actions and BIRD's.
			out, err := a.Action(ctx, path, name, row, selector, args)
			if errors.Is(err, ErrNoAction) {
				continue
			}
			return out, err
		}
	}
	return nil, ErrNoAction
}

// IDNeeder is implemented by a subsystem that needs permanent numbers for things with no row of
// their own, such as a managed table per interface.
type IDNeeder interface {
	IDsNeeded(*schema.Config) map[schema.PoolName][]string
}

// IDsNeeded collects what every subsystem needs beyond its rows. An owner can appear twice, and
// Resolve takes it as one.
func (g *Graph) IDsNeeded(c *schema.Config) map[schema.PoolName][]string {
	out := map[schema.PoolName][]string{}
	for _, s := range g.order {
		if n, ok := s.(IDNeeder); ok {
			for pool, owners := range n.IDsNeeded(c) {
				out[pool] = append(out[pool], owners...)
			}
		}
	}
	return out
}

// Preceder is implemented by a subsystem that has to come ahead of others it can't be depended on
// by name, as they exist without it: the firewall is ahead of every interface, and has no need of
// them. A name that isn't registered is ignored.
type Preceder interface {
	Before() []string
}

// ActionEnv is how an action reaches beyond the running row: a candidate to read or add to, or a
// reconcile of what it just changed. The engine fills it in.
type ActionEnv struct {
	// User is who asked, such as an admin or "system" for the box's own timers.
	User string
	// Full says the caller holds every permission with no path rule held against them: root, or a user
	// in the built-in full group. What reaches the box's accounts is for them alone (A-3485).
	Full bool
	// Source is the caller's address, and Local the box's address and service port the caller came
	// in on (host:port). Both are empty for the console and the box's own timers. A capture uses
	// them to leave out its own session (A-1536), and the tools to count a user's runs.
	Source, Local string
	// Audit writes an audit entry now, as the caller, and says whether it was kept. A tool that must
	// be on record before it acts (a capture, a traffic run) refuses to run when it is not (A-1535).
	Audit func(event, path, detail string) error
	// RunAction carries out another object's action as whoever asked, with the permissions they
	// have: the update flow pushes a backup before an update with it.
	RunAction func(ctx context.Context, path, selector, name string, args map[string]any) (map[string]any, error)
	Running   func() *schema.Effective
	Revision  func() int
	Candidate func(id string) (*schema.Effective, error)
	Stage     func(candidate, path string, fields map[string]any) error
	// Unstage takes a row out of a candidate again, by its id: an import that is to add nothing, or
	// all of it, undoes the rows it staged before one that failed.
	Unstage func(candidate, path, id string) error
	// StageSet changes fields of a row in a candidate, as a set from the CLI would.
	StageSet  func(candidate, path, selector string, fields map[string]any) error
	Reconcile func(ctx context.Context, cause string) error
	// MakeBackup, RestoreBackup and RestorePersonal are the engine's side of backups, for whoever
	// asks: the permissions they need are checked there (A-503).
	// The file is written to w, the volumes listed in datasets each sent by send, and read from r,
	// as it comes (A-2710).
	MakeBackup func(w io.Writer, passphrase string, withSecrets bool, datasets []backup.DatasetImage, send func(i int, w io.Writer) error) (backup.Header, error)
	// RestoreDatasets opens a backup and passes the container volumes in it to apply, with the file
	// that gives their streams.
	RestoreDatasets func(r io.Reader, passphrase string, apply func([]backup.DatasetImage, backup.VolumeSource) (map[string]any, error)) (map[string]any, error)
	RestoreBackup   func(candidate string, r io.Reader, passphrase string, keepNodeSpecific bool) (map[string]any, error)
	RestorePersonal func(r io.Reader, passphrase string) (map[string]any, error)
	// RestoreSnapshotConfig stages the config a snapshot held in a candidate (a new one if the name is
	// empty), with the checks a restore needs; nothing is applied.
	RestoreSnapshotConfig func(candidate, snapshot string, tree []byte, ack string) (map[string]any, error)
	// CommitsSince lists the applied commits after a revision, oldest first, each with its diff as the
	// actor may read it: what activating an older version would not have.
	CommitsSince func(rev int) ([]CommitInfo, error)
	// KeepAuth is an activation's keep-auth=yes: what of this box's users and keys an older version
	// would get, one line each, and with write the file it applies at its start. DropKeepAuth removes
	// such a file, and says whether there was one. Nil, as in a test daemon, keeps none.
	KeepAuth     func(forVersion, be string, write bool) ([]string, error)
	DropKeepAuth func() bool
	// ConfirmWaiting says a commit waits for its /confirm. An activation is refused while one does
	// (A-3287): its trial would be cancelled by the core's own pre-flight. Nil, as in a test daemon, means none.
	ConfirmWaiting func() bool
	// SafeModeHeld says safe mode is held, which an activation's arm refuses the same way. Nil
	// means not held.
	SafeModeHeld func() bool
	// NewGrants is an addon install, upgrade or revert's check (A-3936): the claims the running config's
	// rows would give owner under objs, the addon's objects in the version it is about to run, that they do
	// not give now, and that the caller could not make by a commit. Each is one line naming the path and the
	// row. Nil, as in a test daemon, finds none.
	NewGrants func(owner string, objs []*schema.Object) []string
	// MayRead says whether the caller may read a path, by its path rules: a read action that answers with
	// what another object holds gives it only where this is true. Nil reads as no.
	MayRead func(path string) bool
	// Can says whether the caller holds a permission. Nil reads as no.
	Can func(perm string) bool
}

// CommitInfo is one commit, for a preview.
type CommitInfo struct {
	Rev     int
	Time    time.Time
	Author  string
	Message string
	Diff    []schema.RowDiff
}

type actionEnvKey struct{}

// WithActionEnv puts the environment on a context.
func WithActionEnv(ctx context.Context, env *ActionEnv) context.Context {
	return context.WithValue(ctx, actionEnvKey{}, env)
}

// ActionEnvFrom reads it, or returns nil.
func ActionEnvFrom(ctx context.Context) *ActionEnv {
	env, _ := ctx.Value(actionEnvKey{}).(*ActionEnv)
	return env
}

// Progress is told how an apply's forward pass goes, subsystem by subsystem, for whoever shows it as
// it happens: the boot's steps on the consoles (A-845). Passed comes after each subsystem the plan
// has a step for, in the graph's order, with the error it was set aside for when it failed alone; a
// subsystem with no step isn't named, as the plan doesn't touch it, so a subsystem is past once a
// later one is named or the pass ends. A pass that fails ends with no PassEnd: the caller has the
// error.
type Progress interface {
	PassStart()
	Passed(subsystem string, alone error)
	PassEnd()
}

type progressKey struct{}

// WithProgress returns a context whose applies tell p how their forward pass goes.
func WithProgress(ctx context.Context, p Progress) context.Context {
	return context.WithValue(ctx, progressKey{}, p)
}

func progressFrom(ctx context.Context) Progress {
	p, _ := ctx.Value(progressKey{}).(Progress)
	return p
}

type streamKey struct{}

// WithStream puts on a context the function an action calls with each piece of output as it is
// made, for a caller that wants to watch a run as it goes (A-520). A caller that doesn't set one
// gets the action's result when it ends, as before.
func WithStream(ctx context.Context, emit func(map[string]any)) context.Context {
	return context.WithValue(ctx, streamKey{}, emit)
}

// Emit sends one piece of output to the caller watching, if there is one.
func Emit(ctx context.Context, line map[string]any) {
	if f, ok := ctx.Value(streamKey{}).(func(map[string]any)); ok && f != nil {
		f(line)
	}
}

// ErrStopped is the cause a run's context is cancelled with when the one watching it asks it to stop,
// with Ctrl-C or the stop action: the run finishes as its program does on an interrupt, and returns
// what it has. A run whose caller has gone is cancelled with any other cause.
var ErrStopped = errors.New("stopped")

// Streaming reports whether the caller is watching.
func Streaming(ctx context.Context) bool {
	f, ok := ctx.Value(streamKey{}).(func(map[string]any))
	return ok && f != nil
}

// Timing is told how long each subsystem's part of a pass took: phase is actual, apply, verify or
// alerts. A reconcile uses it to say where a slow pass went (A-777).
type Timing func(phase, subsystem string, d time.Duration)

type timingKey struct{}

// WithTiming returns a context whose passes report each subsystem's time to f.
func WithTiming(ctx context.Context, f Timing) context.Context {
	return context.WithValue(ctx, timingKey{}, f)
}

type passKey struct{}

// WithPass marks ctx as a reconcile pass's, carrying the desired state the pass compiled (A-1360). A
// subsystem may then read only what that state and its own record need, where a commit's planning
// read, whose context carries no mark, reads everything: a commit plans against a desired state the
// last read never saw.
func WithPass(ctx context.Context, desired States) context.Context {
	return context.WithValue(ctx, passKey{}, desired)
}

// PassDesired gives the desired state of the reconcile pass ctx belongs to. ok is false outside one,
// and for a pass that carried none: a reader in doubt reads everything.
func PassDesired(ctx context.Context) (States, bool) {
	d, ok := ctx.Value(passKey{}).(States)
	return d, ok && d != nil
}

func timed(ctx context.Context, phase, name string, t0 time.Time) {
	if f, ok := ctx.Value(timingKey{}).(Timing); ok && f != nil {
		f(phase, name, time.Since(t0))
	}
}

type bootKey struct{}

// WithBoot marks a context as the core's boot, which restores the saved configuration: a subsystem
// whose things start only on a commit (a container with start-on-boot=no) leaves them stopped.
func WithBoot(ctx context.Context) context.Context { return context.WithValue(ctx, bootKey{}, true) }

// IsBoot says whether the pass is the core's boot.
func IsBoot(ctx context.Context) bool { v, _ := ctx.Value(bootKey{}).(bool); return v }
