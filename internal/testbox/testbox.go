// Package testbox builds a whole engine on a temporary directory with the fake kernel,
// for tests. Only test code imports it.
package testbox

import (
	"context"
	"encoding/json"
	"flintwall.org/flintwall/internal/login"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/accounts"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/recon/identity"
	"flintwall.org/flintwall/internal/recon/platform"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testenv"
)

// Clock is a clock a test moves by hand, so timers are tested without sleeping.
type Clock struct {
	mu sync.Mutex
	t  time.Time
	el time.Duration // time passed, which a step of the wall clock doesn't change
}

// Now returns the time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock forward: time passes.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	c.el += d
}

// Step sets the wall clock forward or back by d with no time passing, as setting the date or a
// first time sync does.
func (c *Clock) Step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// Elapsed is the time passed since the clock was made, which Step leaves alone: the engine's
// clock that doesn't step.
func (c *Clock) Elapsed() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.el
}

// Pauses records the pauses an engine asked for through Options.Sleep, and returns at once.
type Pauses struct {
	mu sync.Mutex
	d  []time.Duration
}

// Sleep records d and does not wait.
func (p *Pauses) Sleep(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.d = append(p.d, d)
}

// Asked returns every pause asked for so far, in order.
func (p *Pauses) Asked() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Duration(nil), p.d...)
}

// Hostname is an in-memory identity backend.
type Hostname struct {
	mu   sync.Mutex
	Name string
	Fail error
}

// Hostname reads the name.
func (h *Hostname) Hostname() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Name, nil
}

// SetHostname sets the name.
func (h *Hostname) SetHostname(n string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.Fail != nil {
		return h.Fail
	}
	h.Name = n
	return nil
}

// Box is one engine and its kernel.
type Box struct {
	T        testing.TB
	Dir      string
	Clock    *Clock
	Pauses   *Pauses
	Kernel   *fake.Kernel
	Hostname *Hostname
	Registry *schema.Registry
	Accounts *accounts.Subsystem
	Graph    *recon.Graph
	Engine   *commit.Engine
	Options  commit.Options
	With     With
}

// With is more for a box than the fake kernel carries: objects for the registry, and subsystems
// for the graph, such as a stand-in for a tool.
type With struct {
	Objects    []*schema.Object
	Subsystems []recon.Subsystem
	// Listeners are ports declared by an owner such as addon:pm, as the daemon declares an installed
	// addon's (A-2491).
	Listeners map[string][]schema.Listener
	// PlatformSys is the /sys the platform subsystem reads, for a test that gives it a processor of its own, as
	// the browser tour's processor window does (A-4668). Empty is the platform's own default.
	PlatformSys string
	// Drawn, if set, is applied to every object of the registry, the base ones too: the browser tour passes the
	// product's sections tables (all.Sectioned), so a form opens with its common fields as the product's does
	// (A-4850). The schema packages can't be imported from here without a cycle, so it is given.
	Drawn func([]*schema.Object) []*schema.Object
}

// Registry returns the schema used for tests: the fake objects and the real ones, and any more given.
func Registry(more ...*schema.Object) (*schema.Registry, error) { return registryDrawn(nil, more...) }

func registryDrawn(drawn func([]*schema.Object) []*schema.Object, more ...*schema.Object) (*schema.Registry, error) {
	objs := append(fake.Objects(), &system.Identity, &system.Allocation, &system.User, &system.Group, &system.Secret, &system.Token, &system.Audit, &system.UserSettings, &system.SSHKey, &system.RootKey, &system.Session, &system.SSHService, &system.Shell, &system.Note, &system.CPU, &system.Reboot, &system.Console, &system.Settings, &system.Preferences, &system.UIState)
	objs = append(objs, more...)
	if drawn != nil {
		objs = drawn(objs)
	}
	return schema.NewRegistry(objs, system.Lint)
}

// New builds a box and boots it.
func New(t testing.TB, tune ...func(*commit.Options)) *Box {
	t.Helper()
	return NewWith(t, With{}, tune...)
}

// NewWith builds a box with more objects and subsystems, and boots it.
func NewWith(t testing.TB, w With, tune ...func(*commit.Options)) *Box {
	t.Helper()
	b := &Box{T: t, Dir: t.TempDir(), Clock: &Clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}, Pauses: &Pauses{}, Hostname: &Hostname{Name: "unset"}, With: w}
	// A login lockout is judged by the boot clock within a boot (A-3610): the box's boot clock is its Clock's
	// elapsed time, which Advance moves and a Step of the wall clock does not.
	was := login.BootNow
	login.BootNow = func() (login.BootTime, bool) {
		return login.BootTime{ID: "testbox-boot", Clock: 1000 + b.Clock.Elapsed().Seconds()}, true
	}
	t.Cleanup(func() { login.BootNow = was })
	var err error
	if b.Registry, err = registryDrawn(w.Drawn, w.Objects...); err != nil {
		t.Fatal(err)
	}
	for owner, ls := range w.Listeners {
		b.Registry.DeclareListeners(owner, ls)
	}
	if b.Kernel, err = fake.Open(""); err != nil {
		t.Fatal(err)
	}
	b.Options = commit.Options{Now: b.Clock.Now, Elapsed: b.Clock.Elapsed, Sleep: b.Pauses.Sleep, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, f := range tune {
		f(&b.Options)
	}
	b.Start()
	t.Cleanup(func() { b.Engine.Close() })
	return b
}

// Start opens and boots the engine on the same directory and kernel: a daemon restart
// with the kernel left as it was.
func (b *Box) Start() *commit.BootResult {
	b.T.Helper()
	res, err := b.TryStart()
	if err != nil {
		b.T.Fatal(err)
	}
	return res
}

// TryStart is Start, returning failure rather than ending the test.
func (b *Box) TryStart() (*commit.BootResult, error) {
	opts := b.Options
	opts.Root, opts.Registry = b.Dir, b.Registry
	key := store.KeyFile{Path: filepath.Join(b.Dir, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(b.Dir, "secrets"), key, b.Clock.Now)
	if err != nil {
		return nil, err
	}
	opts.KeySource, opts.Secrets = key, secrets
	subs := fake.New(b.Kernel, secrets)
	subs = append(subs, identity.New(b.Hostname, filepath.Join(b.Dir, "hostname")))
	b.Accounts = accounts.New(accounts.Options{CacheDir: filepath.Join(b.Dir, "login"), AccountsDir: filepath.Join(b.Dir, "accounts"),
		BaseDir: filepath.Join(b.Dir, "accounts-base"), HomeDir: filepath.Join(b.Dir, "home"), HelperGID: -1, Secrets: secrets, Now: b.Clock.Now, Chown: testenv.Chown})
	subs = append(subs, b.Accounts)
	subs = append(subs, b.With.Subsystems...)
	// The platform subsystem as a test daemon has it: no console file and no fw-platform, so it
	// touches nothing on the machine running the tests, and refuses what needs fw-platform.
	subs = append(subs, platform.New(platform.Options{Sys: b.With.PlatformSys}))
	if b.Graph, err = recon.NewGraph(subs...); err != nil {
		return nil, err
	}
	opts.Graph = b.Graph
	if opts.OnLogin == nil {
		opts.OnLogin = func(s commit.Session) { b.Accounts.RecordLogin(s.User, s.Via, s.Source, s.Key) }
	}
	if b.Engine, err = commit.Open(opts); err != nil {
		return nil, err
	}
	b.Kernel.Hook = b.Engine.Probe
	return b.Engine.Boot(context.Background())
}

// Restart stops the engine and starts it again, as a daemon restart would.
func (b *Box) Restart() *commit.BootResult {
	b.T.Helper()
	if err := b.Engine.Close(); err != nil {
		b.T.Fatal(err)
	}
	return b.Start()
}

// PowerCycle restarts with an empty kernel, as a power cut would leave it.
func (b *Box) PowerCycle() *commit.BootResult {
	b.T.Helper()
	if err := b.Engine.Close(); err != nil {
		b.T.Fatal(err)
	}
	k, err := fake.Open("")
	if err != nil {
		b.T.Fatal(err)
	}
	b.Kernel = k
	b.Hostname.Name = "unset"
	return b.Start()
}

// Admin returns an administrator with no session.
func Admin(user string) commit.Actor {
	return commit.Actor{User: user, Via: "api", Perms: commit.AllPerms()}
}

// Session returns an administrator with a new session.
func (b *Box) Session(user string) commit.Actor {
	b.T.Helper()
	a := Admin(user)
	s, err := b.Engine.NewSession(a)
	if err != nil {
		b.T.Fatal(err)
	}
	a.Session = s.ID
	return a
}

// Candidate starts a candidate for an actor.
func (b *Box) Candidate(a commit.Actor) string {
	b.T.Helper()
	info, err := b.Engine.NewCandidate(a)
	if err != nil {
		b.T.Fatal(err)
	}
	return info.ID
}

// F is a shorthand for a request's fields.
type F = map[string]any

// Num is a number as a request carries it.
func Num(n int) json.Number { return json.Number(fmt.Sprint(n)) }

// Add stages a row, and fails the test if it's refused.
func (b *Box) Add(a commit.Actor, cand, path string, f F) string {
	b.T.Helper()
	id, _, err := b.Engine.Add(a, cand, path, f, commit.Placement{})
	if err != nil {
		b.T.Fatalf("add %s: %v", path, err)
	}
	return id
}

// Set stages changes, and fails the test if they're refused.
func (b *Box) Set(a commit.Actor, cand, path, sel string, f F) bool {
	b.T.Helper()
	changed, _, err := b.Engine.Set(a, cand, path, sel, f, false)
	if err != nil {
		b.T.Fatalf("set %s %s: %v", path, sel, err)
	}
	return changed
}

// Commit commits a candidate, and fails the test on any transport error.
func (b *Box) Commit(a commit.Actor, cand string, tune ...func(*commit.Request)) *commit.Report {
	b.T.Helper()
	req := commit.Request{Actor: a, Candidate: cand, Message: "test"}
	for _, f := range tune {
		f(&req)
	}
	rep, err := b.Engine.Commit(context.Background(), req)
	if err != nil {
		b.T.Fatal(err)
	}
	return rep
}

// MustApply commits and requires it to be applied.
func (b *Box) MustApply(a commit.Actor, cand string, tune ...func(*commit.Request)) *commit.Report {
	b.T.Helper()
	rep := b.Commit(a, cand, tune...)
	if rep.Status != commit.StatusApplied {
		b.T.Fatalf("commit: status %s, problems %v, failed %+v", rep.Status, rep.Problems, rep.Failed)
	}
	return rep
}

// Base stages and applies a small working config, returning row ids by name:
// link wan0, tunnel tun0 on it, and an IPv6 route through it.
func (b *Box) Base(a commit.Actor) map[string]string {
	b.T.Helper()
	c := b.Candidate(a)
	ids := map[string]string{}
	ids["wan0"] = b.Add(a, c, fake.Link.Path, F{"name": "wan0"})
	ids["tun0"] = b.Add(a, c, fake.Tunnel.Path, F{"name": "tun0", "parent": "wan0", "peer-endpoint": "[2001:db8::2]:51820"})
	ids["route"] = b.Add(a, c, fake.Route.Path, F{"dst": "2001:db8:1::/48", "via": "tun0"})
	b.MustApply(a, c)
	return ids
}

// Audit returns the audit log's events, in order.
func (b *Box) Audit() []store.AuditEntry {
	b.T.Helper()
	out, err := b.Engine.AuditEntries(Admin("reader"), 0, 0)
	if err != nil {
		b.T.Fatal(err)
	}
	return out
}

// HasAudit reports whether an event with this name is in the audit log.
func (b *Box) HasAudit(event string) bool {
	b.T.Helper()
	return slices.ContainsFunc(b.Audit(), func(e store.AuditEntry) bool { return e.Event == event })
}

// WitnessDelta returns the kernel's log from a point, without the kernel's own
// cascades, which are effects of an op rather than ops.
func WitnessDelta(log []fake.LogEntry, from int) []string {
	var out []string
	for _, e := range log[from:] {
		if e.Op == "cascade-delete" {
			continue
		}
		out = append(out, e.Op+" "+e.Key)
	}
	return out
}

// PlanOps turns a report's plan into the same form as WitnessDelta.
func PlanOps(ops []recon.Op) []string {
	out := make([]string, 0, len(ops))
	for _, op := range ops {
		kind := op.Kind
		out = append(out, kind+" "+op.Object)
	}
	return out
}

// SameOps compares what a plan said with what the kernel saw. Order matters: a preview
// that's right about what but wrong about when would hide an ordering bug.
func SameOps(plan, witness []string) error {
	if slices.Equal(plan, witness) {
		return nil
	}
	return fmt.Errorf("preview and kernel differ\n preview: %s\n kernel:  %s", strings.Join(plan, "; "), strings.Join(witness, "; "))
}

// Dump formats a kernel dump for comparing.
func Dump(m map[string]map[string]string) string {
	keys := slices.Sorted(maps.Keys(m))
	var b strings.Builder
	for _, k := range keys {
		attrs := slices.Sorted(maps.Keys(m[k]))
		fmt.Fprintf(&b, "%s:", k)
		for _, a := range attrs {
			fmt.Fprintf(&b, " %s=%s", a, m[k][a])
		}
		b.WriteString("\n")
	}
	return b.String()
}
