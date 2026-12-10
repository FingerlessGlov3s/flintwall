// Package commit is the engine: candidates, the commit pipeline, safe mode and
// confirm, the managed layer's write path, and recovery after a crash.
//
// Concurrency, in one place:
//   - lock serialises everything that changes the kernel: commits, dry runs (so they
//     see a stable kernel), reverts and managed writes. It's a channel so waiting can
//     be cancelled, and it's held for a whole apply.
//   - Reads never take it. Running config is an atomic pointer to an immutable
//     Config, so status, history and candidate edits carry on during an apply.
//   - guardMu protects guard liveness only, so a heartbeat can never wait on the
//     apply it's guarding. Holding lock and then guardMu is allowed. The reverse isn't.
package commit

import (
	"context"
	"errors"
	"flintwall.org/flintwall/internal/supportbundle"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Options configures an Engine.
type Options struct {
	Root     string
	Registry *schema.Registry
	Graph    *recon.Graph

	// KeySource holds the secret store's master key. The default is a key file
	// under Root/keys. Production passes one on a dataset excluded from backups.
	KeySource store.KeySource
	// Secrets is the secret store, if the caller has already opened it, because
	// subsystems need to share it. Otherwise the engine opens its own.
	Secrets *store.Secrets
	// Now is the clock. Tests pass a fake one so timers are deterministic.
	Now func() time.Time
	// Elapsed is the time since the engine opened, on a clock that doesn't step when the wall
	// clock is set: what the guard's timers and a candidate's idle time are measured on
	// (A-2931). Nil measures it on Now, which for time.Now is its monotonic reading.
	// Tests pass one that a wall-clock step leaves alone.
	Elapsed func() time.Duration
	// ClockGuard decides whether the wall clock may cut what is kept by age. Nil is the process's
	// guard on the system clock when Now and Elapsed are the system's, and a guard on those two otherwise.
	ClockGuard *clockguard.Guard
	// Sleep pauses the calling goroutine for a duration. It defaults to time.Sleep; tests pass one
	// that records the request and returns at once, so a delay the engine imposes is checked by
	// what it asked for without being waited out. It is for pauses, not for timers: those read Now.
	Sleep func(time.Duration)
	// SafeModeGrace is how long a lost session has before safe mode reverts.
	SafeModeGrace time.Duration
	// CandidateRetention is how long an abandoned candidate is kept.
	CandidateRetention time.Duration
	// CandidateCompactBytes is the least a candidate's journal grows past its start before it is
	// rewritten whole (A-2096), or the candidate's own size if more; zero is 64 KiB. Below zero every
	// edit rewrites it. For tests, which reach a compaction quickly with it.
	CandidateCompactBytes int
	// HistoryRetention is how many commits to keep.
	HistoryRetention int
	// FirstHousekeep is how long after Run starts history is tidied the first time, so a lowered
	// history-retention does not wait up to an hour after a restart. The default is two minutes.
	FirstHousekeep time.Duration
	// HousekeepGate, for tests, is called as each housekeeping pass Run starts begins, and may
	// block to stand for a slow pass: the timers go on meanwhile. Nil in production.
	HousekeepGate func()
	// ApplyTimeout limits one apply. Going over counts as a failure, and reverts.
	ApplyTimeout time.Duration
	// MaxFinishAttempts is how many times a commit interrupted by a crash is
	// retried before boot gives up on it. A commit that kills the daemon as it
	// applies would otherwise be a boot loop. A managed write interrupted as it
	// applies is held to the same count, then undone.
	MaxFinishAttempts int
	// Probe is called at named points through commit and recovery. Nil in production.
	Probe recon.Probe
	// BootSteps is told how the boot's apply goes, to show it on the consoles (A-845). Nil shows
	// nothing, as the tests' daemons do.
	BootSteps BootReporter
	// Log is where operational messages go.
	Log *slog.Logger
	// OnLogin is told of each session a client declares, such as an SSH login with the key
	// sshd says it used, so the login state can record it. Nil does nothing.
	OnLogin func(Session)
	// SupportSources are the files a support bundle holds beyond the core's own: the kernel's account of
	// disks, the network and the clock, and the logs. Unset, the bundle holds the core's alone.
	SupportSources func(ctx context.Context) []supportbundle.Source
	// Shell is what /system/shell starts, as root. The default is /bin/bash.
	Shell string
	// ShellHomeBase is where /system/shell's homes are made. The default is shell.HomeBase;
	// tests that aren't root give one of their own.
	ShellHomeBase string
	// UserHomeDir holds each user's own home (flintwalld's home-dir). A browser terminal runs with the user's
	// own home from it, checked to be the user's before use, so the CLI's history persists (A-3510). Empty
	// gives a terminal a fresh home under ShellHomeBase, removed when it ends.
	UserHomeDir string
	// Dynamic gives the layer of values subsystems produced at runtime, such as a DHCP lease's
	// address or a PPP session's default route, for a config. It's read each time compile's input
	// is built, so it has to be quick, and it never fails: what isn't known yet isn't in it. The
	// numbers are the identity allocator's, nil where compile has none, as for a view. running is the
	// build's Effective.Running: without it nothing that builds the layer keeps or acts on anything from
	// the config, which may be a candidate's (A-4000).
	Dynamic func(c *schema.Config, ids map[schema.PoolName]map[string]uint32, running bool) schema.Layer
	// HeldAddresses are the addresses sessions hold that the dynamic layer does not carry (a PPP
	// session's local address), each with its interface, for W-ADDR-1. Nil adds none.
	HeldAddresses func() map[netip.Addr]string
	// ActiveOnlyHeld says whether this box holds its HA active-only rows now: it is not the active
	// one. An active-only row the HA runtime has not yet written a hold for is then held all the same,
	// so a row that arrives by replication never runs on the standby, not even until the runtime's
	// next poll (A-2170). Nil holds nothing beyond what the runtime wrote.
	ActiveOnlyHeld func() bool
	// SourceAliasHas says whether a firewall alias holds an address, for a service's allowed-from
	// (the web login check). Unlike AliasHas, nil holds nothing: a login is refused rather than let in
	// by an alias that can't be read.
	SourceAliasHas func(c *schema.Config, name string, a netip.Addr) bool
	// ZoneIndex resolves an interface name or index in a link-local source's zone, for a token's
	// allowed-from (A-5650). Nil uses this host's interfaces; a test gives its own.
	ZoneIndex system.ZoneResolver
	// AliasHas says whether a firewall alias holds an address, as that config has it, for the
	// lockout check's SSH half. Nil takes every alias to hold it, so an alias never makes the
	// check speak by itself.
	AliasHas func(c *schema.Config, name string, a netip.Addr) bool
	// LoginDir is the login cache (A-125), where a wrong TOTP code counts toward lockout as a wrong
	// password does (A-502). Empty counts nothing, as in tests of other things.
	LoginDir string
	// FindLogin finds how the login a peer process belongs to was made, from the session records
	// the login helpers leave in LoginDir (A-806). Nil reads LoginDir's records. A session with no
	// record is taken as made by password.
	FindLogin func(pid int, user string) (login.SessionRecord, bool)
	// Power reboots or shuts the box down, for /system/reboot: what is reboot or shutdown.
	// Nil refuses both.
	Power func(ctx context.Context, what string) error
	// ForwardAudit sends audit entries to the logging action named by /system/logging/audit
	// forward-action, straight to it (A-1494). Nil forwards nothing.
	ForwardAudit func(ctx context.Context, action string, entries []store.AuditEntry) error
	// KeepAuthFile is where an activation's keep-auth=yes leaves this box's users and keys for an
	// older version to apply at its start, on the state dataset every version shares (A-1882). Empty
	// keeps none and applies none.
	KeepAuthFile string
	// LoginHold is the hold on logins while a keep-auth file for this version waits to be applied
	// (A-1940, login.HoldPath on the image). Empty holds none. BootClock reads the boot clock the
	// hold is measured on; nil is login.BootClock.
	LoginHold string
	BootClock func() (float64, error)
	// Version is this build's, which a keep-auth file is written by and for.
	Version string
	// TrafficHistory is the on-box history of each interface's traffic (D-10, A-4320), which /rest/metrics serves.
	// Nil serves none.
	TrafficHistory *metrics.Store
}

// Engine runs the configuration system. One per daemon.
type Engine struct {
	opts  Options
	reg   *schema.Registry
	graph *recon.Graph
	now   func() time.Time
	log   *slog.Logger
	// clk is Options.ClockGuard.
	clk *clockguard.Guard
	// retentionAlarm is the detail the retention-held alarm has now, empty when it is not raised.
	retentionAlarm string
	// elapsed is Options.Elapsed: the clock the guard's timers and candidates' idle time run on.
	elapsed func() time.Duration

	// downloads are the tickets for files an action made (A-3499).
	downloads downloadStore

	// jobs are the long actions running or lately ended (A-3475).
	jobsMu      sync.Mutex
	jobs        *jobStore
	jobObserver JobObserver

	// bootRep is opts.BootSteps while Boot restores the running revision, and nil otherwise. Boot
	// holds the lock, so nothing else applies meanwhile.
	bootRep BootReporter

	// pendingOutcome is the outcome of a commit that ended but couldn't be written to the log. The log
	// refuses a new commit while one is in flight, so it is written again before the next one is
	// appended. Held under the commit lock.
	pendingOutcome *store.Outcome

	lock chan struct{}

	commits    *store.Log
	stateDir   *store.Dir
	candDir    *store.Dir
	managedDir *store.Dir
	ids        *store.Allocator
	secrets    *store.Secrets
	audit      *store.Audit

	// deferred holds the audit records of root shells that ran while the audit log could not be
	// written (A-1003), in memory and in unauditedFile, until the log takes them. deferredN is the
	// count, read without the lock by every successful audit write.
	deferredMu sync.Mutex
	deferred   []store.AuditEntry
	deferredN  atomic.Int32

	running atomic.Pointer[runningConfig]
	phase   atomic.Pointer[string]
	// hold says why commits can't go now, such as update-pair's freeze. SetCommitHold sets it.
	hold atomic.Pointer[func() string]
	// peerHealth is the pair's other box's alarm summary, for /system/health/settings.
	peerHealth atomic.Pointer[func() string]
	// alarmHook is told of each raise, clear and change of severity, for the notifier.
	alarmHook atomic.Pointer[func(AlarmEvent)]
	// updateHold is the update flow's: commits are refused from the last config clone to the
	// reboot, so none lands on neither side of the update. It is separate from hold, which update-pair
	// owns. SetUpdateHold sets it.
	updateHold atomic.Pointer[func() string]
	// trialNote says, while an update is on trial, that a revert loses a commit (W-UPDATE-TRIAL),
	// and rebootGuard says why /system/reboot would revert one (E-REBOOT-2). Both are empty when no
	// update is on trial.
	trialNote, rebootGuard atomic.Pointer[func() string]
	// commitWarnings gives a commit the warnings only the running box can know, about the config it
	// would apply (a driver the sealed kernel hasn't loaded, W-SETTINGS-1). SetCommitWarnings sets it.
	commitWarnings atomic.Pointer[func(*schema.Config) []schema.Problem]

	noticeMu sync.Mutex
	notices  []Notice
	noticeID int

	cfgMu    sync.Mutex
	cfgCache map[int]*schema.Config
	// hdrCache holds the headers of revisions the history list has read.
	hdrMu    sync.Mutex
	hdrCache map[int]HistoryEntry
	fwdMu    sync.Mutex
	fwd      *auditForwarder
	unauth   unauthBudget // the audit budget for refused logins and tokens (unauthaudit.go)
	tokMu    sync.Mutex
	tok      *tokenLedger
	tokRate  tokenRates
	// refusedAt throttles the audit entry for a refused local account (A-1547).
	refusedMu sync.Mutex
	refusedAt map[string]time.Time

	// revRefs is each retained revision's secret references, for Housekeep: a revision never
	// changes, so it's decoded once, and not under the commit lock.
	refsMu  sync.Mutex
	revRefs map[int]*revData
	// decodes counts the snapshots decoded from the commit log, for a test that a read walks none.
	decodes atomic.Int64

	candMu     sync.Mutex
	candidates map[string]*candidate

	guardMu  sync.Mutex
	sparedBy map[string]string // guardMu: user to the web session a set-password keeps
	guard    guardState
	lastSeen time.Time // the safe-mode owner's last sign of life, as a wall-clock time
	// seenAt is lastSeen on the elapsed clock, which the grace is measured on (A-2931). seen says
	// it was set since the engine opened; a guard with none counts as lost, as before.
	seenAt   time.Duration
	seen     bool
	attached int // the owner's open connections holding the guard alive
	guardGen int // goes up whenever attached is reset, so a stale connection can tell
	sessions map[string]*Session

	// resolved is the last config whose secret names were resolved and the result: the resolution depends
	// on nothing but the config, which is never changed in place, and a status read of one row did it
	// for every row of the config each time.
	resolved  atomic.Pointer[resolvedConfig]
	managedMu sync.Mutex
	managed   []managedRecord
	// managedUnreadable describes the managed records this start set aside (A-2936).
	managedUnreadable []string
	// addonLimits are each addon's write bucket and counters (addon.go).
	addonLimits addonLimits
	// addonCheck asks addons about commits to their objects (addon.go).
	addonCheck atomic.Pointer[AddonChecker]
	addonAct   atomic.Pointer[AddonActor]

	driftMu sync.Mutex
	drift   []DriftEntry
	// driftAt is when drift was last noted from a read of the kernel, and driftRev the running revision
	// it was read against (RecentDrift).
	driftAt  time.Time
	driftRev int

	// verified is the last walk VerifyIntegrity made, and when.
	verifyMu   sync.Mutex
	verified   Integrity
	verifiedAt time.Time

	sessionStartMu sync.Mutex
	// web is the web sessions' tokens (websession.go).
	web webState
	// webSaveMu keeps two writes of the saved web sessions apart.
	webSaveMu sync.Mutex
	// pwChecks bounds the current-password checks a session makes (passwords.go).
	pwChecks     passwordChecks
	alarmMu      sync.Mutex
	alarmChanged time.Time // when an alarm last started, ended or changed severity, since the core started
	alarms       []Alarm

	// takeMu keeps two takes of the subsystems' audit records apart (A-413).
	takeMu sync.Mutex

	bus bus

	// hub is the event socket's hub, made on first use (eventhub.go).
	hubOnce sync.Once
	// instance is made on first use (Instance).
	instanceOnce sync.Once
	instance     string
	hub          *Hub

	// uiState is the directory of the web UI state files (uistate.go).
	uiMu    sync.Mutex
	uiState *store.Dir
}

type runningConfig struct {
	rev int
	cfg *schema.Config
}

// Open opens the stores. It changes nothing in the kernel: call Boot next.
func Open(opts Options) (eng *Engine, rerr error) {
	if opts.Registry == nil || opts.Graph == nil || opts.Root == "" {
		return nil, errors.New("commit: Root, Registry and Graph are required")
	}
	if opts.ClockGuard == nil && opts.Now == nil && opts.Elapsed == nil {
		opts.ClockGuard = clockguard.Shared
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Elapsed == nil {
		now, origin := opts.Now, opts.Now()
		opts.Elapsed = func() time.Duration { return now().Sub(origin) }
	}
	if opts.ClockGuard == nil {
		opts.ClockGuard = clockguard.New(opts.Now, opts.Elapsed)
		opts.ClockGuard.Check()
	}
	if opts.Sleep == nil {
		opts.Sleep = time.Sleep
	}
	if opts.SafeModeGrace == 0 {
		opts.SafeModeGrace = 30 * time.Second
	}
	if opts.CandidateRetention == 0 {
		opts.CandidateRetention = 7 * 24 * time.Hour
	}
	if opts.HistoryRetention == 0 {
		opts.HistoryRetention = 2000
	}
	if opts.FirstHousekeep == 0 {
		opts.FirstHousekeep = 2 * time.Minute
	}
	if opts.ApplyTimeout == 0 {
		opts.ApplyTimeout = 2 * time.Minute
	}
	if opts.MaxFinishAttempts == 0 {
		opts.MaxFinishAttempts = 2
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.KeySource == nil {
		opts.KeySource = store.KeyFile{Path: filepath.Join(opts.Root, "keys", "master.key"), Stores: SecretStores(opts.Root)}
	}
	e := &Engine{
		opts: opts, reg: opts.Registry, graph: opts.Graph, now: opts.Now, elapsed: opts.Elapsed, clk: opts.ClockGuard, retentionAlarm: "(not looked at yet)", log: opts.Log,
		lock:       make(chan struct{}, 1),
		cfgCache:   map[int]*schema.Config{},
		candidates: map[string]*candidate{},
		sessions:   map[string]*Session{},
	}
	var err error
	if e.commits, err = store.OpenLog(filepath.Join(opts.Root, "config", "commits")); err != nil {
		return nil, err
	}
	if e.stateDir, err = store.OpenDir(filepath.Join(opts.Root, "config", "state")); err != nil {
		return nil, err
	}
	if e.candDir, err = store.OpenDir(filepath.Join(opts.Root, "candidates")); err != nil {
		return nil, err
	}
	if e.managedDir, err = store.OpenDir(filepath.Join(opts.Root, "managed")); err != nil {
		return nil, err
	}
	idDir, err := store.OpenDir(filepath.Join(opts.Root, "identity"))
	if err != nil {
		return nil, err
	}
	if e.ids, err = store.OpenAllocator(idDir); err != nil {
		return nil, err
	}
	if e.secrets = opts.Secrets; e.secrets == nil {
		if e.secrets, err = store.OpenSecrets(filepath.Join(opts.Root, "secrets"), opts.KeySource, opts.Now); err != nil {
			return nil, err
		}
	}
	if e.audit, err = store.OpenAudit(filepath.Join(opts.Root, "audit"), opts.Now); err != nil {
		return nil, err
	}
	e.audit.AgeGate = func(expired, total int) bool { return e.clk.Allow("the audit log", expired, total) }
	// A start that fails after this does not leave the log open (a restart in the same process, as a
	// test's, would find it held).
	defer func() {
		if rerr != nil {
			e.audit.Close()
		}
	}()
	if err := e.loadManaged(); err != nil {
		return nil, err
	}
	if _, err := e.stateDir.Load(alarmFile, &e.alarms); err != nil {
		return nil, err
	}
	for i := range e.alarms {
		// Alarms saved before they carried their source: the subsystems' are known by kind.
		if legacySubsystemAlarm(e.alarms[i].Kind) {
			e.alarms[i].Subsystem = true
		}
	}
	e.managedUnreadableAlarm()
	e.loadDeferred()
	if _, err := e.stateDir.Load(guardFile, &e.guard); err != nil {
		return nil, err
	}
	rev := e.commits.Running()
	cfg, err := e.configAt(rev)
	if err != nil {
		return nil, fmt.Errorf("running config, revision %d: %w", rev, err)
	}
	e.running.Store(&runningConfig{rev: rev, cfg: cfg})
	e.followMovedRows(cfg)
	phase := "boot"
	e.phase.Store(&phase)
	return e, nil
}

// Close releases files.
func (e *Engine) Close() error {
	if e.web.saved.Load() {
		// The last word on the sessions a planned restart keeps: those ended since the save are gone.
		e.resaveWebSessions()
	}
	if e.hub != nil {
		e.hub.Close()
	}
	e.stopJobs()
	return e.audit.Close()
}

// Secrets returns the secret store, for subsystems that resolve references inside
// Apply. Nothing else should need it.
func (e *Engine) Secrets() *store.Secrets { return e.secrets }

// Registry returns the schema.
func (e *Engine) Registry() *schema.Registry { return e.reg }

// Running returns the running revision and config. It never blocks on an apply.
func (e *Engine) Running() (int, *schema.Config) {
	r := e.running.Load()
	return r.rev, r.cfg
}

func (e *Engine) acquire(ctx context.Context) error {
	select {
	case e.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) release() { <-e.lock }

// WaitIdle returns once no commit is applying, or ctx ends: something a commit's apply starts
// waits with it for that commit to be running (an addon's first start).
func (e *Engine) WaitIdle(ctx context.Context) error {
	if err := e.acquire(ctx); err != nil {
		return err
	}
	e.release()
	return nil
}

// Probe reports reaching a named point, prefixed with what the engine is doing.
func (e *Engine) Probe(point string) {
	if e.opts.Probe != nil {
		e.opts.Probe(*e.phase.Load() + ":" + point)
	}
}

func (e *Engine) setPhase(p string) { e.phase.Store(&p) }

// configAt reads a revision's snapshot. Revision 0 is the empty config of a fresh
// box. Configs are immutable, so sharing them through a small cache is safe.
func (e *Engine) configAt(rev int) (*schema.Config, error) {
	if rev == 0 {
		return schema.EmptyConfig(), nil
	}
	e.cfgMu.Lock()
	c := e.cfgCache[rev]
	e.cfgMu.Unlock()
	if c != nil {
		return c, nil
	}
	rec, err := e.commits.Record(rev)
	if err != nil {
		return nil, err
	}
	e.decodes.Add(1)
	cfg, problems, err := store.DecodeRecordConfig(e.reg, rec)
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	e.cfgMu.Lock()
	if len(e.cfgCache) > 32 {
		e.cfgCache = map[int]*schema.Config{}
	}
	e.cfgCache[rev] = cfg
	e.cfgMu.Unlock()
	return cfg, nil
}

// auditEntry fills in who did something.
func (a Actor) entry(event string) store.AuditEntry {
	return store.AuditEntry{Event: event, User: a.User, Group: a.Group, Via: a.Via, Token: a.Token,
		Source: a.Source, Session: a.Session}
}

// AuditSystem writes an entry as the box's own timers, for work a subsystem does with no caller, such
// as deleting an expired capture. It says whether the entry was kept.
func (e *Engine) AuditSystem(event, path, detail string) error {
	return e.audit.Append(store.AuditEntry{Event: event, User: "system", Via: "system", Path: path, Detail: detail, Result: "success"})
}

// mustAudit writes an entry for something that has already happened and can't be
// failed, such as a revert. If the write fails it raises an alarm rather than hide it.
func (e *Engine) mustAudit(entry store.AuditEntry) {
	if err := e.audit.Append(entry); err != nil {
		e.log.Error("audit write failed", "event", entry.Event, "error", err)
		e.raiseAlarm("audit", "the audit log can't be written: "+err.Error())
		return
	}
	e.flushDeferred()
}

// Actor is who's asking. The API layer establishes it, so the engine never decides
// how someone authenticated.
type Actor struct {
	User   string
	Group  string
	Via    string // console, cli, web, api, system
	Source string // address, empty on the local socket
	// Local is the box's address and port the session reached, and Auth how it logged in,
	// password or publickey, for the lockout check (W-FW-38). Empty where there's no network path.
	Local, Auth string
	Token       string // the API token's name, if one was used
	// TokenID is the API token's public id, if one was used: the per-token request rate is kept by it (A-5711).
	TokenID string `json:"-"`
	Session string // the session id, if the request carries one
	Perms   map[Perm]bool
	// Allow is the group's path rules: whether a verb, read or write, is allowed on a path.
	// Nil means no path rule limits this actor, as for root and system.
	Allow func(path, verb string) bool `json:"-"`
	// Peer marks an actor named by a local socket's peer credentials, whose permissions the
	// engine decides from the running config (ActorFor). UID is that peer's account.
	Peer bool
	UID  int
	// PID is the peer process, from the same peer credentials: the core finds the login it
	// belongs to from it (A-806). Zero where there's none.
	PID int `json:"-"`
	// Owner is the managed-layer owner this actor writes as: an addon's name, or a
	// built-in subsystem. Empty for operators, who can't write managed state.
	Owner string
	// Refused is set when the actor is a local account the box does not serve: neither root nor a
	// Flintwall user, or a process whose uid is not the allocated uid of the user it names. It says why.
	Refused string `json:"-"`
	// AllowPlain is Allow without the rule that writes under /system/user need user-admin, for the one
	// case that rule is lifted: a user's own API tokens (SECUSER-3).
	AllowPlain func(path, verb string) bool `json:"-"`
	// Scope is a token's own path rules, which narrow its group's. The escalation check holds what a token
	// gives to the group and the scope both (A-2810).
	Scope []auth.Rule `json:"-"`
}

// Perm names a permission. Full path rules arrive with users and groups in M7. The
// engine already asks, so the checks are in place when it does.
type Perm string

const (
	PermRead     Perm = "read"
	PermWrite    Perm = "write"
	PermCommit   Perm = "commit"
	PermRollback Perm = "rollback"
	PermSafeMode Perm = "safe-mode"
	PermSecrets  Perm = "backup-secrets"
)

// AllPerms is what an administrator has.
func AllPerms() map[Perm]bool {
	m := map[Perm]bool{PermRead: true, PermWrite: true}
	for _, p := range auth.AllPerms {
		m[Perm(p)] = true
	}
	return m
}

// Can reports whether the actor holds a permission.
func (a Actor) Can(p Perm) bool { return a.Perms[p] }

// System is the actor for things the box does by itself, such as a revert.
var System = Actor{User: "system", Via: "system"}

// SystemReader is the control plane reading status for itself, as triggers and addons' events do:
// read only.
var SystemReader = Actor{User: "system", Via: "system", Perms: map[Perm]bool{PermRead: true}}

// ErrorKind classifies a refused request, so the API can pick a status code.
type ErrorKind int

const (
	ErrInvalid     ErrorKind = iota // the request is wrong
	ErrNotFound                     // what it names doesn't exist
	ErrForbidden                    // not allowed for this actor
	ErrConflict                     // the state of the box refuses it right now
	ErrFailure                      // something went wrong on our side
	ErrRateLimited                  // too many requests from this owner: try again later
	ErrUnavailable                  // what it needs is not running: it would work once it is
)

// Error is a refused request. It always names the path, field and rule.
type Error struct {
	Kind     ErrorKind
	Problems []schema.Problem
}

func (e *Error) Error() string {
	if len(e.Problems) == 0 {
		return "request refused"
	}
	return e.Problems[0].Error()
}

func refuse(kind ErrorKind, code, rule, path, msg string) *Error {
	return &Error{Kind: kind, Problems: []schema.Problem{{
		Severity: schema.SevError, Code: code, Rule: rule, Path: path, Message: msg}}}
}

// computedMessage is what a client is told when it gives a field the box makes.
const computedMessage = "is set by the box and can't be given"

func computedProblem(path, id, field string) schema.Problem {
	return schema.Problem{Severity: schema.SevError, Code: "E-COMPUTED", Path: path, ID: id, Field: field, Rule: "computed", Message: computedMessage}
}

// refuseComputed refuses a row added with a field the box makes (the schema's computed flag), naming the
// first of them in field order.
func refuseComputed(o *schema.Object, fields map[string]any) error {
	for i := range o.Fields {
		if f := &o.Fields[i]; f.Computed {
			if _, given := fields[f.Name]; given {
				return &Error{Kind: ErrInvalid, Problems: []schema.Problem{computedProblem(o.Path, "", f.Name)}}
			}
		}
	}
	return nil
}

// refuseField is refuse for a refusal about one field or argument: the name is in Field and not in the
// message, so a client shows the message beside the field it belongs to (A-3474).
func refuseField(kind ErrorKind, code, rule, path, field, msg string) *Error {
	e := refuse(kind, code, rule, path, msg)
	e.Problems[0].Field = field
	return e
}

func (a Actor) require(p Perm, path string) error {
	if !a.Can(p) {
		return refuse(ErrForbidden, "E-PERM", "permission", path, fmt.Sprintf("user %q doesn't have the %s permission", a.User, p))
	}
	return nil
}

// SecretStores are the directories under a root that hold secrets sealed under the master key: the
// engine's own, the certificates' keys and the HA pair certificate's. A master key is never made
// while one of them holds a secret.
func SecretStores(root string) []string {
	return []string{filepath.Join(root, "secrets"), filepath.Join(root, "certs", "keys"), filepath.Join(root, "ha", "keys")}
}

// IsNotFound says err is a refusal because what it names is not there: a row that does not exist now, as
// against a read that failed.
func IsNotFound(err error) bool {
	var ce *Error
	return errors.As(err, &ce) && ce.Kind == ErrNotFound
}
