// Package manager is flintwall-ctr's supervisor. It holds no config: the core sends the whole set
// of containers it wants, and the manager makes each so, through a lifecycle machine per container
// and a Host that does the work: ZFS, the network attachment, the bundle, the shim and crun. Every
// side effect goes through Host, so the order of a start, a crash's restart, a stop's hold and a
// restart of the manager itself are unit tests against a fake.
//
// A container's host end stays down until the core says its container-source chain is in the
// kernel (NetReady), so nothing it sends is ever unchecked (A-691).
package manager

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/spec"
)

// Host does what the manager decides.
type Host interface {
	// HasImage says whether an image's dataset is ready.
	HasImage(digest string) bool
	// Prepare makes the root clone, the mounts, the generated files and the bundle, with config.json
	// written from the spec and the image's config.
	Prepare(c spec.Container) error
	// Attach makes the namespace and veth, with the host end down. Nil Net is loopback only.
	Attach(c spec.Container) error
	// LinkUp brings the host end up, once its container-source chain is in the kernel.
	LinkUp(c spec.Container) error
	// Spawn starts the shim, which runs crun and relays its output.
	Spawn(c spec.Container) error
	// Signal sends a signal to the container's init through crun kill.
	Signal(c spec.Container, sig string) error
	// Health runs one check, exec or tcp, within its timeout.
	Health(c spec.Container) (bool, string)
	// Update applies live limits through crun update and ZFS.
	Update(c spec.Container) error
	// Cleanup removes crun's state and the bundle after an exit.
	Cleanup(c spec.Container) error
	// Detach removes the attachment.
	Detach(c spec.Container) error
	// Running lists containers whose shims are alive, with when they started, for a manager that
	// restarted and must not touch them.
	Running() map[string]time.Time
}

// Marker is a Host that keeps what each container was started with, in the shim's record, so that a
// manager which restarts can tell a container started with an older config from one started with the
// config it is now sent.
type Marker interface {
	// Mark says what the shim about to be spawned is started with.
	Mark(c spec.Container, m spec.StartMark)
	// Marks is what each running container was started with.
	Marks() map[string]spec.StartMark
}

// Remover is a Host that deletes what a container whose row has gone leaves behind.
type Remover interface {
	Remove(c spec.Container) error
}

// ShimKiller is a Host that can end a shim a stop gave up on.
type ShimKiller interface {
	KillShim(c spec.Container) error
}

// VolumeDropper is a Host that destroys the datasets of mount rows that have gone, once their removal is final.
type VolumeDropper interface {
	DropVolumes(c spec.Container) error
}

// OrphanHost is a Host that finds the datasets under the containers' own that no container's config holds,
// and destroys one. held is each known container's dataset mounts.
type OrphanHost interface {
	Orphans(held map[string]map[string]bool) ([]string, error)
	DestroyOrphan(dataset string) error
}

// AddrWaiter is a Host that can say when a container's addresses are usable. The manager waits for it
// off its lock, between LinkUp and Spawn, so a stop or an update never queues behind the wait.
type AddrWaiter interface {
	// WaitUsable returns once every address the container's network gave it has finished duplicate
	// address detection, and an error when one failed it or one is still tentative after the host's limit.
	WaitUsable(c spec.Container) error
}

// Event is something a shim reported.
type Event struct {
	ID      string
	Started bool
	Exit    lifecycle.Exit
	Why     string
}

type ctr struct {
	s        spec.Container
	hash     string // of what needs a restart to change
	liveHash string // of what crun update changes
	m        *lifecycle.Machine
	running  string // the digest running
	attached bool
	// at is the spec Attach ran with: Detach must undo that network, not the latest config's.
	at       spec.Container
	netReady bool
	pending  bool // started, waiting for NetReady to spawn
	dad      bool // host end up, waiting off the lock for its addresses before it spawns
	dadGen   int  // which wait: a stop or a restart during it makes a new one
	// preparing is a Prepare running in the container's own worker, off the lock (A-2726); prepGen
	// says which, and cancel that a stop came in meanwhile, so the result is dropped and the stop
	// finished when the worker is back.
	preparing bool
	prepGen   int
	cancel    bool
	lastErr   string
	healthOut string
	gone      bool // removed from config: torn down once stopped
	// settled says the commit that removed the row is final (A-2952): what the removal destroys is kept
	// until then, so a revert that brings the row back finds the container whole.
	settled bool
	// goneAt is when the row went, for the bound on waiting for the settle.
	goneAt time.Time
	// volsOpen says a mount row went from a commit that is not final: its dataset is kept until Settle.
	volsOpen bool
	// reapTry is when a removal that failed was last tried.
	reapTry time.Time
	// imageChecked is when an image-missing container last looked for its image.
	imageChecked time.Time
}

// Manager supervises every container.
type Manager struct {
	mu   sync.Mutex
	host Host
	now  func() time.Time
	// pendingAt is when the core last said a commit is still open (Pending).
	pendingAt time.Time
	cts  map[string]*ctr
	// Health checks run off the manager's lock and come back through this.
	healthDone chan healthResult
	// Log is where the manager says what it did and why.
	Log func(format string, args ...any)
	// SyncHealth runs checks inline, for tests.
	SyncHealth bool
	// SyncPrepare runs a container's Prepare inline, under the lock, for tests. Without it each start
	// prepares in a worker of its own (A-2726), MaxPrepares at a time.
	SyncPrepare bool
	prepSem     chan struct{}
	// Pulls limits image pulls and loads to MaxPulls at a time (A-824).
	Pulls   Gate
	adopted bool
}

type healthResult struct {
	id  string
	ok  bool
	out string
}

// New makes a manager, adopting containers whose shims survived a restart of it.
func New(h Host, now func() time.Time) *Manager {
	m := &Manager{host: h, now: now, cts: map[string]*ctr{}, healthDone: make(chan healthResult, 64), prepSem: make(chan struct{}, MaxPrepares), Log: func(string, ...any) {}, Pulls: Gate{Max: MaxPulls}}
	return m
}

// MaxPrepares is how many containers prepare at once: each makes a clone and may walk the whole image
// to move its ids, which is disk work, so twenty first starts don't all run together.
const MaxPrepares = 4

func policy(s spec.Container) lifecycle.Policy {
	return lifecycle.Policy{Restart: s.RestartPolicy, RestartMax: s.RestartMax, Backoff: s.Backoff, BackoffMax: s.BackoffMax,
		StopSignal: s.StopSignal, StopTimeout: s.StopTimeout,
		HealthOn: s.Health.Enabled(), HealthInterval: s.Health.Interval, HealthTimeout: s.Health.Timeout,
		HealthRetries: s.Health.Retries, HealthStartPeriod: s.Health.StartPeriod, HealthAction: s.Health.Action}
}

// hashes split a spec into what restarts the container and what crun update changes live.
func hashes(s spec.Container) (restart, live string) {
	l := struct {
		CPU, Weight, Mem, High, Low, Swap, Pids, IO, Quota int64
		Set                                                string
		OOM                                                bool
		// The shim re-reads its log settings while it runs (CT-LOG-LIVE-1).
		Log spec.Log
	}{s.CPUMicro, s.CPUWeight, s.MemoryMax, s.MemoryHigh, s.MemoryLow, s.SwapMax, s.PidsMax, s.IOWeight, s.RootQuota, s.CPUSet, s.OOMGroup, s.Log}
	// A mount's dataset properties follow config with the container running (Update sets them), and so
	// do the fields only the next creation reads: neither restarts it.
	type liveMount struct {
		ID, Name                       string
		Quota, Reservation, Recordsize int64
		Compression, Owner, Mode       string
		Keep                           bool
	}
	var lm []liveMount
	r := s
	r.Mounts = append([]spec.Mount(nil), s.Mounts...)
	for i, mt := range r.Mounts {
		lm = append(lm, liveMount{mt.ID, mt.Name, mt.Quota, mt.Reservation, mt.Recordsize, mt.Compression, mt.Owner, mt.Mode, mt.Keep})
		r.Mounts[i].Name, r.Mounts[i].Quota, r.Mounts[i].Reservation, r.Mounts[i].Recordsize = "", 0, 0, 0
		r.Mounts[i].Compression, r.Mounts[i].Owner, r.Mounts[i].Mode, r.Mounts[i].Keep = "", "", "", false
	}
	// Neither the live limits nor what the lifecycle reads restarts a container.
	r.CPUMicro, r.CPUWeight, r.MemoryMax, r.MemoryHigh, r.MemoryLow, r.SwapMax, r.PidsMax, r.IOWeight, r.RootQuota, r.CPUSet, r.OOMGroup = 0, 0, 0, 0, 0, 0, 0, 0, 0, "", false
	r.StartOnBoot, r.RestartPolicy, r.RestartMax, r.Backoff, r.BackoffMax, r.StopSignal, r.StopTimeout = false, "", 0, 0, 0, "", 0
	r.Health, r.Log, r.UpdatePolicy, r.UpdateCheck, r.UpdateWait, r.Name, r.Disabled = spec.Health{}, spec.Log{}, "", 0, 0, "", false
	// The registry's policy is read at a start, and a change to it restarts nothing that runs.
	r.SigPolicy, r.SigKeys = "", nil
	// What a disabled row holds and whether a removal is final change nothing that runs.
	r.HeldVolumes, r.KeepRemovedVolumes = nil, false
	hb := func(v any) string {
		b, _ := json.Marshal(v)
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:8])
	}
	return hb(r), hb([]any{l, lm})
}

// markVersion is the version of what hashes makes. Change it when a change to spec.Container or to hashes
// would make the same config hash differently: a manager then adopts what an older one started without
// restarting it for the difference.
const markVersion = 1

// Adopt takes containers whose shims are still running, after the manager itself restarted: they
// carry on untouched, and the next Apply's specs are matched to them.
func (m *Manager) Adopt(specs []spec.Container) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.adopt(specs)
}

func (m *Manager) adopt(specs []spec.Container) {
	m.adopted = true
	alive := m.host.Running()
	var marks map[string]spec.StartMark
	if mk, ok := m.host.(Marker); ok {
		marks = mk.Marks()
	}
	m.sweep(specs, alive)
	for _, s := range specs {
		started, ok := alive[s.ID]
		if !ok {
			continue
		}
		c := m.track(s)
		c.m.Enable(true, m.now())
		c.m.Started(started)
		c.running, c.attached, c.netReady, c.at = s.Digest, true, true, s
		if mk, ok := marks[s.ID]; ok {
			// What it was started with, not what it is sent now: a difference restarts it at Apply.
			c.running, c.at.Net = mk.Digest, mk.Net
			if mk.Ver == markVersion {
				c.hash, c.liveHash = mk.Hash, mk.Live
			} else if mk.Digest != s.Digest {
				// Hashes of another version can't be compared, but the image can: a changed one restarts it.
				c.hash = ""
			}
		}
		m.Log("container %s: adopted, running since %s", s.Name, started.Format(time.RFC3339))
	}
}

// Sweeper is a Host that can clear what a killed manager left for containers nobody holds any more.
type Sweeper interface {
	// Sweep removes the plain namespace files named for a container keep says is not held, and says
	// which it removed and which it left because something is bound on them.
	Sweep(keep func(id string) bool) (removed, bound []string, err error)
}

// sweep runs once, as the manager starts: a container is held if it is in the config or has a shim
// running. What a killed manager left for any other (NETRUN-1) is removed, and said.
func (m *Manager) sweep(specs []spec.Container, alive map[string]time.Time) {
	sw, ok := m.host.(Sweeper)
	if !ok {
		return
	}
	held := map[string]bool{}
	for _, s := range specs {
		held[s.ID] = true
	}
	for id := range alive {
		held[id] = true
	}
	removed, bound, err := sw.Sweep(func(id string) bool { return held[id] })
	for _, p := range removed {
		m.Log("removed %s, left by a manager that was killed, for a container that is no longer held", p)
	}
	for _, p := range bound {
		m.Log("%s is bound and no container holds it: left as it is", p)
	}
	if err != nil {
		m.Log("clearing leftover namespace files: %v", err)
	}
}

func (m *Manager) track(s spec.Container) *ctr {
	c := &ctr{s: s, m: lifecycle.New(policy(s))}
	c.hash, c.liveHash = hashes(s)
	m.cts[s.ID] = c
	return c
}

// Apply makes the set of containers the core wants so. A container not in it stops and is torn down.
func (m *Manager) Apply(specs []spec.Container, boot bool) {
	m.Log("apply: %d containers, boot=%v", len(specs), boot)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.adopted {
		// The first set after the manager starts: what's still running from before is taken as it is.
		m.adopt(specs)
	}
	now := m.now()
	want := map[string]bool{}
	for _, s := range specs {
		want[s.ID] = true
		c, ok := m.cts[s.ID]
		if !ok {
			c = m.track(s)
		}
		restart, live := hashes(s)
		if ok && volumesLeft(c.s, s) {
			c.volsOpen = true
		}
		s.KeepRemovedVolumes = c.volsOpen
		changed := ok && restart != c.hash
		liveChanged := ok && live != c.liveHash
		c.s, c.hash, c.liveHash, c.gone = s, restart, live, false
		c.m.P = policy(s)
		enable := !s.Disabled && (s.StartOnBoot || !boot || c.m.State != lifecycle.Stopped)
		if boot && !s.StartOnBoot && c.m.State == lifecycle.Stopped {
			m.Log("container %s: start-on-boot is no, left stopped at boot", s.Name)
		}
		if !m.host.HasImage(s.Digest) && enable {
			c.lastErr = "image-missing: " + s.Digest + " isn't in the store"
			m.do(c, c.m.Enable(false, now))
			continue
		}
		if liveChanged && c.m.State == lifecycle.Running {
			if err := m.host.Update(s); err != nil {
				c.lastErr = err.Error()
			}
		}
		if changed && (c.m.State == lifecycle.Running || c.m.State == lifecycle.Unhealthy || c.m.State == lifecycle.Starting) {
			m.Log("container %s: config changed, restarting", s.Name)
			m.do(c, c.m.Restart(now))
			continue
		}
		m.do(c, c.m.Enable(enable, now))
		if s.Disabled {
			m.reap(c)
		}
		// Found on the lab: update-policy=auto's revert reached a container its bad update had
		// failed, and it stayed failed on the old pin. A changed config is a new attempt.
		if changed && enable && (c.m.State == lifecycle.Failed || c.m.State == lifecycle.BackOff || c.m.State == lifecycle.Stopped) {
			acts := c.m.Reconfigured(now)
			if len(acts) == 0 {
				acts = c.m.ReconfiguredEnded(now)
			}
			if len(acts) > 0 {
				m.Log("container %s: config changed, starting again", s.Name)
				m.do(c, acts)
			}
		}
	}
	for id, c := range m.cts {
		if want[id] {
			continue
		}
		if !c.gone {
			c.gone, c.settled, c.goneAt = true, false, now
		}
		m.do(c, c.m.Enable(false, now))
		m.reap(c)
	}
}

// Hold stops every container and keeps all of them, with what each has made: the core's way to close the
// containers after a set that did not apply. It is not the empty set, which says every row is gone and
// removes what a removal destroys. The next Apply starts them again.
func (m *Manager) Hold() {
	m.Log("hold: stopping every container, removing nothing")
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, c := range m.cts {
		c.s.Disabled = true
		m.do(c, c.m.Enable(false, now))
		m.reap(c)
	}
}

// Settle says the commit that last changed the set is final: a container whose row has gone is now removed
// once it has stopped (A-2952). Until it, a removal stops the container and keeps its data.
func (m *Manager) Settle() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.cts {
		if c.gone && !c.settled {
			c.settled = true
			m.reap(c)
		}
		if c.volsOpen && !c.gone {
			c.volsOpen = false
			c.s.KeepRemovedVolumes = false
			if vd, ok := m.host.(VolumeDropper); ok {
				if err := vd.DropVolumes(c.s); err != nil {
					c.lastErr = err.Error()
					m.Log("container %s: removing a mount's dataset: %v", c.s.Name, err)
				}
			}
		}
	}
}

// Pending says a commit is still open (a confirm timer, or safe mode, which has no bound): a removal waiting
// for it is not handed over for its age while the core says so (A-3968).
func (m *Manager) Pending() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingAt = m.now()
}

// volumesLeft says a dataset mount the old spec had, applied or held, is in neither list of the new one.
func volumesLeft(old, now spec.Container) bool {
	have := map[string]bool{}
	// Only a dataset mount of the new spec holds a dataset: a row whose type changed to tmpfs is no longer one,
	// so its dataset is left as a removed row's is, until the commit is final.
	for _, m := range now.Mounts {
		if m.Type == "dataset" {
			have[m.ID] = true
		}
	}
	for _, id := range now.HeldVolumes {
		have[id] = true
	}
	for _, m := range old.Mounts {
		if m.Type == "dataset" && !have[m.ID] {
			return true
		}
	}
	return false
}

// do carries out a machine's actions.
func (m *Manager) do(c *ctr, acts []lifecycle.Action) {
	now := m.now()
	for _, a := range acts {
		switch a.Kind {
		case "start":
			m.start(c)
		case "signal", "kill":
			if c.preparing {
				// Prepare is running off the lock and can't be called back: the stop is finished
				// when it returns (prepared), so nothing is torn down under it.
				c.cancel = true
				continue
			}
			if c.pending || c.dad {
				// Never spawned: waiting for its firewall chain or its addresses, so there's nothing to signal.
				c.pending, c.dad = false, false
				c.dadGen++
				m.do(c, c.m.Exited(now, lifecycle.Exit{}, "not started"))
				continue
			}
			if err := m.host.Signal(c.s, a.Signal); err != nil {
				c.lastErr = err.Error()
			}
		case "startlate":
			// The shim was started and has said nothing for the whole limit: whatever it left is deleted and
			// the start counts as failed, so the container backs off or fails and says why.
			if err := m.host.Cleanup(c.s); err != nil {
				c.lastErr = err.Error()
			}
			m.do(c, c.m.StartFailed(now, "start"))
			c.lastErr = a.Why
		case "stuck":
			// The kill was sent and the shim says nothing: whatever it left is deleted and the stop is ended
			// as for a shim that is gone, so a disable, a removal or a restart is not held up for ever.
			// The shim itself is ended too, or it can come back and write its exit over a later start's.
			if sk, ok := m.host.(ShimKiller); ok {
				if err := sk.KillShim(c.s); err != nil {
					c.lastErr = err.Error()
					m.Log("container %s: ending the stuck shim: %v", c.s.Name, err)
				}
			}
			if err := m.host.Cleanup(c.s); err != nil {
				c.lastErr = err.Error()
			}
			m.do(c, c.m.Exited(now, lifecycle.Exit{Code: -1}, "the container's shim did not end after the kill"))
			if c.lastErr == "" {
				c.lastErr = a.Why
			}
			m.reap(c)
		case "health":
			if m.SyncHealth {
				ok, out := m.host.Health(c.s)
				c.healthOut = out
				m.do(c, c.m.HealthResult(m.now(), ok))
				continue
			}
			go func(s spec.Container) {
				ok, out := m.host.Health(s)
				m.healthDone <- healthResult{id: s.ID, ok: ok, out: out}
			}(c.s)
		}
	}
}

func (m *Manager) fail(c *ctr, err error) {
	c.lastErr = err.Error()
	m.Log("container %s: %v", c.s.Name, err)
	m.do(c, c.m.StartFailed(m.now(), "start"))
}

// start begins a start: Prepare, in a worker of its own so the manager's lock is not held through a
// clone and an id walk of a large image (A-2726, CT-PREPARE-LOCK-1: on the lab a start held it for over
// a second, and twenty together held it past the core's wait for the manager's answer). The machine is
// already Starting; the lock is taken again only to record the result, in prepared.
func (m *Manager) start(c *ctr) {
	if c.preparing {
		return
	}
	c.preparing, c.cancel = true, false
	c.prepGen++
	gen, s := c.prepGen, c.s
	run := func() error {
		began := time.Now()
		err := m.host.Prepare(s)
		m.Log("container %s: prepare took %s", s.Name, time.Since(began).Round(time.Millisecond))
		return err
	}
	if m.SyncPrepare {
		m.prepared(c, gen, s, run())
		return
	}
	go func() {
		m.prepSem <- struct{}{}
		err := run()
		<-m.prepSem
		m.mu.Lock()
		defer m.mu.Unlock()
		m.prepared(c, gen, s, err)
	}()
}

// prepared takes a worker's result, with the lock held, and carries on the start. A result for a
// container that is gone or has been started since is dropped; one for a container stopped while it ran
// finishes the stop; one for a spec that changed meanwhile prepares again with the new one.
func (m *Manager) prepared(c *ctr, gen int, s spec.Container, err error) {
	if cur, ok := m.cts[s.ID]; !ok || cur != c || c.prepGen != gen || !c.preparing {
		return
	}
	c.preparing = false
	if c.cancel {
		c.cancel = false
		m.do(c, c.m.Exited(m.now(), lifecycle.Exit{}, "not started"))
		m.reap(c)
		return
	}
	if err != nil {
		m.fail(c, err)
		return
	}
	if !reflect.DeepEqual(s, c.s) {
		m.start(c)
		return
	}
	m.afterPrepare(c)
}

// afterPrepare is the rest of a start once Prepare is done: the network, then the shim.
func (m *Manager) afterPrepare(c *ctr) {
	fail := func(err error) { m.fail(c, err) }
	if c.attached && !reflect.DeepEqual(c.at.Net, c.s.Net) {
		// The network changed since Attach: the old veth, bridge port and namespaces go, and the new ones
		// are made. The new host end waits for its chain again.
		if err := m.host.Detach(c.at); err != nil {
			fail(err)
			return
		}
		c.attached, c.netReady = false, false
	}
	if !c.attached {
		if err := m.host.Attach(c.s); err != nil {
			fail(err)
			return
		}
		c.attached, c.at = true, c.s
	}
	c.lastErr = ""
	if c.s.Net != nil && !c.netReady {
		// The host end is down until the core has its container-source chain.
		c.pending = true
		return
	}
	m.spawn(c)
}

func (m *Manager) spawn(c *ctr) {
	c.pending = false
	if c.s.Net != nil {
		if err := m.host.LinkUp(c.s); err != nil {
			c.lastErr = err.Error()
			m.do(c, c.m.StartFailed(m.now(), "network"))
			return
		}
		if w, ok := m.host.(AddrWaiter); ok {
			// Duplicate address detection takes seconds: wait for it without the lock.
			c.dad = true
			c.dadGen++
			gen, s := c.dadGen, c.s
			go func() {
				err := w.WaitUsable(s)
				m.mu.Lock()
				defer m.mu.Unlock()
				if cur, ok := m.cts[s.ID]; !ok || cur != c || !c.dad || c.dadGen != gen {
					return // stopped, restarted or removed meanwhile
				}
				c.dad = false
				if err != nil {
					c.lastErr = err.Error()
					m.do(c, c.m.StartFailed(m.now(), "network"))
					return
				}
				m.launch(c)
			}()
			return
		}
	}
	m.launch(c)
}

// launch starts the shim, the last step once the network is ready.
func (m *Manager) launch(c *ctr) {
	if mk, ok := m.host.(Marker); ok {
		mk.Mark(c.s, spec.StartMark{Ver: markVersion, Hash: c.hash, Live: c.liveHash, Digest: c.s.Digest, Net: c.at.Net})
	}
	if err := m.host.Spawn(c.s); err != nil {
		c.lastErr = err.Error()
		m.do(c, c.m.StartFailed(m.now(), "start"))
		return
	}
	c.running = c.s.Digest
	c.m.Spawned(m.now())
}

// NetReady is the core saying a host end's container-source chain is in the kernel.
func (m *Manager) NetReady(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cts[id]
	if !ok {
		return
	}
	c.netReady = true
	if c.pending && !c.dad && c.m.State == lifecycle.Starting {
		m.spawn(c)
	}
}

// Event takes a shim's report.
func (m *Manager) Event(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cts[e.ID]
	if !ok {
		return
	}
	now := m.now()
	if e.Started {
		c.m.Started(now)
		return
	}
	if err := m.host.Cleanup(c.s); err != nil {
		c.lastErr = err.Error()
	}
	m.do(c, c.m.Exited(now, e.Exit, e.Why))
	m.reap(c)
}

// reap tears down a container that's gone from config once it's stopped, and takes the network away from
// one that is held disabled, so a pair's standby has no host end for a container it doesn't run (HA-CT-2:
// the manager now stays up on it, and a stopped container's veth would otherwise stay).
func (m *Manager) reap(c *ctr) {
	switch {
	case !c.gone && !(c.s.Disabled && c.attached), c.m.State == lifecycle.Stopping, c.m.State == lifecycle.Running, c.m.State == lifecycle.Unhealthy, c.m.State == lifecycle.Starting:
		return
	}
	if c.attached {
		if err := m.host.Detach(c.at); err != nil {
			c.lastErr = err.Error()
			return
		}
		c.attached, c.netReady = false, false
	}
	if c.gone {
		if rm, ok := m.host.(Remover); ok {
			if !c.settled {
				// Kept until the commit that removed it is final. When none is, within settleBound, the manager
				// hands what it holds over as orphans (the datasets stay, for the destroy action) and lets go, so a
				// removal nobody settles is not held for ever with its bundle and secrets on /run.
				if m.now().Sub(latest(c.goneAt, m.pendingAt)) >= settleBound {
					if rel, ok := m.host.(Releaser); ok {
						if err := rel.Release(c.s); err != nil {
							c.lastErr = err.Error()
							return
						}
					}
					m.Log("container %s: its removal was never settled; its datasets are kept as orphans", c.s.Name)
					delete(m.cts, c.s.ID)
				}
				return
			}
			c.reapTry = m.now()
			if err := rm.Remove(c.s); err != nil {
				c.lastErr = err.Error()
				m.Log("container %s: removing what it left: %v", c.s.Name, err)
				return // tried again at a tick
			}
		}
		delete(m.cts, c.s.ID)
	}
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// settleBound is how long a removal waits for its commit to be settled before the manager hands the datasets over
// as orphans. A confirm timer is shorter than it (it is bounded at 30 minutes, A-3968), and safe mode, which has no bound,
// is said by the core on each tick (Pending), which starts the wait again.
const settleBound = time.Hour

// DatasetLister is a Host that names the datasets a container has made: its root clone and its volumes.
type DatasetLister interface {
	Datasets(c spec.Container) []string
}

// Releaser is a Host that lets go of a removed container without destroying its datasets: what it holds on /run.
type Releaser interface {
	Release(c spec.Container) error
}

// reapRetry is how long a removal that failed waits before it is tried again.
const reapRetry = 30 * time.Second

// held is each known container's dataset mounts, which the orphans are the rest of.
func (m *Manager) held() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for id, c := range m.cts {
		out[id] = map[string]bool{}
		for _, mt := range c.s.Mounts {
			if mt.Type == "dataset" {
				out[id][mt.ID] = true
			}
		}
		for _, v := range c.s.HeldVolumes {
			out[id][v] = true
		}
	}
	return out
}

// Orphans are the datasets kept after their rows went. Not before the manager has been sent its set: until
// then it does not know what is held, and would call everything an orphan.
func (m *Manager) Orphans() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	oh, ok := m.host.(OrphanHost)
	if !ok {
		return nil, nil
	}
	if !m.adopted {
		return nil, fmt.Errorf("the manager has not been sent the containers yet")
	}
	return oh.Orphans(m.held())
}

// DestroyOrphan destroys one dataset the orphans name, exactly as they name it: a dataset a container's
// config holds is never one, and nothing else is touched.
func (m *Manager) DestroyOrphan(dataset string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	oh, ok := m.host.(OrphanHost)
	if !ok {
		return fmt.Errorf("this host keeps no datasets")
	}
	if !m.adopted {
		return fmt.Errorf("the manager has not been sent the containers yet")
	}
	list, err := oh.Orphans(m.held())
	if err != nil {
		return err
	}
	if !slices.Contains(list, dataset) {
		return fmt.Errorf("%s is not an orphan: a kept dataset whose row has gone", dataset)
	}
	return oh.DestroyOrphan(dataset)
}

// Tick moves time on, and takes finished health checks.
func (m *Manager) Tick() {
	for {
		select {
		case r := <-m.healthDone:
			m.mu.Lock()
			if c, ok := m.cts[r.id]; ok {
				c.healthOut = r.out
				m.do(c, c.m.HealthResult(m.now(), r.ok))
			}
			m.mu.Unlock()
			continue
		default:
		}
		break
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	ids := make([]string, 0, len(m.cts))
	for id := range m.cts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := m.cts[id]
		m.imageArrived(c, now)
		m.do(c, c.m.Tick(now))
		if c.gone && now.Sub(c.reapTry) >= reapRetry {
			m.reap(c)
		}
	}
}

// imageRecheck is how often a container waiting for its image looks for it again.
const imageRecheck = 10 * time.Second

// imageArrived starts a container that was waiting for its image once the image is in the store. Found
// on the lab (T-CT-9): a pull that landed the image a container named, as on a pair's standby that
// fetches what a replicated commit names, left it image-missing until some other change re-sent the
// set, which nothing did.
func (m *Manager) imageArrived(c *ctr, now time.Time) {
	if c.gone || c.s.Disabled || !strings.HasPrefix(c.lastErr, "image-missing:") || now.Sub(c.imageChecked) < imageRecheck {
		return
	}
	c.imageChecked = now
	if !m.host.HasImage(c.s.Digest) {
		return
	}
	c.lastErr = ""
	m.Log("container %s: its image is in the store now, starting", c.s.Name)
	m.do(c, c.m.Enable(true, now))
}

// Action is start, stop or restart from the operator.
func (m *Manager) Action(id, what string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cts[id]
	if !ok {
		return fmt.Errorf("no container %s", id)
	}
	now := m.now()
	switch what {
	case "start":
		m.do(c, c.m.ManualStart(now))
	case "stop":
		m.do(c, c.m.ManualStop(now))
	case "restart":
		m.do(c, c.m.Restart(now))
	default:
		return fmt.Errorf("unknown action %s", what)
	}
	return nil
}

// Statuses reports every container.
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Status
	for _, c := range m.cts {
		st := Status{ID: c.s.ID, State: c.m.State, Health: c.m.Health, HealthSince: c.m.HealthSince, StartedAt: c.m.StartedAt,
			ExitedAt: c.m.ExitedAt, NextRestart: c.m.NextStart, Restarts: c.m.Restarts, ExitCode: c.m.LastExit.Code,
			ExitReason: c.m.LastReason, Digest: c.running, WaitingNet: c.pending, LastError: c.lastErr, HealthOut: c.healthOut, Removing: c.gone}
		if c.gone && !c.settled {
			if dl, ok := m.host.(DatasetLister); ok {
				st.RemovingDatasets = dl.Datasets(c.s)
			}
		}
		if st.State == lifecycle.BackOff {
			st.State = lifecycle.Stopped
		}
		if c.s.Net != nil {
			st.HostEnd = c.s.Net.HostEnd
		}
		if c.lastErr != "" && len(c.lastErr) > 14 && c.lastErr[:14] == "image-missing:" {
			st.State = "image-missing"
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b Status) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out
}
