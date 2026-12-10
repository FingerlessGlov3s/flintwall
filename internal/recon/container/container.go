// Package container is the core's side of the containers component: the component installed,
// verified and compatible, its dataset mounted while enabled, the parent cgroup and its limits, the
// user namespace sysctl raised only while a userns container is enabled, flintwall-ctr started only
// while a container is enabled and stopped when the last goes, the set of containers sent to it, and
// the handshake that brings a host end up only once its container-source chain is in the kernel.
//
// With the component absent or disabled, this subsystem does nothing at all: no process, no file,
// no cgroup, no sysctl (T-CT-1).
package container

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/container/spec"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	"flintwall.org/flintwall/internal/upload"
)

// OS is what the subsystem does to the box.
type OS interface {
	// Installed lists the component versions on their datasets.
	Installed() []component.Index
	// Mounted is the version mounted now, or "".
	Mounted() string
	Mount(version string) error
	Unmount() error
	ManagerRunning() bool
	StartManager(version string, pool string) error
	StopManager() error
	// Cgroup reads and writes the parent cgroup's files. Missing reads as "".
	ReadCgroup(file string) string
	WriteCgroup(file, value string) error
	RemoveCgroup() error
	// UsernsMax reads and sets user.max_user_namespaces.
	UsernsMax() int
	SetUsernsMax(n int) error
	// ChainLoaded says whether a host end's container-source chain is in the kernel.
	ChainLoaded(dev string) bool
	// MemTotal and CPUs are the box's.
	MemTotal() int64
	CPUs() int
	// LoadNeighbour loads the netdev table that holds containers' ARP and neighbour advertisements to
	// their own addresses (M13-1), as one nft transaction.
	LoadNeighbour(text string) error
	// Prefixes6 are a bridge's global IPv6 prefixes now, for a following address6.
	Prefixes6(bridge string) []netip.Prefix
	// ReadProc reads /proc/<pid>/<file>, or "".
	ReadProc(pid int, file string) string
}

// PoolOS is what the OS does about pool-dataset and total-quota. An OS without it leaves both alone.
type PoolOS interface {
	// ManagerPool is the dataset the running manager was started with, or "".
	ManagerPool() string
	// QuotaOf is a dataset's quota in bytes (0 is none); false when it isn't there.
	QuotaOf(ds string) (int64, bool)
	SetQuota(ds string, q int64) error
	// PoolUsable is nil when the dataset is there or can be made.
	PoolUsable(ds string) error
	// PoolInUse says whether the dataset holds images or containers.
	PoolInUse(ds string) bool
}

// Manager is flintwall-ctr as the core reaches it.
type Manager interface {
	Call(ctl.Request) (ctl.Response, error)
}

// Secrets resolves secret references.
type Secrets interface {
	Get(ref string) ([]byte, error)
}

// Options configure the subsystem.
type Options struct {
	OS      OS
	Manager Manager
	Secrets Secrets
	// Core is the control plane's version, which the component must fit.
	Core string
	// Pool is the dataset a pool-dataset left at its default means on this core (the container-dataset
	// flag): a second core on one machine has a dataset of its own.
	Pool string
	// Budget is what the memory budget leaves free for containers, from the platform's own view
	// (A-403). 0 uses a quarter of RAM.
	Budget func() int64
	// Keys are the keys a component must be signed by: the project's, from the image.
	Keys func() []component.PublicKey
	// Verifier, when set, checks a bundle's index in place of Keys: M9's trust store at merge (A-690).
	Verifier component.Verifier
	// CAPEM gives a /system/certificate row's PEM, for a registry's ca-certificate.
	CAPEM func(cfg *schema.Config, id string) string
	// UploadDir is where bundles and image layouts are uploaded, through the API's upload action, which
	// the core writes as root (A-1881): install, update and load name a file in it, never a path. On a
	// box it is a directory of the state dataset, root's and closed, not of the per-version config.
	UploadDir string
	// UpdatesFile keeps update-policy=auto's health waits and reverted digests across a core restart
	// (A-699): container/updates.json on the state dataset. "" keeps them in memory only.
	UpdatesFile string
	// HeldByHA says whether a pair's box must not run the container named (as "/container:name") now: it is
	// in /system/ha active-only and this box is not the active one. It is asked of the config being
	// reconciled, not of the managed layer, which lands a poll later: a replicated commit that adds an
	// active-only container must not start it on the standby for that second. Nil holds nothing.
	HeldByHA func(e *schema.Effective, entry string) bool
}

// Subsystem is the containers subsystem.
type Subsystem struct {
	o       Options
	applied string // the hash of the last set sent to the manager
	neigh   string // the neighbour table last loaded
	neighOn map[string]bool
	// sleep and clock are time.Sleep and time.Now but in tests.
	sleep func(time.Duration)
	clock func() time.Time
	up    updates
	// ends are the host ends of the set last sent, by name, for /interface.
	endsMu sync.Mutex
	ends   map[string]string
	// idsByName are the rows' ids by name as last reconciled, for ActiveOnlyBusy.
	namesMu   sync.Mutex
	idsByName map[string]string
	ctPool    string // the dataset the containers' datasets are below, as last reconciled
	uploads   *upload.Dir
	// ic is the manager's info, kept a few seconds; trk what the core has seen of registries and images.
	ic  infoCache
	trk tracking
}

// New makes it.
func New(o Options) *Subsystem {
	return &Subsystem{o: o, uploads: &upload.Dir{Path: o.UploadDir, Quota: UploadQuota, Code: "E-CT-77", Kinds: []upload.Kind{
		{Ext: ".fwc", Max: component.MaxBundle, Head: component.CheckHead, HeadMax: component.HeadMax},
		{Ext: ".tar", Max: MaxImageUpload, Head: component.CheckTarHead, HeadMax: 512},
	}}}
}

// MaxImageUpload is the most an uploaded image layout may be, and UploadQuota the most the upload
// directory may hold: one such image and a bundle.
const (
	MaxImageUpload = 4 << 30
	UploadQuota    = MaxImageUpload + component.MaxBundle
)

// uploaded is an action's file argument as a path: a name in the upload directory, never a path of
// the caller's choosing, which would let anyone allowed the action make the core, as root, read any
// file on the box (as the addon packages' upload is).
func (s *Subsystem) uploaded(arg any) (string, error) {
	file, _ := arg.(string)
	if file == "" || file != filepath.Base(file) || strings.HasPrefix(file, ".") || strings.ContainsAny(file, `/\`) {
		return "", recon.BadArg("file", "E-CT-90", "file %q: a file's name in the upload directory", file)
	}
	if s.o.UploadDir == "" {
		return "", recon.Unavailable("E-CT-77", "this box has no container upload directory")
	}
	return filepath.Join(s.o.UploadDir, file), nil
}

// Name is its name.
func (s *Subsystem) Name() string { return "containers" }

// DependsOn: containers start after the firewall, interfaces and addresses, so a container never
// starts before its zone's rules are live.
func (s *Subsystem) DependsOn() []string { return []string{"firewall", "addresses"} }

// FailsAlone: the containers are an optional component, and nothing depends on them, so their
// failure at a boot or a revert holds them closed with an alarm rather than taking the box to its
// failsafe state (M13-8). A commit's apply still fails and reverts on them.
func (s *Subsystem) FailsAlone() bool { return true }

// HoldClosed stops every container, then the manager: none is left running from a set that didn't
// apply. The manager stops them, by its hold op and not the empty set, which means every row is gone and
// has it destroy what a removal destroys; one that can't, or doesn't in holdWait, has the
// whole containers cgroup killed instead (cgroup.kill), shims and all, as the shims would otherwise
// carry on with no manager to stop them. The component stays mounted, so the pass that next applies
// only has to start them again.
func (s *Subsystem) HoldClosed(ctx context.Context) error {
	s.applied = ""
	if !s.o.OS.ManagerRunning() {
		// The shims are detached and outlive a manager that died, with their containers: with none to stop
		// them, anything left in the containers' cgroup is killed. An empty cgroup is left alone.
		if strings.Contains(s.o.OS.ReadCgroup("cgroup.events"), "populated 1") {
			if err := s.o.OS.WriteCgroup("cgroup.kill", "1"); err != nil {
				return fmt.Errorf("the manager isn't running, and killing what it left running failed: %w", err)
			}
		}
		return nil
	}
	sleep := s.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	stopped := false
	if _, err := s.o.Manager.Call(ctl.Request{Op: "hold"}); err == nil {
		for waited := time.Duration(0); ; waited += holdPoll {
			resp, err := s.o.Manager.Call(ctl.Request{Op: "status"})
			if err != nil {
				break
			}
			if !busy(&Actual{Statuses: resp.Statuses}) {
				stopped = true
				break
			}
			if waited >= holdWait || ctx.Err() != nil {
				break
			}
			sleep(holdPoll)
		}
	}
	if !stopped {
		if err := s.o.OS.WriteCgroup("cgroup.kill", "1"); err != nil {
			return fmt.Errorf("the manager didn't stop its containers, and killing them failed: %w", err)
		}
	}
	return s.o.OS.StopManager()
}

// Settle tells the manager that the commit which last changed the set is final, so a container whose row
// has gone is removed with what it made (A-2952). Until then a removal stops the container and keeps its
// data, so a commit that is not confirmed brings the container back whole.
func (s *Subsystem) Settle(ctx context.Context) error {
	if !s.o.OS.ManagerRunning() {
		return nil
	}
	_, err := s.o.Manager.Call(ctl.Request{Op: "settle"})
	return err
}

// Pending tells the manager that a commit is still open, a confirm timer or safe mode, so a removal waiting
// for it is not let go of for its age: safe mode has no time bound (A-3968).
func (s *Subsystem) Pending(ctx context.Context) error {
	if !s.o.OS.ManagerRunning() {
		return nil
	}
	_, err := s.o.Manager.Call(ctl.Request{Op: "pending"})
	return err
}

// How long HoldClosed gives the manager to stop every container, and how often it looks.
const (
	holdWait = 30 * time.Second
	holdPoll = 500 * time.Millisecond
)

// Model is what config wants.
type Model struct {
	Enabled    bool             `json:"enabled"`
	Pool       string           `json:"pool"`
	Quota      int64            `json:"quota,omitempty"`
	MemMax     string           `json:"memory-max"` // a size, or auto
	CPUMax     string           `json:"cpu-max"`
	PidsMax    int64            `json:"pids-max"`
	ManagerMem int64            `json:"manager-memory-max"`
	Keep       int64            `json:"component-keep"`
	Containers []spec.Container `json:"containers"`
	Secrets    []string         `json:"secrets,omitempty"`  // references the containers need
	Wanted     int              `json:"wanted"`             // enabled containers
	LogRing    int64            `json:"log-ring,omitempty"` // what their log rings may hold, each at most ct.LogRingCap
	// Held are containers that are enabled but held by the pair's standby role (an active-only entry,
	// A-1666). They are not started, but the manager runs for them, so an image can be pulled or loaded
	// on the standby before the box needs it (HA-CT-2).
	Held   int               `json:"held"`
	Userns int               `json:"userns"` // enabled containers with their own ids
	ids    map[string]string // container id to host end
	// Ends are the enabled containers' host ends from config, for the neighbour table, and Follow the
	// bridge each following address6 resolves against.
	Ends   []nft.ContainerEnd `json:"-"`
	Follow map[string]follow  `json:"-"`
	cfg    *schema.Config
	// Stop is a set sent to stop every container and keep them all: the manager is told to hold, not
	// sent an empty set, which says every row is gone and has it destroy what a removal destroys.
	Stop bool `json:"-"`
}

type neighData struct {
	text string
	on   map[string]bool
}

type follow struct {
	bridge string
	host   netip.Addr
}

// pool is the dataset a pool-dataset value means: the default is this core's own dataset.
func (s *Subsystem) pool(v string) string {
	if v == ct.DefaultPool && s.o.Pool != "" {
		return s.o.Pool
	}
	return v
}

// Desired reads config. Pure.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	set, _ := e.Config.Row(ct.SettingsPath, schema.SingletonID)
	g := func(n string) schema.Value { return ct.Get(ct.SettingsPath, set, n) }
	m := &Model{Enabled: !g("disabled").Bool(), Pool: s.pool(g("pool-dataset").Str()), Quota: g("total-quota").Int(), MemMax: g("total-memory-max").String(),
		CPUMax: g("total-cpu-max").Str(), PidsMax: g("total-pids-max").Int(), Keep: g("component-keep").Int(),
		Containers: []spec.Container{}, ids: map[string]string{}, cfg: e.Config}
	// 0 is auto, worked out from the enabled containers in Limits.
	if v := g("manager-memory-max"); !v.IsWord("auto") {
		m.ManagerMem = v.Int()
	}
	if v := g("total-memory-max"); !v.IsWord("auto") {
		m.MemMax = strconv.FormatInt(v.Int(), 10)
	} else {
		m.MemMax = "auto"
	}
	if !m.Enabled {
		return m, nil
	}
	m.Ends, m.Follow = nft.ConfigEnds(e), map[string]follow{}
	for _, r := range e.Config.Rows(ct.Path) {
		if a6, err := netip.ParseAddr(r.Get("address6").Str()); err == nil && ct.HostPart(a6) {
			if _, br, ok := ct.NetworkBridge(e.Config, r); ok {
				m.Follow[r.ID] = follow{bridge: br, host: a6}
			}
		}
	}
	for _, r := range e.Config.Rows(ct.Path) {
		vn, _ := e.ID(schema.PoolCTVeth, r.ID)
		un, _ := e.ID(schema.PoolCTUserns, r.ID)
		c, err := spec.Build(e.Config, r, spec.IDs{Veth: vn, Userns: un})
		if err != nil {
			return nil, err
		}
		// Held: the config enables it, and the pair's standby role does not let this box run it, either
		// as HA says now or as the managed layer already holds it.
		held := !r.Get("disabled").Bool() && (!ct.Running(e, r.ID) || (s.o.HeldByHA != nil && s.o.HeldByHA(e, "/container:"+r.Get("name").Str())))
		c.Disabled = !ct.Running(e, r.ID) || held
		m.Containers = append(m.Containers, c)
		if held {
			m.Held++
		}
		if c.Disabled {
			continue
		}
		m.Wanted++
		m.LogRing += min(int64(c.Log.Buffer)*int64(c.Log.MaxLine), ct.LogRingCap)
		if c.Userns {
			m.Userns++
		}
		if c.Net != nil {
			m.ids[c.ID] = c.Net.HostEnd
		}
		for _, ev := range c.Env {
			if ev.Secret != "" {
				m.Secrets = append(m.Secrets, ev.Secret)
			}
		}
	}
	sort.Strings(m.Secrets)
	return m, nil
}

// Actual is what's on the box.
type Actual struct {
	Mounted string
	Running bool
	// StatusRead is true when the manager answered its status call: without it, Statuses is not "no container is
	// failed" but not known.
	StatusRead bool
	Cgroup     map[string]string
	Pool       string // the dataset the running manager has, "" when unknown
	Quota      int64  // total-quota as zfs has it on that dataset
	QuotaOK    bool   // the dataset is there
	UsernsMax  int
	Statuses   []ctl.Status
	Ready      map[string]bool // host ends whose chain is in the kernel
	Prefixes   map[string][]netip.Prefix
}

// Actual reads it. A component that isn't mounted, and a manager that isn't running, read as such.
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	a := &Actual{Mounted: s.o.OS.Mounted(), Running: s.o.OS.ManagerRunning(), Cgroup: map[string]string{}, UsernsMax: s.o.OS.UsernsMax(), Ready: map[string]bool{}}
	for _, f := range cgroupFiles {
		a.Cgroup[f] = s.o.OS.ReadCgroup(f)
	}
	a.Prefixes = map[string][]netip.Prefix{}
	if po, ok := s.o.OS.(PoolOS); ok {
		if a.Running {
			a.Pool = po.ManagerPool()
		}
		if a.Pool != "" {
			a.Quota, a.QuotaOK = po.QuotaOf(a.Pool)
		}
	}
	if a.Running {
		if resp, err := s.o.Manager.Call(ctl.Request{Op: "status"}); err == nil {
			a.Statuses, a.StatusRead = resp.Statuses, true
			for _, st := range resp.Statuses {
				if st.WaitingNet && st.HostEnd != "" {
					a.Ready[st.HostEnd] = s.o.OS.ChainLoaded(st.HostEnd)
				}
				if st.HostEnd != "" {
					a.Ready[st.HostEnd+"/attached"] = true
				}
			}
		}
	}
	return a, nil
}

var cgroupFiles = []string{"memory.max", "cpu.max", "pids.max", "manager/memory.max"}

// Limits are the parent cgroup's values, with auto resolved for this box (A-403).
func (s *Subsystem) Limits(m *Model) map[string]string {
	mem := m.MemMax
	if mem == "auto" {
		mem = strconv.FormatInt(s.AutoMemory(), 10)
	}
	// The kernel keeps memory.max in whole pages, rounded down: a value that isn't one reads back
	// different, and on the lab auto's quarter of RAM was put back as drift on every pass.
	if n, err := strconv.ParseInt(mem, 10, 64); err == nil {
		mem = strconv.FormatInt(n&^(pageSize-1), 10)
	}
	cpus := s.o.OS.CPUs()
	quota := int64(0)
	if m.CPUMax == "auto" {
		quota = int64(max(cpus-1, 0)) * 100000
		if quota < 50000 {
			quota = 50000
		}
	} else {
		quota = ct.ParseCPUs(m.CPUMax) / 10
	}
	return map[string]string{"memory.max": mem, "cpu.max": fmt.Sprintf("%d 100000", quota),
		"pids.max": strconv.FormatInt(m.PidsMax, 10), "manager/memory.max": strconv.FormatInt(ManagerMemory(m)&^(pageSize-1), 10)}
}

// ManagerMemory is manager-memory-max, auto worked out: on the lab a shim, the static
// flintwall-ctr, took about 15 MiB, and the 64 MiB the default once was held three containers;
// the manager OOM-killed itself at a pull's fetch child with four. A container's log ring is counted too,
// at the most it may hold (a burst of long lines, as they came), up to ct.LogRingCap each.
func ManagerMemory(m *Model) int64 {
	if m.ManagerMem > 0 {
		return m.ManagerMem
	}
	return 64<<20 + int64(m.Wanted)*24<<20 + m.LogRing
}

// pageSize is the unit memory.max is kept in on amd64, the only architecture the component is for.
const pageSize = 4096

// AutoMemory is what total-memory-max=auto comes to: what the budget leaves free, at most 25% of RAM.
func (s *Subsystem) AutoMemory() int64 {
	quarter := s.o.OS.MemTotal() / 4
	if s.o.Budget == nil {
		return quarter
	}
	if b := s.o.Budget(); b > 0 && b < quarter {
		return b
	}
	return quarter
}

func setHash(m *Model) string {
	b, _ := json.Marshal(m.Containers)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// The ops.
const (
	opMount   = "mount"
	opUnmount = "unmount"
	opCgroup  = "cgroup"
	opUserns  = "userns"
	opStart   = "start-manager"
	opPool    = "pool-dataset"
	opQuota   = "total-quota"
	opStop    = "stop-manager"
	opApply   = "containers"
	opReady   = "net-ready"
	opNeigh   = "neighbour-table"
)

// neighbourText is the netdev table for the host ends the manager has attached.
func (s *Subsystem) neighbourText(d *Model, a *Actual) (string, map[string]bool) {
	var ends []nft.ContainerEnd
	on := map[string]bool{}
	for _, e := range d.Ends {
		if !a.Ready[e.Dev+"/attached"] {
			continue
		}
		if f, ok := d.Follow[e.ID]; ok {
			e.V6 = nil
			for _, p := range s.o.OS.Prefixes6(f.bridge) {
				if p.Addr().Is6() && p.Bits() <= 64 {
					e.V6 = append(e.V6, ct.WithPrefix(f.host, netip.PrefixFrom(p.Addr(), 64)))
				}
			}
		}
		ends = append(ends, e)
		on[e.Dev] = true
	}
	// A host end the manager has attached that no wanted row holds (its container is stopping, or its row has
	// gone) keeps a chain that drops everything until the manager detaches it.
	var held []string
	for k, v := range a.Ready {
		if dev, ok := strings.CutSuffix(k, "/attached"); ok && v && !on[dev] {
			held = append(held, dev)
		}
	}
	for _, e := range nft.ClosedEnds(ends, held, nil) {
		ends = append(ends, e)
		on[e.Dev] = true
	}
	return nft.NeighbourTable(ends), on
}

// Plan lists what differs. The manager runs only while the component is enabled and a container
// wants to run, or is held by the standby role: no process with none.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*Model)
	a, _ := actual.(*Actual)
	if a == nil {
		a = &Actual{Cgroup: map[string]string{}}
	}
	var ops []recon.Op
	want := d.Enabled && d.Wanted+d.Held > 0
	version := ""
	if d.Enabled {
		if ix, ok := s.choose(s.o.OS.Installed()); ok {
			version = ix.Version
		}
	}
	if !want || version == "" {
		if a.Running {
			// The manager stops what's still running first, and goes only once nothing is: its
			// containers' shims would otherwise carry on with no one to stop them.
			if busy(a) || (d.Enabled && version != "" && rowsGone(a, d)) {
				// With the component on and every row disabled or gone, the real set goes: a row that is gone
				// is removed, once the commit is final. With it off nothing is removed, only stopped.
				stop := &Model{Containers: []spec.Container{}, Stop: true}
				if d.Enabled && version != "" {
					stop = d
				}
				return append(ops, recon.Op{Kind: opApply, Object: "every container", Detail: "stopping, as none is enabled", Impact: schema.Restart, Data: stop})
			}
			if removing(a) {
				// A removal waits for its commit to be final, and the manager is the one that holds the data.
				return ops
			}
			ops = append(ops, recon.Op{Kind: opStop, Object: "flintwall-ctr", Impact: schema.Restart, Detail: "no container is enabled", Remove: true})
		}
		if a.Mounted != "" {
			ops = append(ops, recon.Op{Kind: opUnmount, Object: "component " + a.Mounted, Impact: schema.Live, Remove: true})
		}
		if a.UsernsMax != 0 {
			ops = append(ops, recon.Op{Kind: opUserns, Object: "user.max_user_namespaces", Detail: "0", Impact: schema.Live, Data: 0})
		}
		if s.neigh != "" && s.neigh != nft.NeighbourTable(nil) {
			ops = append(ops, recon.Op{Kind: opNeigh, Object: "table netdev " + nft.NeighbourTableName, Detail: "removed", Impact: schema.Live, Data: neighData{text: nft.NeighbourTable(nil)}, Remove: true})
		}
		return ops
	}
	running := a.Running
	if running && a.Pool != "" && a.Pool != d.Pool {
		// Refused before anything is stopped (Check): a container is not taken down for a move that won't happen.
		ops = append(ops, recon.Op{Kind: opPool, Object: "pool-dataset", Detail: a.Pool + " to " + d.Pool, Impact: schema.Restart, Data: [2]string{a.Pool, d.Pool}})
	}
	if a.Mounted != "" && a.Mounted != version && running {
		// A component update or rollback: the shims and crun run from the mounted version, so every
		// container stops, then the manager, and only then is the other version mounted and the
		// manager started from it.
		if busy(a) {
			return append(ops, recon.Op{Kind: opApply, Object: "every container", Detail: "stopping for component " + version, Impact: schema.Restart, Data: &Model{Containers: []spec.Container{}, Stop: true}})
		}
		// Not a Remove: the engine runs removals in a pass after every other op, and the mount below
		// must come after this. On the lab it did come after, and every update met the old
		// version's mount busy with the manager still running from it.
		ops = append(ops, recon.Op{Kind: opStop, Object: "flintwall-ctr", Impact: schema.Restart, Detail: "component " + a.Mounted + " to " + version})
		running = false
	}
	if a.Mounted != version {
		ops = append(ops, recon.Op{Kind: opMount, Object: "component " + version, Impact: schema.Restart, Data: version})
	}
	limits := s.Limits(d)
	for _, f := range cgroupFiles {
		if strings.TrimSpace(a.Cgroup[f]) != limits[f] {
			ops = append(ops, recon.Op{Kind: opCgroup, Object: "flintwall-containers/" + f, Detail: limits[f], Impact: schema.Live, Data: [2]string{f, limits[f]}})
		}
	}
	if a.UsernsMax != d.Userns {
		// Only as many user namespaces as containers that use them (A-401).
		ops = append(ops, recon.Op{Kind: opUserns, Object: "user.max_user_namespaces", Detail: strconv.Itoa(d.Userns), Impact: schema.Live, Data: d.Userns})
	}
	if running && a.Pool != "" && a.Pool != d.Pool {
		// The manager's datasets move only while there is nothing in them (checked), so it restarts on the
		// new one once its containers are down.
		if busy(a) {
			return append(ops, recon.Op{Kind: opApply, Object: "every container", Detail: "stopping for pool-dataset " + d.Pool, Impact: schema.Restart, Data: &Model{Containers: []spec.Container{}, Stop: true}})
		}
		ops = append(ops, recon.Op{Kind: opStop, Object: "flintwall-ctr", Impact: schema.Restart, Detail: "pool-dataset " + d.Pool})
		running = false
	}
	if !running {
		ops = append(ops, recon.Op{Kind: opStart, Object: "flintwall-ctr", Impact: schema.Restart, Data: [2]string{version, d.Pool}})
	}
	if _, ok := s.o.OS.(PoolOS); ok && (!running || (a.QuotaOK && a.Quota != d.Quota)) {
		// A manager starting makes the dataset first, so the quota goes on after it.
		ops = append(ops, recon.Op{Kind: opQuota, Object: "total-quota on " + d.Pool, Detail: strconv.FormatInt(d.Quota, 10), Impact: schema.Live, Data: [2]any{d.Pool, d.Quota}})
	}
	if h := setHash(d); h != s.applied || !running {
		ops = append(ops, recon.Op{Kind: opApply, Object: fmt.Sprintf("%d containers", len(d.Containers)), Impact: schema.Restart, Data: d})
	}
	text, on := s.neighbourText(d, a)
	if text != s.neigh {
		ops = append(ops, recon.Op{Kind: opNeigh, Object: "table netdev " + nft.NeighbourTableName, Detail: fmt.Sprintf("%d host ends", len(on)), Impact: schema.Live, Data: neighData{text, on}})
	}
	for _, st := range a.Statuses {
		// Ready once both halves of container-source are in: the inet chain and the neighbour chain.
		if st.WaitingNet && a.Ready[st.HostEnd] && s.neighOn[st.HostEnd] {
			ops = append(ops, recon.Op{Kind: opReady, Object: st.HostEnd, Detail: "container-source is in", Impact: schema.Live, Data: st.ID})
		}
	}
	return ops
}

// Check validates what the component's verification at install did not: a pool-dataset moved while the old one holds images or containers is refused (E-CT-75), and one
// whose parent isn't there is too (E-CT-76).
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	po, ok := s.o.OS.(PoolOS)
	if !ok {
		return nil
	}
	for _, op := range ops {
		if op.Kind != opPool {
			continue
		}
		p := op.Data.([2]string)
		if why := ct.PoolProblem(p[1]); why != "" {
			return poolProblem("E-CT-78", "pool-unsafe", "pool-dataset "+p[1]+" "+why)
		}
		if err := po.PoolUsable(p[1]); err != nil {
			return poolProblem("E-CT-76", "unusable", fmt.Sprintf("%s can't be used for pool-dataset: %v", p[1], err))
		}
		if po.PoolInUse(p[0]) {
			return poolProblem("E-CT-75", "in-use", fmt.Sprintf("pool-dataset can't move from %s to %s while %s holds images or containers: remove them first", p[0], p[1], p[0]))
		}
	}
	return nil
}

func poolProblem(code, rule, msg string) error {
	return &schema.Problem{Severity: schema.SevError, Code: code, Path: ct.SettingsPath, ID: schema.SingletonID, Field: "pool-dataset", Rule: rule, Message: msg}
}

// Apply carries the ops out, in order.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		var err error
		switch op.Kind {
		case opStop:
			err = s.o.OS.StopManager()
			s.applied = ""
		case opUnmount:
			if err = s.o.OS.Unmount(); err == nil {
				err = s.o.OS.RemoveCgroup()
			}
		case opMount:
			// Another version mounted is unmounted first, its manager already stopped by the plan.
			if m := s.o.OS.Mounted(); m != "" && m != op.Data.(string) {
				err = s.o.OS.Unmount()
			}
			if err == nil {
				err = s.o.OS.Mount(op.Data.(string))
			}
		case opCgroup:
			f := op.Data.([2]string)
			err = s.o.OS.WriteCgroup(f[0], f[1])
		case opUserns:
			err = s.o.OS.SetUsernsMax(op.Data.(int))
		case opStart:
			v := op.Data.([2]string)
			err = s.o.OS.StartManager(v[0], v[1])
		case opPool:
			// Nothing to do: the stop and start that follow carry it.
		case opQuota:
			q := op.Data.([2]any)
			if po, ok := s.o.OS.(PoolOS); ok {
				err = po.SetQuota(q[0].(string), q[1].(int64))
			}
		case opApply:
			err = s.send(ctx, op.Data.(*Model))
		case opNeigh:
			nd := op.Data.(neighData)
			if err = s.o.OS.LoadNeighbour(nd.text); err == nil {
				// Only what's loaded counts for net-ready, so a host end waits for a pass that saw
				// its neighbour chain go in.
				s.neigh, s.neighOn = nd.text, nd.on
			}
		case opReady:
			_, err = s.o.Manager.Call(ctl.Request{Op: "net-ready", ID: op.Data.(string)})
		}
		if err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	return nil
}

// send gives the manager the secrets the set needs, in memory over the private socket, then the set.
// A set sent while the core boots is marked so, and the manager leaves a container with
// start-on-boot=no stopped (CT-STARTBOOT-1).
func (s *Subsystem) send(ctx context.Context, m *Model) error {
	if m.Stop {
		_, err := s.o.Manager.Call(ctl.Request{Op: "hold"})
		s.applied = "" // the set is sent again once the containers may run
		return err
	}
	vals := map[string]string{}
	for _, ref := range m.Secrets {
		v, err := s.o.Secrets.Get(ref)
		if err != nil {
			return fmt.Errorf("a container's secret: %w", err)
		}
		vals[ref] = base64.StdEncoding.EncodeToString(v)
	}
	if _, err := s.o.Manager.Call(ctl.Request{Op: "secrets", Args: map[string]any{"values": vals}}); err != nil {
		return err
	}
	slog.Info("containers: set sent to the manager", "containers", len(m.Containers), "boot", recon.IsBoot(ctx))
	if _, err := s.o.Manager.Call(ctl.Request{Op: "apply", Containers: m.Containers, Boot: recon.IsBoot(ctx)}); err != nil {
		return err
	}
	s.applied = setHash(m)
	ends := map[string]string{}
	for _, c := range m.Containers {
		if c.Net != nil && c.Net.HostEnd != "" {
			ends[c.Net.HostEnd] = "container/" + c.Name
		}
	}
	s.endsMu.Lock()
	s.ends = ends
	s.endsMu.Unlock()
	return nil
}

// HostEnds names each container's host end by its container, as container/<name>, for /interface's
// owner: links the containers component makes, which netdev leaves alone (A-406). A host end of a
// container removed since the last set isn't named, and shows as external until the manager
// deletes it.
func (s *Subsystem) HostEnds() map[string]string {
	s.endsMu.Lock()
	defer s.endsMu.Unlock()
	out := make(map[string]string, len(s.ends))
	for k, v := range s.ends {
		out[k] = v
	}
	return out
}

// Verify: the manager runs exactly when it should, and the cgroup holds its limits.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(*Model)
	// What the rows are named and where their datasets are, as last reconciled: noted here, where the
	// state is one that was applied or is running, and not in Desired, which a dry run, a validate and a
	// refused commit also call with a candidate's config. The managed layer's rows are in it: a
	// pair's standby holds an active-only container disabled (T-CT-9).
	names := map[string]string{}
	for _, c := range d.Containers {
		names[c.Name] = c.ID
	}
	s.namesMu.Lock()
	s.ctPool, s.idsByName = d.Pool, names
	s.namesMu.Unlock()
	st, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "containers", Want: "readable", Got: err.Error()}}
	}
	a := st.(*Actual)
	want := d.Enabled && d.Wanted+d.Held > 0
	var out []recon.Drift
	if a.Running != want {
		out = append(out, recon.Drift{Object: "flintwall-ctr", Field: "running", Want: strconv.FormatBool(want), Got: strconv.FormatBool(a.Running)})
	}
	if po, ok := s.o.OS.(PoolOS); ok && want && a.Running && a.QuotaOK && a.Quota != d.Quota {
		out = append(out, recon.Drift{Object: "total-quota", Field: a.Pool, Want: strconv.FormatInt(d.Quota, 10), Got: strconv.FormatInt(a.Quota, 10)})
		_ = po
	}
	if want {
		limits := s.Limits(d)
		for _, f := range cgroupFiles {
			if got := strings.TrimSpace(a.Cgroup[f]); got != limits[f] {
				out = append(out, recon.Drift{Object: "flintwall-containers/" + f, Want: limits[f], Got: got})
			}
		}
	}
	return out
}

// Alerts are what only the box can know (A-684).
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d := desired.(*Model)
	var out []recon.Alert
	// The purge reads pool-dataset with the component off, so this does too.
	if why := ct.PoolProblem(d.Pool); why != "" && d.Pool != "" {
		out = append(out, recon.Alert{Kind: "container-pool-refused", Detail: "pool-dataset " + d.Pool + " " + why + ": set it to an allowed place"})
	}
	if !d.Enabled {
		return out
	}
	installed := s.o.OS.Installed()
	if len(installed) == 0 {
		out = append(out, recon.Alert{Kind: "container-component-missing", Detail: "E-CT-1: /container/settings disabled=no and no component is installed"})
	} else if _, ok := s.choose(installed); !ok {
		out = append(out, recon.Alert{Kind: "container-component-incompatible", Detail: "E-CT-2: no installed component fits control plane " + s.o.Core + ": containers stay stopped"})
	}
	if n := s.o.OS.CPUs(); n <= 2 {
		out = append(out, recon.Alert{Kind: "container-few-cpus", Detail: fmt.Sprintf("W-CT-2: %d CPUs: containers may take what forwarding needs", n)})
	}
	if d.MemMax == "auto" {
		var sum int64
		for _, c := range d.Containers {
			if !c.Disabled {
				sum += c.MemoryMax
			}
		}
		if auto := s.AutoMemory(); sum > auto {
			out = append(out, recon.Alert{Kind: "container-memory-oversubscribed", Detail: fmt.Sprintf("W-CT-3: containers' memory-max adds up to %d, above the %d auto leaves them", sum, auto)})
		}
	}
	if d.cfg != nil {
		out = append(out, s.updateAlerts(d.cfg)...)
		for _, a := range s.imageAlerts(d.cfg) {
			out = append(out, recon.Alert{Kind: "container-image-signature:" + a.id, Detail: fmt.Sprintf("container %s: its image no longer meets its registry's signature policy, and will not start again: %s", a.name, a.why)})
		}
	}
	if a, err := s.Actual(ctx); err == nil && a.(*Actual).StatusRead {
		for _, st := range a.(*Actual).Statuses {
			if st.State == "failed" || st.State == "image-missing" {
				out = append(out, recon.Alert{Kind: "container-" + st.State + ":" + st.ID, Detail: st.LastError})
			}
		}
	} else {
		// The manager did not answer: a container that was failed or missing its image is not read as well, and its
		// alarm stays as it is rather than clearing and being raised again.
		out = append(out, recon.HoldOnly("container-failed:", "container-image-missing:"))
	}
	return out
}

// StatusRows implements recon.ListStatusSource: a listing of /container rows asks the manager once, as its
// answer holds every container. The other paths are read a row at a time.
func (s *Subsystem) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	out := make([]recon.RowStatus, len(rows))
	if path != ct.Path || !s.o.OS.ManagerRunning() {
		for i, r := range rows {
			out[i].Status, out[i].Err = s.Status(ctx, r)
		}
		return out
	}
	resp, err := s.o.Manager.Call(ctl.Request{Op: "status"})
	for i, r := range rows {
		out[i].Status, out[i].Err = s.containerStatus(r, resp, err)
	}
	return out
}

// StatusPaths are the objects with live status here.
func (s *Subsystem) StatusPaths() []string {
	return []string{ct.SettingsPath, ct.Path, ct.ImagePath, ct.NetworkPath, ct.MountPath, ct.EnvPath, ct.RegistryPath}
}

// Status reads a row's.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	installed := s.o.OS.Installed()
	switch row.Path() {
	case ct.SettingsPath:
		out := map[string]any{"component-installed": len(installed) > 0, "manager-running": s.o.OS.ManagerRunning(),
			"user-namespaces-max": s.o.OS.UsernsMax(), "memory-current": s.o.OS.ReadCgroup("memory.current"),
			"memory-max-effective": s.o.OS.ReadCgroup("memory.max"), "cpu-max-effective": s.o.OS.ReadCgroup("cpu.max"),
			"uploaded": s.uploads.List()}
		current := ""
		if ix, ok := s.choose(installed); ok {
			current = ix.Version
			out["component-version"], out["component-signature"], out["component-compatible"] = ix.Version, ix.SignedBy, "compatible"
		} else if len(installed) > 0 {
			out["component-compatible"] = "incompatible"
		}
		kept := []string{}
		for _, ix := range installed {
			if ix.Version != current {
				kept = append(kept, ix.Version)
			}
		}
		slices.Sort(kept)
		out["component-kept"] = kept
		running := 0
		unknown := false
		out["image-pulls-running"], out["image-pulls-queued"] = 0, 0
		if s.o.OS.ManagerRunning() {
			if resp, err := s.o.Manager.Call(ctl.Request{Op: "status"}); err == nil {
				out["image-pulls-running"], out["image-pulls-queued"] = resp.PullsRunning, resp.PullsQueued
				for _, st := range resp.Statuses {
					if st.State == "running" || st.State == "unhealthy" {
						running++
					}
				}
			} else if !socketNotUp(err) {
				// A manager that did not answer has no count: 0 would say none run.
				unknown = true
			}
		}
		out["containers-running"] = running
		if unknown {
			out["containers-running"] = "unknown: the container manager did not answer"
		}
		s.settingsInfo(out)
		return out, nil
	case ct.ImagePath:
		return s.imageStatus(row), nil
	case ct.NetworkPath:
		return s.networkStatus(row), nil
	case ct.MountPath:
		return s.mountStatus(row), nil
	case ct.EnvPath:
		return s.envStatus(row), nil
	case ct.RegistryPath:
		return s.registryStatus(row), nil
	case ct.Path:
		if !s.o.OS.ManagerRunning() {
			state := "stopped"
			if row.Get("disabled").Bool() {
				state = "disabled"
			}
			return map[string]any{"state": state}, nil
		}
		resp, err := s.o.Manager.Call(ctl.Request{Op: "status"})
		return s.containerStatus(row, resp, err)
	}
	return nil, nil
}

// socketNotUp is whether the manager's call failed because nothing listens yet: its process exists and its
// socket does not (a standby that has just become active), which is a state and not a failed read. Any other
// failure is the call's own error.
func socketNotUp(err error) bool {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	m := err.Error()
	return strings.Contains(m, "no such file or directory") || strings.Contains(m, "connection refused")
}

// containerStatus is one /container row's status from the manager's answer to status, which holds every
// container's.
func (s *Subsystem) containerStatus(row schema.EffRow, resp ctl.Response, err error) (map[string]any, error) {
	if err != nil {
		if socketNotUp(err) {
			// The manager's pid is known and its socket is not up yet: it is starting, which is a state, not
			// a failure of the status call. A manager that never comes up is the drift Verify reports.
			return map[string]any{"state": "starting"}, nil
		}
		return nil, fmt.Errorf("the container manager did not answer: %w", err)
	}

	for _, st := range resp.Statuses {
		if st.ID != row.ID {
			continue
		}
		out := map[string]any{"state": st.State, "health": st.Health, "started-at": st.StartedAt, "exited-at": st.ExitedAt,
			"next-restart-at": st.NextRestart, "restarts": st.Restarts, "last-exit-code": st.ExitCode, "last-exit-reason": st.ExitReason,
			"image-digest": st.Digest, "veth-interface": st.HostEnd, "health-since": st.HealthSince, "health-last-output": st.HealthOut}
		s.updateStatus(row.ID, out)
		s.containerExtra(out, row, st.Digest)
		out["image-reference"] = row.Get("image").Str()
		switch st.State {
		case "running", "unhealthy", "starting", "stopping":
			raw, _ := row.Effective().Config.Row(ct.Path, row.ID)
			kernelStatus(out, row.ID, s.o.OS.ReadCgroup, s.o.OS.ReadProc, expectedOf(raw), st.StartedAt, s.now())
		}
		return out, nil
	}
	return map[string]any{"state": "stopped"}, nil
}

// ActionPaths are the objects whose actions are carried out here.
func (s *Subsystem) ActionPaths() []string {
	return []string{ct.Path, ct.SettingsPath, ct.ImagePath, ct.RegistryPath, ct.MountPath}
}

// Installer is the part of OS that installs and removes component versions.
type Installer interface {
	Install(file string, v component.Verifier, core string) (component.Index, error)
	// Uninstall removes the component. purge-data destroys pool, the dataset the running config's
	// pool-dataset names: not the one the manager last ran with, which after a core restart is the
	// default.
	Uninstall(purgeData bool, pool string) error
	// RemoveVersion destroys one version's dataset and record. Never the mounted one.
	RemoveVersion(version string) error
	// Preferred is the version update or rollback last chose, kept on the state dataset, or "".
	Preferred() string
	SetPreferred(version string) error
}

// Action passes start, stop, restart and logs to the manager, and installs and uninstalls the
// component.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	cand, _ := args["candidate"].(string)
	var cfg *schema.Config
	if row != nil {
		cfg = row.Effective().Config
	} else if env != nil && env.Running != nil {
		cfg = env.Running().Config
	}
	switch path {
	case ct.ImagePath:
		if cfg == nil {
			return nil, fmt.Errorf("no config to act on")
		}
		out, err := s.imageAction(cfg, name, row, args)
		if err != nil {
			return nil, err
		}
		if rows, ok := out["staged"].([]Staged); ok {
			if out["staged"], err = stage(env, cand, rows); err != nil {
				return out, err
			}
		}
		return out, nil
	case ct.MountPath:
		if name != "destroy" {
			return nil, recon.ErrNoAction
		}
		if !s.o.OS.ManagerRunning() {
			return nil, recon.Unavailable("E-CT-88", "the container manager isn't running")
		}
		ds, _ := args["dataset"].(string)
		if ds == "" {
			return nil, recon.BadArg("dataset", "E-CT-91", "destroy needs the dataset, as the orphan-datasets status shows it")
		}
		if _, err := s.o.Manager.Call(ctl.Request{Op: "destroy-orphan", Args: map[string]any{"dataset": ds}}); err != nil {
			return nil, err
		}
		s.ic.mu.Lock()
		s.ic.ok = false
		s.ic.mu.Unlock()
		return map[string]any{"destroyed-dataset": ds}, nil
	case ct.RegistryPath:
		if row == nil || name != "test" {
			return nil, recon.ErrNoAction
		}
		ref, _ := ct.ParseRef(row.Get("host").Str() + "/x")
		ra, err := s.registryArgs(cfg, ref)
		if err != nil {
			return nil, err
		}
		if !s.o.OS.ManagerRunning() {
			return nil, recon.Unavailable("E-CT-88", "the container manager isn't running")
		}
		resp, err := s.o.Manager.Call(ctl.Request{Op: "test", Args: map[string]any{"registry": ra}, Wait: registryWait(ra)})
		if err != nil {
			s.noteRegistry(ref.Host, err, "")
			return nil, netHint(err)
		}
		var res map[string]any
		json.Unmarshal(resp.Result, &res)
		limit, _ := res["pull-limit"].(string)
		s.noteRegistry(ref.Host, nil, limit)
		return res, nil
	}
	if path == ct.Path && row != nil && (name == "publish" || name == "update") {
		raw, _ := cfg.Row(ct.Path, row.ID)
		var rows []Staged
		var err error
		out := map[string]any{}
		if name == "publish" {
			rows, err = PublishRows(cfg, raw, args)
		} else {
			rows, out, err = s.updateRows(cfg, raw)
		}
		if err != nil {
			return nil, err
		}
		if out["staged"], err = stage(env, cand, rows); err != nil {
			return nil, err
		}
		return out, nil
	}
	if path == ct.SettingsPath && (name == "upload" || name == "remove-upload") {
		if s.o.UploadDir == "" {
			return nil, recon.Unavailable("E-CT-77", "this box has no container upload directory")
		}
		if name == "remove-upload" {
			file, _ := args["file"].(string)
			return s.uploads.Remove(file)
		}
		c, err := s.uploads.ChunkFrom(args, "file")
		if err != nil {
			return nil, s.uploads.Refuse("data", err)
		}
		res, err := s.uploads.Receive(c, nil)
		if err != nil {
			return nil, s.uploads.Refuse("file", err)
		}
		return res, nil
	}
	if path == ct.SettingsPath {
		inst, ok := s.o.OS.(Installer)
		if !ok {
			return nil, recon.ErrNoAction
		}
		switch name {
		case "install":
			if len(s.o.OS.Installed()) > 0 {
				return nil, recon.Refused("E-CT-92", "a component is installed: use update")
			}
			file, err := s.uploaded(args["file"])
			if err != nil {
				return nil, err
			}
			ix, err := inst.Install(file, s.verifier(), s.o.Core)
			if err != nil {
				return nil, err
			}
			out := map[string]any{"component-version": ix.Version, "component-signature": ix.SignedBy}
			// A pass at once, so containers already enabled start on it rather than at the next
			// periodic pass (on the lab, E-CT-1 stayed up and nothing ran for minutes).
			if env != nil && env.Reconcile != nil {
				if err := env.Reconcile(ctx, "component installed"); err != nil {
					out["reconcile-error"] = err.Error()
				}
			}
			return out, nil
		case "update":
			file, err := s.uploaded(args["file"])
			if err != nil {
				return nil, err
			}
			return s.updateComponent(ctx, env, inst, row, file)
		case "rollback":
			return s.rollbackComponent(ctx, env, inst)
		case "uninstall":
			enabled := row != nil && !row.Get("disabled").Bool()
			if r, ok := settingsFrom(env); row == nil && ok {
				enabled = !r.Flag("disabled", true) // no row on an action for the whole path (A-2520)
			}
			if enabled {
				return nil, recon.Refused("E-CT-93", "refused while /container/settings disabled=no")
			}
			purge, _ := args["purge-data"].(bool)
			pool := ""
			if row != nil {
				pool = row.Get("pool-dataset").Str()
			} else if r, ok := settingsFrom(env); ok {
				pool = r.Get("pool-dataset").Str()
			}
			if pool == "" {
				pool = ct.DefaultPool
			}
			pool = s.pool(pool)
			if err := inst.Uninstall(purge, pool); err != nil {
				return nil, err
			}
			if purge {
				return map[string]any{"destroyed-datasets": ct.PurgeSet(pool)}, nil
			}
			return nil, nil
		}
		return nil, recon.ErrNoAction
	}
	if row == nil {
		return nil, fmt.Errorf("%s needs a container", name)
	}
	if !s.o.OS.ManagerRunning() {
		return nil, recon.Unavailable("E-CT-88", "the container manager isn't running: enable the component and the container")
	}
	switch name {
	case "start", "stop", "restart":
		_, err := s.o.Manager.Call(ctl.Request{Op: "action", ID: row.ID, Action: name})
		return nil, err
	case "logs":
		resp, err := s.o.Manager.Call(ctl.Request{Op: "logs", ID: row.ID})
		if err != nil {
			return nil, err
		}
		return map[string]any{"recent-logs": tailLines(resp.Result, args)}, nil
	}
	return nil, recon.ErrNoAction
}

// tailLines is the last `lines` of the manager's ring, 50 when unset: it keeps up to log-buffer of them.
func tailLines(ring json.RawMessage, args map[string]any) []any {
	var lines []any
	json.Unmarshal(ring, &lines)
	if n := logLines(args); n < len(lines) {
		lines = lines[len(lines)-n:]
	}
	if lines == nil {
		lines = []any{}
	}
	return lines
}

// logLines is the logs action's `lines`: 1 to 10,000, 50 when it is not given.
func logLines(args map[string]any) int {
	n := 50
	switch v := args["lines"].(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			n = int(i)
		}
	case float64:
		n = int(v)
	case int:
		n = v
	case int64:
		n = int(v)
	case string:
		if i, err := strconv.Atoi(v); err == nil {
			n = i
		}
	}
	return max(1, min(n, 10000))
}

// rowsGone says whether the manager holds a container that the set no longer has, which only a set sent to
// it can tell it is gone.
func rowsGone(a *Actual, d *Model) bool {
	have := map[string]bool{}
	for _, c := range d.Containers {
		have[c.ID] = true
	}
	for _, st := range a.Statuses {
		if !have[st.ID] && !st.Removing {
			return true
		}
	}
	return false
}

// removing says whether the manager still holds a container whose row has gone, until the commit that
// removed it is final (A-3166): it must not be stopped before it has removed what the container made.
func removing(a *Actual) bool {
	for _, st := range a.Statuses {
		if st.Removing {
			return true
		}
	}
	return false
}

// busy says whether the manager still has a container that hasn't stopped.
func busy(a *Actual) bool {
	for _, st := range a.Statuses {
		switch st.State {
		case "running", "starting", "stopping", "unhealthy":
			return true
		}
	}
	return false
}

// ActiveOnlyBusy says whether any of the named active-only entries ("/container:web") has a container the
// manager still runs, starts or stops. The peer reads it in the heartbeat before it starts its own, so a
// failover never has the same container running on both boxes: the old active's stop takes as long as
// the container's stop timeout.
func (s *Subsystem) ActiveOnlyBusy(entries []string) bool {
	if !s.o.OS.ManagerRunning() {
		return false
	}
	s.namesMu.Lock()
	ids := map[string]bool{}
	for _, en := range entries {
		if name, ok := strings.CutPrefix(en, ct.Path+":"); ok {
			if id, ok := s.idsByName[name]; ok {
				ids[id] = true
			}
		}
	}
	s.namesMu.Unlock()
	if len(ids) == 0 {
		return false
	}
	resp, err := s.o.Manager.Call(ctl.Request{Op: "status"})
	if err != nil {
		// A manager that is there and not answering is not known to be idle.
		return true
	}
	for _, st := range resp.Statuses {
		if !ids[st.ID] {
			continue
		}
		switch st.State {
		case "running", "unhealthy", "starting", "stopping":
			return true
		}
	}
	return false
}
