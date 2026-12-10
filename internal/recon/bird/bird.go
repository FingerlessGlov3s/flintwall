// Package bird applies BGP, OSPF, BFD and RPKI through one BIRD process: the generator's config,
// checked with bird -p (A-622), written, and applied with configure, or configure soft and reload
// filters when only filters changed. BIRD runs only while something needs it. When it dies, it's
// restarted with -R, and if its sessions aren't back within graceful-restart-wait its routes are
// taken out of the kernel, so static fallbacks forward (A-360).
package bird

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/proc"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Secrets reads a secret by reference.
type Secrets interface {
	Get(ref string) ([]byte, error)
}

// Process starts and stops BIRD.
type Process interface {
	PID() int
	Start(ctx context.Context, recovering bool) error
	Stop() error
}

// Options say where things are, and give the parts that touch the box.
type Options struct {
	Dir     string // state dataset: the config, its model, the router id, history
	RunDir  string // the control sockets and pid file: BIRD's user's, so nothing else's may be in it
	Bird    string // the daemon
	User    string // who BIRD runs as
	Secrets Secrets
	// Proc runs BIRD. The default runs Bird detached, by its pid file.
	Proc Process
	// Ctl is the core's control socket. The default is RunDir/bird.ctl.
	Ctl ctl.Conn
	// Parse checks a rendered file with bird -p. The default runs Bird.
	Parse func(ctx context.Context, path string) error
	// ChecksDown reads which /routing/check rows of a config are down now, each check the config has
	// and nothing has proved taken as its initial-state, as routes take it.
	ChecksDown func(e *schema.Effective) map[string]bool
	// PeerLinkLocal reads each PPP interface's far end link-local address.
	PeerLinkLocal func() map[string]string
	// AutoSource is the source address the kernel's route lookup gives for a neighbour (the zero address when it has
	// none), for a BGP peer whose local-address is auto. Nil leaves the source to the kernel.
	AutoSource func(neighbour netip.Addr) netip.Addr
	// LinkLocals reads each interface's link-local addresses from the kernel, for BIRD's
	// preferred addresses beside an HA VIP.
	LinkLocals func() map[string][]string
	// AliasPrefixes is a firewall alias's prefixes.
	AliasPrefixes func(c *schema.Config, name string) []string
	// Flush removes every route BIRD wrote to the kernel, protocol 12, and says how many.
	Flush func() (int, error)
	// FlushTables removes the routes BIRD wrote from the named kernel tables only.
	FlushTables func(tables []uint32) (int, error)
	// Standby reports this box as an HA pair's standby, for OSPF's stub router (A-397). Nil, or
	// false, on a box with HA off.
	Standby func() bool
	Now     func() time.Time
	// SendQueue is the bytes the kernel holds in the send queue of the session's TCP connection to a neighbour (0 when it
	// can't say). The default reads /proc/net/tcp and tcp6.
	SendQueue func(neighbour netip.Addr) int64
	// StartTest starts the throwaway BIRD a filter test runs its routes through, with the config
	// at confPath in dir, and returns its control connection and a stop. The default runs Bird.
	StartTest func(ctx context.Context, dir, confPath string) (ctl.Conn, func(), error)
	// Sleep waits, or returns early with ctx's error. time's own when nil; a fake in tests.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Subsystem is BIRD.
type Subsystem struct {
	o Options

	mu sync.Mutex
	// testing is set while a filter test runs: one at a time.
	testing atomic.Bool
	// ridMu makes the box's own router id once.
	ridMu sync.Mutex
	// gshut is on during A-359's wait before a planned stop.
	gshut bool
	// crashAt is when BIRD was found dead and restarted with -R. Zero when it wasn't.
	crashAt time.Time
	// wasUp is the BGP protocols that were Established when BIRD died, and wasKnown says there was
	// any state to read. Only a session that was up and isn't back costs the routes.
	wasUp    map[string]bool
	wasKnown bool
	restarts int
	flushed  string
	// skipped is what the last Desired left out of a prefix list because a fetched entry didn't fit.
	skipped []string
	// tcpFiles replaces the kernel's socket tables, for tests.
	tcpFiles []string
	// lists is each prefix list's size as the last Desired generated it, by row id.
	lists  map[string]conf.ListInfo
	wanted bool
	grWait time.Duration
	hist   *history
	limits map[string]time.Time // protocol to when a limit stopped it
	last   map[string]string    // protocol to its last state, for history
	lastE  *schema.Effective
	// autoApplied is the applied model's AutoSrc, and autoAsked when a reconcile was last asked for a change in it.
	autoApplied map[string]string
	autoAsked   time.Time
}

// DefaultRunDir is BIRD's run directory: its control sockets and pid file, its user's alone.
const DefaultRunDir = "/run/flintwall/bird"

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Bird == "" {
		o.Bird = "/usr/sbin/bird"
	}
	if o.RunDir == "" {
		// BIRD's own, never the core's /run/flintwall (A-1961).
		o.RunDir = DefaultRunDir
	}
	if o.User == "" {
		o.User = "bird"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	s := &Subsystem{o: o, limits: map[string]time.Time{}, last: map[string]string{}}
	if s.o.Proc == nil {
		s.o.Proc = &daemon{s: s}
	}
	if s.o.Ctl == nil {
		s.o.Ctl = ctl.Socket{Path: s.ctlPath()}
	}
	if s.o.Parse == nil {
		s.o.Parse = s.parse
	}
	s.hist = &history{path: filepath.Join(o.Dir, "history.json")}
	return s
}

func (s *Subsystem) conf() string     { return filepath.Join(s.o.Dir, "bird.conf") }
func (s *Subsystem) model() string    { return filepath.Join(s.o.Dir, "bird.conf.model") }
func (s *Subsystem) ctlPath() string  { return filepath.Join(s.o.RunDir, "bird.ctl") }
func (s *Subsystem) roPath() string   { return filepath.Join(s.o.RunDir, "bird-ro.ctl") }
func (s *Subsystem) pidPath() string  { return filepath.Join(s.o.RunDir, "bird.pid") }
func (s *Subsystem) ridPath() string  { return filepath.Join(s.o.Dir, "router-id") }
func (s *Subsystem) stopPath() string { return filepath.Join(s.o.Dir, "stopped") }

// daemon is the default Process: BIRD detached, found by its pid file.
type daemon struct{ s *Subsystem }

func (d *daemon) proc(recovering bool) proc.Daemon {
	cmd := []string{d.s.o.Bird, "-c", d.s.conf(), "-s", d.s.ctlPath(), "-P", d.s.pidPath(), "-u", d.s.o.User, "-g", d.s.o.User}
	if recovering {
		cmd = append(cmd, "-R")
	}
	return proc.Daemon{Comm: "bird", PIDFile: d.s.pidPath(), Command: cmd}
}
func (d *daemon) PID() int { return d.proc(false).PID() }
func (d *daemon) Start(ctx context.Context, recovering bool) error {
	// BIRD opens its pid file after dropping to its user (open_pid_file after drop_uid in
	// sysdep/unix/main.c), so the run directory has to be there and BIRD's own to write in, right
	// before the start. Round 3 failed with "Cannot create PID file" here.
	if err := prepareRunDir(d.s.o.RunDir, d.s.o.User); err != nil {
		return err
	}
	p := d.proc(recovering)
	if err := p.Start(ctx); err != nil {
		return fmt.Errorf("%w\n%s", err, runDirFacts(d.s.o.RunDir, d.s.o.User, p.Command))
	}
	return nil
}
func (d *daemon) Stop() error { return d.proc(false).Stop() }

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "bird" }

// DependsOn implements recon.Subsystem: interfaces, addresses and static routes first, so BIRD
// learns them, and the firewall, so its rows for BGP, BFD and OSPF are in place.
func (s *Subsystem) DependsOn() []string { return []string{"routes"} }

// Model is what's applied: the generated parts, with secret references.
type Model struct {
	Needed                     bool
	Global, Filters, Protocols string
	Sessions                   map[string]string
	Names                      map[string]conf.Origin
	// Secrets counts the references to secrets the generator wrote; render replaces no others.
	Secrets map[string]int
	GRWait  time.Duration
	// AutoSrc is the source address written for each auto peer's neighbour, by neighbour; Tick watches the kernel's
	// answer for each and asks for a reconcile when it changes.
	AutoSrc map[string]string `json:",omitempty"`
}

// State is what the subsystem wants or finds.
type State struct {
	Model   Model
	Running bool
	// Recover is set when BIRD should run and isn't, though it was started: it died.
	Recover bool
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	in := s.input(e)
	out := conf.Generate(in)
	if e.Running {
		// Status, the session history, alerts and the filter test read the running config's build
		// alone (A-4005).
		s.mu.Lock()
		s.lastE = e
		s.skipped = out.Skipped
		s.lists = out.Lists
		s.mu.Unlock()
	}
	if len(out.Errors) > 0 {
		return nil, errors.Join(out.Errors...)
	}
	m := Model{Needed: out.Needed, Global: out.Global, Filters: out.Filters, Protocols: out.Protocols, Sessions: out.Sessions, Names: out.Names, Secrets: out.Secrets, AutoSrc: out.AutoSrc}
	if out.Needed {
		m.GRWait = time.Duration(e.Rows(routing.BirdPath)[0].Get("graceful-restart-wait").Int()) * time.Second
	}
	return State{Model: m}, nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	st := State{Running: s.o.Proc.PID() != 0}
	data, err := os.ReadFile(s.model())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &st.Model); err != nil {
			return nil, fmt.Errorf("the applied model can't be read: %w", err)
		}
	}
	s.mu.Lock()
	s.autoApplied = st.Model.AutoSrc
	s.mu.Unlock()
	// It was started and wasn't stopped on purpose, so it died.
	if st.Model.Needed && !st.Running {
		if _, err := os.Stat(s.stopPath()); err != nil {
			st.Recover = true
		}
	}
	return st, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	var a State
	full := actual == nil
	if !full {
		a = actual.(State)
	}
	switch {
	case !d.Model.Needed && (full || a.Running || a.Model.Needed):
		return []recon.Op{{Kind: "stop", Object: "bird", Detail: "no BGP, OSPF, BFD or RPKI is left: BIRD stops, and its routes leave the kernel", Impact: schema.Restart, Remove: true, Data: d}}
	case !d.Model.Needed:
		return nil
	case full || !a.Running:
		kind, why := "start", "BGP, OSPF, BFD or RPKI is configured"
		if a.Recover {
			kind, why = "recover", "BIRD died: restarted with graceful restart, its routes kept for graceful-restart-wait"
		}
		return []recon.Op{{Kind: kind, Object: "bird", Detail: why, Impact: schema.Restart, Data: d}}
	case a.Model.Global != d.Model.Global:
		return []recon.Op{{Kind: "restart", Object: "bird", Detail: "a daemon-wide setting changed: every session restarts", Impact: schema.Restart, Data: d}}
	case a.Model.Protocols != d.Model.Protocols:
		changed := changedSessions(a.Model, d.Model)
		impact := schema.Live
		detail := "configure: no session restarts"
		if len(changed) > 0 {
			impact = schema.Flap
			detail = "configure: these may restart: " + strings.Join(changed, ", ")
		}
		over, hard := ospfBFDRestarts(a.Model, d.Model)
		// The running BIRD's version, read once and only when a change needs it.
		version, read := "", false
		tested := func(ok map[string]bool) bool {
			if !read {
				version, read = s.runningVersion(), true
			}
			return ok[version]
		}
		in := ospfInBIRDRestarts(a.Model, d.Model, hard)
		bfdOnly := slices.DeleteFunc(slices.Clone(hard), func(n string) bool { return slices.Contains(in, n) })
		if len(in) > 0 && tested(inBIRDRestartSafe) {
			// The running BIRD is one that restarts such an instance itself without ending (A-3087): a configure, in which
			// only that instance's adjacencies drop, rather than every session of the daemon.
			hard = slices.DeleteFunc(hard, func(n string) bool { return slices.Contains(in, n) })
			impact = schema.Flap
			detail += "; BIRD restarts " + strings.Join(labels(d.Model, in), ", ") + " itself (its adjacencies and BFD sessions drop and form again)"
		}
		// Only a change that takes bfd away is made in place: the lab shows that safe (A-2761), and shows an interface
		// that gains a BFD request aborting BIRD 3.4.0 (A-2761). A change that gives an interface bfd keeps the
		// daemon restart, even when another interface loses it in the same commit.
		bfdOnly = slices.DeleteFunc(bfdOnly, func(n string) bool { return !bfdOnlyRemoved(a.Model.Sessions[n], d.Model.Sessions[n]) })
		if len(bfdOnly) > 0 && tested(bfdChangeSafe) {
			// The running BIRD is one that takes a bfd change on an interface of a running instance that holds BFD
			// sessions without ending (A-2761): the configure does it, and the daemon stays.
			hard = slices.DeleteFunc(hard, func(n string) bool { return slices.Contains(bfdOnly, n) })
			impact = schema.Flap
			detail += "; a bfd change on " + strings.Join(labels(d.Model, bfdOnly), ", ") + " is made inside the configure (its BFD sessions end or start)"
		}
		if len(hard) > 0 {
			// BIRD 3.2.4 ends in a segmentation fault when an OSPF instance that holds BFD sessions is stopped or
			// reconfigured out of them, and ended when it restarted such an instance itself for a router id or a second
			// area, so the daemon is restarted, and every session of it drops (OSPF-BFD-LOCK-1, A-3087). For the second
			// kind only a version not shown to take it gets here (A-3087).
			return []recon.Op{{Kind: "restart", Object: "bird", Detail: "a change to " + strings.Join(labels(d.Model, hard), ", ") + ", which holds BFD sessions and which BIRD can't change in place, restarts the routing daemon: every session restarts", Impact: schema.Restart, Data: d}}
		}
		if len(over) > 0 {
			// With no BFD session yet, the instance is shut down first and the configure restarts it: its adjacencies drop and form again.
			impact = schema.Flap
			detail += "; a bfd change restarts " + strings.Join(labels(d.Model, over), ", ") + " (its adjacencies drop and form again)"
		}
		return []recon.Op{{Kind: "configure", Object: "bird", Detail: detail, Impact: impact, Data: d}}
	case a.Model.Filters != d.Model.Filters:
		return []recon.Op{{Kind: "configure-soft", Object: "bird", Detail: "filters only: configure soft and reload filters, no session restarts", Impact: schema.Live, Data: d}}
	}
	return nil
}

// flushRemovedTables removes the routes BIRD wrote to the kernel tables it no longer has a kernel
// protocol for. Its kernel protocols persist their routes, so those of a table that left the config are
// still in the kernel after a configure or a restart (BGP-TABLE-1). BIRD 3.2.4 answers configure while
// the removed protocols are still shutting down ("Reconfiguration in progress"), and a flush before
// they are gone leaves the routes: it waits for them to leave the protocol list first.
func (s *Subsystem) flushRemovedTables(ctx context.Context, prev, next Model) error {
	gone := removedKernelTables(prev, next)
	if len(gone) == 0 || s.o.FlushTables == nil {
		return nil
	}
	s.waitProtocolsGone(ctx, removedKernelProtocols(prev, next))
	if _, err := s.o.FlushTables(gone); err != nil {
		return fmt.Errorf("BIRD no longer uses table %v, and its routes there could not be removed: %w", gone, err)
	}
	return nil
}

// removedKernelProtocols are the names of the kernel protocols the last applied model had and this one has not.
func removedKernelProtocols(prev, next Model) []string {
	var out []string
	for name, o := range prev.Names {
		if _, ok := next.Names[name]; !ok && o.Path == routing.Table.Path && strings.HasPrefix(name, "kernel") {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// waitProtocolsGone polls BIRD's protocol list until none of the names is in it, for at most 20 s. A
// protocol that never leaves is not an error here: the flush after it is best effort, as it was.
func (s *Subsystem) waitProtocolsGone(ctx context.Context, names []string) {
	if len(names) == 0 {
		return
	}
	for i := 0; i < 80; i++ {
		rep, err := s.o.Ctl.Do(ctx, "show protocols")
		if err != nil {
			return
		}
		present := false
		for _, ln := range rep.Lines() {
			for _, f := range strings.Fields(ln) {
				if slices.Contains(names, f) {
					present = true
				}
			}
		}
		if !present || s.o.Sleep(ctx, 250*time.Millisecond) != nil {
			return
		}
	}
}

// removedKernelTables are the tables the last applied model had a kernel protocol for and this one has not.
func removedKernelTables(prev, next Model) []uint32 {
	var out []uint32
	// A table another family's protocol still has is not gone.
	still := map[string]bool{}
	for name, o := range next.Names {
		if o.Path == routing.Table.Path && strings.HasPrefix(name, "kernel") {
			still[o.Name] = true
		}
	}
	for name, o := range prev.Names {
		if o.Path != routing.Table.Path || !strings.HasPrefix(name, "kernel") || still[o.Name] {
			continue
		}
		if n, err := strconv.ParseUint(o.Name, 10, 32); err == nil && n != 254 {
			out = append(out, uint32(n))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// rpkiRestarts names the RPKI caches whose source address or version limits changed. BIRD takes
// those only when the session next starts: after a configure the old connection kept its source
// address for two minutes on 3.4.0 (RPKI-APPLY-1), so the cache is restarted, and only that one,
// and only for these fields (its ROAs are refetched; nothing else about it needs that).
func rpkiRestarts(prev, next Model) []string {
	var out []string
	for name, blk := range next.Sessions {
		o, ok := next.Names[name]
		old, had := prev.Sessions[name]
		if !ok || o.Path != routing.RPKIPath || !had || old == blk {
			continue
		}
		if rpkiLines(old) != rpkiLines(blk) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func rpkiLines(blk string) string {
	var keep []string
	for _, l := range strings.Split(blk, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "local address ") || strings.HasPrefix(l, "min version ") || strings.HasPrefix(l, "max version ") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// bfdRestarts names the BFD protocol when a neighbour line it already had changed its local address or its multihop
// word. BIRD 3.4.0 matches a configured neighbour by its address and interface alone, so after a configure the old
// session lives on with the old source address (BFD-MULTIHOP-1); a neighbour that is added or removed it applies itself.
func bfdRestarts(prev, next Model) []string {
	for name, blk := range next.Sessions {
		o, ok := next.Names[name]
		old, had := prev.Sessions[name]
		if !ok || o.Path != routing.BFDPath || !had || old == blk {
			continue
		}
		before := bfdNeighbours(old)
		for key, line := range bfdNeighbours(blk) {
			if b, ok := before[key]; ok && b != line {
				return []string{name}
			}
		}
	}
	return nil
}

// ospfBFDRestarts names the OSPF protocols that were running with one interface's bfd setting and are to have another
// (an interface that goes or comes with bfd yes counts too), by their BIRD names: soft for those with no interface that
// had bfd yes (nothing to drop, so they are shut down and the configure restarts them), hard for those that had one
// (dropping a BFD session from a running instance crashes BIRD 3.2.4, so the daemon is restarted). A protocol new to
// the config is in neither: nothing runs yet.
func ospfBFDRestarts(prev, next Model) (soft, hard []string) {
	for name, blk := range next.Sessions {
		o, ok := next.Names[name]
		old, had := prev.Sessions[name]
		if !ok || o.Path != routing.OSPFInstancePath || !had || old == blk {
			continue
		}
		before, same := ospfBFDLines(old), sameOSPFBFD(old, blk)
		switch {
		case same && len(before) > 0 && ospfRestartLines(old) != ospfRestartLines(blk):
			// BIRD restarts the protocol itself for these, inside the configure, and with BFD sessions in it 3.2.4 ended
			// there (A-3087), as it does for a bfd change.
			hard = append(hard, name)
		case same:
		case len(before) > 0:
			hard = append(hard, name)
		default:
			soft = append(soft, name)
		}
	}
	sort.Strings(soft)
	sort.Strings(hard)
	return soft, hard
}

// sameOSPFBFD says two OSPF blocks have the same interfaces on bfd yes.
func sameOSPFBFD(old, blk string) bool {
	before, after := ospfBFDLines(old), ospfBFDLines(blk)
	if len(before) != len(after) {
		return false
	}
	for k, v := range after {
		if before[k] != v {
			return false
		}
	}
	return true
}

// bfdOnlyRemoved says every interface on bfd yes in the new block was on it in the old one: the change takes bfd away
// and gives it to none.
func bfdOnlyRemoved(old, blk string) bool {
	before := ospfBFDLines(old)
	for k := range ospfBFDLines(blk) {
		if _, ok := before[k]; !ok {
			return false
		}
	}
	return true
}

// ospfInBIRDRestarts are those of hard whose bfd lines did not change: BIRD restarts them itself inside the configure,
// for a router id, compatibility, instance id, table or area border router change (A-3087), not for a bfd change.
func ospfInBIRDRestarts(prev, next Model, hard []string) []string {
	var out []string
	for _, name := range hard {
		if sameOSPFBFD(prev.Sessions[name], next.Sessions[name]) {
			out = append(out, name)
		}
	}
	return out
}

// inBIRDRestartSafe are the BIRD versions, as show status gives them, that the lab has shown take BIRD's own restart of
// an OSPF instance with BFD sessions without ending: 3.4.0 (the image's build), ten runs of the router id and the second
// area and ten of the restart action with no abort and no segmentation fault (A-3087). 3.2.4 aborted in about half
// its runs (A-3087). Anything else, older, newer or unread, restarts the daemon: a new version is added here only after
// the same runs on it (the deps skill's BIRD row).
var inBIRDRestartSafe = map[string]bool{"3.4.0": true}

// bfdChangeSafe are the BIRD versions the lab has shown take a bfd change on an interface of a running OSPF instance that
// holds BFD sessions, turned off with the sessions up, without ending and with the same process: 3.4.0, ten runs of
// TestOSPFUseBFDChange with the daemon restart left out, OSPFv2 and OSPFv3, no abort and no segmentation fault (A-2761).
// Turning bfd on for an instance with none stays an instance shutdown first on every version: left out, BIRD 3.4.0
// aborted in all ten runs. Anything else, older, newer or unread, restarts the daemon; a version is added only after the
// same runs on it (the deps skill's BIRD row).
var bfdChangeSafe = map[string]bool{"3.4.0": true}

// runningVersion is the running BIRD's version from show status, or "" when it can't be read.
func (s *Subsystem) runningVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rep, err := s.o.Ctl.Do(ctx, "show status")
	if err != nil {
		return ""
	}
	if v := ctl.ParseStatus(rep).Version; v != ctl.Unknown {
		return v
	}
	return ""
}

// ospfRestartLines are the lines of an OSPF block that BIRD's OSPF can't take in place, so that a change to one makes
// BIRD stop and start the protocol inside the configure (ospf_reconfigure gives up): the router id, RFC 1583 and RFC
// 5838 compatibility and the instance id (the protocol's own, depth 1), the channel's table (depth 2), and whether the
// box is an area border router, which is having more than one area (A-3087).
func ospfRestartLines(blk string) string {
	var keep []string
	areas := 0
	for _, raw := range strings.Split(blk, "\n") {
		depth := len(raw) - len(strings.TrimLeft(raw, "\t"))
		l := strings.TrimSpace(raw)
		switch {
		case depth == 1 && strings.HasPrefix(l, "area "):
			areas++
		case depth == 1 && (strings.HasPrefix(l, "router id ") || strings.HasPrefix(l, "rfc1583compat ") || strings.HasPrefix(l, "rfc5838 ") || strings.HasPrefix(l, "instance id ")):
			keep = append(keep, l)
		case depth == 2 && strings.HasPrefix(l, "table "):
			keep = append(keep, l)
		}
	}
	return fmt.Sprintf("%s\nabr %v", strings.Join(keep, "\n"), areas > 1)
}

// ospfBFDLines is each interface header of an OSPF block with the bfd word it was given, for the interfaces with bfd on.
func ospfBFDLines(blk string) map[string]string {
	out := map[string]string{}
	iface := ""
	for _, l := range strings.Split(blk, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "interface "):
			iface = l
		case l == "bfd yes;" && iface != "":
			out[iface] = "yes"
		}
	}
	return out
}

// bfdNeighbours are the neighbour lines of a BFD protocol block, by the address and interface BIRD matches them on.
func bfdNeighbours(blk string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(blk, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "neighbor ") {
			continue
		}
		f := strings.Fields(l)
		key := f[1]
		for i, w := range f {
			if w == "dev" && i+1 < len(f) {
				key += " " + f[i+1]
			}
		}
		out[key] = l
	}
	return out
}

// changedSessions names the protocols whose blocks changed, by their rows' names.
func changedSessions(a, d Model) []string {
	var out []string
	for name, blk := range d.Sessions {
		if a.Sessions[name] != blk {
			out = append(out, label(d, name))
		}
	}
	for name := range a.Sessions {
		if _, ok := d.Sessions[name]; !ok {
			out = append(out, label(a, name)+" (removed)")
		}
	}
	sort.Strings(out)
	return out
}

func label(m Model, name string) string {
	if o, ok := m.Names[name]; ok && o.Name != "" {
		return strings.TrimPrefix(o.Path, "/routing/") + " " + o.Name
	}
	return name
}

func labels(m Model, names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, label(m, n))
	}
	return out
}

var secretRef = regexp.MustCompile(`\{\{(secret:[0-9A-Z]+)\}\}`)

// render puts the secrets and the router id in.
func (s *Subsystem) render(m Model) (string, error) {
	text := m.Global + m.Filters + m.Protocols
	var errs []error
	// Only the references the generator wrote are replaced, each as often as it wrote it: any other
	// {{ is text a config writer put there, and a placeholder in it must never read a secret.
	seen := map[string]int{}
	for _, x := range secretRef.FindAllStringSubmatch(text, -1) {
		seen[x[1]]++
	}
	for ref, n := range seen {
		if m.Secrets[ref] != n {
			return "", fmt.Errorf("the config holds a reference to a secret that no setting wrote, so nothing is written: %d found, %d expected", n, m.Secrets[ref])
		}
	}
	if left := strings.Count(text, "{{") - len(secretRef.FindAllString(text, -1)) - strings.Count(text, conf.RouterIDRef); left > 0 {
		return "", errors.New("the config holds {{ that no setting wrote, so nothing is written")
	}
	text = secretRef.ReplaceAllStringFunc(text, func(x string) string {
		ref := secretRef.FindStringSubmatch(x)[1]
		if s.o.Secrets == nil {
			errs = append(errs, errors.New("no secret store"))
			return ""
		}
		v, err := s.o.Secrets.Get(ref)
		if err != nil {
			errs = append(errs, fmt.Errorf("a secret BIRD needs can't be read: %w", err))
			return ""
		}
		// BIRD's strings have no escapes, so a value that holds a quote or a line break can't be
		// carried: it is refused, never written. A backslash goes in as it is.
		if bad := conf.UnwritableInString(string(v)); bad != "" {
			errs = append(errs, fmt.Errorf("the secret %s holds %s, which BIRD's config can't carry: choose another value", ref, bad))
			return ""
		}
		return string(v)
	})
	if strings.Contains(text, conf.RouterIDRef) {
		id, err := s.routerID()
		if err != nil {
			return "", err
		}
		text = strings.ReplaceAll(text, conf.RouterIDRef, id)
	}
	return text, errors.Join(errs...)
}

// Check implements recon.Subsystem: the rendered file passes bird -p (A-622).
func (s *Subsystem) Check(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		if !d.Model.Needed {
			continue
		}
		text, err := s.render(d.Model)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(s.o.Dir, 0o750); err != nil {
			return err
		}
		tmp := s.conf() + ".check"
		if err := writeFile(tmp, []byte(text), 0o640); err != nil {
			return err
		}
		err = s.o.Parse(ctx, tmp)
		os.Remove(tmp)
		if err != nil {
			return fmt.Errorf("BIRD refuses the generated config: %w", err)
		}
	}
	return nil
}

// writeConf writes the file BIRD reads. It isn't a record of what BIRD runs: that's the model,
// written by recordApplied only once BIRD has taken the file (A-950).
func (s *Subsystem) writeConf(m Model) error {
	text, err := s.render(m)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.o.Dir, 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(s.o.RunDir, 0o755); err != nil {
		return err
	}
	if err := writeFile(s.conf(), []byte(text), 0o640); err != nil {
		return err
	}
	chownBird(s.conf(), s.o.User)
	chownBird(s.o.Dir, s.o.User)
	return nil
}

// recordApplied writes the model Actual reads, after BIRD has taken the config: a configure it
// answered well, or a start that left it running. Written before, a refusal looked applied, and
// the next pass planned nothing while BIRD kept the old config.
func (s *Subsystem) recordApplied(m Model) error {
	data, _ := json.Marshal(m)
	if err := writeFile(s.model(), data, 0o600); err != nil {
		return fmt.Errorf("BIRD took the config, and the record of it can't be written: %w", err)
	}
	return nil
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		s.mu.Lock()
		s.wanted = d.Model.Needed
		s.autoApplied = d.Model.AutoSrc
		s.grWait = d.Model.GRWait
		s.mu.Unlock()
		switch op.Kind {
		case "stop":
			os.WriteFile(s.stopPath(), nil, 0o600)
			if err := s.o.Proc.Stop(); err != nil {
				return err
			}
			// A deliberate stop takes BIRD's routes out at once (A-360).
			if s.o.Flush != nil {
				if _, err := s.o.Flush(); err != nil {
					return fmt.Errorf("BIRD stopped, and its routes couldn't be removed: %w", err)
				}
			}
			os.Remove(s.conf())
			os.Remove(s.model())
		case "start", "recover", "restart":
			if err := s.writeConf(d.Model); err != nil {
				return err
			}
			os.Remove(s.stopPath())
			var prev Model
			if op.Kind == "restart" {
				if data, rerr := os.ReadFile(s.model()); rerr == nil {
					_ = json.Unmarshal(data, &prev)
				}
				if err := s.o.Proc.Stop(); err != nil {
					return err
				}
			}
			recovering := op.Kind == "recover"
			if err := s.o.Proc.Start(ctx, recovering); err != nil {
				if recovering && s.o.Flush != nil {
					// It can't start: its routes go now, so static fallbacks forward (A-360).
					n, ferr := s.o.Flush()
					s.mu.Lock()
					s.flushed = fmt.Sprintf("BIRD couldn't start again, and its %d routes were removed: %v", n, err)
					s.mu.Unlock()
					return errors.Join(err, ferr)
				}
				return err
			}
			if op.Kind == "restart" {
				// A table the old process wrote routes to, and the new config no longer has (a BGP
				// routing-table put back to main changes the declared tables, so it is a restart).
				if err := s.flushRemovedTables(ctx, prev, d.Model); err != nil {
					return err
				}
			}
			s.mu.Lock()
			if recovering {
				s.crashAt = s.o.Now()
				s.wasUp, s.wasKnown = map[string]bool{}, len(s.last) > 0
				for name, st := range s.last {
					if strings.HasPrefix(st, "up Established") {
						s.wasUp[name] = true
					}
				}
				s.restarts++
			} else {
				s.crashAt = time.Time{}
			}
			s.mu.Unlock()
			if err := s.recordApplied(d.Model); err != nil {
				return err
			}
		case "configure", "configure-soft":
			// What was applied before, for the sessions BIRD does not restart itself.
			var prev Model
			if data, rerr := os.ReadFile(s.model()); rerr == nil {
				_ = json.Unmarshal(data, &prev)
			}
			if err := s.writeConf(d.Model); err != nil {
				return err
			}
			// An OSPF instance whose interfaces' bfd changes is shut down first, so the configure restarts it:
			// BIRD aborts a reconfigure that moves an interface's BFD request in a running instance (OSPF-BFD-LOCK-1).
			soft, _ := ospfBFDRestarts(prev, d.Model)
			// A configure that fails after the disables leaves BIRD on the old config with those instances shut down by
			// hand, and the revert plans nothing for them: they are enabled again before the error goes up.
			var disabled []string
			// The enable has a short context of its own: the configure may have failed because the apply's ended, and
			// an enable under it would fail too. A failure is part of the error that goes up.
			reenable := func(cause error) error {
				if len(disabled) == 0 {
					return cause
				}
				ectx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				for _, name := range disabled {
					if _, eerr := s.o.Ctl.Do(ectx, fmt.Sprintf("enable %q", name)); eerr != nil {
						cause = fmt.Errorf("%w; enabling %s again failed (%v), so it is still shut down until the next apply", cause, name, eerr)
					}
				}
				return cause
			}
			for _, name := range soft {
				disabled = append(disabled, name)
				if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("disable %q", name)); err != nil {
					return reenable(fmt.Errorf("BIRD's disable of %s, to restart it for a bfd change: %w", name, err))
				}
			}
			cmd := fmt.Sprintf("configure %q", s.conf())
			if op.Kind == "configure-soft" {
				cmd = fmt.Sprintf("configure soft %q", s.conf())
			}
			rep, err := s.o.Ctl.Do(ctx, cmd)
			if err != nil {
				return reenable(fmt.Errorf("BIRD's %s: %w", strings.Fields(cmd)[0], err))
			}
			if !reconfigured(rep) {
				return reenable(fmt.Errorf("BIRD's answer to configure: %s", strings.Join(rep.Lines(), "; ")))
			}
			if op.Kind == "configure-soft" {
				rrep, err := s.o.Ctl.Do(ctx, "reload filters all")
				if err != nil {
					return fmt.Errorf("BIRD's reload filters: %w", err)
				}
				// A protocol with a channel that cannot reload (no import table, and a session without route
				// refresh) answers "<name>: reload failed" on a line of its own and the reply still ends well. A soft
				// configure skips BIRD's own fallback of restarting it, so its routes would keep the old filter until
				// the session next restarts: it is restarted here, as a plain configure would.
				// Only a BGP peer of the model is restarted: the direct protocol and every RPKI cache answer the same
				// line on every reload (no import table, no reload hook), and restarting them would withdraw the
				// connected routes and empty the ROA tables (A-4100).
				for _, name := range reloadFailed(rrep) {
					if o, ok := d.Model.Names[name]; !ok || o.Path != routing.BGPPeerPath {
						continue
					}
					if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("restart %q", name)); err != nil {
						return fmt.Errorf("BIRD could not reload the filters of %s, and its restart, to apply them to the routes it already has, failed: %w", name, err)
					}
				}
			}
			if err := s.flushRemovedTables(ctx, prev, d.Model); err != nil {
				return err
			}
			for _, name := range bfdRestarts(prev, d.Model) {
				if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("restart %q", name)); err != nil {
					return fmt.Errorf("BIRD's restart of %s, to take its neighbours' new local addresses: %w", name, err)
				}
			}
			for _, name := range rpkiRestarts(prev, d.Model) {
				if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("restart %q", name)); err != nil {
					return fmt.Errorf("BIRD's restart of %s, to take its new source address or versions: %w", name, err)
				}
			}
			if err := s.recordApplied(d.Model); err != nil {
				return err
			}
		}
	}
	return nil
}

// reloadFailed names the protocols a reload reply says could not reload: BIRD's 8006 line
// "<name>: reload failed" (nest/proto.c, proto_cmd_reload). "is not UP" (8005 there) is not one: a
// protocol that is down takes the new filter when it starts.
func reloadFailed(r ctl.Reply) []string {
	var out []string
	for _, l := range r {
		if name, ok := strings.CutSuffix(strings.TrimSpace(l.Text), ": reload failed"); ok && name != "" && !strings.ContainsAny(name, " \"") {
			out = append(out, name)
		}
	}
	return out
}

// reconfigured says a configure reply ended well: 3 reconfigured, 4 in progress, 18 confirmed,
// 19 nothing to do, as doc/reply_codes has them.
func reconfigured(r ctl.Reply) bool {
	switch r.Code() {
	case 3, 4, 18, 19:
		return true
	}
	return false
}

// Verify implements recon.Subsystem. BIRD not running while needed is drift a commit reverts on:
// routing depends on it.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "bird", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	a := got.(State)
	var out []recon.Drift
	switch {
	case d.Model.Needed && !a.Running:
		out = append(out, recon.Drift{Object: "bird", Field: "running", Want: "yes", Got: "no", MustHold: true})
	case !d.Model.Needed && a.Running:
		out = append(out, recon.Drift{Object: "bird", Field: "running", Want: "no", Got: "yes"})
	}
	if d.Model.Needed && (a.Model.Global != d.Model.Global || a.Model.Filters != d.Model.Filters || a.Model.Protocols != d.Model.Protocols) {
		out = append(out, recon.Drift{Object: "bird.conf", Field: "content", Want: "as generated", Got: "different", MustHold: true})
	}
	return out
}

// Failsafe implements recon.Failsafer: in the failsafe state the box forwards nothing, so its routing
// sessions are shut for as long as the state stands (A-3948). BIRD is stopped, which closes
// every session with a notification, so peers withdraw the box's routes at once rather than send it
// traffic it drops, and its routes leave the kernel. The stopped mark makes the stop a deliberate one,
// never restarted by itself; the next apply that runs, a commit's or a boot's, starts BIRD again from
// the applied model (A-4061).
func (s *Subsystem) Failsafe(context.Context) error {
	if s.o.Proc.PID() == 0 {
		return nil
	}
	if err := os.WriteFile(s.stopPath(), nil, 0o600); err != nil {
		return fmt.Errorf("BIRD's stop can't be marked, so it is left running and its sessions stay up: %w", err)
	}
	if err := s.o.Proc.Stop(); err != nil {
		return fmt.Errorf("BIRD can't be stopped, so its sessions stay up: %w", err)
	}
	if s.o.Flush != nil {
		if _, err := s.o.Flush(); err != nil {
			return fmt.Errorf("BIRD stopped, and its routes couldn't be removed: %w", err)
		}
	}
	return nil
}

// Drain is A-359's graceful shutdown ahead of an HA failover. closing is the active-only list the
// give-up is about to stop, as /system/ha has it (`<path>:<name>`). While it names an enabled BGP
// peer, whose session this box is about to close, every eBGP announcement carries
// GRACEFUL_SHUTDOWN for graceful-shutdown-wait, so those peers move their traffic to another path
// before the session goes. A dual-session peer's session stays up across a failover with the VIP
// as next hop, so it alone needs no drain, and with nothing to drain there's no wait (A-658).
// Graceful shutdown is off again when it returns: the give-up steps that follow reconcile, and
// write BIRD's config without it as they disable the active-only peers. It says whether it
// drained.
func (s *Subsystem) Drain(ctx context.Context, closing []string, reconcile func(context.Context) error) (bool, error) {
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	if e == nil || s.o.Proc.PID() == 0 || len(closing) == 0 {
		return false, nil
	}
	var peers []string
	for _, en := range closing {
		if path, name, ok := schemaha.SplitActiveOnly(en); ok && path == routing.BGPPeerPath {
			peers = append(peers, name)
		}
	}
	found := false
	for _, r := range e.Rows(routing.BGPPeerPath) {
		if r.Enabled() && slices.Contains(peers, r.Get("name").Str()) {
			found = true
		}
	}
	if !found {
		return false, nil
	}
	wait, _ := schema.ParseDuration(e.Rows(routing.BirdPath)[0].Get("graceful-shutdown-wait").Str())
	if wait <= 0 {
		return false, nil
	}
	s.mu.Lock()
	s.gshut = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.gshut = false
		s.mu.Unlock()
	}()
	if err := reconcile(ctx); err != nil {
		return false, fmt.Errorf("graceful shutdown couldn't be applied: %w", err)
	}
	return true, s.o.Sleep(ctx, wait)
}

// ActiveOnlyRouterIDs is the router id each BGP peer on the HA active-only list uses on this box,
// by name, for the pair's check at connect (W-HA-9): after a failover the other box's session to
// that neighbour carries the other box's. The box's own made-once value is made here if it isn't
// yet, as a standby whose only peers are active-only runs no BIRD to make it, and would otherwise
// say nothing until its first takeover. Nothing before the first config.
func (s *Subsystem) ActiveOnlyRouterIDs() map[string]string {
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	if e == nil {
		return nil
	}
	names := schemaha.ActiveOnlyNames(e.Config, routing.BGPPeerPath)
	var out map[string]string
	for _, r := range e.Rows(routing.BGPPeerPath) {
		name := r.Get("name").Str()
		// Disabled or not: the standby holds its active-only peers disabled, and still says.
		if !names[name] {
			continue
		}
		id := conf.PeerRouterID(e, r)
		if id == conf.RouterIDRef {
			var err error
			if id, err = s.routerID(); err != nil {
				continue
			}
		}
		if id == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[name] = id
	}
	return out
}

// storedRouterID is the box's own router id if it's been made, read only.
func (s *Subsystem) storedRouterID() (string, bool) {
	data, err := os.ReadFile(s.ridPath())
	if err != nil {
		return "", false
	}
	id := strings.TrimSpace(string(data))
	return id, regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`).MatchString(id)
}

// routerID is the box's own router id, made once and kept (A-621): a random non-zero value. The
// heartbeat and the apply both ask, so making it is one at a time, or each could make its own.
func (s *Subsystem) routerID() (string, error) {
	s.ridMu.Lock()
	defer s.ridMu.Unlock()
	if id, ok := s.storedRouterID(); ok {
		return id, nil
	}
	id := newRouterID()
	if err := os.MkdirAll(s.o.Dir, 0o750); err != nil {
		return "", err
	}
	return id, writeFile(s.ridPath(), []byte(id+"\n"), 0o644)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, path)
}

// usedTables are the kernel tables BIRD writes to, for status.
func usedTables(m Model) []string {
	var out []string
	for n, o := range m.Names {
		if o.Path == routing.Table.Path {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}
