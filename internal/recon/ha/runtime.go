package ha

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/conntrackd"
	"flintwall.org/flintwall/internal/ha/keepalived"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon/proc"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// configure gives the machine the config a commit made. The steps a role change it causes needs
// wait for the next Poll, within a second: they reconcile, which can't run inside the commit's own
// pass (A-811).
func (s *Subsystem) configure(d State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg, s.active, s.vrrpIfs, s.instances, s.vips, s.vipIfs = d.machine, d.activeOnly, d.vrrpIfs, d.instances, d.vips, d.vipIfs
	s.vmacs, s.vmacGroups = d.vmacs, d.vmacGroups
	s.ctSched = d.ctSched
	s.soak, s.soakSet = d.soak, true
	s.pending = append(s.pending, s.machine.Configure(d.machine, s.o.Now())...)
}

func realKeepalived(s *Subsystem, keepVIP bool) Daemon {
	cmd := []string{s.o.Keepalived, "-f", s.keepalivedConf(), "-p", filepath.Join(s.o.RunDir, "keepalived.pid"),
		"-r", filepath.Join(s.o.RunDir, "keepalived-vrrp.pid"), "--log-detail", "--dump-conf"}
	if keepVIP {
		cmd = append(cmd, "--dont-release-vrrp")
	}
	return proc.Daemon{Comm: "keepalived", PIDFile: filepath.Join(s.o.RunDir, "keepalived.pid"), Command: cmd}
}

// Run reads keepalived's FIFO and runs the clock's rules until ctx ends. The engine starts it
// beside the other watchers.
func (s *Subsystem) Run(ctx context.Context) {
	lines := make(chan string, 64)
	go s.readFIFO(ctx, lines)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l := <-lines:
			s.HandleLine(ctx, l)
		case <-tick.C:
			s.Poll(ctx)
		}
	}
}

// HandleLine takes one FIFO line.
func (s *Subsystem) HandleLine(ctx context.Context, line string) {
	ev, err := keepalived.ParseEvent(line)
	if err != nil {
		s.o.Log.Warn("ha: a line from keepalived's FIFO isn't understood", "line", line, "err", err)
		return
	}
	if ev.Type != "INSTANCE" {
		return
	}
	s.mu.Lock()
	start := s.o.Now()
	before := s.machine.Role()
	steps := s.machine.Event(ev.ID(), ev.State, ev.Priority, ev.PriorityChange, start)
	// A box that turns active, from a role it was seen to have, holds its active-only containers until the
	// peer has stopped its own: a planned failover otherwise has both running for the old active's stop time.
	if after := s.machine.Role(); after == "active" && before != "active" && before != "disabled" && len(s.active) > 0 {
		s.gateWait, s.gateSince = true, time.Time{}
	}
	speak := s.vmacSpeakLocked()
	s.mu.Unlock()
	s.o.Log.Info("ha: instance state", "instance", ev.Name, "state", ev.State, "priority", ev.Priority)
	// Before the takeover's steps: a new master's frames leave at once, an old one's stop now.
	s.setVMACSpeak(ctx, speak, false)
	s.runSteps(ctx, steps)
	if len(steps) > 0 && steps[len(steps)-1] == role.ActiveOnlyStart {
		s.mu.Lock()
		s.commit.TakeoverDuration = s.o.Now().Sub(start)
		s.mu.Unlock()
	}
}

// Poll feeds the machine the checks, the peer and readiness, and runs what follows.
func (s *Subsystem) Poll(ctx context.Context) {
	s.adopt()
	s.joinSyncGroup(ctx)
	ctPID := s.conntrackdDaemon().PID()
	s.mu.Lock()
	s.watchConntrackdLocked(ctPID)
	s.mu.Unlock()
	now := s.o.Now()
	checks := s.o.Checks()
	peer := s.peer()
	ready := s.takeoverReady(ctx)
	inFailsafe := s.o.InFailsafe != nil && s.o.InFailsafe()
	s.mu.Lock()
	s.machine.SetFailsafe(s.failsafe || inFailsafe, now)
	steps := s.pending
	s.pending = nil
	steps = append(steps, s.machine.Checks(checks, now)...)
	steps = append(steps, s.machine.PeerView(peer, now)...)
	steps = append(steps, s.machine.Ready(ready, now)...)
	steps = append(steps, s.machine.Tick(now)...)
	announce := s.peerLeft(peer, now)
	gateOpened := s.peerGate(peer, now)
	// Not in the failsafe state: its table has no gate set (A-4061).
	gate, assert := s.machine.GateOpen(), now.Sub(s.gateAsserted) >= 5*time.Second && s.cfg.Instances != nil && !s.machine.Failsafe()
	if assert {
		s.gateAsserted = now
	}
	speak := s.vmacSpeakLocked()
	s.mu.Unlock()
	// The speak set is the packet path's too, so it is said again with the gate.
	s.setVMACSpeak(ctx, speak, assert)
	s.holdGroups()
	s.runSteps(ctx, steps)
	if announce {
		s.announce(ctx)
	}
	if gateOpened && s.o.Reconcile != nil {
		if err := s.o.Reconcile(ctx, "ha: the peer has stopped its active-only entries"); err != nil {
			s.o.Log.Warn("ha: the reconcile that lets the active-only entries start failed", "err", err)
		}
	}
	// The gate's set is the packet path's, so a full reload of the firewall empties it, closing it.
	// It's asserted again every 5 s, whatever the role (A-642).
	if assert && s.o.Actor != nil {
		if err := s.o.Actor.Gate(ctx, gate); err != nil {
			s.o.Log.Error("ha: the takeover gate can't be set", "open", gate, "err", err)
		}
	}
	// The active-only list follows the role from the start, not only on a transition: a box that
	// boots as standby holds them before any would dial (A-646). A box held out of the active role
	// (a failover, maintenance, a check, a split) has given them up, or is giving them up, and
	// keepalived hasn't said backup yet: they stay stopped, and while a planned give-up runs its steps
	// they're the steps' own (A-2650).
	s.mu.Lock()
	want := s.machine.Role() == "active" && s.machine.Track() == 0
	need := (s.aoApplied == nil || *s.aoApplied != want) && len(s.active) > 0 && s.trackHeld == nil && !s.machine.Failsafe()
	s.mu.Unlock()
	if need {
		s.runSteps(ctx, []role.Step{map[bool]role.Step{true: role.ActiveOnlyStart, false: role.ActiveOnlyStop}[want]})
	}
	s.pollStream(ctx)
	s.followPeerAddrs(ctx)
}

// takeoverReady: conntrackd has been up long enough for its startup resync (or isn't wanted), and
// the peer says the config is in sync. The resync's own end isn't reported by conntrackd, so the
// external cache having stopped growing between two reads is taken as the sign (measured in the
// lab: T-HA-8).
func (s *Subsystem) takeoverReady(ctx context.Context) bool {
	s.mu.Lock()
	cfg, started, r := s.cfg, s.conntrackdStarted, s.replica
	s.mu.Unlock()
	ct := true
	if cfg.ConntrackSync {
		ct = !started.IsZero() && s.o.Now().Sub(started) >= 10*time.Second
		if ct {
			_, ext := conntrackd.CacheEntries(s.conntrackctl(ctx, "-s", "cache"))
			ct = ext >= 0
		}
	}
	inSync := true
	if r != nil && r.Peer().Reachable {
		inSync = r.Status()["config-in-sync"] != "false"
	}
	s.mu.Lock()
	s.ctReady = ct
	if s.versions == nil && s.o.Exec != nil {
		s.versions = map[string]string{}
		for name, bin := range map[string]string{"keepalived": s.o.Keepalived, "conntrackd": s.o.Conntrackd} {
			out, _ := s.o.Exec(ctx, bin, "--version")
			if l, _, _ := strings.Cut(strings.TrimSpace(out), "\n"); l != "" {
				s.versions[name] = l
			}
		}
	}
	s.mu.Unlock()
	return ct && inSync
}

func (s *Subsystem) conntrackctl(ctx context.Context, args ...string) string {
	if s.o.Exec == nil {
		return ""
	}
	out, _ := s.o.Exec(ctx, s.o.Conntrackd, append([]string{"-C", s.conntrackdConf()}, args...)...)
	return out
}

// runSteps carries out the machine's steps in order, writing the track file after the give-up
// steps and before anything else, so the VIPs go after the active-only list. Each step's time is
// kept for status, and a failed step is logged and the rest still run: a takeover half done is
// worse than one with a step that failed.
func (s *Subsystem) runSteps(ctx context.Context, steps []role.Step) {
	for _, st := range steps {
		t0 := s.o.Now()
		err := s.step(ctx, st)
		rec := stepRecord{At: t0, Step: st, Took: s.o.Now().Sub(t0)}
		if err != nil {
			rec.Err = err.Error()
			s.o.Log.Error("ha: step failed", "step", st, "err", err)
		}
		s.mu.Lock()
		s.steps = append(s.steps, rec)
		if len(s.steps) > 100 {
			s.steps = s.steps[len(s.steps)-100:]
		}
		s.mu.Unlock()
	}
	if err := s.writeTrack(); err != nil {
		s.o.Log.Error("ha: the track file can't be written", "err", err)
	}
}

// runPlanned runs a planned give-up's steps (a failover's or maintenance's): graceful shutdown, then
// the give-up, then the track file fails, as the hold's help says. The hold is in the machine
// already, and the core's poll writes the track file every second, so until the steps are done the
// file keeps held, its value from before the hold. Without that keepalived faulted a second into
// graceful-shutdown-wait, the VIP left, and the BGP sessions from it broke while they were still
// meant to carry the graceful shutdown community (A-2650). A give-up with no graceful shutdown step
// (the box wasn't active) has nothing to wait for.
func (s *Subsystem) runPlanned(ctx context.Context, steps []role.Step, held int) {
	if slices.Contains(steps, role.GracefulShutdown) {
		s.mu.Lock()
		s.trackHeld = &held
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.trackHeld = nil
			s.mu.Unlock()
			if err := s.writeTrack(); err != nil {
				s.o.Log.Error("ha: the track file can't be written", "err", err)
			}
		}()
	}
	s.runSteps(ctx, steps)
}

func (s *Subsystem) step(ctx context.Context, st role.Step) error {
	a := s.o.Actor
	s.mu.Lock()
	active := append([]string(nil), s.active...)
	failsafe := s.machine.Failsafe()
	s.mu.Unlock()
	// In the failsafe state the core's table is the failsafe's, with no gate set, and a managed write
	// or a pass would load what the failsafe stands in for: the steps that change the config or the
	// table wait, and the poll runs what the role then needs once the box has left it (A-4061).
	if failsafe {
		switch st {
		case role.GateOpen, role.GateClose, role.ActiveOnlyStart, role.ActiveOnlyStop, role.GracefulShutdown:
			return nil
		}
	}
	switch st {
	case role.ConntrackCommit:
		_, before := conntrackd.CacheEntries(s.conntrackctl(ctx, "-s", "cache"))
		out, n := s.conntrackCommit(ctx)
		s.mu.Lock()
		s.commit = commitRecord{At: s.o.Now(), Result: strings.TrimSpace(out), Committed: n, ExternalBefore: before}
		s.mu.Unlock()
	case role.ConntrackCommitExpect:
		s.conntrackctl(ctx, "-c", "expect")
	case role.ConntrackFlush:
		s.conntrackctl(ctx, "-f")
	case role.ConntrackResyncKernel:
		s.conntrackctl(ctx, "-R")
	case role.ConntrackBulkSend:
		s.conntrackctl(ctx, "-B")
	case role.ConntrackShorten:
		s.conntrackctl(ctx, "-t")
	case role.ConntrackRequest:
		s.conntrackctl(ctx, "-n")
	case role.Reload:
		// The file with preempt held or not, and a SIGHUP. The model doesn't change.
		s.mu.Lock()
		joining := s.joiningNamesLocked()
		s.mu.Unlock()
		return s.rewriteConf(s.machine.HoldPreempt(), joining)
	case role.GateOpen, role.GateClose:
		if a != nil {
			return a.Gate(ctx, st == role.GateOpen)
		}
	case role.ActiveOnlyStart, role.ActiveOnlyStop:
		if a != nil {
			start := st == role.ActiveOnlyStart
			err := a.ActiveOnly(ctx, start, active)
			if err == nil {
				s.mu.Lock()
				s.aoApplied = &start
				s.mu.Unlock()
			}
			return err
		}
	case role.RoutesActive, role.RoutesStandby:
		// The routes' role is the step's: a planned give-up runs this before keepalived says the box
		// is backup, and the standby's routes have to go in then.
		s.mu.Lock()
		s.routeRole = map[bool]string{true: "active", false: "standby"}[st == role.RoutesActive]
		s.mu.Unlock()
		if a != nil {
			return a.Routes(ctx, st == role.RoutesActive)
		}
	case role.OSPFStub, role.OSPFNormal:
		if a != nil {
			return a.OSPF(ctx, st == role.OSPFStub)
		}
	case role.GracefulShutdown:
		if a != nil {
			return a.GracefulShutdown(ctx, active)
		}
	}
	return nil
}

// Failsafe implements recon.Failsafer: every instance faults through the track file, written now, so a
// standby whose firewall no longer takes in the peer's adverts doesn't become master beside it, and a
// master gives the virtual addresses up (A-3948).
func (s *Subsystem) Failsafe(context.Context) error {
	s.mu.Lock()
	s.failsafe = true
	s.machine.SetFailsafe(true, s.o.Now())
	running := s.cfg.Instances != nil
	s.mu.Unlock()
	if !running {
		return nil
	}
	if err := s.writeTrack(); err != nil {
		return fmt.Errorf("the track file that faults the VRRP instances can't be written: %w", err)
	}
	return nil
}

// LeaveFailsafe implements recon.FailsafeLeaver: the next poll writes the track file without the
// failsafe's bit, once the alarm has gone too.
func (s *Subsystem) LeaveFailsafe(context.Context) {
	s.mu.Lock()
	s.failsafe = false
	s.mu.Unlock()
}

// readFIFO opens the FIFO for reading and writing, so it never sees end-of-file while keepalived
// restarts, and sends each line.
func (s *Subsystem) readFIFO(ctx context.Context, lines chan<- string) {
	for ctx.Err() == nil {
		if err := s.ensureFIFO(); err != nil {
			s.o.Log.Error("ha: the FIFO can't be made", "err", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		f, err := os.OpenFile(s.FIFO(), os.O_RDWR, 0)
		if err != nil {
			s.o.Log.Error("ha: the FIFO can't be opened", "err", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		go func() { <-ctx.Done(); f.Close() }()
		r := bufio.NewReader(f)
		for {
			l, err := r.ReadString('\n')
			if l != "" {
				select {
				case lines <- l:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					s.o.Log.Warn("ha: reading the FIFO", "err", err)
				}
				break
			}
		}
		f.Close()
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// HoldsActiveOnly says whether this box holds its active-only rows now: it is not the active one. A box
// that does not know its role yet holds (fail closed), except one whose keepalived a restart of the core
// found still running, which has the role keepalived had. The engine reads it as it builds compile's
// input, so an active-only row a commit brings is held before the runtime's poll writes its hold
// (A-2170). Unlike HeldActiveOnly it does not wait for the peer's containers: the runtime's own
// start step lets the rest go on a takeover, as before.
func (s *Subsystem) HoldsActiveOnly() bool {
	s.adopt()
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.machine.Role()
	if r == "disabled" {
		r = s.machine.AdoptedRole()
	}
	return r != "active"
}

// HeldActiveOnly says whether an active-only entry (such as "/container:web") is to be held on this box
// now: HA is on, the entry is in the list, and this box is not the active one. It reads the config
// being reconciled and the role machine, not the managed layer, so a replicated commit that adds an
// active-only row does not run it on the standby until the poll that follows holds it. A box that
// does not know its role yet holds (fail closed), except one whose keepalived a restart of the core
// found still running, which has the role keepalived had.
func (s *Subsystem) HeldActiveOnly(e *schema.Effective, entry string) bool {
	if !keepalived.Enabled(e) {
		return false
	}
	listed := false
	for _, it := range e.Rows(schemaha.Path)[0].Get("active-only").Items() {
		if it.Str() == entry {
			listed = true
		}
	}
	if !listed {
		return false
	}
	s.adopt()
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.machine.Role()
	if r == "disabled" {
		r = s.machine.AdoptedRole()
	}
	return r != "active" || s.gateWait
}

// vmacSpeakLocked is the macvlans of the instances keepalived says this box is master of, sorted, or
// nil with no virtual-MAC instance.
func (s *Subsystem) vmacSpeakLocked() []string {
	if len(s.vmacs) == 0 {
		return nil
	}
	out := []string{}
	inst := s.machine.Instances()
	for id, m := range s.vmacs {
		if inst[id].State == "master" {
			out = append(out, m)
		}
	}
	slices.Sort(out)
	return out
}

// setVMACSpeak gives the firewall the macvlans that may send, when they changed or again is set. A
// box that is not master of an instance sends nothing from its virtual MAC, which the switches would
// otherwise take for the active's (A-3096).
func (s *Subsystem) setVMACSpeak(ctx context.Context, speak []string, again bool) {
	if s.o.Actor == nil {
		return
	}
	if speak == nil {
		// No virtual-MAC instance is left: nothing is written, and a failure of the last write has nothing
		// left to clear it.
		s.mu.Lock()
		s.vmacSpeakErr, s.vmacSpoken = "", nil
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	same := s.vmacSpoken != nil && slices.Equal(s.vmacSpoken, speak)
	s.mu.Unlock()
	if same && !again {
		return
	}
	if err := s.o.Actor.VMACSpeak(ctx, speak); err != nil {
		// Each poll tries again; the log says it once for each new reason, and the alarm holds while
		// it lasts (A-3179).
		s.mu.Lock()
		changed := s.vmacSpeakErr != err.Error()
		s.vmacSpeakErr = err.Error()
		s.mu.Unlock()
		if changed {
			s.o.Log.Error("ha: the virtual-MAC interfaces that may send can't be set", "speak", speak, "err", err)
		}
		return
	}
	s.mu.Lock()
	was := s.vmacSpeakErr
	s.vmacSpoken, s.vmacSpeakErr = speak, ""
	s.mu.Unlock()
	if was != "" {
		s.o.Log.Info("ha: the virtual-MAC interfaces that may send are set again", "speak", speak)
	}
}
