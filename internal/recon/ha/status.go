package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/conntrackd"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// The maintenance hold survives a reboot, on the state dataset.
type maintenanceFile struct {
	By    string    `json:"by"`
	Since time.Time `json:"since"`
}

func (s *Subsystem) maintenancePath() string { return filepath.Join(s.o.Dir, "maintenance.json") }

func (s *Subsystem) loadMaintenance() (string, time.Time, bool) {
	data, err := os.ReadFile(s.maintenancePath())
	if err != nil {
		return "", time.Time{}, false
	}
	var m maintenanceFile
	if json.Unmarshal(data, &m) != nil || m.By == "" {
		return "", time.Time{}, false
	}
	return m.By, m.Since, true
}

func (s *Subsystem) saveMaintenance() error {
	by, since := s.machine.MaintenanceBy()
	if by == "" {
		err := os.Remove(s.maintenancePath())
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		return err
	}
	data, _ := json.Marshal(maintenanceFile{By: by, Since: since})
	return writeFile(s.maintenancePath(), data, 0o600)
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{schemaha.StatusPath, schemaha.VRRPPath}
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	s.adopt()
	ctPID := s.conntrackdDaemon().PID()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchConntrackdLocked(ctPID)
	now := s.o.Now()
	if row.Path() == schemaha.VRRPPath {
		i, ok := s.machine.Instances()[row.ID]
		if !ok {
			return map[string]any{"state": "not-running"}, nil
		}
		out := map[string]any{"state": i.State, "effective-priority": i.Priority, "transitions": i.Transitions,
			"fault-reason": i.Reason, "vip": vipStatus(row)}
		if m := schemaha.VMAC(row); m != "" {
			out["vmac-interface"] = vmacStatus(m)
			out["vmac-group"] = s.groupStatusLocked()
		}
		if !i.LastTransition.IsZero() {
			out["last-transition"] = i.LastTransition.UTC().Format(time.RFC3339)
		}
		return out, nil
	}
	e := row.Effective()
	g := e.Rows(schemaha.Path)[0]
	if g.Get("disabled").Bool() {
		return map[string]any{"role": "disabled"}, nil
	}
	peer := s.peerLocked()
	out := map[string]any{
		"role":                  s.machine.Role(),
		"config-role":           g.Get("config-role").Str(),
		"peer-state":            peerState(peer),
		"peer-role":             peer.Role,
		"hold-down-remaining":   int64(s.machine.HoldDownRemaining(now) / time.Second),
		"failover-held":         fmt.Sprint(s.machine.FailoverHeld()),
		"split-brain-suspected": fmt.Sprint(s.machine.SplitBrainSuspected()),
		"keepalived-state":      s.daemonState("keepalived", s.keepalivedDaemon(false).PID() != 0) + s.adoptionText(),
		"conntrackd-state":      s.ctStateText(ctPID != 0),
		"sync-mode":             e.Rows(schemaha.SyncPath)[0].Get("sync-mode").Str(),
		"takeover-steps":        s.stepLines(),
	}
	if by, since := s.machine.MaintenanceBy(); by != "" {
		out["maintenance"] = fmt.Sprintf("this box, by %s since %s", by, since.UTC().Format(time.RFC3339))
	} else if peer.Maintenance {
		out["maintenance"] = "the peer"
	} else {
		out["maintenance"] = "none"
	}
	var checks []string
	for name, st := range s.o.Checks() {
		checks = append(checks, name+": "+string(st))
	}
	sort.Strings(checks)
	out["track-check-state"] = nonNil(checks)
	var peerChecks []string
	for name, st := range peer.Checks {
		peerChecks = append(peerChecks, name+": "+string(st))
	}
	sort.Strings(peerChecks)
	out["peer-track-check-state"] = nonNil(peerChecks)
	if peer.Reachable {
		out["clock-skew"] = fmt.Sprint(peer.ClockSkew.Milliseconds())
	} else {
		out["clock-skew"] = "unknown"
	}
	if s.commit.At.IsZero() {
		out["takeover-last-commit"] = "none since the core started"
	} else {
		out["takeover-last-commit"] = fmt.Sprintf("%s: committed %s of %s in the external cache: %s", s.commit.At.UTC().Format(time.RFC3339),
			count(s.commit.Committed), count(s.commit.ExternalBefore), s.commit.Result)
		out["takeover-last-duration"] = s.commit.TakeoverDuration.String()
	}
	// conntrackd's tool and the replicator are asked without the lock held: a tool that is slow to answer
	// must not hold up every build of the effective config, which waits on this lock.
	if d := s.cfg; d.ConntrackSync {
		s.mu.Unlock()
		cache := s.conntrackctl(ctx, "-s", "cache")
		in, ex := conntrackd.CacheEntries(cache)
		// A cache that could not be read is left out, never -1.
		if in >= 0 {
			out["sync-internal-entries"] = in
		}
		if ex >= 0 {
			out["sync-external-entries"] = ex
		}
		if n := conntrackd.Errors(s.conntrackctl(ctx, "-s", "network")); n >= 0 {
			out["sync-network"] = fmt.Sprintf("%d errors", n)
		} else {
			out["sync-network"] = "unknown"
		}
		if v, ok := conntrackd.ParseStats(s.conntrackctl(ctx, "-s", "runtime")).Get("netlink stats", "netlink overrun"); ok {
			out["sync-overruns"] = fmt.Sprint(v)
		}
		s.mu.Lock()
	}
	// The replicator's part. Until it runs, these say so rather than guess.
	for _, f := range []string{"config-sequence", "peer-config-sequence", "replication-lag", "config-in-sync", "config-epoch", "sync-blocked", "totp-sync", "diverged", "schema-version", "peer-schema-version", "pair-certificate-expiry", "peer-certificate-expiry", "peer-keepalived-version", "peer-conntrackd-version"} {
		out[f] = "unknown: the replicator isn't running"
	}
	if rep := s.replica; rep != nil {
		s.mu.Unlock()
		st := rep.Status()
		s.mu.Lock()
		for k, v := range st {
			out[k] = v
		}
	}
	out["update-state"] = s.updateStateLocked()
	out["takeover-ready"] = fmt.Sprintf("%v: conntrackd resynced %v, config in sync %v", s.machine.IsReady(), s.ctReady, out["config-in-sync"])
	for _, d := range []string{"keepalived", "conntrackd"} {
		out[d+"-version"] = s.versions[d]
	}
	if w := g.Get("witness").Str(); w != "" {
		out["witness-state"] = string(s.o.Checks()[w])
	}
	var ao []string
	for _, a := range s.active {
		st := "held"
		if s.machine.Role() == "active" {
			st = "running"
		}
		ao = append(ao, a+": "+st)
	}
	out["active-only-state"] = nonNil(ao)
	if tr := role.TrackReasons(s.machine.Track()); len(tr) > 0 {
		out["failover-held"] = fmt.Sprintf("%v: track file holds %s", s.machine.FailoverHeld(), strings.Join(tr, ", "))
		if s.trackHeld != nil {
			// The track file isn't failed yet: runPlanned holds it through the graceful shutdown (A-2650).
			out["failover-held"] = fmt.Sprintf("%v: track file will hold %s once the graceful shutdown and the give-up end", s.machine.FailoverHeld(), strings.Join(tr, ", "))
		}
	}
	return out, nil
}

func count(n int64) string {
	if n < 0 {
		return "unknown"
	}
	return fmt.Sprint(n)
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func peerState(p role.Peer) string {
	if p.Reachable {
		return "up"
	}
	return "unreachable-on-sync"
}

func (s *Subsystem) daemonState(name string, running bool) string {
	st := "stopped"
	if running {
		st = "running"
	}
	return fmt.Sprintf("%s, %d restarts since the core started", st, s.restarts[name])
}

func (s *Subsystem) stepLines() []string {
	out := []string{}
	for _, r := range s.steps {
		l := fmt.Sprintf("%s %s %s", r.At.UTC().Format(time.RFC3339Nano), r.Step, r.Took)
		if r.Err != "" {
			l += ": " + r.Err
		}
		out = append(out, l)
	}
	return out
}

// groupStatusLocked says whether this box holds the VRRP group on the parent of the virtual-MAC interfaces:
// "joined", or why not.
func (s *Subsystem) groupStatusLocked() string {
	if s.groupErr != "" {
		return "can't be joined: " + s.groupErr
	}
	return "joined"
}

// vmacStatus names the macvlan keepalived made and its virtual MAC, from the kernel, or says it is
// not there.
func vmacStatus(name string) string {
	if mac := kernelMAC(name); mac != "" {
		return name + " (" + mac + ")"
	}
	return name + " (not there yet)"
}

// vipStatus is each VIP and whether the kernel has it, with its flags.
func vipStatus(row schema.EffRow) []string {
	var out []string
	have := kernelAddrs(schemaha.VIPInterface(row))
	for _, f := range []string{"virtual-address", "virtual-address-extra"} {
		for _, it := range row.Get(f).Items() {
			a := it.Str()
			if i := strings.Index(a, "/"); i > 0 {
				a = a[:i]
			}
			flags, ok := have[a]
			switch {
			case !ok:
				out = append(out, a+": absent")
			case flags != "":
				out = append(out, a+": present, "+flags)
			default:
				out = append(out, a+": present")
			}
		}
	}
	return nonNil(out)
}

// Alerts implements recon.Alerter.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(State)
	if !ok || d.Model.Keepalived == "" {
		return nil
	}
	ctPID := s.conntrackdDaemon().PID()
	// The peer's view takes the lock itself, so it is read before this holds it.
	pr := s.peer()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchConntrackdLocked(ctPID)
	var out []recon.Alert
	if s.keepalivedDaemon(false).PID() == 0 {
		out = append(out, recon.Alert{Kind: "ha-keepalived-not-running", Detail: "keepalived isn't running, so this box can't take over"})
	}
	if d.Model.Conntrackd != "" && ctPID == 0 {
		detail := "conntrackd isn't running, so a failover loses every connection"
		if s.ct.exits > 0 {
			detail += fmt.Sprintf(": it failed %d times since the core started, the last at %s", s.ct.exits, s.ct.last)
		}
		if h := s.ctHoldLocked(); h != "" {
			detail += "; " + h
		}
		out = append(out, recon.Alert{Kind: "ha-conntrackd-not-running", Detail: detail})
	} else if d.Model.Conntrackd != "" && s.ct.fails > 1 {
		// Up now, but it has failed more than once in a row and hasn't stayed up long enough since.
		out = append(out, recon.Alert{Kind: "ha-conntrackd-restarting", Detail: fmt.Sprintf("conntrackd keeps ending: %d failures in a row, the last at %s; each restart resyncs its caches", s.ct.fails, s.ct.last)})
	}
	// The peer's own alarms, which this box's operator cannot see otherwise (A-1506).
	if pr.Reachable && pr.Health.NeedsAttention() {
		out = append(out, recon.Alert{Kind: "ha-peer-health", Severity: pr.Health.Highest,
			Detail: "the peer has " + pr.Health.Text() + ": look at /system/health on it"})
	}
	if s.machine.SplitBrainSuspected() {
		out = append(out, recon.Alert{Kind: "ha-split-brain", Detail: "both boxes say they're active"})
	}
	if s.machine.Role() == "mixed" {
		out = append(out, recon.Alert{Kind: "ha-mixed", Detail: "instances disagree about the role"})
	}
	if by, _ := s.machine.MaintenanceBy(); by != "" {
		out = append(out, recon.Alert{Kind: "ha-maintenance", Detail: "this box is held in maintenance by " + by})
	}
	if tr := role.TrackReasons(s.machine.Track()); len(tr) > 0 {
		out = append(out, recon.Alert{Kind: "ha-held", Detail: "this box is held out of the active role: " + strings.Join(tr, ", ")})
	}
	if s.replica != nil {
		// A pair on two releases, from the peer's heartbeat, and not while update-pair runs, which is
		// on two releases by design.
		if pv, _, ok := s.replica.PeerRunning(); ok && pv != "" && s.upd.D != nil && !s.upd.IsRunning() {
			if mine := s.upd.D.Version(); mine != "" && mine != pv {
				out = append(out, recon.Alert{Kind: "ha-mixed-versions", Detail: "the peer runs " + pv + " and this box " + mine + ". Revert the box that is on the newer release (or install the newer one on the other with ack=pair): update-pair does not run on a pair that is already on two"})
			}
		}
		st := s.replica.Status()
		if m, _ := st["instance-mismatch"].(string); m != "" {
			out = append(out, recon.Alert{Kind: "ha-instance-mismatch", Detail: m})
		}
		if b, _ := st["sync-blocked"].(string); b != "" {
			out = append(out, recon.Alert{Kind: "ha-sync-blocked", Detail: b})
		}
		if d, _ := st["diverged"].(string); d != "" {
			out = append(out, recon.Alert{Kind: "ha-diverged", Detail: d})
		}
		if p := s.replica.PinRotated(); p != "" {
			out = append(out, recon.Alert{Kind: "ha-pin-rotated", Detail: p})
		}
		// 30 days before the pair certificate ends (settings/ha.md, renew-pair-certificate).
		if e, _ := st["pair-certificate-expiry"].(string); e != "" {
			if at, err := time.Parse(time.RFC3339, e); err == nil && at.Sub(s.o.Now()) < 30*24*time.Hour {
				// The end is advice: the channel trusts the pinned fingerprint and does not stop at the date,
				// so a pair is never cut off by a certificate going out of date (A-3446).
				detail := "the pair certificate ends " + e + ": run renew-pair-certificate"
				if !at.After(s.o.Now()) {
					detail = "the pair certificate ended " + e + ": the link still works, as it trusts the pinned fingerprint and not the date, but run renew-pair-certificate"
				}
				out = append(out, recon.Alert{Kind: "ha-pair-certificate-expiring", Detail: detail})
			}
		}
	}
	if s.vmacSpeakErr != "" {
		out = append(out, recon.Alert{Kind: "ha-vmac-speak", Detail: "the virtual-MAC interfaces this box may send from can't be set, so as master of an instance it answers no ARP or neighbour solicitation for its virtual addresses: " + s.vmacSpeakErr})
	}
	if s.groupErr != "" {
		out = append(out, recon.Alert{Kind: "ha-vmac-group", Detail: "this box can't join the VRRP group on the parent of a virtual-MAC interface, so a switch that follows group memberships may stop sending it the peer's adverts and let it take the active role beside the peer: " + s.groupErr})
	}
	if !s.peerLocked().Reachable {
		out = append(out, recon.Alert{Kind: "ha-sync-link-down", Detail: "the peer can't be reached on the sync link: state and config replication have stopped"})
	}
	if c := s.commit; !c.At.IsZero() && c.Committed >= 0 && c.ExternalBefore > 0 {
		if diff := c.ExternalBefore - c.Committed; diff*20 > c.ExternalBefore {
			out = append(out, recon.Alert{Kind: "ha-commit-short", Detail: fmt.Sprintf("the last takeover committed %d of %d connections", c.Committed, c.ExternalBefore)})
		}
	}
	return out
}

// peerNotReady is why a planned hand-over to the peer should wait: it is not ready to take over, or its
// config is not this box's. Empty with force, with no replicator, and for a peer not heard from, which
// the machine refuses for its own reason (A-3018).
func (s *Subsystem) peerNotReady(force bool) string {
	if force {
		return ""
	}
	if r := s.rep(); r != nil {
		return r.PeerReady()
	}
	return ""
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{schemaha.Path, schemaha.SyncPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	force, _ := args["force"].(bool)
	now := s.o.Now()
	// Who asked is in the action's environment; no action declares a `by` argument, which a test may still
	// pass.
	by := "operator"
	if env := recon.ActionEnvFrom(ctx); env != nil && env.User != "" {
		by = env.User
	}
	if v, ok := args["by"].(string); ok && v != "" {
		by = v
	}
	switch path + " " + name {
	case schemaha.Path + " failover":
		// The peer as the replicator has it now, not as the last poll did: a peer that has just
		// come out of fault isn't refused for a second (the lab's failback after clear-failover).
		peer := s.peer()
		if why := s.peerNotReady(force); why != "" {
			return nil, refusal(role.ErrRefused{Why: why})
		}
		s.mu.Lock()
		pre := s.machine.PeerView(peer, now)
		held := s.machine.Track()
		steps, err := s.machine.Failover(by, force, now)
		steps = append(pre, steps...)
		s.mu.Unlock()
		if err != nil {
			s.runSteps(ctx, steps) // what the fresher view of the peer called for
			return nil, refusal(err)
		}
		s.runPlanned(ctx, steps, held)
		return map[string]any{"failover": "the peer takes over", "steps": stepNames(steps)}, nil
	case schemaha.Path + " clear-failover":
		s.mu.Lock()
		s.machine.ClearFailover(by, now)
		s.mu.Unlock()
		s.runSteps(ctx, nil)
		return map[string]any{"failover": "cleared"}, nil
	case schemaha.Path + " maintenance":
		peer := s.peer()
		if why := s.peerNotReady(force); why != "" {
			return nil, refusal(role.ErrRefused{Why: why + ", so the takeover would lose what it has not copied"})
		}
		s.mu.Lock()
		pre := s.machine.PeerView(peer, now)
		held := s.machine.Track()
		steps, err := s.machine.Maintenance(by, force, now)
		steps = append(pre, steps...)
		if err == nil {
			err = s.saveMaintenance()
		}
		s.mu.Unlock()
		if err != nil {
			s.runSteps(ctx, steps)
			return nil, refusal(err)
		}
		s.runPlanned(ctx, steps, held)
		return map[string]any{"maintenance": "held by " + by, "steps": stepNames(steps)}, nil
	case schemaha.Path + " clear-maintenance":
		s.mu.Lock()
		s.machine.ClearMaintenance(by, now)
		err := s.saveMaintenance()
		s.mu.Unlock()
		s.runSteps(ctx, nil)
		return map[string]any{"maintenance": "cleared"}, err
	case schemaha.SyncPath + " resync-state":
		return map[string]any{"output": s.conntrackctl(ctx, "-n")}, nil
	case schemaha.SyncPath + " commit-state":
		out, n := s.conntrackCommit(ctx)
		return map[string]any{"output": out, "committed": n}, nil
	case schemaha.SyncPath + " dump-caches":
		return map[string]any{"internal": s.conntrackctl(ctx, "-i", "-x"), "external": s.conntrackctl(ctx, "-e", "-x")}, nil
	case schemaha.SyncPath + " flush-caches":
		if c, _ := args["confirm"].(bool); !c {
			return nil, recon.BadArg("confirm", "E-HA-54", "flush-caches empties both caches, so a failover now loses every connection: confirm=yes to do it")
		}
		return map[string]any{"output": s.conntrackctl(ctx, "-f")}, nil
	case schemaha.Path + " pair", schemaha.Path + " unpair", schemaha.Path + " renew-pair-certificate", schemaha.Path + " promote-config",
		schemaha.Path + " resync-config":
		return s.pairAction(ctx, name, args)
	case schemaha.Path + " update-pair", schemaha.Path + " abort-update":
		return s.updateAction(ctx, name, row, by, args)
	}
	return nil, recon.ErrNoAction
}

// refusal says a role machine's refusal is the state of the pair, not a fault of the box. Anything
// else passes as it is.
func refusal(err error) error {
	var r role.ErrRefused
	if errors.As(err, &r) {
		return recon.Refused("E-HA-57", "%s", err.Error())
	}
	return err
}

func stepNames(steps []role.Step) []string {
	out := []string{}
	for _, s := range steps {
		out = append(out, string(s))
	}
	return out
}
