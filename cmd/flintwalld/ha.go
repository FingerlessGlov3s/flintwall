package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/ha/replica"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon"
	birdrecon "flintwall.org/flintwall/internal/recon/bird"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	haRecon "flintwall.org/flintwall/internal/recon/ha"
	"flintwall.org/flintwall/internal/recon/netdev"
	updaterecon "flintwall.org/flintwall/internal/recon/update"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/store"
)

// engineSource is the replicator's view of this box's config.
type engineSource struct{ e *commit.Engine }

func (s engineSource) Running() (int, *schema.Config) { return s.e.Running() }

// AllocatedIDs are the identity numbers the replicator sends with the shared tree.
func (s engineSource) AllocatedIDs() map[schema.PoolName]map[string]uint32 { return s.e.AllocatedIDs() }

// Settled: no safe mode and no commit waiting for its confirm, so nothing unconfirmed replicates.
func (s engineSource) Settled() bool {
	return s.e.SafeModeStatus() == nil && s.e.ConfirmStatusNow() == nil
}

// engineApplier commits what the primary sent, as its author through the replicator.
type engineApplier struct{ e *commit.Engine }

// AdoptIDs takes the primary's identity numbers before its tree is committed here, waiting for a
// commit in flight.
func (a engineApplier) AdoptIDs(ctx context.Context, ids map[schema.PoolName]map[string]uint32) error {
	return a.e.AdoptIDs(ctx, ids)
}

// The replicator finds AdoptIDs by a type assertion, so a signature that drifts would drop it
// silently: this makes that a build error.
var _ replica.IDAdopter = engineApplier{}

func (a engineApplier) Apply(ctx context.Context, shared *schema.Config, author, message string) error {
	_, err := a.e.ApplyReplica(ctx, commit.Actor{User: author, Via: "replica"}, shared, message)
	return err
}

// engineEnrolments gives the replicator the users' TOTP enrolments. A merge that changed any makes the
// login cache follow at once, as an enrolment made on this box does.
type engineEnrolments struct{ e *commit.Engine }

func (a engineEnrolments) EnrolmentHash() (string, error) { return a.e.EnrolmentHash() }

func (a engineEnrolments) EnrolmentSync() ([]byte, string, error) { return a.e.EnrolmentSync() }

func (a engineEnrolments) MergeEnrolments(ctx context.Context, data []byte) (int, error) {
	n, err := a.e.MergeEnrolments(data)
	if n > 0 {
		if _, rerr := a.e.Reconcile(ctx, "TOTP enrolments taken from the peer"); rerr != nil && err == nil {
			err = rerr
		}
	}
	return n, err
}

var _ replica.Enrolments = engineEnrolments{}

// startReplica runs the pair's replicator once the engine is open, and gives it to the subsystem.
func startReplica(ctx context.Context, root string, reg *schema.Registry, e *commit.Engine, sub *haRecon.Subsystem, log *slog.Logger,
	nftBin string, srv *dhcpd.Subsystem, keySource store.KeySource, upd *updaterecon.Subsystem) {
	dir := filepath.Join(root, "ha")
	// The pair certificate's key is kept under the master key, in a store of the replicator's own,
	// never in the clear (A-789).
	keys, err := store.OpenSecrets(filepath.Join(dir, "keys"), keySource, time.Now)
	if err != nil {
		log.Error("ha: the pair certificate's key store can't be opened, so there's no replicator", "err", err)
		return
	}
	id, err := replica.LoadIdentity(dir, time.Now(), keys)
	if err != nil {
		log.Error("ha: the pair certificate can't be made, so there's no replicator", "err", err)
		return
	}
	local := sub.LocalView
	var peerUpdater replica.PeerUpdater
	if upd != nil {
		peerUpdater = upd
		local = func() replica.Local {
			l := sub.LocalView()
			l.Running, l.UpdateState = upd.RunningVersion(), upd.UpdateState()
			return l
		}
	}
	r := replica.New(replica.Options{Dir: dir, Registry: reg, Identity: id, Keys: keys, Source: engineSource{e}, Applier: engineApplier{e},
		Secrets: e.Secrets(), Enrolments: engineEnrolments{e}, Local: local, Log: log, Updater: peerUpdater})
	sub.SetReplica(r)
	// update-pair's freeze, on this box or the peer, refuses commits (A-654). Its steps are the update
	// flow's: the Driver fetches, sends over the pair's channel, installs and reverts the peer, and installs
	// here last.
	e.SetCommitHold(sub.CommitHold)
	e.SetPeerHealth(sub.PeerHealthText)
	if upd != nil {
		pairEnv := func() *recon.ActionEnv {
			return e.ActionEnv(commit.Actor{User: updaterecon.ByPair, Via: "system", Perms: commit.AllPerms()})
		}
		upd.SetPairEnv(pairEnv)
		upd.SetPairRole(sub.Role)
		sub.SetUpdater(upd.NewPairDriver(pairEnv, r, pairHA{sub, r}))
	}
	// The runtime stream's adapters: the DHCP clients' lease files, the sets rules add to, and the
	// DHCP servers' leases.
	var wan haRecon.WANLeases
	if dhcpSub != nil {
		wan = dhcpSub
	}
	sub.SetStream(r.Runtime, wan, nftBin)
	if srv != nil {
		joinLeases(sub, srv)
	}
	go r.Run(ctx)
}

// joinLeases puts the DHCP servers' lease changes on the runtime stream, which sends them while
// this box is active, and gives Kea the peer's leases as it starts (A-393). A registration is the
// host's to send again, so it stays on its box.
func joinLeases(sub *haRecon.Subsystem, srv *dhcpd.Subsystem) {
	class := func(family int) string {
		if family == 6 {
			return haRecon.ClassLease6
		}
		return haRecon.ClassLease4
	}
	srv.SetHA(func(ev dhcpd.Event) {
		l := ev.Lease
		if l.Type == "registered" {
			return
		}
		if ev.Kind == "dhcp.lease.removed" {
			sub.Publish(class(l.Family), l.Address, nil, time.Time{}, true)
			return
		}
		if b, err := json.Marshal(l); err == nil {
			sub.Publish(class(l.Family), l.Address, b, l.Expires(), false)
		}
	}, func(family int) []dhcpd.Lease {
		var out []dhcpd.Lease
		for _, v := range sub.Held(class(family)) {
			var l dhcpd.Lease
			if json.Unmarshal(v, &l) == nil && l.Family == family {
				out = append(out, l)
			}
		}
		return out
	})
}

// haActor carries out the role machine's steps that belong elsewhere: the gate is the firewall's
// set, the active-only list the managed layer's hold on each row's disabled, role-bound routes and
// OSPF's stub router a reconcile, as BIRD reads the role as it generates (A-397), and graceful
// shutdown BIRD's drain of the active-only BGP sessions about to close (A-359).
type haActor struct {
	nft    string
	engine func() *commit.Engine
	bird   func() *birdrecon.Subsystem
}

func (a *haActor) Gate(ctx context.Context, open bool) error {
	cmd := fmt.Sprintf("flush set inet flintwall %s", nft.GateSet)
	if open {
		cmd = fmt.Sprintf("add element inet flintwall %s { ipv4, ipv6 }", nft.GateSet)
	}
	if out, err := exec.CommandContext(ctx, a.nft, cmd).CombinedOutput(); err != nil {
		return fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// VMACSpeak replaces both speak sets' members, the inet table's and the arp table's, in one
// transaction, so a macvlan that stays speaking is never quiet in between and the two never disagree
// (A-3096, A-3110).
func (a *haActor) VMACSpeak(ctx context.Context, macvlans []string) error {
	cmd := nft.VMACSpeakScript(macvlans)
	if out, err := exec.CommandContext(ctx, a.nft, cmd).CombinedOutput(); err != nil {
		return fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ActiveOnly holds each active-only row disabled through the managed layer on the standby, and lets
// go on the active, so the row's own disabled applies again. It's runtime state, never a commit, and
// each row is its own transaction: one that fails doesn't keep the rest from following the role.
func (a *haActor) ActiveOnly(ctx context.Context, start bool, entries []string) error {
	e := a.engine()
	if e == nil || len(entries) == 0 {
		return nil
	}
	var errs []error
	for _, en := range entries {
		path, name, ok := schemaha.SplitActiveOnly(en)
		if !ok {
			continue
		}
		var v any = true
		if start {
			v = nil
		}
		if _, err := e.ManagedWrite(ctx, commit.Actor{User: "root", Via: "system", Owner: schemaha.ActiveOnlyOwner}, path, name, map[string]any{"disabled": v}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", en, err))
		}
	}
	return errors.Join(errs...)
}

// Routes reconciles, so ha-role routes follow the role the kernel's world now has (A-648).
func (a *haActor) Routes(ctx context.Context, _ bool) error {
	if e := a.engine(); e != nil {
		_, err := e.Reconcile(ctx, "ha role change")
		return err
	}
	return nil
}

// OSPF reconciles, so BIRD's OSPF follows the role: a stub router at the most cost on the standby.
// The routes step before it has usually done so already, and then this pass changes nothing.
func (a *haActor) OSPF(ctx context.Context, stub bool) error {
	if e := a.engine(); e != nil {
		_, err := e.Reconcile(ctx, fmt.Sprintf("ha role change: OSPF stub router %v", stub))
		return err
	}
	return nil
}

// GracefulShutdown drains the active-only BGP peers before a planned give-up stops them.
func (a *haActor) GracefulShutdown(ctx context.Context, activeOnly []string) error {
	b, e := a.bird(), a.engine()
	if b == nil || e == nil {
		return nil
	}
	_, err := b.Drain(ctx, activeOnly, func(ctx context.Context) error {
		_, err := e.Reconcile(ctx, "ha failover: BGP graceful shutdown")
		return err
	})
	return err
}

func newHA(root, runDir, stateDir, keepalived, conntrackd, nftBin string, kernel func() *netdev.Kernel, engine func() *commit.Engine,
	bird func() *birdrecon.Subsystem, activeOnlyBusy func([]string) bool) *haRecon.Subsystem {
	return haRecon.New(haRecon.Options{
		Dir: filepath.Join(root, "ha"), StateDir: stateDir, RunDir: runDir, Keepalived: keepalived, Conntrackd: conntrackd,
		Exec: func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(out), err
		},
		Actor:          &haActor{nft: nftBin, engine: engine, bird: bird},
		Announce:       haRecon.AnnounceVIPs,
		JoinGroup:      haRecon.JoinVRRPGroup,
		ActiveOnlyBusy: activeOnlyBusy,
		Health: func() role.PeerHealth {
			e := engine()
			if e == nil {
				return role.PeerHealth{}
			}
			c := e.AlarmCounts()
			return role.PeerHealth{Highest: c.Highest, Critical: c.Critical, Error: c.Error, Warning: c.Warning, Info: c.Info}
		},
		InFailsafe: func() bool {
			e := engine()
			return e != nil && e.InFailsafe()
		},
		Reconcile: func(ctx context.Context, cause string) error {
			if e := engine(); e != nil {
				_, err := e.Reconcile(ctx, cause)
				return err
			}
			return nil
		},
		Checks: func() map[string]role.CheckState {
			out := map[string]role.CheckState{}
			if k := kernel(); k != nil {
				for id, st := range k.CheckStates() {
					out[id] = role.CheckState(st)
				}
			}
			return out
		},
		RouterIDs: func() map[string]string {
			if b := bird(); b != nil {
				return b.ActiveOnlyRouterIDs()
			}
			return nil
		},
	})
}

// kernelLinkLocals is each interface's IPv6 link-local addresses as the kernel lists them, for
// BIRD's preferred addresses beside an HA VIP.
func kernelLinkLocals() map[string][]string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := map[string][]string{}
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsLinkLocalUnicast() {
				out[i.Name] = append(out[i.Name], n.IP.String())
			}
		}
	}
	return out
}

// pairHA is update-pair's view of the pair's health (updaterecon.PairHA), from the role machine and
// the replicator.
type pairHA struct {
	sub *haRecon.Subsystem
	r   *replica.Replicator
}

func (p pairHA) inSync() bool { return p.r.Status()["config-in-sync"] == "true" }

// Ready implements updaterecon.PairHA.
func (p pairHA) Ready() error {
	peer := p.r.Peer()
	switch {
	case p.sub.Role() != "active":
		return errors.New("this box is not the active: run update-pair on the active")
	case !peer.Reachable:
		return errors.New("the peer is not answering on the sync link")
	case peer.Role != "standby":
		return fmt.Errorf("the peer is %s, not the standby", peer.Role)
	case peer.Maintenance:
		return errors.New("the peer is held in maintenance")
	case !p.inSync():
		return errors.New("the config is not in sync with the peer yet")

	case peer.ClockSkew > 5*time.Second || peer.ClockSkew < -5*time.Second:
		return fmt.Errorf("the peer's clock is %s from this box's", peer.ClockSkew.Round(time.Second))
	}
	for name, st := range peer.Checks {
		if st == role.Down {
			return fmt.Errorf("the peer's check %s is down", name)
		}
	}
	// The pair is in sync now: what the peer holds is what a later step compares against (A-4091).
	p.r.MarkAgreed()
	return nil
}

// SelfActive implements updaterecon.PairHA.
func (p pairHA) SelfActive() bool { return p.sub.Role() == "active" }

// PeerStandbySynced implements updaterecon.PairHA.
func (p pairHA) PeerStandbySynced() bool {
	peer := p.r.Peer()
	if !peer.Reachable || peer.Role != "standby" {
		return false
	}
	if p.inSync() {
		return true
	}
	ok, _ := p.r.PeerTreeUnchanged()
	return ok
}

// PeerSyncNote implements updaterecon.SyncNoter: what the step record says when the peer counted as in
// sync because its tree has not changed (A-4091).
func (p pairHA) PeerSyncNote() string {
	if p.inSync() {
		return ""
	}
	_, note := p.r.PeerTreeUnchanged()
	return note
}

// PeerActiveHealthy implements updaterecon.PairHA.
func (p pairHA) PeerActiveHealthy() bool {
	peer := p.r.Peer()
	if !peer.Reachable || peer.Role != "active" {
		return false
	}
	for _, st := range peer.Checks {
		if st == role.Down {
			return false
		}
	}
	return true
}
