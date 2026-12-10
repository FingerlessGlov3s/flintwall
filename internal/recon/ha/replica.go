package ha

import (
	"context"
	"net"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/ha/replica"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// Replica is the replicator, as the subsystem uses it. It's set once the engine is open, as the
// replicator reads and commits through it.
type Replica interface {
	Peer() role.Peer
	Status() map[string]any
	Promote() int
	Resync() error
	Fingerprint() string
	PeerLinkLocals() []string
	PeerAddrs4() []string
	PeerFreeze() string
	// PeerRunning is the release the peer runs and what its update is doing, and whether its heartbeat is recent.
	PeerRunning() (version, state string, reachable bool)
	RenewCertificate() (string, error)
	PinRotated() string
	// PeerReady is why a planned hand-over to the peer should wait, or empty.
	PeerReady() string
}

// SetReplica gives the subsystem the replicator. The peer's view comes from it from then on.
func (s *Subsystem) SetReplica(r Replica) {
	s.mu.Lock()
	s.replica = r
	s.mu.Unlock()
}

func (s *Subsystem) rep() Replica {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replica
}

// peer is the peer's view: the replicator's when it runs, else the option's.
func (s *Subsystem) peer() role.Peer {
	if r := s.rep(); r != nil {
		return r.Peer()
	}
	return s.o.Peer()
}

// Role is the box's role for ha-role routes: active, or standby for anything else, a fault
// included, so a box that isn't forwarding has its standby routes. Empty with HA off.
func (s *Subsystem) Role() string {
	s.adopt()
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.machine.Role() {
	case "disabled":
		// Before the first commit's config reaches the machine, a keepalived left running says it
		// (A-775), so a core's first pass after a restart keeps the routes the box had.
		return s.machine.AdoptedRole()
	case "active", "standby", "fault", "mixed":
		if s.routeRole != "" {
			return s.routeRole
		}
	}
	switch s.machine.Role() {
	case "active":
		return "active"
	}
	return "standby"
}

// peerLocked is peer for a caller holding s.mu.
func (s *Subsystem) peerLocked() role.Peer {
	if s.replica != nil {
		return s.replica.Peer()
	}
	return s.o.Peer()
}

// PeerHealthText is the peer's alarm summary as /system/health/settings shows it: "not reported" while
// the peer has not been heard from.
func (s *Subsystem) PeerHealthText() string {
	p := s.peer()
	if !p.Reachable {
		return "not reported"
	}
	return p.Health.Text()
}

// LocalView is what this box says about itself in the replicator's heartbeat.
func (s *Subsystem) LocalView() replica.Local {
	checks := s.o.Checks()
	var rids map[string]string
	if s.o.RouterIDs != nil {
		rids = s.o.RouterIDs()
	}
	s.mu.Lock()
	ao := append([]string(nil), s.active...)
	s.mu.Unlock()
	busy := false
	if s.o.ActiveOnlyBusy != nil && len(ao) > 0 {
		busy = s.o.ActiveOnlyBusy(ao)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	by, _ := s.machine.MaintenanceBy()
	l := replica.Local{ActiveOnlyBusy: busy, Role: s.machine.Role(), Priority: s.cfg.Priority, Maintenance: by != "", Checks: checks,
		LastCheckFailover: s.machine.LastCheckFailover(), Versions: s.versions}
	if s.o.Health != nil {
		l.Health = s.o.Health()
	}
	for _, iface := range s.vrrpIfs {
		if ifi, err := net.InterfaceByName(iface); err == nil {
			addrs, _ := ifi.Addrs()
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				switch {
				case !ok:
				case ipn.IP.To4() == nil && ipn.IP.IsLinkLocalUnicast():
					l.LinkLocals = append(l.LinkLocals, ipn.IP.String())
				case ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() && !s.vips[ipn.IP.String()]:
					l.Addrs4 = append(l.Addrs4, ipn.IP.String())
				}
			}
		}
	}
	sort.Strings(l.LinkLocals)
	sort.Strings(l.Addrs4)
	l.Instances, l.RouterIDs = s.instances, rids
	l.Freeze = s.freezeView()
	// Only what the peer can't see for itself. Whether the shared configs agree, the peer reads from its
	// own hash and this box's latest one, which is fresher than this box's last poll: a reason for it
	// here outlived the replication by up to a poll and a heartbeat, and refused a failover the peer
	// already showed in sync (A-3018).
	if !s.machine.IsReady() && s.cfg.ConntrackSync && !s.ctReady {
		l.NotReady = "its connection-state copy has only just started and has not caught up"
	}
	return l
}

// PeerAddrs are the peer's own addresses on its VRRP interfaces, IPv4 and IPv6 link-local, for the
// firewall's vrrp rows. Nothing until the replicator has heard it.
func (s *Subsystem) PeerAddrs() (v4, v6 []string) {
	r := s.rep()
	if r == nil {
		return nil, nil
	}
	return r.PeerAddrs4(), r.PeerLinkLocals()
}

// followPeerAddrs reconciles when the peer's addresses change, so the vrrp rows follow.
func (s *Subsystem) followPeerAddrs(ctx context.Context) {
	v4, v6 := s.PeerAddrs()
	key := strings.Join(v4, ",") + "|" + strings.Join(v6, ",")
	s.mu.Lock()
	changed := key != s.peerAddrs
	s.peerAddrs = key
	s.mu.Unlock()
	if changed && key != "|" && s.o.Reconcile != nil {
		if err := s.o.Reconcile(ctx, "the HA peer's addresses changed"); err != nil {
			s.o.Log.Warn("ha: the vrrp rows can't follow the peer's addresses", "err", err)
		}
	}
}

// pairAction carries out the actions that need the replicator.
func (s *Subsystem) pairAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	r := s.rep()
	if r == nil {
		return nil, recon.Unavailable("E-HA-55", "the replicator isn't running: HA is off, or the core is still starting")
	}
	env := recon.ActionEnvFrom(ctx)
	cand, _ := args["candidate"].(string)
	stage := func(fields map[string]any) (string, error) {
		if cand == "" || env == nil || env.StageSet == nil {
			return "", nil
		}
		if err := env.StageSet(cand, schemaha.Path, "", fields); err != nil {
			return "", err
		}
		return " Staged in candidate " + cand + ": commit it.", nil
	}
	switch name {
	case "pair":
		out := map[string]any{"this-box": r.Fingerprint()}
		fp, _ := args["fingerprint"].(string)
		if fp == "" {
			out["next"] = "Check this fingerprint on the peer, and run pair there with it. Then run pair here with the peer's fingerprint and a candidate."
			return out, nil
		}
		note, err := stage(map[string]any{"peer-certificate": fp})
		if err != nil {
			return nil, err
		}
		out["peer-certificate"] = fp
		out["next"] = "The peer is pinned once peer-certificate is committed." + note
		return out, nil
	case "unpair":
		note, err := stage(map[string]any{"disabled": true})
		if err != nil {
			return nil, err
		}
		return map[string]any{"next": "HA goes off here with disabled=yes, and this box keeps its config as a standalone. Clear peer-certificate in the same commit to remove the pin." + note}, nil
	case "promote-config":
		epoch := r.Promote()
		note, err := stage(map[string]any{"config-role": "primary"})
		if err != nil {
			return nil, err
		}
		return map[string]any{"epoch": epoch, "next": "This box's epoch is now above the old primary's, which can't push to it. Commit config-role=primary here." + note}, nil
	case "resync-config":
		if err := r.Resync(); err != nil {
			return nil, err
		}
		return map[string]any{"next": "The primary's next heartbeat sends its whole shared tree, which this box applies over its own node settings."}, nil
	case "renew-pair-certificate":
		fp, err := r.RenewCertificate()
		if err != nil {
			return nil, err
		}
		return map[string]any{"next-certificate": fp, "next": "The peer pins the new certificate over the pair's channel, then this box uses it. Commit peer-certificate=" + fp + " on the peer once it says so."}, nil
	}
	return nil, recon.ErrNoAction
}
