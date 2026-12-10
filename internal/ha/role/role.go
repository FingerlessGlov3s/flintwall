// Package role is the HA pair's role machine. It's pure: keepalived's FIFO events, the peer's view
// over the sync channel, the box's checks, operators' actions and the clock go in; the steps each
// transition needs, in order, and the value of keepalived's track file come out. The subsystem
// carries the steps out and writes the file (A-641). Nothing here touches the box, so every
// sequence is a unit test.
//
// The orders are settings/ha.md's. Taking over: conntrackd's commit (and expectations'), flush,
// resync and bulk send, the takeover gate opened, role-bound routes, then the active-only list.
// Giving up: the active-only list first, so radvd and the DHCP servers stop while the VIPs are
// still there, role-bound routes, the gate closed, then conntrackd's timers shortened. A planned
// give-up (failover, maintenance, a check, split brain) runs those steps before the track file
// fails, so keepalived removes the VIPs after them. A give-up keepalived decides on its own, a
// higher priority heard, can only run them after.
package role

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Step is one thing the subsystem does, in order.
type Step string

// The steps.
const (
	ConntrackCommit       Step = "conntrackd-commit"        // conntrackd -c
	ConntrackCommitExpect Step = "conntrackd-commit-expect" // conntrackd -c expect
	ConntrackFlush        Step = "conntrackd-flush"         // conntrackd -f
	ConntrackResyncKernel Step = "conntrackd-resync-kernel" // conntrackd -R
	ConntrackBulkSend     Step = "conntrackd-bulk-send"     // conntrackd -B
	ConntrackShorten      Step = "conntrackd-shorten"       // conntrackd -t
	ConntrackRequest      Step = "conntrackd-request"       // conntrackd -n
	GateOpen              Step = "gate-open"
	GateClose             Step = "gate-close"
	RoutesActive          Step = "routes-active"  // install ha-role=active routes, remove standby ones
	RoutesStandby         Step = "routes-standby" // the other way round
	ActiveOnlyStart       Step = "active-only-start"
	ActiveOnlyStop        Step = "active-only-stop"
	GracefulShutdown      Step = "graceful-shutdown" // A-359, before a planned failover
	OSPFStub              Step = "ospf-stub"         // A-397: advertise as a stub router while standby
	OSPFNormal            Step = "ospf-normal"
	Reload                Step = "keepalived-reload" // HoldPreempt changed
)

// Config is what the machine needs from config. The subsystem fills it from the effective config.
type Config struct {
	ConntrackSync    bool
	ExpectationSync  bool
	HoldDown         time.Duration
	SplitBrainHold   time.Duration
	SplitBrainSettle time.Duration // how long one master must stand before a split's hold clears itself; 0 keeps the hold
	SplitBrainAction string        // fault-lower or alarm-only
	Witness          string        // a check's name, empty for none
	ClockSkewWarn    time.Duration
	Preempt          bool // any instance has preempt=yes
	Priority         int  // this box's priority on its first instance, for split brain
	Primary          bool // config-role=primary: the tie-break when priorities are equal
	// SyncLocal and SyncPeer are the two boxes' sync addresses, the last tie-break: when priority and
	// config role are the same on both boxes, the one with the higher sync address faults. They differ
	// by construction, so exactly one box does (S-12).
	SyncLocal, SyncPeer string
	Checks              []TrackedCheck // what the instances track, by name
	Instances           []string       // the instances' row ids keepalived runs
	// Keys are each instance's identity as keepalived matches it across a reload, by row id: its
	// interface, VRID and family. keepalived keeps an instance's state when its name changes and its key
	// doesn't, and says nothing on the FIFO (A-2210). Nil carries nothing.
	Keys map[string]string
}

// TrackedCheck is one check an instance tracks.
type TrackedCheck struct {
	Name     string
	Absolute bool // track-check-mode=absolute on some instance that tracks it
}

// CheckState is a check's state: up, down or not-applicable.
type CheckState string

// The states.
const (
	Up            CheckState = "up"
	Down          CheckState = "down"
	NotApplicable CheckState = "not-applicable"
	Unknown       CheckState = "unknown"
)

// Peer is what the peer says over the sync channel, in its hello and heartbeats. Reachable false
// means the channel is down, and the rest is stale.
type Peer struct {
	Reachable   bool
	Role        string // active, standby, fault, mixed, disabled
	Priority    int
	ConfigRole  string // primary or secondary, as the peer's heartbeat says; empty from an older build
	Maintenance bool
	// ActiveOnlyBusy is the peer saying it still has an active-only container running or stopping.
	ActiveOnlyBusy bool
	Checks         map[string]CheckState
	// LastCheckFailover is when the peer last failed over because of a check, for hold-down.
	LastCheckFailover time.Time
	ClockSkew         time.Duration
	// Health is the peer's alarm summary from its heartbeat (A-1506).
	Health PeerHealth
}

// PeerHealth is a box's highest unacknowledged alarm severity and its counts, as a heartbeat carries them.
type PeerHealth struct {
	Highest  string `json:"highest,omitempty"` // none, info, warning, error or critical
	Critical int    `json:"critical,omitempty"`
	Error    int    `json:"error,omitempty"`
	Warning  int    `json:"warning,omitempty"`
	Info     int    `json:"info,omitempty"`
}

// Text is the summary as /system/health/settings shows it.
func (h PeerHealth) Text() string {
	if h.Highest == "" {
		return "not reported"
	}
	return fmt.Sprintf("%s (%d critical, %d error, %d warning, %d info)", h.Highest, h.Critical, h.Error, h.Warning, h.Info)
}

// NeedsAttention says the peer has an error or a critical alarm, which the operator of this box would
// not otherwise see.
func (h PeerHealth) NeedsAttention() bool { return h.Highest == "error" || h.Highest == "critical" }

// Instance is one instance's state as keepalived last said.
type Instance struct {
	State          string // init until the first event
	Priority       int
	LastTransition time.Time
	Reason         string
	Transitions    int
}

// Machine is the role machine.
type Machine struct {
	cfg  Config
	inst map[string]*Instance
	role string
	gate bool // open
	// earlyGiveUp says the give-up steps ran because the track file went non-zero, with the role
	// still active: keepalived has not yet faulted the instances.
	earlyGiveUp bool

	peer   Peer
	checks map[string]CheckState
	ready  bool // takeover-ready, from the subsystem

	maintenance       string // who, empty for none
	maintenanceSince  time.Time
	failoverHeld      bool
	checkFault        bool
	heldKey           string // the checks down when a failover held back by hold-down was last recorded
	lastCheckFailover time.Time
	splitSince        time.Time
	splitFault        bool
	splitRecorded     bool      // this split is in the history: said once for each split
	splitAgreeSince   time.Time // the peer reachable and active, this box faulted by the split: since when
	splitHealedAt     time.Time // when the hold last cleared itself, for the back-off
	splitSettleMult   int       // doubles each time a cleared hold is followed by another split soon after
	isolated          bool
	// failsafe is the core in its failsafe state: its table forwards nothing and takes in no advert, so
	// every instance faults for as long as it stands (A-3948).
	failsafe    bool
	holdPreempt bool
	adopted     map[string]string // states adopted for instances not configured yet
	joining     map[string]bool   // instances run outside the sync group until they join it
	renamed     map[string]string // an old row id to the new one keepalived carried its instance to (A-2210)

	Log []Record // what happened, newest last, for status and the ha log topic
	// OnRecord, when set, is called with each record as it is made, so the subsystem can log it.
	OnRecord func(Record)
}

// Record is one thing that happened.
type Record struct {
	At     time.Time
	Event  string
	Detail string
}

// New starts a machine: every instance in init, the gate closed, as on a standby.
func New(cfg Config) *Machine {
	m := &Machine{cfg: cfg, inst: map[string]*Instance{}, role: "disabled", checks: map[string]CheckState{}}
	m.Configure(cfg, time.Time{})
	m.Log = nil
	return m
}

// Configure takes new config, keeping what's known about instances still there, and returns the
// steps a role change it causes needs, the same as an event's (A-811). An instance added on an
// active box is init until keepalived reports it, and init beside masters keeps the box active, so
// adding one changes nothing until it reports. An instance removed from a mixed box whose others
// are master makes it active, with the takeover's steps. An instance that was adopted before it was
// configured (Adopt) starts in the state keepalived had, and that runs no steps: nothing changed on
// the box. Neither does HA turned off, the role disabled: there's no gate or role to follow.
func (m *Machine) Configure(cfg Config, now time.Time) []Step {
	oldKeys := m.cfg.Keys
	m.cfg = cfg
	// The instances going, by keepalived's key: one coming with the same key is the same instance to
	// keepalived, renamed (A-2210).
	going := map[string]string{}
	for id := range m.inst {
		if !slices.Contains(cfg.Instances, id) && oldKeys[id] != "" {
			going[oldKeys[id]] = id
		}
	}
	adoptedNow := false
	for _, id := range cfg.Instances {
		if m.inst[id] == nil {
			m.inst[id] = &Instance{State: "init", Priority: -1}
			if st, ok := m.adopted[id]; ok {
				m.inst[id].State = st
				adoptedNow = true
			} else if old, ok := going[cfg.Keys[id]]; ok && cfg.Keys[id] != "" {
				*m.inst[id] = *m.inst[old]
				if m.joining[old] {
					m.joining[id] = true
				}
				if m.renamed == nil {
					m.renamed = map[string]string{}
				}
				for from, to := range m.renamed {
					if to == old {
						m.renamed[from] = id
					}
				}
				m.renamed[old] = id
				m.record(now, "renamed", fmt.Sprintf("%s is now %s, %s as keepalived keeps it", old, id, m.inst[id].State))
			}
		}
		delete(m.adopted, id)
		delete(m.renamed, id)
	}
	for id := range m.inst {
		if !slices.Contains(cfg.Instances, id) {
			delete(m.inst, id)
			delete(m.joining, id)
		}
	}
	for from, to := range m.renamed {
		if m.inst[to] == nil {
			delete(m.renamed, from)
		}
	}
	if adoptedNow || m.derive() == "disabled" {
		before := m.role
		m.role = m.derive()
		if adoptedNow {
			m.gate = m.role == "active"
		}
		if before != m.role {
			m.record(now, "role", before+" -> "+m.role+": config, no steps")
		}
		return nil
	}
	return m.settle(now, "config")
}

// SetJoining names the instances keepalived runs outside the sync group for now, by row id: ones
// added to a running keepalived, which would otherwise take the whole group through backup as they
// start (keepalived 2.4.3, the lab, A-811). Their states don't count towards the role until they
// join. Clearing them derives the role again with them in, with the steps that needs: one that
// joined disagreeing with the rest makes the box mixed, as keepalived's group will then say.
func (m *Machine) SetJoining(ids []string, now time.Time) []Step {
	m.joining = map[string]bool{}
	for _, id := range ids {
		if m.inst[id] != nil {
			m.joining[id] = true
		}
	}
	if len(ids) > 0 {
		m.record(now, "joining", strings.Join(ids, ", "))
		return m.settle(now, "instances added outside the sync group")
	}
	return m.settle(now, "instances joined the sync group")
}

// RenamedFrom is the row ids an instance ran under before a rename keepalived carries it across,
// none for an instance that wasn't renamed (A-2210).
func (m *Machine) RenamedFrom(id string) []string {
	var out []string
	for from, to := range m.renamed {
		if to == id {
			out = append(out, from)
		}
	}
	sort.Strings(out)
	return out
}

// Joining reports whether an instance runs outside the sync group for now.
func (m *Machine) Joining(id string) bool { return m.joining[id] }

func (m *Machine) record(now time.Time, ev, detail string) {
	m.Log = append(m.Log, Record{At: now, Event: ev, Detail: detail})
	if m.OnRecord != nil {
		m.OnRecord(m.Log[len(m.Log)-1])
	}
	if len(m.Log) > 200 {
		m.Log = m.Log[len(m.Log)-200:]
	}
}

// derive is the role from the instances. An active box stays active while every instance is
// master or hasn't reported yet (init): one just added has said nothing that changes the role, and
// keepalived's sync group takes it to master beside the others (A-811).
func (m *Machine) derive() string {
	if len(m.inst) == 0 {
		return "disabled"
	}
	counts := map[string]int{}
	n := 0
	for id, i := range m.inst {
		// An instance joining the sync group runs outside it, and its own election says nothing
		// about the box's role until it has joined (A-811). Unless every instance is joining.
		if m.joining[id] && len(m.joining) < len(m.inst) {
			continue
		}
		counts[i.State]++
		n++
	}
	switch {
	case counts["master"] == n:
		return "active"
	case m.role == "active" && counts["master"]+counts["init"] == n:
		return "active"
	case counts["fault"] > 0:
		return "fault"
	case counts["backup"]+counts["init"] == n:
		// Every instance backup, or not reported yet: an instance added on a standby is no change.
		return "standby"
	}
	return "mixed"
}

// Role is the box's role.
func (m *Machine) Role() string { return m.role }

// Adopt takes the states a keepalived left running by an earlier run of the core has, by row id,
// as read from its own dump (A-775): no transition happened, so no steps run. The role, and the
// gate with it, become what those states say, so the next assertion of the gate and the active-only
// list keeps what the box was doing. An instance not configured yet keeps its state until it is.
func (m *Machine) Adopt(states map[string]string, now time.Time) {
	if m.adopted == nil {
		m.adopted = map[string]string{}
	}
	for id, st := range states {
		if i := m.inst[id]; i != nil {
			if i.State == "init" {
				i.State = st
			}
			continue
		}
		m.adopted[id] = st
	}
	before := m.role
	m.role = m.derive()
	m.gate = m.role == "active"
	m.record(now, "adopted", fmt.Sprintf("keepalived's states as it was running: %v; role %s -> %s", states, before, m.role))
}

// AdoptedRole is the role the adopted states say, before any instance is configured: active when
// every one is master, standby otherwise, "" with none.
func (m *Machine) AdoptedRole() string {
	if len(m.adopted) == 0 {
		return ""
	}
	for _, st := range m.adopted {
		if st != "master" {
			return "standby"
		}
	}
	return "active"
}

// GateOpen reports the takeover gate.
func (m *Machine) GateOpen() bool { return m.gate }

// HoldPreempt reports whether keepalived should be generated with nopreempt everywhere, because
// preempt is on and the box isn't takeover-ready (A-392).
func (m *Machine) HoldPreempt() bool { return m.holdPreempt }

// Event takes one FIFO event for an instance, by row id.
func (m *Machine) Event(id, state string, priority int, priorityChange bool, now time.Time) []Step {
	i := m.inst[id]
	if i == nil && m.inst[m.renamed[id]] != nil {
		// keepalived's word under the name it ran before a reload renamed the instance: the event
		// was written before the reload, or read after the machine had the new name (A-2210).
		id = m.renamed[id]
		i = m.inst[id]
	}
	if i == nil {
		m.record(now, "unknown-instance", id+" "+state)
		return nil
	}
	if priority >= 0 {
		i.Priority = priority
	}
	if priorityChange || i.State == state {
		return nil
	}
	i.State = state
	i.LastTransition = now
	i.Transitions++
	i.Reason = m.reason(state)
	return m.settle(now, "instance "+id+" "+state)
}

// reason says why an instance is in a state, as far as the control plane knows.
func (m *Machine) reason(state string) string {
	if state != "fault" && state != "backup" {
		return ""
	}
	var why []string
	if m.maintenance != "" {
		why = append(why, "maintenance by "+m.maintenance)
	}
	if m.failoverHeld {
		why = append(why, "failover")
	}
	if m.checkFault {
		why = append(why, "check down: "+strings.Join(m.downChecks(), ", "))
	}
	if m.splitFault {
		why = append(why, "split brain, lower priority")
	}
	if m.isolated {
		why = append(why, "isolated: neither the peer nor the witness")
	}
	if m.failsafe {
		why = append(why, "the box is in its failsafe state")
	}
	if len(why) == 0 && state == "fault" {
		return "an interface keepalived tracks"
	}
	return strings.Join(why, "; ")
}

// settle derives the role again and returns the steps the change needs.
func (m *Machine) settle(now time.Time, cause string) []Step {
	before := m.role
	m.role = m.derive()
	if m.role == before {
		return nil
	}
	m.record(now, "role", before+" -> "+m.role+": "+cause)
	m.earlyGiveUp = false
	var steps []Step
	switch {
	case m.role == "active":
		steps = m.takeover()
	case before == "active":
		steps = m.giveUp()
	}
	if m.role == "standby" && m.cfg.ConntrackSync && before != "disabled" {
		steps = append(steps, ConntrackRequest)
	}
	return steps
}

func (m *Machine) takeover() []Step {
	var s []Step
	if m.cfg.ConntrackSync {
		s = append(s, ConntrackCommit)
		if m.cfg.ExpectationSync {
			s = append(s, ConntrackCommitExpect)
		}
		s = append(s, ConntrackFlush, ConntrackResyncKernel, ConntrackBulkSend)
	}
	m.gate = true
	return append(s, GateOpen, RoutesActive, OSPFNormal, ActiveOnlyStart)
}

// giveUp is idempotent: a planned give-up has run it already, and the FIFO's event runs it again.
func (m *Machine) giveUp() []Step {
	s := []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose}
	m.gate = false
	if m.cfg.ConntrackSync {
		s = append(s, ConntrackShorten)
	}
	return s
}

// Checks takes this box's check states.
func (m *Machine) Checks(states map[string]CheckState, now time.Time) []Step {
	m.checks = states
	return m.evaluate(now)
}

// PeerView takes what the peer says.
func (m *Machine) PeerView(p Peer, now time.Time) []Step {
	m.peer = p
	return m.evaluate(now)
}

// Ready takes takeover-ready from the subsystem.
func (m *Machine) Ready(ready bool, now time.Time) []Step {
	m.ready = ready
	return m.evaluate(now)
}

// Tick runs the clock's rules: split brain's hold, hold-down's end.
func (m *Machine) Tick(now time.Time) []Step { return m.evaluate(now) }

func (m *Machine) downChecks() []string {
	var out []string
	for _, c := range m.cfg.Checks {
		if m.checks[c.Name] == Down {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

// HoldDownRemaining is how long until a check may fail the box over again.
func (m *Machine) HoldDownRemaining(now time.Time) time.Duration {
	last := m.lastCheckFailover
	if m.peer.LastCheckFailover.After(last) {
		last = m.peer.LastCheckFailover
	}
	if last.IsZero() {
		return 0
	}
	if r := m.cfg.HoldDown - now.Sub(last); r > 0 {
		return r
	}
	return 0
}

// wantCheckFault is relative health: a check down here, and up or not-applicable on the peer, or
// absolute mode. Both down means neither box faults, so one still serves the LAN.
func (m *Machine) wantCheckFault() bool {
	for _, c := range m.cfg.Checks {
		if m.checks[c.Name] != Down {
			continue
		}
		if c.Absolute {
			return true
		}
		if !m.peer.Reachable {
			continue
		}
		if ps := m.peer.Checks[c.Name]; ps == Up || ps == NotApplicable {
			return true
		}
	}
	return false
}

// evaluate works out the track file's inputs again. A change that fails the track file while the
// box is active runs the give-up steps first, so the VIPs go last.
func (m *Machine) evaluate(now time.Time) []Step {
	before := m.Track()
	var steps []Step

	// Checks, with hold-down: a new check-driven failover waits for it; an existing one clears as
	// soon as the check comes back.
	want := m.wantCheckFault()
	if !want || m.checkFault {
		m.heldKey = ""
	}
	switch {
	case want && !m.checkFault && m.HoldDownRemaining(now) == 0:
		m.checkFault = true
		if m.role == "active" {
			m.lastCheckFailover = now
		}
		m.record(now, "check-fault", strings.Join(m.downChecks(), ", "))
	case want && !m.checkFault:
		// Said once for each set of checks down, not at every evaluation: the poll evaluates four times a
		// second, and a record each time fills the log and pushes the role changes out of the history.
		if key := strings.Join(m.downChecks(), ", "); key != m.heldKey {
			m.heldKey = key
			m.record(now, "check-fault-held", fmt.Sprintf("%s: hold-down has %s left", key, m.HoldDownRemaining(now).Round(time.Second)))
		}
	case !want && m.checkFault:
		m.checkFault = false
		m.record(now, "check-fault-cleared", "")
	}

	// Split brain: both say active for longer than the hold.
	both := m.role == "active" && m.peer.Reachable && m.peer.Role == "active"
	switch {
	case both && m.splitSince.IsZero():
		m.splitSince = now
	case !both && !m.splitFault:
		m.splitSince = time.Time{}
	}
	if !both {
		m.splitRecorded = false
	}
	if both && !m.splitSince.IsZero() && now.Sub(m.splitSince) >= m.cfg.SplitBrainHold && !m.splitFault {
		// Said once for each split, not at every evaluation: the poll evaluates four times a second, and a
		// record each time fills the history with nothing else.
		if !m.splitRecorded {
			m.splitRecorded = true
			m.record(now, "split-brain", fmt.Sprintf("both active for %s", now.Sub(m.splitSince).Round(time.Second)))
		}
		if m.cfg.SplitBrainAction == "fault-lower" && m.lower() {
			m.splitFault = true
			m.splitAgreeSince = time.Time{}
			// A split that comes back soon after the hold cleared itself was not healed: wait twice as
			// long next time, so a cut that VRRP's own view cannot show doesn't flap the lower box.
			if !m.splitHealedAt.IsZero() && now.Sub(m.splitHealedAt) < 10*m.splitSettle() {
				m.splitSettleMult = min(max(m.splitSettleMult, 1)*2, 64)
			} else {
				m.splitSettleMult = 1
			}
		}
	}
	// A healed split (A-391): this box is faulted by the split, the peer is reachable and says it is
	// the one active box, and that has held for the settle time, so the hold lifts by itself.
	if m.splitFault && m.cfg.SplitBrainSettle > 0 && m.peer.Reachable && m.peer.Role == "active" && m.role != "active" {
		if m.splitAgreeSince.IsZero() {
			m.splitAgreeSince = now
		}
		if now.Sub(m.splitAgreeSince) >= m.splitSettle() {
			m.splitFault = false
			m.splitSince = time.Time{}
			m.splitAgreeSince = time.Time{}
			m.splitHealedAt = now
			m.record(now, "split-brain-healed", fmt.Sprintf("one master for %s, the hold is lifted", m.splitSettle().Round(time.Second)))
		}
	} else {
		m.splitAgreeSince = time.Time{}
	}
	if m.splitFault && (!m.peer.Reachable || m.peer.Role != "active") {
		m.splitFault = false
		m.splitSince = time.Time{}
		m.record(now, "split-brain-cleared", "the peer isn't active")
	}

	// The witness: a box that reaches neither the peer, on the sync link or as an advert, nor the
	// witness, faults. Hearing the peer's adverts shows as an instance in backup.
	if m.cfg.Witness != "" {
		hearsPeer := false
		for _, i := range m.inst {
			if i.State == "backup" {
				hearsPeer = true
			}
		}
		iso := !m.peer.Reachable && !hearsPeer && m.checks[m.cfg.Witness] == Down
		if iso != m.isolated {
			m.isolated = iso
			m.record(now, "isolated", fmt.Sprint(iso))
		}
	} else {
		m.isolated = false
	}

	hold := m.cfg.Preempt && !m.ready
	if hold != m.holdPreempt {
		m.holdPreempt = hold
		m.record(now, "preempt-held", fmt.Sprint(hold))
		steps = append(steps, Reload)
	}

	if before == 0 && m.Track() != 0 && m.role == "active" {
		steps = append(m.giveUp(), steps...)
		m.earlyGiveUp = true
	}
	// A hold that lifts before keepalived acted on it (a split that cleared when the peer went out of
	// reach, a witness that came back) leaves a box that is still active and still master with its
	// give-up done: the gate shut, the active-only services stopped, the routes in standby form. No role
	// change follows to undo that, so it is undone here (T-HA-6 found a box master with its gate shut).
	if m.earlyGiveUp && before != 0 && m.Track() == 0 && m.role == "active" {
		m.earlyGiveUp = false
		steps = append(steps, m.takeover()...)
	}
	return steps
}

// splitSettle is the settle time with its back-off.
func (m *Machine) splitSettle() time.Duration {
	d := m.cfg.SplitBrainSettle * time.Duration(max(m.splitSettleMult, 1))
	return min(d, time.Hour)
}

// lower reports whether this box is the one to fault in a split brain: the lower priority, or on
// a tie, the config secondary.
func (m *Machine) lower() bool {
	if m.cfg.Priority != m.peer.Priority {
		return m.cfg.Priority < m.peer.Priority
	}
	// Same priority: the config secondary. When both boxes have the same config role (two secondaries
	// happen around a promotion), or the peer's is not known, the sync addresses decide, so exactly one
	// box faults and not both or neither (S-12).
	if m.peer.ConfigRole == "" || (m.peer.ConfigRole == "primary") != m.cfg.Primary {
		return !m.cfg.Primary
	}
	l, lerr := netip.ParseAddr(m.cfg.SyncLocal)
	p, perr := netip.ParseAddr(m.cfg.SyncPeer)
	if lerr != nil || perr != nil || l == p {
		return !m.cfg.Primary
	}
	return l.Compare(p) > 0
}

// Track is the track file's value: 0 is good, anything else faults every instance through the
// sync group. Each reason has its own bit, so status can say which.
func (m *Machine) Track() int {
	v := 0
	if m.maintenance != "" {
		v |= 1
	}
	if m.failoverHeld {
		v |= 2
	}
	if m.checkFault {
		v |= 4
	}
	if m.splitFault {
		v |= 8
	}
	if m.isolated {
		v |= 16
	}
	if m.failsafe {
		v |= 32
	}
	return v
}

// TrackReasons names the bits of Track.
func TrackReasons(v int) []string {
	var out []string
	for i, n := range []string{"maintenance", "failover", "check", "split-brain", "isolated", "failsafe"} {
		if v&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// ErrRefused is an action refused, with why.
type ErrRefused struct{ Why string }

func (e ErrRefused) Error() string { return e.Why + ". Use force to do it anyway" }

func (m *Machine) peerHealthy() string {
	switch {
	case !m.peer.Reachable:
		return "the peer is unreachable on the sync link"
	case m.peer.Maintenance:
		return "the peer is in maintenance"
	case m.peer.Role == "fault" || m.peer.Role == "disabled":
		return "the peer is " + m.peer.Role
	}
	for _, c := range m.cfg.Checks {
		if m.peer.Checks[c.Name] == Down {
			return "the peer's check " + c.Name + " is down"
		}
	}
	return ""
}

// Failover hands the role to the peer: graceful shutdown, the give-up steps, then the track file
// fails. Refused when the peer couldn't take it, or the clocks are too far apart for WireGuard,
// unless forced.
func (m *Machine) Failover(by string, force bool, now time.Time) ([]Step, error) {
	if !force {
		if why := m.peerHealthy(); why != "" {
			return nil, ErrRefused{why}
		}
		if lim := 10 * m.cfg.ClockSkewWarn; m.cfg.ClockSkewWarn > 0 && abs(m.peer.ClockSkew) > lim {
			return nil, ErrRefused{fmt.Sprintf("the clocks are %s apart, more than %s: WireGuard peers would drop the new active's handshakes", abs(m.peer.ClockSkew), lim)}
		}
	}
	m.record(now, "failover", "by "+by)
	steps := []Step{}
	if m.role == "active" {
		steps = append([]Step{GracefulShutdown}, m.giveUp()...)
	}
	m.failoverHeld = true
	return steps, nil
}

// ClearFailover lets the box take over again.
func (m *Machine) ClearFailover(by string, now time.Time) {
	if m.failoverHeld {
		m.record(now, "failover-cleared", "by "+by)
	}
	m.failoverHeld = false
}

// Maintenance holds the box out of the active role. Refused when the peer is held, unhealthy or
// unreachable, which would leave the LAN with no gateway, unless forced.
func (m *Machine) Maintenance(by string, force bool, now time.Time) ([]Step, error) {
	if !force {
		if why := m.peerHealthy(); why != "" {
			return nil, ErrRefused{why + ", so both boxes would be out"}
		}
	}
	m.record(now, "maintenance", "by "+by)
	var steps []Step
	if m.role == "active" {
		steps = append([]Step{GracefulShutdown}, m.giveUp()...)
	}
	if m.maintenance == "" {
		m.maintenanceSince = now
	}
	m.maintenance = by
	return steps, nil
}

// ClearMaintenance ends the hold.
func (m *Machine) ClearMaintenance(by string, now time.Time) {
	if m.maintenance != "" {
		m.record(now, "maintenance-cleared", "by "+by)
	}
	m.maintenance = ""
}

// SetFailsafe faults every instance through the track file while the core is in its failsafe state,
// and lets go when it leaves (A-3948). It returns no steps: keepalived's fault, read from the FIFO, is
// what moves the role, and the steps that would follow a give-up wait while the state stands, as the
// subsystem holds them (A-4061).
func (m *Machine) SetFailsafe(on bool, now time.Time) {
	if on == m.failsafe {
		return
	}
	m.failsafe = on
	m.record(now, "failsafe", fmt.Sprint(on))
}

// Failsafe reports whether the failsafe state holds the box out.
func (m *Machine) Failsafe() bool { return m.failsafe }

// Restore puts back what survives a reboot: the maintenance hold.
func (m *Machine) Restore(maintenanceBy string, since time.Time) {
	m.maintenance, m.maintenanceSince = maintenanceBy, since
}

// Maintenance reports who holds the box, and since when.
func (m *Machine) MaintenanceBy() (string, time.Time) { return m.maintenance, m.maintenanceSince }

// FailoverHeld reports the failover hold.
func (m *Machine) FailoverHeld() bool { return m.failoverHeld }

// SplitBrainSuspected reports both boxes active, now.
func (m *Machine) SplitBrainSuspected() bool { return !m.splitSince.IsZero() || m.splitFault }

// Instances returns each instance's state, by row id.
func (m *Machine) Instances() map[string]Instance {
	out := map[string]Instance{}
	for id, i := range m.inst {
		out[id] = *i
	}
	return out
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// IsReady reports takeover-ready, as last given.
func (m *Machine) IsReady() bool { return m.ready }

// LastCheckFailover is when this box last failed over because of a check, for the peer's hold-down.
func (m *Machine) LastCheckFailover() time.Time { return m.lastCheckFailover }
