package role

import (
	"errors"
	"slices"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func cfg() Config {
	return Config{ConntrackSync: true, ExpectationSync: true, HoldDown: 300 * time.Second, SplitBrainHold: 5 * time.Second,
		SplitBrainAction: "fault-lower", ClockSkewWarn: time.Second, Priority: 100, Primary: true,
		Checks: []TrackedCheck{{Name: "isp"}}, Instances: []string{"A", "B"}}
}

func healthyPeer(role string) Peer {
	return Peer{Reachable: true, Role: role, Priority: 100, Checks: map[string]CheckState{"isp": Up}}
}

// both sends the same state for both instances and returns the steps of the second.
func both(m *Machine, state string, at time.Time) []Step {
	m.Event("A", state, 100, false, at)
	return m.Event("B", state, 100, false, at)
}

func TestTakeoverOrder(t *testing.T) {
	m := New(cfg())
	if m.Role() != "standby" || m.GateOpen() {
		t.Fatalf("a new machine is %s with the gate open %v", m.Role(), m.GateOpen())
	}
	if s := m.Event("A", "master", 100, false, t0); len(s) != 0 || m.Role() != "mixed" {
		t.Fatalf("one instance master: %v, %s", s, m.Role())
	}
	s := m.Event("B", "master", 100, false, t0)
	want := []Step{ConntrackCommit, ConntrackCommitExpect, ConntrackFlush, ConntrackResyncKernel, ConntrackBulkSend, GateOpen, RoutesActive, OSPFNormal, ActiveOnlyStart}
	if !slices.Equal(s, want) || !m.GateOpen() || m.Role() != "active" {
		t.Fatalf("takeover %v, want %v", s, want)
	}
	// Giving up, as keepalived decides: the active-only list first, then routes, the gate, conntrackd.
	s = m.Event("A", "backup", 100, false, t0)
	want = []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}
	if !slices.Equal(s, want) || m.GateOpen() {
		t.Fatalf("give-up %v, want %v", s, want)
	}
	if s := m.Event("B", "backup", 100, false, t0); !slices.Equal(s, []Step{ConntrackRequest}) {
		t.Fatalf("reaching standby %v", s)
	}
}

func TestNoConntrackSteps(t *testing.T) {
	c := cfg()
	c.ConntrackSync = false
	m := New(c)
	s := both(m, "master", t0)
	for _, st := range s {
		if st == ConntrackCommit || st == ConntrackBulkSend {
			t.Fatalf("conntrack-sync=no ran %v", s)
		}
	}
	if !slices.Contains(s, GateOpen) {
		t.Fatalf("no gate: %v", s)
	}
}

// A priority change alone, and a repeated state, do nothing.
func TestQuietEvents(t *testing.T) {
	m := New(cfg())
	both(m, "master", t0)
	if s := m.Event("A", "master", 90, true, t0); len(s) != 0 {
		t.Fatal(s)
	}
	if s := m.Event("A", "master", 90, false, t0); len(s) != 0 {
		t.Fatal(s)
	}
	if m.Instances()["A"].Priority != 90 {
		t.Fatal("the priority wasn't kept")
	}
	if s := m.Event("Z", "master", 100, false, t0); s != nil {
		t.Fatal("an unknown instance did something")
	}
}

// Relative health: a check down here with the peer's up fails the box over, giving up first; both
// down, nothing; hold-down stops a second check-driven failover.
func TestRelativeHealthAndHoldDown(t *testing.T) {
	m := New(cfg())
	both(m, "master", t0)
	m.PeerView(healthyPeer("standby"), t0)
	if s := m.Checks(map[string]CheckState{"isp": Down}, t0); !slices.Equal(s, []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}) || m.Track() != 4 {
		t.Fatalf("check down with the peer up: %v, track %d", s, m.Track())
	}
	// The control: the peer's check down too, so neither faults.
	m2 := New(cfg())
	both(m2, "master", t0)
	p := healthyPeer("standby")
	p.Checks["isp"] = Down
	m2.PeerView(p, t0)
	if m2.Checks(map[string]CheckState{"isp": Down}, t0); m2.Track() != 0 {
		t.Fatal("both down faulted the box")
	}
	// An unreachable peer is no reason to fail over to it.
	m3 := New(cfg())
	m3.PeerView(Peer{}, t0)
	if m3.Checks(map[string]CheckState{"isp": Down}, t0); m3.Track() != 0 {
		t.Fatal("failed over to an unreachable peer")
	}
	// Absolute mode does.
	c := cfg()
	c.Checks = []TrackedCheck{{Name: "isp", Absolute: true}}
	m4 := New(c)
	if m4.Checks(map[string]CheckState{"isp": Down}, t0); m4.Track() != 4 {
		t.Fatal("absolute didn't fault")
	}

	// Hold-down: m failed over at t0. The check comes back, then the peer fails over to us. Our check
	// going down again within 300 s doesn't fault us.
	m.Checks(map[string]CheckState{"isp": Up}, t0.Add(10*time.Second))
	if m.Track() != 0 {
		t.Fatal("the check came back and the fault stayed")
	}
	both(m, "backup", t0.Add(10*time.Second))
	p = healthyPeer("active")
	p.LastCheckFailover = t0.Add(20 * time.Second)
	m.PeerView(p, t0.Add(20*time.Second))
	both(m, "master", t0.Add(21*time.Second))
	m.PeerView(healthyPeer("standby"), t0.Add(22*time.Second))
	m.peer.LastCheckFailover = t0.Add(20 * time.Second)
	if m.Checks(map[string]CheckState{"isp": Down}, t0.Add(30*time.Second)); m.Track() != 0 {
		t.Fatal("hold-down didn't hold")
	}
	if r := m.HoldDownRemaining(t0.Add(30 * time.Second)); r != 290*time.Second {
		t.Fatalf("remaining %s", r)
	}
	if m.Tick(t0.Add(321 * time.Second)); m.Track() != 4 {
		t.Fatal("after hold-down the check should fault")
	}
}

func TestSplitBrain(t *testing.T) {
	c := cfg()
	c.Priority = 90
	m := New(c)
	both(m, "master", t0)
	p := healthyPeer("active")
	m.PeerView(p, t0)
	if m.Tick(t0.Add(4 * time.Second)); m.Track() != 0 || !m.SplitBrainSuspected() {
		t.Fatal("before the hold")
	}
	if s := m.Tick(t0.Add(5 * time.Second)); m.Track() != 8 || !slices.Contains(s, ActiveOnlyStop) {
		t.Fatalf("the lower box didn't fault: %v %d", s, m.Track())
	}
	// It holds until the peer stops being active.
	both(m, "fault", t0.Add(6*time.Second))
	if m.Tick(t0.Add(60 * time.Second)); m.Track() != 8 {
		t.Fatal("cleared while the peer is active")
	}
	p.Role = "fault"
	if m.PeerView(p, t0.Add(61*time.Second)); m.Track() != 0 {
		t.Fatal("didn't clear")
	}

	// The higher box doesn't fault; alarm-only faults neither.
	c.Priority = 110
	hi := New(c)
	both(hi, "master", t0)
	hi.PeerView(healthyPeer("active"), t0)
	if hi.Tick(t0.Add(10 * time.Second)); hi.Track() != 0 || !hi.SplitBrainSuspected() {
		t.Fatal("the higher box faulted, or didn't see it")
	}
	c.Priority, c.SplitBrainAction = 90, "alarm-only"
	al := New(c)
	both(al, "master", t0)
	al.PeerView(healthyPeer("active"), t0)
	if al.Tick(t0.Add(10 * time.Second)); al.Track() != 0 || !al.SplitBrainSuspected() {
		t.Fatal("alarm-only faulted")
	}
	// Equal priorities: the config secondary faults.
	c.Priority, c.SplitBrainAction, c.Primary = 100, "fault-lower", false
	sec := New(c)
	both(sec, "master", t0)
	sec.PeerView(healthyPeer("active"), t0)
	if sec.Tick(t0.Add(10 * time.Second)); sec.Track() != 8 {
		t.Fatal("the secondary didn't fault on a tie")
	}
}

func TestWitness(t *testing.T) {
	c := cfg()
	c.Witness = "lan-host"
	m := New(c)
	both(m, "master", t0)
	m.PeerView(Peer{}, t0)
	if m.Checks(map[string]CheckState{"lan-host": Up}, t0); m.Track() != 0 {
		t.Fatal("faulted with the witness up")
	}
	if m.Checks(map[string]CheckState{"lan-host": Down}, t0); m.Track() != 16 {
		t.Fatal("isolated and still active")
	}
	// The control: the peer reachable on sync.
	m2 := New(c)
	both(m2, "master", t0)
	m2.PeerView(healthyPeer("standby"), t0)
	if m2.Checks(map[string]CheckState{"lan-host": Down}, t0); m2.Track() != 0 {
		t.Fatal("faulted with the peer reachable")
	}
	// Hearing the peer's adverts is reaching it.
	m3 := New(c)
	both(m3, "backup", t0)
	m3.PeerView(Peer{}, t0)
	if m3.Checks(map[string]CheckState{"lan-host": Down}, t0); m3.Track() != 0 {
		t.Fatal("faulted while hearing the peer")
	}
}

func TestFailoverAndMaintenance(t *testing.T) {
	m := New(cfg())
	both(m, "master", t0)
	m.PeerView(Peer{}, t0)
	var refused ErrRefused
	if _, err := m.Failover("alice", false, t0); !errors.As(err, &refused) {
		t.Fatal("failover to an unreachable peer wasn't refused")
	}
	if _, err := m.Maintenance("alice", false, t0); !errors.As(err, &refused) {
		t.Fatal("maintenance with the peer unreachable wasn't refused")
	}
	p := healthyPeer("standby")
	p.ClockSkew = 11 * time.Second
	m.PeerView(p, t0)
	if _, err := m.Failover("alice", false, t0); !errors.As(err, &refused) {
		t.Fatal("failover with the clocks 11 s apart wasn't refused")
	}
	m.PeerView(healthyPeer("standby"), t0)
	s, err := m.Failover("alice", false, t0)
	if err != nil || !slices.Equal(s, []Step{GracefulShutdown, ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}) || m.Track() != 2 {
		t.Fatalf("failover %v %v %d", s, err, m.Track())
	}
	m.ClearFailover("alice", t0)
	if m.Track() != 0 {
		t.Fatal("clear-failover")
	}
	// The peer in maintenance: ours is refused, forced it isn't.
	p = healthyPeer("standby")
	p.Maintenance = true
	m.PeerView(p, t0)
	if _, err := m.Maintenance("bob", false, t0); !errors.As(err, &refused) {
		t.Fatal("both boxes in maintenance")
	}
	if _, err := m.Maintenance("bob", true, t0); err != nil || m.Track() != 1 {
		t.Fatal("forced maintenance")
	}
	if by, since := m.MaintenanceBy(); by != "bob" || !since.Equal(t0) {
		t.Fatal(by, since)
	}
	m.ClearMaintenance("bob", t0)
	if m.Track() != 0 {
		t.Fatal("clear-maintenance")
	}
	// Maintenance survives a reboot through Restore.
	n := New(cfg())
	n.Restore("bob", t0)
	if n.Track() != 1 {
		t.Fatal("restore")
	}
}

// A-392: with preempt on, a box that isn't takeover-ready is generated with nopreempt, and a
// change either way asks for a reload.
func TestPreemptHeldUntilReady(t *testing.T) {
	c := cfg()
	c.Preempt = true
	m := New(c)
	if s := m.Tick(t0); !slices.Equal(s, []Step{Reload}) || !m.HoldPreempt() {
		t.Fatalf("%v %v", s, m.HoldPreempt())
	}
	if s := m.Tick(t0); len(s) != 0 {
		t.Fatal("asked to reload again with nothing changed")
	}
	if s := m.Ready(true, t0); !slices.Equal(s, []Step{Reload}) || m.HoldPreempt() {
		t.Fatalf("ready: %v", s)
	}
	// The control: preempt off never holds.
	if n := New(cfg()); len(n.Tick(t0)) != 0 || n.HoldPreempt() {
		t.Fatal("preempt=no held")
	}
}

func TestTrackReasons(t *testing.T) {
	if got := TrackReasons(1 | 4 | 16); !slices.Equal(got, []string{"maintenance", "check", "isolated"}) {
		t.Fatal(got)
	}
}

// A core that restarts finds keepalived running: the states it adopts set the role and the gate
// with no steps (nothing transitioned, so conntrackd isn't committed or flushed), whether they come
// before the config or after. The next real event is a transition as ever. The control: a machine
// that adopts nothing stays standby, gate closed.
func TestAdopt(t *testing.T) {
	m := New(Config{})
	m.Adopt(map[string]string{"A": "master", "B": "master"}, t0)
	if m.AdoptedRole() != "active" {
		t.Fatalf("adopted before config: %q", m.AdoptedRole())
	}
	if s := m.Configure(cfg(), t0); len(s) != 0 {
		t.Fatalf("adopting ran %v", s)
	}
	if m.Role() != "active" || !m.GateOpen() {
		t.Fatalf("adopted then configured: %s, gate %v", m.Role(), m.GateOpen())
	}
	if s := m.Event("A", "master", 100, false, t0); len(s) != 0 {
		t.Fatalf("the same state again ran %v", s)
	}
	if s := m.Event("A", "backup", 100, false, t0); !slices.Equal(s, []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}) {
		t.Fatalf("the give-up after adopting: %v", s)
	}
	// After config: a standby's states.
	m = New(cfg())
	m.Adopt(map[string]string{"A": "backup", "B": "backup"}, t0)
	if m.Role() != "standby" || m.GateOpen() {
		t.Fatalf("adopted backup: %s, gate %v", m.Role(), m.GateOpen())
	}
	m = New(cfg())
	m.Adopt(map[string]string{"A": "master", "B": "master"}, t0)
	if m.Role() != "active" || !m.GateOpen() {
		t.Fatalf("adopted master after config: %s, gate %v", m.Role(), m.GateOpen())
	}
	// A mixed pair adopted is mixed, with the gate closed.
	m = New(cfg())
	m.Adopt(map[string]string{"A": "master", "B": "backup"}, t0)
	if m.Role() != "mixed" || m.GateOpen() {
		t.Fatalf("adopted mixed: %s, gate %v", m.Role(), m.GateOpen())
	}
	// The control.
	if m := New(cfg()); m.Role() != "standby" || m.GateOpen() || m.AdoptedRole() != "" {
		t.Fatalf("nothing adopted: %s, gate %v", m.Role(), m.GateOpen())
	}
}

// HA review S-5 (A-811): a config change moves the role only as far as keepalived has said, and
// runs the same steps an event would. Each case has its event-driven control.
func TestConfigureRoleChange(t *testing.T) {
	withC := cfg()
	withC.Instances = []string{"A", "B", "C"}
	giveUp := []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}
	takeover := []Step{ConntrackCommit, ConntrackCommitExpect, ConntrackFlush, ConntrackResyncKernel, ConntrackBulkSend, GateOpen, RoutesActive, OSPFNormal, ActiveOnlyStart}

	// An instance added on an active box: still active, gate open, nothing run. When it goes master,
	// nothing runs either: no second takeover on a box already forwarding.
	m := New(cfg())
	both(m, "master", t0)
	if s := m.Configure(withC, t0); len(s) != 0 || m.Role() != "active" || !m.GateOpen() {
		t.Fatalf("an instance added on the active: %v, %s, gate %v", s, m.Role(), m.GateOpen())
	}
	if s := m.Event("C", "master", 100, false, t0); len(s) != 0 || m.Role() != "active" {
		t.Fatalf("the new instance master: %v, %s", s, m.Role())
	}
	// The control: the new instance reporting backup is keepalived's word, and the box gives up.
	m = New(cfg())
	both(m, "master", t0)
	m.Configure(withC, t0)
	if s := m.Event("C", "backup", 100, false, t0); !slices.Equal(s, giveUp) || m.Role() != "mixed" || m.GateOpen() {
		t.Fatalf("the new instance backup on the active: %v, %s, gate %v", s, m.Role(), m.GateOpen())
	}
	// And an existing one going backup beside the new init one is a give-up too.
	m = New(cfg())
	both(m, "master", t0)
	m.Configure(withC, t0)
	if s := m.Event("A", "backup", 100, false, t0); !slices.Equal(s, giveUp) || m.Role() != "mixed" {
		t.Fatalf("an existing instance backup beside a new one: %v, %s", s, m.Role())
	}

	// An instance added on a standby: still standby, no steps.
	m = New(cfg())
	both(m, "backup", t0)
	if s := m.Configure(withC, t0); len(s) != 0 || m.Role() != "standby" || m.GateOpen() {
		t.Fatalf("an instance added on the standby: %v, %s, gate %v", s, m.Role(), m.GateOpen())
	}

	// An instance removed from a mixed box whose others are master: active, with the takeover's
	// steps and the gate open, the same as the event that made the last one master (the control).
	m = New(withC)
	m.Event("A", "master", 100, false, t0)
	m.Event("B", "master", 100, false, t0)
	m.Event("C", "backup", 100, false, t0)
	if m.Role() != "mixed" || m.GateOpen() {
		t.Fatalf("setup: %s, gate %v", m.Role(), m.GateOpen())
	}
	if s := m.Configure(cfg(), t0); !slices.Equal(s, takeover) || m.Role() != "active" || !m.GateOpen() {
		t.Fatalf("the backup instance removed: %v, %s, gate %v", s, m.Role(), m.GateOpen())
	}
	m = New(withC)
	m.Event("A", "master", 100, false, t0)
	m.Event("B", "master", 100, false, t0)
	m.Event("C", "backup", 100, false, t0)
	if s := m.Event("C", "master", 100, false, t0); !slices.Equal(s, takeover) || !m.GateOpen() {
		t.Fatalf("the event control: %v", s)
	}

	// HA turned off on the active: disabled, and nothing run, as there's no role to follow.
	m = New(cfg())
	both(m, "master", t0)
	off := cfg()
	off.Instances = nil
	if s := m.Configure(off, t0); len(s) != 0 || m.Role() != "disabled" {
		t.Fatalf("HA off: %v, %s", s, m.Role())
	}
}

// An instance joining the sync group doesn't count towards the role until it joins (A-811). It
// joins in the group's state and nothing runs; it joins disagreeing (the control) and the box gives
// up, as keepalived's group then will.
func TestJoining(t *testing.T) {
	withC := cfg()
	withC.Instances = []string{"A", "B", "C"}
	giveUp := []Step{ActiveOnlyStop, RoutesStandby, OSPFStub, GateClose, ConntrackShorten}
	for _, last := range []string{"master", "backup"} {
		m := New(cfg())
		both(m, "master", t0)
		m.Configure(withC, t0)
		if s := m.SetJoining([]string{"C"}, t0); len(s) != 0 || !m.Joining("C") {
			t.Fatalf("joining: %v", s)
		}
		if s := m.Event("C", "backup", 100, false, t0); len(s) != 0 || m.Role() != "active" {
			t.Fatalf("a joining instance backup: %v, %s", s, m.Role())
		}
		if last == "master" {
			if s := m.Event("C", "master", 100, false, t0); len(s) != 0 {
				t.Fatalf("a joining instance master: %v", s)
			}
		}
		s := m.SetJoining(nil, t0)
		if last == "master" && (len(s) != 0 || m.Role() != "active") {
			t.Fatalf("joined as master: %v, %s", s, m.Role())
		}
		if last == "backup" && (!slices.Equal(s, giveUp) || m.Role() != "mixed") {
			t.Fatalf("joined as backup: %v, %s", s, m.Role())
		}
	}
	// Every instance joining counts them all: nothing is left to keep the role.
	m := New(cfg())
	m.SetJoining([]string{"A", "B"}, t0)
	if s := both(m, "master", t0); len(s) == 0 || m.Role() != "active" {
		t.Fatalf("all joining: %v, %s", s, m.Role())
	}
}

// A hold that lifts before keepalived faulted the instances (T-HA-6 found a box master with its
// gate shut and its services stopped): the give-up steps already ran when the track file went
// non-zero, so when it goes back to zero with the box still active the takeover steps run again. The
// control is a box that really faulted, which takes over by the role change as before, with no extra
// steps.
func TestHoldLiftedBeforeKeepalivedActed(t *testing.T) {
	c := cfg()
	c.Priority = 90
	m := New(c)
	both(m, "master", t0)
	m.PeerView(healthyPeer("active"), t0)
	if s := m.Tick(t0.Add(5 * time.Second)); !slices.Contains(s, GateClose) || m.GateOpen() || m.Role() != "active" {
		t.Fatalf("the split didn't give up early: %v, role %s", s, m.Role())
	}
	// The peer goes out of reach: the split clears at once, while the instances are still master.
	s := m.PeerView(Peer{}, t0.Add(6*time.Second))
	if m.Track() != 0 || !slices.Contains(s, GateOpen) || !slices.Contains(s, ActiveOnlyStart) || !m.GateOpen() {
		t.Fatalf("the hold lifted and the box stayed shut: %v, gate %v, track %d", s, m.GateOpen(), m.Track())
	}
	// Once only: the next event doesn't run them again.
	if s := m.Tick(t0.Add(7 * time.Second)); len(s) != 0 {
		t.Errorf("steps run twice: %v", s)
	}
	// The control: the instances did fault, then the hold lifted. The role changed, and takeover ran once.
	m2 := New(c)
	both(m2, "master", t0)
	m2.PeerView(healthyPeer("active"), t0)
	m2.Tick(t0.Add(5 * time.Second))
	both(m2, "fault", t0.Add(6*time.Second))
	m2.PeerView(Peer{}, t0.Add(7*time.Second))
	if m2.Track() != 0 {
		t.Fatal("didn't clear")
	}
	var got []Step
	m2.Event("A", "master", 90, false, t0.Add(8*time.Second))
	got = m2.Event("B", "master", 90, false, t0.Add(8*time.Second))
	if !slices.Contains(got, GateOpen) || !m2.GateOpen() {
		t.Errorf("a box that faulted and came back didn't take over: %v", got)
	}
}

// A healed split (A-391): the lower box's hold lifts itself once the peer has been the one active box
// for the settle time. Controls: settle 0 keeps the hold; a
// split that returns soon makes the next wait longer.
func TestSplitBrainHealsItself(t *testing.T) {
	c := cfg()
	c.Priority = 90
	c.SplitBrainSettle = 30 * time.Second
	m := New(c)
	both(m, "master", t0)
	p := healthyPeer("active")
	m.PeerView(p, t0)
	m.Tick(t0.Add(5 * time.Second))
	if m.Track() != 8 {
		t.Fatal("the lower box didn't fault")
	}
	both(m, "fault", t0.Add(6*time.Second))
	m.Tick(t0.Add(7 * time.Second)) // the count starts
	if m.Tick(t0.Add(36 * time.Second)); m.Track() != 8 || !m.SplitBrainSuspected() {
		t.Fatal("lifted before the settle time")
	}
	_ = m.Tick(t0.Add(38 * time.Second))
	if m.Track() != 0 || m.SplitBrainSuspected() {
		t.Fatalf("hold not lifted after the settle time: track %d", m.Track())
	}
	found := false
	for _, r := range m.Log {
		found = found || r.Event == "split-brain-healed"
	}
	if !found {
		t.Fatal("no log record of the lift")
	}
	// The split returns at once: the next settle is twice as long.
	both(m, "master", t0.Add(71*time.Second))
	m.PeerView(p, t0.Add(71*time.Second))
	m.Tick(t0.Add(76 * time.Second))
	if m.Track() != 8 {
		t.Fatal("the second split didn't fault")
	}
	both(m, "fault", t0.Add(77*time.Second))
	m.Tick(t0.Add(78 * time.Second))
	if m.Tick(t0.Add(78*time.Second + 31*time.Second)); m.Track() != 8 {
		t.Fatal("the back-off did not double the wait")
	}
	if m.Tick(t0.Add(78*time.Second + 61*time.Second)); m.Track() != 0 {
		t.Fatal("not lifted after the doubled wait")
	}
	// Control: settle 0 keeps the hold for good.
	c.SplitBrainSettle = 0
	k := New(c)
	both(k, "master", t0)
	k.PeerView(p, t0)
	k.Tick(t0.Add(5 * time.Second))
	both(k, "fault", t0.Add(6*time.Second))
	if k.Tick(t0.Add(time.Hour)); k.Track() != 8 {
		t.Fatal("settle 0 lifted the hold")
	}
}

// S-12: with equal priorities and the same config role on both boxes, exactly one faults. Two
// secondaries (a promotion in progress) and two primaries are both cases; the box with the higher sync
// address is the one. Each box is simulated with the other's view of it; the controls are a box with a
// different config role, which the role decides as before, and a peer on an older build.
func TestSplitBrainTieBreakNeverTies(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"IPv4", "198.51.100.1", "198.51.100.2"},
		{"IPv6", "2001:db8:ff::1", "2001:db8:ff::2"},
	} {
		for _, primary := range []bool{true, false} {
			role := "secondary"
			if primary {
				role = "primary"
			}
			faults := 0
			var tracks [2]int
			for i, addrs := range [][2]string{{tc.a, tc.b}, {tc.b, tc.a}} {
				c := cfg()
				c.Primary, c.SyncLocal, c.SyncPeer = primary, addrs[0], addrs[1]
				m := New(c)
				both(m, "master", t0)
				p := healthyPeer("active")
				p.ConfigRole = role
				m.PeerView(p, t0)
				m.Tick(t0.Add(10 * time.Second))
				tracks[i] = m.Track()
				if m.Track() == 8 {
					faults++
				}
			}
			if faults != 1 {
				t.Errorf("%s, both %s: %d boxes faulted (%v), want exactly one", tc.name, role, faults, tracks)
			}
		}
		// Control: different roles, the secondary faults whatever the addresses.
		for _, primary := range []bool{true, false} {
			c := cfg()
			c.Primary, c.SyncLocal, c.SyncPeer = primary, tc.a, tc.b
			m := New(c)
			both(m, "master", t0)
			p := healthyPeer("active")
			p.ConfigRole = map[bool]string{true: "secondary", false: "primary"}[primary]
			m.PeerView(p, t0)
			m.Tick(t0.Add(10 * time.Second))
			if (m.Track() == 8) == primary {
				t.Errorf("%s: with different roles, primary=%v faulted=%v", tc.name, primary, m.Track() == 8)
			}
		}
	}
}

// An instance whose row id changed keeps its state, because keepalived keeps it (A-2210): a reload
// matches an instance by its interface, VRID and family, not its name, and carries the state across
// with no FIFO event. The config sync gives the secondary the primary's row ids, so its first sync
// renames every instance. The lab: a secondary that took over just before that sync went master under
// the old names, its events came after the machine had the new ones and were dropped, and the box
// stayed standby, then mixed, with every instance master. The control: a row whose VRID changed is
// another instance to keepalived, which starts it, and its state is not carried.
func TestRenamedInstanceKeepsState(t *testing.T) {
	keyed := func(ids ...string) Config {
		c := cfg()
		c.Instances = ids
		c.Keys = map[string]string{}
		for i, id := range ids {
			c.Keys[id] = []string{"lan0/1/4", "lan0/1/6"}[i]
		}
		return c
	}
	m := New(keyed("A", "B"))
	both(m, "backup", t0)
	if m.Role() != "standby" {
		t.Fatalf("before: %s", m.Role())
	}
	// The sync renames both while the box is standby: nothing changes.
	if s := m.Configure(keyed("A2", "B2"), t0); len(s) != 0 || m.Role() != "standby" {
		t.Fatalf("the rename: %v, %s", s, m.Role())
	}
	if st := m.Instances(); st["A2"].State != "backup" || st["B2"].State != "backup" || len(st) != 2 {
		t.Fatalf("the states after the rename: %v", st)
	}
	// keepalived's events under the old names, read after the rename, are the renamed instances'.
	m.Event("A", "master", 90, false, t0)
	s := m.Event("B", "master", 90, false, t0)
	if m.Role() != "active" || !slices.Contains(s, GateOpen) || !slices.Contains(s, ActiveOnlyStart) {
		t.Fatalf("the old names' masters: %v, role %s", s, m.Role())
	}
	// And under the new names.
	if s := m.Event("A2", "backup", 90, false, t0); m.Role() != "mixed" || !slices.Contains(s, GateClose) {
		t.Fatalf("a new name's backup: %v, role %s", s, m.Role())
	}

	// The control: B's VRID changed, so it is not the instance keepalived ran.
	m = New(keyed("A", "B"))
	both(m, "backup", t0)
	c := keyed("A2", "B2")
	c.Keys["B2"] = "lan0/9/6"
	m.Configure(c, t0)
	if st := m.Instances(); st["A2"].State != "backup" || st["B2"].State != "init" {
		t.Fatalf("the control's states: %v", st)
	}
	m.Event("B", "master", 90, false, t0)
	if st := m.Instances(); st["B2"].State != "init" || m.Role() != "standby" {
		t.Fatalf("the control: an old name's event moved %v, role %s", st, m.Role())
	}
	// Without keys nothing is carried, as before.
	m = New(cfg())
	both(m, "backup", t0)
	nk := cfg()
	nk.Instances = []string{"A2", "B2"}
	m.Configure(nk, t0)
	if st := m.Instances(); st["A2"].State != "init" {
		t.Fatalf("no keys: %v", st)
	}
}

// A-3443: a split that stands is one record, not one for each evaluation the poll makes four times
// a second, for alarm-only and for the higher box under fault-lower. A split that ends and starts again is
// two. The control is the lower box under fault-lower, which faults and is recorded once.
func TestAStandingSplitIsRecordedOnce(t *testing.T) {
	count := func(m *Machine) int {
		n := 0
		for _, r := range m.Log {
			if r.Event == "split-brain" {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		what     string
		prio     int
		action   string
		faulting bool
	}{{"alarm-only", 90, "alarm-only", false}, {"the higher box", 110, "fault-lower", false}, {"control: the lower box", 90, "fault-lower", true}} {
		cf := cfg()
		cf.Priority, cf.SplitBrainAction = c.prio, c.action
		m := New(cf)
		both(m, "master", t0)
		m.PeerView(healthyPeer("active"), t0)
		for i := 0; i < 240; i++ { // a minute at four evaluations a second
			m.Tick(t0.Add(time.Duration(i) * 250 * time.Millisecond).Add(5 * time.Second))
		}
		if got := count(m); got != 1 {
			t.Errorf("%s: %d split-brain records over a minute, want 1", c.what, got)
		}
		if (m.Track() == 8) != c.faulting {
			t.Errorf("%s: track %d", c.what, m.Track())
		}
		if c.faulting {
			continue
		}
		// The split ends and starts again: a second record.
		m.PeerView(healthyPeer("backup"), t0.Add(70*time.Second))
		m.Tick(t0.Add(71 * time.Second))
		m.PeerView(healthyPeer("active"), t0.Add(72*time.Second))
		m.Tick(t0.Add(73 * time.Second))
		m.Tick(t0.Add(80 * time.Second))
		if got := count(m); got != 2 {
			t.Errorf("%s: %d records after a second split, want 2", c.what, got)
		}
	}
}
