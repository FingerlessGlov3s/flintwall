package manager

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/spec"
)

type fakeHost struct {
	calls   []string
	images  map[string]bool
	running map[string]time.Time
	healthy bool
	fail    map[string]error
	// detached is the network each Detach saw.
	detached []*spec.Net
}

func (h *fakeHost) rec(op string, c spec.Container) error {
	h.calls = append(h.calls, op+" "+c.Name)
	return h.fail[op]
}
func (h *fakeHost) HasImage(d string) bool                    { return h.images[d] }
func (h *fakeHost) Prepare(c spec.Container) error            { return h.rec("prepare", c) }
func (h *fakeHost) Attach(c spec.Container) error             { return h.rec("attach", c) }
func (h *fakeHost) LinkUp(c spec.Container) error             { return h.rec("link-up", c) }
func (h *fakeHost) Spawn(c spec.Container) error              { return h.rec("spawn", c) }
func (h *fakeHost) Signal(c spec.Container, sig string) error { return h.rec("signal-"+sig, c) }
func (h *fakeHost) Update(c spec.Container) error             { return h.rec("update", c) }
func (h *fakeHost) Cleanup(c spec.Container) error            { return h.rec("cleanup", c) }
func (h *fakeHost) Detach(c spec.Container) error {
	h.detached = append(h.detached, c.Net)
	return h.rec("detach", c)
}
func (h *fakeHost) Running() map[string]time.Time { return h.running }
func (h *fakeHost) Health(c spec.Container) (bool, string) {
	h.rec("health", c)
	return h.healthy, "out"
}

func (h *fakeHost) take() string {
	s := strings.Join(h.calls, ", ")
	h.calls = nil
	return s
}

const dig = "sha256:aa"

func ctSpec(name string, net bool) spec.Container {
	s := spec.Container{ID: "id-" + name, Name: name, Digest: dig, StartOnBoot: true, RestartPolicy: "on-failure", RestartMax: 3,
		Backoff: time.Second, BackoffMax: time.Minute, StopSignal: "SIGTERM", StopTimeout: 10 * time.Second, MemoryMax: 256 << 20}
	if net {
		s.Net = &spec.Net{HostEnd: "ct1", Bridge: "br", Address: netip.MustParseAddr("192.0.2.10")}
	}
	return s
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func setup() (*Manager, *fakeHost, *clock) {
	h := &fakeHost{images: map[string]bool{dig: true}, running: map[string]time.Time{}, fail: map[string]error{}}
	c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	m := New(h, c.now)
	m.SyncHealth = true
	m.SyncPrepare = true
	return m, h, c
}

func state(m *Manager, id string) Status {
	for _, s := range m.Statuses() {
		if s.ID == id {
			return s
		}
	}
	return Status{}
}

// The host end comes up only once the core says its container-source chain is in, and the shim
// starts only after that. With no network there's nothing to wait for, which is the control.
func TestStartWaitsForTheFirewall(t *testing.T) {
	m, h, _ := setup()
	m.Apply([]spec.Container{ctSpec("web", true)}, true)
	if got := h.take(); got != "prepare web, attach web" {
		t.Fatalf("before net-ready: %s", got)
	}
	if st := state(m, "id-web"); st.State != lifecycle.Starting || !st.WaitingNet {
		t.Fatalf("%+v", st)
	}
	m.NetReady("id-web")
	if got := h.take(); got != "link-up web, spawn web" {
		t.Fatalf("after net-ready: %s", got)
	}
	m2, h2, _ := setup()
	m2.Apply([]spec.Container{ctSpec("solo", false)}, true)
	if got := h2.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Errorf("loopback only: %s", got)
	}
}

func TestCrashRestartsAfterBackoff(t *testing.T) {
	m, h, c := setup()
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	c.add(5 * time.Second)
	m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Code: 2}})
	if got := h.take(); got != "cleanup solo" {
		t.Fatalf("after the crash: %s", got)
	}
	m.Tick()
	if h.take() != "" {
		t.Fatal("restarted before its backoff")
	}
	c.add(time.Second)
	m.Tick()
	if got := h.take(); got != "prepare solo, spawn solo" {
		t.Errorf("after the backoff: %s", got)
	}
	if st := state(m, "id-solo"); st.Restarts != 1 || st.ExitCode != 2 {
		t.Errorf("%+v", st)
	}
}

func TestManualStopHoldsThroughApply(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	m.Apply([]spec.Container{s}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	m.Action("id-solo", "stop")
	if got := h.take(); got != "signal-SIGTERM solo" {
		t.Fatalf("stop: %s", got)
	}
	c.add(11 * time.Second)
	m.Tick()
	if got := h.take(); got != "signal-SIGKILL solo" {
		t.Fatalf("after stop-timeout: %s", got)
	}
	m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Signal: "SIGKILL"}})
	h.take()
	m.Apply([]spec.Container{s}, false)
	c.add(time.Hour)
	m.Tick()
	if got := h.take(); got != "" {
		t.Errorf("a held container did %s", got)
	}
	if state(m, "id-solo").State != lifecycle.Held {
		t.Error("not held")
	}
	m.Action("id-solo", "start")
	if got := h.take(); got != "prepare solo, spawn solo" {
		t.Errorf("start: %s", got)
	}
}

// A manager that restarts leaves running containers alone and picks them up.
func TestAdoptLeavesRunningContainersAlone(t *testing.T) {
	m, h, c := setup()
	h.running["id-web"] = c.t.Add(-time.Hour)
	specs := []spec.Container{ctSpec("web", true)}
	m.Adopt(specs)
	m.Apply(specs, true)
	if got := h.take(); got != "" {
		t.Errorf("adopting did %s", got)
	}
	st := state(m, "id-web")
	if st.State != lifecycle.Running || !st.StartedAt.Equal(c.t.Add(-time.Hour)) {
		t.Errorf("%+v", st)
	}
}

func TestRemovedContainerIsStoppedThenTornDown(t *testing.T) {
	m, h, _ := setup()
	m.Apply([]spec.Container{ctSpec("web", true)}, true)
	m.NetReady("id-web")
	m.Event(Event{ID: "id-web", Started: true})
	h.take()
	m.Apply(nil, false)
	if got := h.take(); got != "signal-SIGTERM web" {
		t.Fatalf("removal: %s", got)
	}
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if got := h.take(); got != "cleanup web, detach web" {
		t.Errorf("after it stopped: %s", got)
	}
	if len(m.Statuses()) != 0 {
		t.Error("still tracked")
	}
}

func TestRemovedWhileWaitingForTheFirewall(t *testing.T) {
	m, h, _ := setup()
	m.Apply([]spec.Container{ctSpec("web", true)}, true)
	h.take()
	m.Apply(nil, false)
	if got := h.take(); got != "detach web" {
		t.Errorf("%s", got)
	}
}

func TestImageMissingStartsNothing(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("solo", false)
	s.Digest = "sha256:bb"
	m.Apply([]spec.Container{s}, true)
	if got := h.take(); got != "" {
		t.Errorf("did %s", got)
	}
	if st := state(m, "id-solo"); st.State != "image-missing" {
		t.Errorf("%+v", st)
	}
	h.images["sha256:bb"] = true
	m.Apply([]spec.Container{s}, true)
	if got := h.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Errorf("once pulled: %s", got)
	}
}

// A limit changes live; a restart-impact field restarts.
func TestChangesLiveOrRestart(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("solo", false)
	m.Apply([]spec.Container{s}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	s.MemoryMax = 512 << 20
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "update solo" {
		t.Fatalf("a limit: %s", got)
	}
	s.Args = []string{"--other"}
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "signal-SIGTERM solo" {
		t.Fatalf("args: %s", got)
	}
	m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if got := h.take(); got != "cleanup solo, prepare solo, spawn solo" {
		t.Errorf("restart: %s", got)
	}
	// A lifecycle setting changes nothing running.
	s.RestartMax = 9
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "" {
		t.Errorf("restart-max: %s", got)
	}
}

func TestStartOnBoot(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("solo", false)
	s.StartOnBoot = false
	m.Apply([]spec.Container{s}, true)
	if got := h.take(); got != "" {
		t.Errorf("start-on-boot=no started at boot: %s", got)
	}
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got == "" {
		t.Error("a commit didn't start it")
	}
}

func TestHealthRestart(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	s.Health = spec.Health{Probe: "exec", Command: []string{"/check"}, Interval: 10 * time.Second, Timeout: time.Second, Retries: 2, Action: "restart"}
	m.Apply([]spec.Container{s}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	for i := 0; i < 2; i++ {
		c.add(10 * time.Second)
		m.Tick()
	}
	if got := h.take(); got != "health solo, health solo, signal-SIGTERM solo" {
		t.Errorf("%s", got)
	}
	if st := state(m, "id-solo"); st.Health != lifecycle.HealthUnhealthy || st.HealthOut != "out" {
		t.Errorf("%+v", st)
	}
}

func TestStartFailureBacksOff(t *testing.T) {
	m, h, c := setup()
	h.fail["prepare"] = errors.New("no space left")
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	if st := state(m, "id-solo"); st.State != lifecycle.Stopped || st.LastError != "no space left" || st.NextRestart.IsZero() {
		t.Errorf("%+v", st)
	}
	h.take()
	delete(h.fail, "prepare")
	c.add(time.Second)
	m.Tick()
	if got := h.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Errorf("retry: %s", got)
	}
}

// Found on the lab: update-policy=auto put the old pin back on a container its bad update had
// failed, and it stayed failed. A changed config starts it again, with its failures counted from
// nothing. The control: the same config again leaves a failed container failed.
func TestChangedConfigStartsAFailedContainer(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	m.Apply([]spec.Container{s}, true)
	for i := 0; i < 10 && state(m, "id-solo").State != lifecycle.Failed; i++ {
		m.Event(Event{ID: "id-solo", Started: true})
		m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Code: 3}})
		c.add(2 * time.Minute)
		m.Tick()
	}
	if st := state(m, "id-solo"); st.State != lifecycle.Failed {
		t.Fatalf("never failed: %+v", st)
	}
	h.take()
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "" || state(m, "id-solo").State != lifecycle.Failed {
		t.Fatalf("control: the same config started it: %s", got)
	}
	s.Digest = "sha256:bb"
	h.images["sha256:bb"] = true
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); !strings.Contains(got, "spawn solo") {
		t.Errorf("a changed config left it failed: %q, %+v", got, state(m, "id-solo"))
	}
	if st := state(m, "id-solo"); st.Restarts != 0 {
		t.Errorf("failures carried over: %+v", st)
	}
}

// Found on the lab (T-CT-9): an image that lands with no new set, as a pull on a pair's standby does,
// starts the container that waited for it, at the next look; with the image still missing, nothing
// starts, which is the control, and a disabled one stays down.
func TestImageArrivingStartsWhatWaited(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	s.Digest = "sha256:bb"
	m.Apply([]spec.Container{s}, false)
	h.take()
	c.add(imageRecheck)
	m.Tick()
	if got := h.take(); got != "" || state(m, "id-solo").State != "image-missing" {
		t.Fatalf("started with no image: %q %+v", got, state(m, "id-solo"))
	}
	h.images["sha256:bb"] = true
	c.add(time.Second)
	m.Tick()
	if got := h.take(); got != "" {
		t.Errorf("looked again before %s: %s", imageRecheck, got)
	}
	c.add(imageRecheck)
	m.Tick()
	if got := h.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Errorf("once the image is there: %q", got)
	}

	m2, h2, c2 := setup()
	d := ctSpec("off", false)
	d.Digest, d.Disabled = "sha256:cc", true
	m2.Apply([]spec.Container{d}, false)
	h2.images["sha256:cc"] = true
	c2.add(imageRecheck)
	m2.Tick()
	if got := h2.take(); got != "" {
		t.Errorf("a disabled container started: %s", got)
	}
}

// Found on the lab (T-CT-9): the empty set, then the container back before its stop finished, as a
// pair's standby taking over does. It starts once its shim reports it down.
func TestBackBeforeItsStopFinished(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("solo", false)
	m.Apply([]spec.Container{s}, false)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	m.Apply(nil, false)
	if got := h.take(); !strings.Contains(got, "signal-SIGTERM solo") {
		t.Fatalf("not stopped: %q", got)
	}
	m.Apply([]spec.Container{s}, false)
	m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if got := h.take(); !strings.Contains(got, "spawn solo") {
		t.Errorf("not started again: %q, %+v", got, state(m, "id-solo"))
	}
}

// A network change restarts the container, and the restart must attach the new network
// (the old veth and namespace go first). The control: a change that leaves the network alone
// does not touch it.
func TestNetworkChangeReattachesOnRestart(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("web", true)
	m.Apply([]spec.Container{s}, true)
	m.NetReady("id-web")
	m.Event(Event{ID: "id-web", Started: true})
	h.take()

	// Control: args change, same network: restart without a detach or attach.
	s.Args = []string{"--x"}
	m.Apply([]spec.Container{s}, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if got := h.take(); got != "signal-SIGTERM web, cleanup web, prepare web, link-up web, spawn web" {
		t.Fatalf("same network: %s", got)
	}
	m.Event(Event{ID: "id-web", Started: true})

	// IPv4 address move, and a VLAN and IPv6 change with it.
	s.Net = &spec.Net{HostEnd: "ct1", Bridge: "br2", VLAN: 20, Address: netip.MustParseAddr("192.0.2.77"), Address6: netip.MustParseAddr("2001:db8::77")}
	m.Apply([]spec.Container{s}, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	got := h.take()
	if !strings.Contains(got, "cleanup web, prepare web, detach web, attach web") {
		t.Fatalf("network changed: %s", got)
	}
	if st := state(m, "id-web"); !st.WaitingNet {
		t.Errorf("the new host end must wait for the firewall again: %+v", st)
	}
}

// Removing the network and restarting detaches what was attached (ct1), not what the
// config now says (no network), so the veth is not leaked.
func TestDetachUsesTheAttachedNetwork(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("web", true)
	m.Apply([]spec.Container{s}, true)
	m.NetReady("id-web")
	m.Event(Event{ID: "id-web", Started: true})
	s.Net = nil
	m.Apply([]spec.Container{s}, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	m.Event(Event{ID: "id-web", Started: true})
	h.take()
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if len(h.detached) == 0 {
		t.Fatal("no detach")
	}
	if h.detached[0] == nil || h.detached[0].HostEnd != "ct1" {
		t.Errorf("first detach saw %+v, want the attached ct1", h.detached[0])
	}
}

// CT-RESTART-1: an exit the policy doesn't restart stays stopped when the same set arrives again, as
// the core sends it with each unrelated commit; only a changed config, a manual start or an enable
// after a disable is a new attempt. The control is on-failure, which does come back.
func TestExitedByPolicyStaysStoppedThroughApply(t *testing.T) {
	for _, tc := range []struct {
		policy string
		exit   lifecycle.Exit
		again  bool
	}{
		{"no", lifecycle.Exit{Signal: "SIGKILL"}, false},
		{"no", lifecycle.Exit{Code: 3}, false},
		{"on-failure", lifecycle.Exit{Code: 0}, false},
		{"on-failure", lifecycle.Exit{Signal: "SIGKILL"}, true},
		{"always", lifecycle.Exit{Code: 0}, true},
	} {
		m, h, c := setup()
		s := ctSpec("solo", false)
		s.RestartPolicy = tc.policy
		m.Apply([]spec.Container{s}, true)
		m.Event(Event{ID: "id-solo", Started: true})
		c.add(5 * time.Second)
		m.Event(Event{ID: "id-solo", Exit: tc.exit})
		h.take()
		// The same set again, and time going by past any backoff.
		for i := 0; i < 3; i++ {
			c.add(2 * time.Minute)
			m.Apply([]spec.Container{s}, false)
			m.Tick()
		}
		started := strings.Contains(h.take(), "spawn solo")
		if started != tc.again {
			t.Errorf("%s after %+v: started again = %v, want %v (state %s)", tc.policy, tc.exit, started, tc.again, state(m, "id-solo").State)
		}
		if !tc.again {
			// A changed config is a new attempt.
			s.Hostname = "other"
			m.Apply([]spec.Container{s}, false)
			if !strings.Contains(h.take(), "spawn solo") {
				t.Errorf("%s: a changed config didn't start it", tc.policy)
			}
		}
	}
}

// restart-max and the backoff count real exits: with max 2, the third bad exit in a row is failed.
func TestRestartMaxAndBackoffCountExits(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	s.RestartMax, s.Backoff, s.BackoffMax = 2, 3*time.Second, 10*time.Second
	m.Apply([]spec.Container{s}, true)
	var waits []time.Duration
	h.take()
	for i := 0; i < 3; i++ {
		m.Event(Event{ID: "id-solo", Started: true})
		c.add(time.Second)
		m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Code: 1}})
		st := state(m, "id-solo")
		if i == 2 {
			if st.State != lifecycle.Failed {
				t.Errorf("after the third bad exit: %s", st.State)
			}
			break
		}
		h.take()
		waits = append(waits, st.NextRestart.Sub(c.t))
		c.add(st.NextRestart.Sub(c.t) - time.Millisecond)
		m.Tick()
		if strings.Contains(h.take(), "spawn") {
			t.Fatal("restarted before its backoff")
		}
		c.add(time.Millisecond)
		m.Tick()
		if !strings.Contains(h.take(), "spawn solo") {
			t.Fatal("not restarted after its backoff")
		}
	}
	if waits[0] != 3*time.Second || waits[1] != 6*time.Second {
		t.Errorf("waits %v, want 3s then 6s", waits)
	}
}

// CT-MOUNT-LIVE-1: a mount's dataset properties (quota, reservation, compression, recordsize) are
// live, so a change updates a running container and doesn't restart it; its destination and noexec
// are restart-impact, and do restart it.
func TestMountPropertiesAreLiveAndTheRestKeepRestarting(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("solo", false)
	s.Mounts = []spec.Mount{{ID: "m1", Name: "data", Destination: "/data", Type: "dataset", NoExec: true, Mode: "0755", Keep: true, Quota: 1 << 30}}
	m.Apply([]spec.Container{s}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	h.take()
	live := func(name string, edit func(*spec.Mount)) {
		t.Helper()
		s.Mounts = []spec.Mount{s.Mounts[0]}
		edit(&s.Mounts[0])
		m.Apply([]spec.Container{s}, false)
		if got := h.take(); got != "update solo" {
			t.Errorf("%s: %q, want a live update", name, got)
		}
	}
	live("compression", func(x *spec.Mount) { x.Compression = "zstd" })
	live("recordsize", func(x *spec.Mount) { x.Recordsize = 16384 })
	live("reservation", func(x *spec.Mount) { x.Reservation = 64 << 20 })
	live("quota", func(x *spec.Mount) { x.Quota = 2 << 30 })
	live("keep-on-remove", func(x *spec.Mount) { x.Keep = false })
	s.Mounts = []spec.Mount{s.Mounts[0]}
	s.Mounts[0].NoExec = false
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "signal-SIGTERM solo" {
		t.Errorf("noexec: %q, want a restart", got)
	}
}

// A start the shim reports a tick after a stop began doesn't undo the stop: the restart a config change
// asked for still happens, with the kill at the timeout, since a first process may ignore the signal.
func TestLateStartedEventDoesNotUndoAStop(t *testing.T) {
	m, h, c := setup()
	s := ctSpec("solo", false)
	s.Mounts = []spec.Mount{{ID: "m1", Name: "data", Destination: "/data", Type: "dataset", NoExec: true, Mode: "0755", Keep: true}}
	m.Apply([]spec.Container{s}, true)
	h.take()
	// The container is up but the shim's report hasn't been read yet, and the config changes.
	s.Mounts[0].NoExec = false
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "signal-SIGTERM solo" {
		t.Fatalf("the change: %q", got)
	}
	m.Event(Event{ID: "id-solo", Started: true})
	if st := state(m, "id-solo"); st.State != lifecycle.Stopping {
		t.Fatalf("the late report made it %s", st.State)
	}
	c.add(11 * time.Second)
	m.Tick()
	if got := h.take(); got != "signal-SIGKILL solo" {
		t.Errorf("at the timeout: %q", got)
	}
	m.Event(Event{ID: "id-solo", Exit: lifecycle.Exit{Signal: "SIGKILL"}})
	if got := h.take(); got != "cleanup solo, prepare solo, spawn solo" {
		t.Errorf("after the kill: %q", got)
	}
}

// HA-CT-2: a container held disabled (the pair's standby) that was running has its network taken away
// once it has stopped, though the manager stays; enabled again, it is attached and started afresh. The
// controls: a container stopped by hand with no disable keeps its attachment, and a container that was
// never started has none to take.
func TestDisabledContainerLosesItsNetwork(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("web", true)
	m.Apply([]spec.Container{s}, true)
	m.NetReady("id-web")
	m.Event(Event{ID: "id-web", Started: true})
	h.take()
	s.Disabled = true
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "signal-SIGTERM web" {
		t.Fatalf("disabling: %s", got)
	}
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Signal: "SIGTERM"}})
	if got := h.take(); got != "cleanup web, detach web" {
		t.Errorf("after it stopped: %s", got)
	}
	if len(m.Statuses()) != 1 {
		t.Error("a disabled container is no longer tracked")
	}
	// Again with the same spec: nothing more to take.
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "" {
		t.Errorf("a second apply: %s", got)
	}
	// Enabled again: attached and started.
	s.Disabled = false
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); !strings.Contains(got, "attach web") {
		t.Errorf("enabled again: %s", got)
	}
	// Control: a held container that never ran has nothing detached.
	m2, h2, _ := setup()
	d := ctSpec("db", true)
	d.Disabled = true
	m2.Apply([]spec.Container{d}, true)
	if got := h2.take(); strings.Contains(got, "detach") {
		t.Errorf("a container that never ran: %s", got)
	}
}

// Each log setting changes live: a running container is updated, never restarted, and the same
// settings again change nothing (CT-LOG-LIVE-1).
func TestLogSettingsAreLive(t *testing.T) {
	edits := map[string]func(*spec.Log){
		"log-target":      func(l *spec.Log) { l.Target = "none" },
		"log-tag":         func(l *spec.Log) { l.Tag = "mytag" },
		"syslog-facility": func(l *spec.Log) { l.Facility = "local3" },
		"log-rate-limit":  func(l *spec.Log) { l.RateLimit = 7 },
		"log-max-line":    func(l *spec.Log) { l.MaxLine = 512 },
		"log-buffer":      func(l *spec.Log) { l.Buffer = 9 },
	}
	for name, edit := range edits {
		m, h, _ := setup()
		s := ctSpec("solo", false)
		m.Apply([]spec.Container{s}, true)
		m.Event(Event{ID: "id-solo", Started: true})
		h.take()
		m.Apply([]spec.Container{s}, false)
		if got := h.take(); got != "" {
			t.Fatalf("%s: an unchanged apply did %q", name, got)
		}
		edit(&s.Log)
		m.Apply([]spec.Container{s}, false)
		if got := h.take(); got != "update solo" {
			t.Errorf("%s: %q, want a live update and no restart", name, got)
		}
	}
}

// dadHost is a fakeHost whose addresses stay tentative until released.
type dadHost struct {
	*fakeHost
	release chan error
	waiting chan struct{}
}

func (h *dadHost) WaitUsable(c spec.Container) error {
	h.waiting <- struct{}{}
	return <-h.release
}

func (h *dadHost) sawWait(t *testing.T) {
	t.Helper()
	select {
	case <-h.waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("the address wait never started")
	}
}

func dadSetup() (*Manager, *dadHost) {
	m, fh, _ := setup()
	h := &dadHost{fakeHost: fh, release: make(chan error, 1), waiting: make(chan struct{}, 4)}
	m.host = h
	return m, h
}

// The wait for addresses is off the manager's lock (a stop or an update must not queue behind it), and
// the container only spawns once the wait is over.
func TestAddressWaitIsOffTheLockAndGatesTheSpawn(t *testing.T) {
	m, h := dadSetup()
	s := ctSpec("a", true)
	m.Apply([]spec.Container{s}, false)
	m.NetReady(s.ID)
	h.sawWait(t)
	got := make(chan struct{})
	go func() { m.Statuses(); close(got) }() // takes the lock
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the manager's lock is held through the address wait")
	}
	m.mu.Lock()
	spawned := strings.Contains(strings.Join(h.calls, ", "), "spawn")
	m.mu.Unlock()
	if spawned {
		t.Fatal("spawned before the addresses were usable")
	}
	h.release <- nil
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		spawned = strings.Contains(strings.Join(h.calls, ", "), "spawn a")
		m.mu.Unlock()
		if spawned {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("not spawned after the addresses became usable")
}

// A container stopped during the wait never spawns, and a failed wait fails the start.
func TestAddressWaitStoppedOrFailedNeverSpawns(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop bool
		err  error
	}{{"stopped", true, nil}, {"failed", false, errors.New("2001:db8::10 failed duplicate address detection")}} {
		t.Run(tc.name, func(t *testing.T) {
			m, h := dadSetup()
			s := ctSpec("a", true)
			m.Apply([]spec.Container{s}, false)
			m.NetReady(s.ID)
			h.sawWait(t)
			if tc.stop {
				s.Disabled = true
				m.Apply([]spec.Container{s}, false)
			}
			h.release <- tc.err
			time.Sleep(100 * time.Millisecond)
			st := state(m, s.ID)
			m.mu.Lock()
			calls := strings.Join(h.calls, ", ")
			m.mu.Unlock()
			if strings.Contains(calls, "spawn") {
				t.Fatalf("spawned: %s", calls)
			}
			if !tc.stop && !strings.Contains(st.LastError, "duplicate address") {
				t.Fatalf("the failure isn't shown: %+v", st)
			}
		})
	}
}

// markHost is a host that keeps what each container was started with, as the shim's record does.
type markHost struct {
	*fakeHost
	marks map[string]spec.StartMark
}

func (h *markHost) Mark(c spec.Container, m spec.StartMark) { h.marks[c.ID] = m }
func (h *markHost) Marks() map[string]spec.StartMark        { return h.marks }

// A container whose config changed while the manager was down is adopted as running what it
// was started with, so the next Apply restarts it. The control: the same config is left alone.
func TestAdoptedContainerRestartsWhenItsConfigChangedWhileTheManagerWasDown(t *testing.T) {
	old := ctSpec("web", false)
	old.Digest = "sha256:old"
	started := func() (*Manager, *markHost, *clock) {
		h := &markHost{fakeHost: &fakeHost{images: map[string]bool{dig: true, "sha256:old": true}, running: map[string]time.Time{}, fail: map[string]error{}}, marks: map[string]spec.StartMark{}}
		c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
		m := New(h, c.now)
		m.SyncHealth, m.SyncPrepare = true, true
		m.Apply([]spec.Container{old}, true)
		h.running["id-web"] = c.t
		m.Event(Event{ID: "id-web", Started: true})
		if st := state(m, "id-web"); st.State != lifecycle.Running || st.Digest != "sha256:old" {
			t.Fatalf("setup: %+v", st)
		}
		h.take()
		// The manager dies and a new one starts, as the shim's record stays.
		m2 := New(h, c.now)
		m2.SyncHealth, m2.SyncPrepare = true, true
		return m2, h, c
	}
	m, h, _ := started()
	changed := old
	changed.Digest = dig
	m.Apply([]spec.Container{changed}, false)
	if got := h.take(); !strings.Contains(got, "signal-SIGTERM web") {
		t.Errorf("a change made while the manager was down was not applied: %q", got)
	}
	if st := state(m, "id-web"); st.Digest == dig && st.State == lifecycle.Running {
		t.Errorf("status names the new digest for a container still running the old one: %+v", st)
	}
	// Control: the config the container was started with changes nothing.
	m2, h2, _ := started()
	m2.Apply([]spec.Container{old}, false)
	if got := h2.take(); got != "" {
		t.Errorf("an unchanged container was touched: %q", got)
	}
	if st := state(m2, "id-web"); st.State != lifecycle.Running || st.Digest != "sha256:old" {
		t.Errorf("control: %+v", st)
	}
}

// A shim that was started and never reports does not leave the container starting for ever.
// The control: one that reports in time is running.
func TestSpawnedShimThatNeverReportsFailsTheStart(t *testing.T) {
	m, h, c := setup()
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	if got := h.take(); got != "prepare solo, attach solo, spawn solo" {
		t.Fatal(got)
	}
	c.add(lifecycle.StartTimeout - time.Second)
	m.Tick()
	if st := state(m, "id-solo"); st.State != lifecycle.Starting {
		t.Fatalf("before the limit: %+v", st)
	}
	c.add(2 * time.Second)
	m.Tick()
	st := state(m, "id-solo")
	if st.State == lifecycle.Starting || !strings.Contains(st.LastError, "did not report") {
		t.Errorf("after the limit: %+v", st)
	}
	if got := h.take(); !strings.Contains(got, "cleanup solo") {
		t.Errorf("what the shim left was not deleted: %q", got)
	}
	// Control: a shim that reports is running, and no limit touches it.
	m2, h2, c2 := setup()
	m2.Apply([]spec.Container{ctSpec("ok", false)}, true)
	h2.take()
	m2.Event(Event{ID: "id-ok", Started: true})
	c2.add(10 * lifecycle.StartTimeout)
	m2.Tick()
	if st := state(m2, "id-ok"); st.State != lifecycle.Running {
		t.Errorf("control: %+v", st)
	}
}

// A stop of a container whose shim is gone finishes when the shim's end is reported, and the
// network is taken down (the exit is the only thing that finishes a stop).
func TestStopFinishesWhenTheShimsEndIsReported(t *testing.T) {
	m, h, c := setup()
	m.Apply([]spec.Container{ctSpec("web", false)}, true)
	m.Event(Event{ID: "id-web", Started: true})
	h.take()
	m.Action("id-web", "stop")
	c.add(time.Minute)
	m.Tick() // the kill at the timeout
	if st := state(m, "id-web"); st.State != lifecycle.Stopping {
		t.Fatalf("a stop with no exit: %+v", st)
	}
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{Code: -1}, Why: "the container's shim ended without reporting"})
	if st := state(m, "id-web"); st.State != lifecycle.Held {
		t.Errorf("after the shim's end: %+v", st)
	}
}

// ownerHost is a host that deletes what a removed container leaves and lists orphans, as the real one does.
type ownerHost struct {
	*fakeHost
	removed   []string
	removeErr error
	orphans   []string
	destroyed []string
	heldSeen  map[string]map[string]bool
	keepSeen  []bool
	released  []string
	dropped   []string // the mounts the spec had when DropVolumes ran
}

func (h *ownerHost) Remove(c spec.Container) error {
	if h.removeErr != nil {
		return h.removeErr
	}
	h.removed = append(h.removed, c.Name)
	return nil
}
func (h *ownerHost) Orphans(held map[string]map[string]bool) ([]string, error) {
	h.heldSeen = held
	return h.orphans, nil
}
func (h *ownerHost) Prepare(c spec.Container) error {
	h.keepSeen = append(h.keepSeen, c.KeepRemovedVolumes)
	return h.fakeHost.Prepare(c)
}
func (h *ownerHost) DropVolumes(c spec.Container) error {
	var ids []string
	for _, m := range c.Mounts {
		ids = append(ids, m.ID)
	}
	h.dropped = append(h.dropped, strings.Join(ids, ","))
	return nil
}
func (h *ownerHost) Datasets(c spec.Container) []string {
	out := []string{"pool/ct/" + c.ID + "/root"}
	for _, m := range c.Mounts {
		out = append(out, "pool/ct/"+c.ID+"/vol/"+m.ID)
	}
	return out
}
func (h *ownerHost) Release(c spec.Container) error { h.released = append(h.released, c.Name); return nil }
func (h *ownerHost) DestroyOrphan(ds string) error { h.destroyed = append(h.destroyed, ds); return nil }

func ownerSetup() (*Manager, *ownerHost, *clock) {
	h := &ownerHost{fakeHost: &fakeHost{images: map[string]bool{dig: true}, running: map[string]time.Time{}, fail: map[string]error{}}}
	c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	m := New(h, c.now)
	m.SyncHealth, m.SyncPrepare = true, true
	return m, h, c
}

// A container whose row is removed is deleted once it has stopped, never while it runs. The
// control: a container that is only disabled keeps what it has.
func TestRemovedContainerLeavesNothingBehind(t *testing.T) {
	m, h, _ := ownerSetup()
	web, other := ctSpec("web", false), ctSpec("other", false)
	m.Apply([]spec.Container{web, other}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Event(Event{ID: "id-other", Started: true})
	h.take()
	other.Disabled = true
	m.Apply([]spec.Container{other}, false) // web's row is gone, other's is disabled
	m.Settle()
	if len(h.removed) != 0 {
		t.Fatalf("removed while it was still running: %v", h.removed)
	}
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Event(Event{ID: "id-other", Exit: lifecycle.Exit{}})
	if strings.Join(h.removed, ",") != "web" {
		t.Errorf("removed %v, want only web (a disabled container keeps what it has)", h.removed)
	}
}

// A removal that fails is tried again later, and the container is not forgotten meanwhile.
func TestFailedRemovalIsRetried(t *testing.T) {
	m, h, c := ownerSetup()
	m.Apply([]spec.Container{ctSpec("web", false)}, true)
	m.Event(Event{ID: "id-web", Started: true})
	h.removeErr = errors.New("dataset is busy")
	m.Apply(nil, false)
	m.Settle()
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	if len(h.removed) != 0 || state(m, "id-web").ID == "" {
		t.Fatalf("a failed removal forgot the container: %v", h.removed)
	}
	c.add(reapRetry / 2)
	m.Tick()
	h.removeErr = nil
	m.Tick()
	if len(h.removed) != 0 {
		t.Errorf("tried again before the retry time")
	}
	c.add(reapRetry)
	m.Tick()
	if strings.Join(h.removed, ",") != "web" || state(m, "id-web").ID != "" {
		t.Errorf("removed %v after the retry time", h.removed)
	}
}

// Orphans are listed and destroyed only once the manager knows what is held, and only by the name the list
// gives. The control: a name the list gives is destroyed.
func TestDestroyOrphanOnlyDestroysAnOrphan(t *testing.T) {
	m, h, _ := ownerSetup()
	h.orphans = []string{"zroot/ct/gone/vol/m9"}
	if _, err := m.Orphans(); err == nil {
		t.Error("orphans listed before the manager was sent its containers")
	}
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}, {ID: "t1", Type: "tmpfs"}}
	m.Apply([]spec.Container{web}, true)
	if err := m.DestroyOrphan("zroot/ct/id-web/vol/m1"); err == nil || len(h.destroyed) != 0 {
		t.Errorf("a held dataset was destroyed: %v %v", err, h.destroyed)
	}
	if !h.heldSeen["id-web"]["m1"] || h.heldSeen["id-web"]["t1"] {
		t.Errorf("held: %v", h.heldSeen)
	}
	if err := m.DestroyOrphan("zroot/ct/gone/vol/m9"); err != nil || len(h.destroyed) != 1 {
		t.Errorf("control: %v %v", err, h.destroyed)
	}
}

// A change to the registry's signature policy or keys restarts nothing that runs: it is read at a start.
// The control: a changed digest does restart.
func TestSignaturePolicyChangeRestartsNothing(t *testing.T) {
	m, h, _ := setup()
	s := ctSpec("web", false)
	m.Apply([]spec.Container{s}, true)
	m.Event(Event{ID: "id-web", Started: true})
	h.take()
	s.SigPolicy, s.SigKeys = "require", []string{"sha256:aa"}
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); got != "" {
		t.Errorf("a policy change did %s", got)
	}
	s.Digest = "sha256:bb"
	h.images["sha256:bb"] = true
	m.Apply([]spec.Container{s}, false)
	if got := h.take(); !strings.Contains(got, "signal") {
		t.Errorf("control: a new digest did %q", got)
	}
}

// Holding the containers closed stops every one and removes nothing: the root clone and the
// volumes of each are what the next good pass starts from. The control is a row that is really gone,
// which a settle removes.
func TestHoldStopsEveryContainerAndRemovesNothing(t *testing.T) {
	m, h, _ := ownerSetup()
	web, other := ctSpec("web", false), ctSpec("other", false)
	m.Apply([]spec.Container{web, other}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Event(Event{ID: "id-other", Started: true})
	m.Hold()
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Event(Event{ID: "id-other", Exit: lifecycle.Exit{}})
	m.Settle()
	if len(h.removed) != 0 {
		t.Fatalf("a hold removed %v", h.removed)
	}
	for _, id := range []string{"id-web", "id-other"} {
		if st := state(m, id); st.ID == "" || st.State == lifecycle.Running {
			t.Errorf("%s after the hold: %+v", id, st)
		}
	}
	// The next good pass starts them again, from what they have.
	m.Apply([]spec.Container{web, other}, false)
	if st := state(m, "id-web"); st.State != lifecycle.Starting && st.State != lifecycle.Running {
		t.Errorf("not started again: %+v", st)
	}
	// Control: a removed row is removed, once settled.
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply([]spec.Container{other}, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Settle()
	if strings.Join(h.removed, ",") != "web" {
		t.Errorf("control: removed %v, want web", h.removed)
	}
}

// A-2952: a removed container's data is kept until the commit is settled, so a revert
// that brings the row back finds it whole; and the row coming back cancels the removal.
func TestRemovalWaitsForTheSettle(t *testing.T) {
	m, h, c := ownerSetup()
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}}
	m.Apply([]spec.Container{web}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	c.add(10 * reapRetry)
	m.Tick()
	if len(h.removed) != 0 {
		t.Fatalf("removed before the commit was confirmed: %v", h.removed)
	}
	if _, err := m.Orphans(); err != nil || !h.heldSeen["id-web"]["m1"] {
		t.Errorf("the dataset of a removal not yet confirmed must not be an orphan: %v %v", err, h.heldSeen)
	}
	// The confirm lapsed: the row comes back, and nothing is destroyed by a later settle.
	m.Apply([]spec.Container{web}, false)
	m.Settle()
	if len(h.removed) != 0 {
		t.Fatalf("a row that came back was removed: %v", h.removed)
	}
	// A settle that could not remove (the dataset is busy) does not settle a removal made later.
	m.Event(Event{ID: "id-web", Started: true})
	h.removeErr = errors.New("dataset is busy")
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Settle()
	m.Apply([]spec.Container{web}, false)
	h.removeErr = nil
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	c.add(10 * reapRetry)
	m.Tick()
	if len(h.removed) != 0 {
		t.Fatalf("an old settle covered a new removal: %v", h.removed)
	}
	// Control: confirmed, the removal goes through.
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Settle()
	if strings.Join(h.removed, ",") != "web" || state(m, "id-web").ID != "" {
		t.Errorf("control: removed %v", h.removed)
	}
}

// A shim that says nothing after the kill does not hold a stop for ever: the container is
// cleaned up and ends as a failed exit with the reason.
func TestStuckShimEndsTheStop(t *testing.T) {
	m, h, c := setup()
	m.Apply([]spec.Container{ctSpec("solo", false)}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	m.Action("id-solo", "stop")
	c.add(11 * time.Second)
	m.Tick()
	h.take()
	c.add(lifecycle.KillTimeout - time.Second)
	m.Tick()
	if st := state(m, "id-solo"); st.State != lifecycle.Stopping {
		t.Fatalf("control: ended before the second limit: %+v", st)
	}
	c.add(2 * time.Second)
	m.Tick()
	st := state(m, "id-solo")
	if st.State == lifecycle.Stopping || st.ExitCode != -1 || h.take() != "cleanup solo" {
		t.Errorf("still stuck, or not cleaned up: %+v", st)
	}
}

// A mark made by a manager whose hashes differ (another version) is not compared: the running
// container is adopted as it is, but a changed image still restarts it. The control is a mark of this
// version with a different hash, which restarts it.
func TestAdoptTakesAMarkOfAnotherVersionAsUnknown(t *testing.T) {
	web := ctSpec("web", false)
	adopt := func(mark spec.StartMark) (*Manager, *markHost) {
		h := &markHost{fakeHost: &fakeHost{images: map[string]bool{dig: true, "sha256:old": true}, running: map[string]time.Time{}, fail: map[string]error{}}, marks: map[string]spec.StartMark{"id-web": mark}}
		c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
		h.running["id-web"] = c.t
		m := New(h, c.now)
		m.SyncHealth, m.SyncPrepare = true, true
		return m, h
	}
	m, h := adopt(spec.StartMark{Ver: markVersion + 1, Hash: "other", Live: "other", Digest: dig})
	m.Apply([]spec.Container{web}, false)
	if got := h.take(); got != "" {
		t.Errorf("a mark of another version restarted the container: %q", got)
	}
	changed := web
	changed.Digest = "sha256:old"
	m, h = adopt(spec.StartMark{Ver: markVersion + 1, Hash: "other", Live: "other", Digest: dig})
	m.Apply([]spec.Container{changed}, false)
	if got := h.take(); !strings.Contains(got, "signal-SIGTERM web") {
		t.Errorf("a changed image was not applied: %q", got)
	}
	m, h = adopt(spec.StartMark{Ver: markVersion, Hash: "other", Live: "other", Digest: dig})
	m.Apply([]spec.Container{web}, false)
	if got := h.take(); !strings.Contains(got, "signal-SIGTERM web") {
		t.Errorf("control: a mark of this version with another hash was not restarted: %q", got)
	}
}

// A mount row that goes in a commit that is not final keeps its dataset until the settle: the
// restart it causes is told to keep it, and nothing drops it until Settle. The controls: the settle does
// drop it, and a commit that removes no mount row drops nothing.
func TestRemovedMountRowWaitsForTheSettle(t *testing.T) {
	m, h, _ := ownerSetup()
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}, {ID: "m2", Type: "dataset"}}
	m.Apply([]spec.Container{web}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Settle()
	if len(h.dropped) != 0 {
		t.Fatalf("a settle with no mount row removed dropped %v", h.dropped)
	}
	h.keepSeen = nil
	less := web
	less.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}}
	m.Apply([]spec.Container{less}, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m.Tick()
	if len(h.keepSeen) == 0 {
		t.Fatal("the container was not restarted")
	}
	for _, k := range h.keepSeen {
		if !k {
			t.Errorf("a start inside the confirm window was told to drop the removed mount's dataset: %v", h.keepSeen)
		}
	}
	if len(h.dropped) != 0 {
		t.Fatalf("dropped before the settle: %q", h.dropped)
	}
	// The revert brings the row back: the settle then runs the drop against a spec that holds both.
	m.Apply([]spec.Container{web}, false)
	m.Settle()
	if strings.Join(h.dropped, "|") != "m1,m2" {
		t.Errorf("after the revert the drop saw %q, want both mounts held", h.dropped)
	}
	// The control: a removal that is final is dropped at its settle, with only m1 held.
	h.dropped = nil
	m.Apply([]spec.Container{less}, false)
	m.Settle()
	if strings.Join(h.dropped, "|") != "m1" {
		t.Errorf("control: a final removal's drop saw %q, want m1", h.dropped)
	}
}

// A disabled mount row is held, not removed: its dataset is one the container's config still
// has, so it is not an orphan and a settle does not drop it.
func TestDisabledMountRowIsHeld(t *testing.T) {
	m, h, _ := ownerSetup()
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}}
	web.HeldVolumes = []string{"m2"}
	m.Apply([]spec.Container{web}, true)
	if _, err := m.Orphans(); err != nil || !h.heldSeen["id-web"]["m2"] || !h.heldSeen["id-web"]["m1"] {
		t.Errorf("held %v (%v)", h.heldSeen, err)
	}
	// Disabling a mount that was applied is not a removal.
	was := ctSpec("web", false)
	was.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}, {ID: "m2", Type: "dataset"}}
	m2, h2, _ := ownerSetup()
	m2.Apply([]spec.Container{was}, true)
	m2.Event(Event{ID: "id-web", Started: true})
	m2.Apply([]spec.Container{web}, false)
	m2.Settle()
	if len(h2.dropped) != 0 {
		t.Errorf("disabling a mount dropped %v", h2.dropped)
	}
}

type killHost struct{ *fakeHost }

func (h killHost) KillShim(c spec.Container) error { return h.rec("kill-shim", c) }

// The shim a stop gave up on is ended before the stop is, so it cannot come back and write its
// exit over a later start's record. The control: a stop that ends by itself (the shim reports) kills nothing.
func TestStuckShimIsEnded(t *testing.T) {
	h := killHost{&fakeHost{images: map[string]bool{dig: true}, running: map[string]time.Time{}, fail: map[string]error{}}}
	c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	m := New(h, c.now)
	m.SyncHealth, m.SyncPrepare = true, true
	m.Apply([]spec.Container{ctSpec("solo", false), ctSpec("fine", false)}, true)
	m.Event(Event{ID: "id-solo", Started: true})
	m.Event(Event{ID: "id-fine", Started: true})
	m.Action("id-solo", "stop")
	m.Action("id-fine", "stop")
	c.add(11 * time.Second)
	m.Tick()
	m.Event(Event{ID: "id-fine", Exit: lifecycle.Exit{}})
	h.take()
	c.add(lifecycle.KillTimeout + time.Second)
	m.Tick()
	got := h.take()
	if !strings.Contains(got, "kill-shim solo, cleanup solo") || strings.Contains(got, "kill-shim fine") {
		t.Errorf("calls %q", got)
	}
}

// A removal nobody settles shows what it keeps while it waits, and after settleBound the manager hands it
// over: it lets go of the bundle, forgets the container, and destroys nothing, so its datasets are orphans for the
// destroy action. The controls: before the bound nothing is released, and a settled removal is removed, not released.
func TestUnsettledRemovalIsShownThenHandedOver(t *testing.T) {
	m, h, c := ownerSetup()
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}}
	m.Apply([]spec.Container{web}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	st := state(m, "id-web")
	if !st.Removing || strings.Join(st.RemovingDatasets, ",") != "pool/ct/id-web/root,pool/ct/id-web/vol/m1" {
		t.Fatalf("a removal waiting for its settle: %+v", st)
	}
	c.add(settleBound - time.Minute)
	m.Tick()
	if len(h.released) != 0 || state(m, "id-web").ID == "" {
		t.Fatalf("handed over before the bound: %v", h.released)
	}
	c.add(2 * time.Minute)
	m.Tick()
	if strings.Join(h.released, ",") != "web" || state(m, "id-web").ID != "" || len(h.removed) != 0 {
		t.Errorf("after the bound: released %v, removed %v, state %+v", h.released, h.removed, state(m, "id-web"))
	}
	// The control: a removal that is settled is removed, and nothing is released.
	m2, h2, _ := ownerSetup()
	m2.Apply([]spec.Container{web}, true)
	m2.Event(Event{ID: "id-web", Started: true})
	m2.Apply(nil, false)
	m2.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	m2.Settle()
	if strings.Join(h2.removed, ",") != "web" || len(h2.released) != 0 {
		t.Errorf("control: removed %v released %v", h2.removed, h2.released)
	}
}

// A mount row whose type changed from dataset to tmpfs no longer holds its dataset, so the commit is
// treated as a removal of the volume. Controls: a row that stays a dataset, a held row, and a removal.
func TestVolumesLeftTypeChange(t *testing.T) {
	ds := spec.Container{Mounts: []spec.Mount{{ID: "m1", Type: "dataset"}}}
	if volumesLeft(ds, spec.Container{Mounts: []spec.Mount{{ID: "m1", Type: "dataset"}}}) {
		t.Error("control: a row that is still a dataset was counted as left")
	}
	if !volumesLeft(ds, spec.Container{Mounts: []spec.Mount{{ID: "m1", Type: "tmpfs"}}}) {
		t.Error("a type change to tmpfs was not counted as a volume left")
	}
	if volumesLeft(ds, spec.Container{HeldVolumes: []string{"m1"}}) {
		t.Error("control: a disabled row was counted as left")
	}
	if !volumesLeft(ds, spec.Container{}) {
		t.Error("control: a removed row was not counted as left")
	}
}

// While the core says a commit is still open (safe mode has no bound) the removal is not handed over
// for its age; once it stops saying so, the bound counts from the last time it did. Control: the same removal
// with no word from the core is handed over at the bound.
func TestPendingCommitHoldsAnUnsettledRemoval(t *testing.T) {
	m, h, c := ownerSetup()
	web := ctSpec("web", false)
	web.Mounts = []spec.Mount{{ID: "m1", Type: "dataset"}}
	m.Apply([]spec.Container{web}, true)
	m.Event(Event{ID: "id-web", Started: true})
	m.Apply(nil, false)
	m.Event(Event{ID: "id-web", Exit: lifecycle.Exit{}})
	for i := 0; i < 5; i++ { // five hours of safe mode, said every tick
		c.add(time.Hour - time.Minute)
		m.Pending()
		c.add(time.Minute)
		m.Pending()
		m.Tick()
	}
	if len(h.released) != 0 || state(m, "id-web").ID == "" {
		t.Fatalf("handed over while the commit was open: %v", h.released)
	}
	c.add(settleBound - time.Minute)
	m.Tick()
	if len(h.released) != 0 {
		t.Fatalf("handed over before the bound from the last word: %v", h.released)
	}
	c.add(2 * time.Minute)
	m.Tick()
	if strings.Join(h.released, ",") != "web" {
		t.Errorf("not handed over after the bound from the last word: %v", h.released)
	}
}
