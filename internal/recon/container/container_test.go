package container

import (
	"context"
	"errors"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/container/spec"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ct "flintwall.org/flintwall/internal/schema/container"
)

type fakeOS struct {
	installed []component.Index
	mounted   string
	running   bool
	cgroup    map[string]string
	userns    int
	chains    map[string]bool
	mem       int64
	cpus      int
	log       []string
	neigh     string
	proc      map[string]string // "<pid>/<file>"
}

func (f *fakeOS) Installed() []component.Index { return f.installed }
func (f *fakeOS) Mounted() string              { return f.mounted }
func (f *fakeOS) Mount(v string) error         { f.mounted = v; f.log = append(f.log, "mount "+v); return nil }
func (f *fakeOS) Unmount() error               { f.log = append(f.log, "unmount"); f.mounted = ""; return nil }
func (f *fakeOS) ManagerRunning() bool         { return f.running }
func (f *fakeOS) StartManager(v, _ string) error {
	f.running = true
	f.log = append(f.log, "start "+v)
	return nil
}
func (f *fakeOS) StopManager() error            { f.running = false; f.log = append(f.log, "stop"); return nil }
func (f *fakeOS) ReadCgroup(n string) string    { return f.cgroup[n] }
func (f *fakeOS) WriteCgroup(n, v string) error { f.cgroup[n] = v; return nil }
func (f *fakeOS) RemoveCgroup() error {
	f.cgroup = map[string]string{}
	f.log = append(f.log, "rmcg")
	return nil
}
func (f *fakeOS) UsernsMax() int            { return f.userns }
func (f *fakeOS) SetUsernsMax(n int) error  { f.userns = n; return nil }
func (f *fakeOS) ChainLoaded(d string) bool { return f.chains[d] }
func (f *fakeOS) MemTotal() int64           { return f.mem }
func (f *fakeOS) CPUs() int                 { return f.cpus }
func (f *fakeOS) LoadNeighbour(t string) error {
	f.neigh = t
	f.log = append(f.log, "neighbour")
	return nil
}
func (f *fakeOS) Prefixes6(string) []netip.Prefix { return nil }
func (f *fakeOS) ReadProc(pid int, file string) string {
	return f.proc[fmt.Sprintf("%d/%s", pid, file)]
}

type fakeMgr struct {
	reqs []string
	// boots is the Boot flag of each apply.
	boots    []bool
	statuses []ctl.Status
	secrets  map[string]string
	// stopOnEmpty stops every container when the empty set arrives, as a manager would in time.
	stopOnEmpty bool
	pulls       [2]int // running, queued, as a status answer carries them
	// statusErr fails the status call, as a manager whose socket is not up yet does.
	statusErr error
}

func (m *fakeMgr) Call(r ctl.Request) (ctl.Response, error) {
	m.reqs = append(m.reqs, r.Op+fmt.Sprint(len(r.Containers))+r.ID)
	if r.Op == "apply" {
		m.boots = append(m.boots, r.Boot)
	}
	if r.Op == "status" && m.statusErr != nil {
		return ctl.Response{}, m.statusErr
	}
	if (r.Op == "apply" && len(r.Containers) == 0 || r.Op == "hold") && m.stopOnEmpty {
		for i := range m.statuses {
			m.statuses[i].State = "stopped"
		}
	}
	if r.Op == "secrets" {
		m.secrets = r.Args["values"].(map[string]string)
		_ = m.secrets
	}
	return ctl.Response{OK: true, Statuses: m.statuses, PullsRunning: m.pulls[0], PullsQueued: m.pulls[1]}, nil
}

type secrets map[string]string

func (s secrets) Get(ref string) ([]byte, error) {
	if v, ok := s[ref]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no secret")
}

const sref = "secret:01J00000000000000000000001"

func eff(t *testing.T, enabled bool, containers ...map[string]any) *schema.Effective {
	return effWith(t, enabled, nil, containers...)
}

// effWith is eff with more settings on /container/settings.
func effWith(t *testing.T, enabled bool, settings map[string]any, containers ...map[string]any) *schema.Effective {
	reg, _ := all.Registry()
	b := schema.EmptyConfig().Edit()
	ids := map[schema.PoolName]map[string]uint32{schema.PoolCTVeth: {}, schema.PoolCTUserns: {}}
	norm := func(path, f string, v any) schema.Value {
		val, err := reg.Object(path).Field(f).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s %s: %v", path, f, err)
		}
		return val
	}
	sr := schema.NewRow(schema.SingletonID, "").With("disabled", norm(ct.SettingsPath, "disabled", !enabled))
	for k, v := range settings {
		sr = sr.With(k, norm(ct.SettingsPath, k, v))
	}
	b.Put(ct.SettingsPath, sr)
	for i, c := range containers {
		id := fmt.Sprintf("01J00000000000000000000C%02d", i)
		r := schema.NewRow(id, "")
		for k, v := range c {
			r = r.With(k, norm(ct.Path, k, v))
		}
		b.Put(ct.Path, r)
		ids[schema.PoolCTVeth][id] = uint32(i + 1)
		ids[schema.PoolCTUserns][id] = uint32(i + 1)
	}
	b.Put(ct.EnvPath, schema.NewRow("01J00000000000000000000E01", "").With("container", norm(ct.EnvPath, "container", "01J00000000000000000000C00")).
		With("name", norm(ct.EnvPath, "name", "TOKEN")).With("secret", norm(ct.EnvPath, "secret", sref)))
	return &schema.Effective{Registry: reg, Config: b.Done(), IDs: ids}
}

func web() map[string]any {
	return map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest}
}

func setup() (*Subsystem, *fakeOS, *fakeMgr) {
	o := &fakeOS{installed: []component.Index{{Version: "1.0.0", MinCore: "1.0.0", MaxCore: "1.9.0"}}, cgroup: map[string]string{}, chains: map[string]bool{}, mem: 4 << 30, cpus: 4}
	m := &fakeMgr{}
	return New(Options{OS: o, Manager: m, Secrets: secrets{sref: "s3cret"}, Core: "1.2.0"}), o, m
}

func pass(t *testing.T, s *Subsystem, e *schema.Effective) []recon.Op {
	t.Helper()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Actual(context.Background())
	ops := s.Plan(d, a)
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	// The engine verifies what it applied, which is where the names last reconciled are noted.
	s.Verify(context.Background(), d)
	return ops
}

func kinds(ops []recon.Op) string {
	var k []string
	for _, o := range ops {
		k = append(k, o.Kind)
	}
	return strings.Join(k, ",")
}

// T-CT-1's half here: disabled, or enabled with no container, nothing runs and nothing is touched.
func TestNothingRunsWithNoContainer(t *testing.T) {
	s, o, m := setup()
	if ops := pass(t, s, eff(t, false, web())); len(ops) != 0 {
		t.Errorf("disabled: %s", kinds(ops))
	}
	if ops := pass(t, s, eff(t, true)); len(ops) != 0 {
		t.Errorf("enabled with no container: %s", kinds(ops))
	}
	if o.running || o.mounted != "" || len(o.cgroup) != 0 || len(m.reqs) != 0 {
		t.Errorf("something happened: %+v %v", o, m.reqs)
	}
}

func TestManagerStartsWithTheFirstAndStopsWithTheLast(t *testing.T) {
	s, o, m := setup()
	ops := pass(t, s, eff(t, true, web()))
	if !o.running || o.mounted != "1.0.0" {
		t.Fatalf("not started: %s", kinds(ops))
	}
	if !strings.Contains(strings.Join(m.reqs, " "), "secrets0 apply1") {
		t.Errorf("the set wasn't sent: %v", m.reqs)
	}
	if o.cgroup["memory.max"] != fmt.Sprint(int64(1<<30)) || o.cgroup["cpu.max"] != "300000 100000" || o.userns != 1 {
		t.Errorf("limits %v, userns %d", o.cgroup, o.userns)
	}
	// Nothing changed: nothing to do.
	if ops := pass(t, s, eff(t, true, web())); len(ops) != 0 {
		t.Errorf("a second pass did %s", kinds(ops))
	}
	c := web()
	c["disabled"] = true
	pass(t, s, eff(t, true, c))
	if o.running || o.mounted != "" || o.userns != 0 {
		t.Errorf("the last container went and the manager runs: %+v", o)
	}
}

func TestSecretsAreSentNotStored(t *testing.T) {
	s, _, m := setup()
	pass(t, s, eff(t, true, web()))
	if m.secrets[sref] != "czNjcmV0" {
		t.Errorf("secrets sent %v", m.secrets)
	}
	d, _ := s.Desired(eff(t, true, web()))
	if b := fmt.Sprintf("%+v", d); strings.Contains(b, "s3cret") {
		t.Error("a secret's value is in the desired state")
	}
}

// A host end comes up only once its container-source chain is in.
// netEff is a container on a network, its host end ct1, with the component enabled.
func netEff(t *testing.T) *schema.Effective {
	reg, _ := all.Registry()
	cfg := netCfg(t, "")
	en, _ := reg.Object(ct.SettingsPath).Field("disabled").Type.Normalize(false)
	b := cfg.Edit()
	b.Put(ct.SettingsPath, schema.NewRow(schema.SingletonID, "").With("disabled", en))
	return &schema.Effective{Registry: reg, Config: b.Done(), IDs: map[schema.PoolName]map[string]uint32{
		schema.PoolCTVeth: {ctID: 1}, schema.PoolCTUserns: {ctID: 1}}}
}

// A host end comes up only once both halves of container-source are in: the inet chain, and the
// neighbour table's chain (M13-1), which is loaded for each host end the manager has attached.
func TestNetReadyWaitsForTheChain(t *testing.T) {
	s, o, m := setup()
	pass(t, s, netEff(t))
	m.statuses = []ctl.Status{{ID: ctID, WaitingNet: true, HostEnd: "ct1"}}
	m.reqs = nil
	ops := pass(t, s, netEff(t))
	if strings.Contains(kinds(ops), "net-ready") {
		t.Error("net-ready before the chain")
	}
	if kinds(ops) != "neighbour-table" || !strings.Contains(o.neigh, `device "ct1"`) || !strings.Contains(o.neigh, "arp saddr ip != { 0.0.0.0, 192.0.2.10 }") {
		t.Fatalf("the neighbour table: %s\n%s", kinds(ops), o.neigh)
	}
	// The neighbour chain in and the inet chain not: still waiting.
	if ops := pass(t, s, netEff(t)); strings.Contains(kinds(ops), "net-ready") {
		t.Error("net-ready with only the neighbour chain in")
	}
	// The inet chain in the same pass as the neighbour chain first goes in: it waits a pass, as only
	// a loaded table counts.
	s2, o2, m2 := setup()
	pass(t, s2, netEff(t))
	m2.statuses = []ctl.Status{{ID: ctID, WaitingNet: true, HostEnd: "ct1"}}
	o2.chains["ct1"] = true
	if ops := pass(t, s2, netEff(t)); kinds(ops) != "neighbour-table" {
		t.Errorf("both at once: %s", kinds(ops))
	}
	if ops := pass(t, s2, netEff(t)); kinds(ops) != "net-ready" {
		t.Errorf("the pass after: %s", kinds(ops))
	}
	o.chains["ct1"] = true
	if ops := pass(t, s, netEff(t)); kinds(ops) != "net-ready" {
		t.Errorf("once the chain is in: %s", kinds(ops))
	}
	if !strings.Contains(strings.Join(m.reqs, " "), "net-ready0"+ctID) {
		t.Errorf("%v", m.reqs)
	}
	// The container gone, its chain goes with the table.
	m.statuses = nil
	pass(t, s, netEff(t))
	if strings.Contains(o.neigh, "ct1") {
		t.Errorf("a gone host end kept its chain:\n%s", o.neigh)
	}
}

func TestIncompatibleComponentRunsNothing(t *testing.T) {
	s, o, _ := setup()
	o.installed = []component.Index{{Version: "2.0.0", MinCore: "2.0.0", MaxCore: "2.9.0"}}
	pass(t, s, eff(t, true, web()))
	if o.running {
		t.Error("an incompatible component started the manager")
	}
	d, _ := s.Desired(eff(t, true, web()))
	al := s.Alerts(context.Background(), d)
	if len(al) == 0 || al[0].Kind != "container-component-incompatible" {
		t.Errorf("%v", al)
	}
}

func TestAutoMemoryOnFourGigabytes(t *testing.T) {
	s, o, _ := setup()
	if s.AutoMemory() != 1<<30 {
		t.Errorf("a quarter of 4 GiB: %d", s.AutoMemory())
	}
	s.o.Budget = func() int64 { return 512 << 20 }
	if s.AutoMemory() != 512<<20 {
		t.Error("the budget's figure, below a quarter, isn't used")
	}
	c := web()
	c["memory-max"] = "600M"
	d, _ := s.Desired(eff(t, true, c))
	found := false
	for _, a := range s.Alerts(context.Background(), d) {
		found = found || a.Kind == "container-memory-oversubscribed"
	}
	if !found {
		t.Error("W-CT-3 under auto")
	}
	o.cpus = 2
	found = false
	for _, a := range s.Alerts(context.Background(), d) {
		found = found || a.Kind == "container-few-cpus"
	}
	if !found {
		t.Error("W-CT-2 on two CPUs")
	}
}

// The last container is stopped by the manager before the manager goes.
func TestLastContainerStopsBeforeTheManager(t *testing.T) {
	s, o, m := setup()
	pass(t, s, eff(t, true, web()))
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "running"}}
	m.reqs = nil
	if ops := pass(t, s, eff(t, false)); kinds(ops) != "containers" || !o.running {
		t.Fatalf("with one running: %s", kinds(ops))
	}
	// Told to hold, not sent the empty set that has the manager destroy what a removal destroys.
	if r := strings.Join(m.reqs, " "); !strings.Contains(r, "hold0") || strings.Contains(r, "apply0") {
		t.Errorf("the stop was not a hold, or an empty set was sent: %v", m.reqs)
	}
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "stopped"}}
	pass(t, s, eff(t, false))
	if o.running || o.mounted != "" {
		t.Error("the manager outlived its containers' stop")
	}
}

func TestVerifySeesAManagerThatShouldntRun(t *testing.T) {
	s, o, _ := setup()
	o.running = true
	d, _ := s.Desired(eff(t, false))
	if dr := s.Verify(context.Background(), d); len(dr) != 1 || dr[0].Object != "flintwall-ctr" {
		t.Errorf("%v", dr)
	}
}

// A container's host end is named by its container in /interface, from the set last sent.
func TestHostEndsNameTheirContainer(t *testing.T) {
	s, _, _ := setup()
	if len(s.HostEnds()) != 0 {
		t.Error("host ends before any set")
	}
	m := &Model{Containers: []spec.Container{{ID: "a", Name: "web", Net: &spec.Net{HostEnd: "ct1"}}, {ID: "b", Name: "db", Disabled: true, Net: &spec.Net{HostEnd: "ct2"}}, {ID: "c", Name: "nonet"}}}
	if err := s.send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	got := s.HostEnds()
	if len(got) != 2 || got["ct1"] != "container/web" || got["ct2"] != "container/db" {
		t.Errorf("%v", got)
	}
	s.send(context.Background(), &Model{Containers: []spec.Container{}})
	if len(s.HostEnds()) != 0 {
		t.Error("a removed container's host end is still named")
	}
}

// Found on the lab: with RAM that isn't a multiple of four pages, auto's quarter isn't a whole page,
// the kernel keeps memory.max rounded down, and every pass put it back as drift. The kernel's
// rounding is played here; the control is the first pass, which writes the limit.
func TestMemoryMaxIsWholePages(t *testing.T) {
	s, o, _ := setup()
	o.mem = 25_205_017_931
	if ops := pass(t, s, eff(t, true, web())); !strings.Contains(kinds(ops), "cgroup") {
		t.Fatalf("control: no limit written: %s", kinds(ops))
	}
	for f, v := range o.cgroup {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && strings.HasSuffix(f, "memory.max") {
			o.cgroup[f] = strconv.FormatInt(n&^4095, 10)
		}
	}
	if ops := pass(t, s, eff(t, true, web())); len(ops) != 0 {
		t.Errorf("the kernel's rounding is drift: %s", kinds(ops))
	}
}

// Found on the lab: four shims and the manager filled the fixed 64 MiB, and the manager was
// OOM-killed when a pull started its fetch child. auto grows with the containers; a set value
// stays as set, which is the control.
func TestManagerMemoryGrowsWithContainers(t *testing.T) {
	if got := ManagerMemory(&Model{Wanted: 4}); got != (64+4*24)<<20 {
		t.Errorf("auto with four: %d", got)
	}
	if got := ManagerMemory(&Model{Wanted: 0}); got != 64<<20 {
		t.Errorf("auto with none: %d", got)
	}
	// A container's log ring is counted at what it may hold, up to the cap: 200 lines of 8 KiB by default.
	if got := ManagerMemory(&Model{Wanted: 1, LogRing: 200 * 8192}); got != (64+24)<<20+200*8192 {
		t.Errorf("auto with a ring: %d", got)
	}
	if got := ManagerMemory(&Model{Wanted: 4, ManagerMem: 100 << 20}); got != 100<<20 {
		t.Errorf("control: a set value: %d", got)
	}
}

// M13-8: the containers fail alone, and holding them closed stops every container through the manager,
// then the manager, with nothing killed; the control below is a manager that can't stop them.
func TestHoldClosedStopsEveryContainer(t *testing.T) {
	s, o, m := setup()
	if !s.FailsAlone() {
		t.Fatal("the containers must fail alone")
	}
	pass(t, s, eff(t, true, web()))
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "running"}}
	m.stopOnEmpty = true
	m.reqs = nil
	if err := s.HoldClosed(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o.running || o.cgroup["cgroup.kill"] != "" {
		t.Errorf("running %v, kill %q", o.running, o.cgroup["cgroup.kill"])
	}
	// The empty set says every row is gone, and the manager removes what a removal destroys.
	if !strings.HasPrefix(strings.Join(m.reqs, " "), "hold0") || strings.Contains(strings.Join(m.reqs, " "), "apply") {
		t.Errorf("the hold wasn't asked for, or an empty set was sent: %v", m.reqs)
	}
	if s.applied != "" {
		t.Error("the set still counts as applied")
	}
	// Not running: nothing to do.
	m.reqs = nil
	if err := s.HoldClosed(context.Background()); err != nil || len(m.reqs) != 0 {
		t.Errorf("%v %v", err, m.reqs)
	}
}

// With no manager running, containers its shims left running are killed; with nothing populated the
// cgroup is left alone, which is the control.
func TestHoldClosedKillsWhatAManagerThatDiedLeft(t *testing.T) {
	for _, populated := range []bool{true, false} {
		s, o, _ := setup()
		o.running = false
		o.cgroup["cgroup.events"] = "populated 0\nfrozen 0\n"
		if populated {
			o.cgroup["cgroup.events"] = "populated 1\nfrozen 0\n"
		}
		if err := s.HoldClosed(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := o.cgroup["cgroup.kill"] == "1"; got != populated {
			t.Errorf("populated %v: killed %v", populated, got)
		}
	}
}

// A manager that doesn't stop its containers in time has the whole cgroup killed, so no shim carries on.
func TestHoldClosedKillsWhatTheManagerDoesntStop(t *testing.T) {
	s, o, m := setup()
	pass(t, s, eff(t, true, web()))
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "running"}}
	var slept time.Duration
	s.sleep = func(d time.Duration) { slept += d }
	if err := s.HoldClosed(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o.cgroup["cgroup.kill"] != "1" || o.running {
		t.Errorf("not killed: kill %q, running %v", o.cgroup["cgroup.kill"], o.running)
	}
	if slept < holdWait {
		t.Errorf("gave up after %s, before %s", slept, holdWait)
	}
}

// T-CT-9, found on the lab: a pair's standby holds an active-only container's disabled through the
// managed layer, and the subsystem must read it there. Held, the container stops and the manager with
// it; let go, it runs, which is the control.
func TestTheStandbysHoldStopsAContainer(t *testing.T) {
	s, o, _ := setup()
	e := eff(t, true, web())
	pass(t, s, e)
	if !o.running {
		t.Fatal("the control: not running with no hold")
	}
	id := e.Config.Rows(ct.Path)[0].ID
	reg, _ := all.Registry()
	yes, err := reg.Object(ct.Path).Field("disabled").Type.Normalize(true)
	if err != nil {
		t.Fatal(err)
	}
	held := *e
	held.Managed = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{
		{Path: ct.Path, ID: id}: {"disabled": {Value: yes, Owner: "ha"}}}}
	d, err := s.Desired(&held)
	if err != nil {
		t.Fatal(err)
	}
	if m := d.(*Model); m.Wanted != 0 || m.Held != 1 || !m.Containers[0].Disabled {
		t.Fatalf("the hold wasn't read: wanted %d held %d", m.Wanted, m.Held)
	} else if m.LogRing != 0 {
		t.Errorf("a held container's log ring is counted: %d", m.LogRing)
	}
	pass(t, s, &held)
	pass(t, s, &held)
	// The manager stays for pulls and loads (HA-CT-2), with nothing wanted to run: no user namespaces
	// for a container that doesn't start.
	if !o.running || o.userns != 0 {
		t.Errorf("the manager on the standby: running %v, userns %d", o.running, o.userns)
	}
	pass(t, s, e)
	if !o.running {
		t.Error("not running again once the hold went")
	}
}

// A pair's standby never starts an active-only container, not even for the poll that holds it: the
// hold is read from HA when the config is reconciled, not from the managed layer a second later.
// Nothing is started (no manager, no mount), and it runs once HA says this box is the active one.
func TestAnActiveOnlyContainerNeverStartsOnTheStandby(t *testing.T) {
	s, o, _ := setup()
	var held bool
	var asked []string
	s.o.HeldByHA = func(_ *schema.Effective, entry string) bool { asked = append(asked, entry); return held }
	held = true
	e := eff(t, true, web())
	// The manager runs, so an image can be pulled before this box needs it (HA-CT-2), and the container
	// is in the set it is sent as disabled: nothing starts, and no user namespaces are allowed for it.
	ops := pass(t, s, e)
	if !o.running || o.userns != 0 {
		t.Fatalf("the manager on the standby: %s %+v", kinds(ops), o)
	}
	if d, _ := s.Desired(e); d.(*Model).Wanted != 0 || d.(*Model).Held != 1 || !d.(*Model).Containers[0].Disabled {
		t.Fatalf("a held container is wanted: %+v", d.(*Model))
	}
	if len(asked) == 0 || asked[0] != "/container:web" {
		t.Errorf("HA was asked about %v, want /container:web", asked)
	}
	// The control: the same config, the same pass, once this box is the active one.
	held = false
	pass(t, s, e)
	if !o.running || o.mounted != "1.0.0" {
		t.Fatal("not running once HA let it go: the test was not able to see the manager start")
	}
	// And the other way: the active gives the role up, and the container stops; the manager stays.
	held = true
	pass(t, s, e)
	pass(t, s, e)
	if d, _ := s.Desired(e); d.(*Model).Wanted != 0 || !d.(*Model).Containers[0].Disabled {
		t.Error("a box that gave up the role still wants the container")
	}
	// The control for the manager's stay: with no container enabled at all it stops.
	c := web()
	c["disabled"] = true
	pass(t, s, eff(t, true, c))
	if o.running {
		t.Error("the manager runs with no container enabled and none held")
	}
}

// A manager that has a pid and no socket yet is starting: a row's status says so, rather than failing
// the call (an operator reading status as a standby becomes active saw an internal error).
func TestStatusOfAManagerThatIsStartingSaysStarting(t *testing.T) {
	s, o, m := setup()
	o.running = true
	e := eff(t, true, web())
	row, _ := e.Row(ct.Path, "01J00000000000000000000C00")
	m.statusErr = errors.New("dial unix: connect: no such file or directory")
	out, err := s.Status(context.Background(), row)
	if err != nil || out["state"] != "starting" {
		t.Errorf("status of a manager that is not answering yet: %v %v", out, err)
	}
	// The control: the same call once it answers.
	m.statusErr = nil
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "running"}}
	if out, err := s.Status(context.Background(), row); err != nil || out["state"] != "running" {
		t.Errorf("status of an answering manager: %v %v", out, err)
	}
}

// ActiveOnlyBusy is what the peer reads before it starts its own: a listed container the manager
// still runs, starts or stops makes it true; one that has stopped, one not listed, or no manager does not.
func TestActiveOnlyBusyReadsTheListedContainersState(t *testing.T) {
	s, o, m := setup()
	e := eff(t, true, web())
	pass(t, s, e)
	id := e.Config.Rows(ct.Path)[0].ID
	entries := []string{"/container:web"}
	for _, c := range []struct {
		state string
		busy  bool
	}{{"running", true}, {"starting", true}, {"stopping", true}, {"unhealthy", true}, {"stopped", false}, {"held", false}, {"failed", false}} {
		m.statuses = []ctl.Status{{ID: id, State: c.state}}
		if got := s.ActiveOnlyBusy(entries); got != c.busy {
			t.Errorf("state %s: busy %v, want %v", c.state, got, c.busy)
		}
	}
	m.statuses = []ctl.Status{{ID: id, State: "running"}}
	if s.ActiveOnlyBusy([]string{"/container:other"}) {
		t.Error("an entry that is not a container of this box is busy")
	}
	m.statusErr = errors.New("not answering")
	if !s.ActiveOnlyBusy(entries) {
		t.Error("a manager that does not answer is taken for idle")
	}
	m.statusErr = nil
	o.running = false
	if s.ActiveOnlyBusy(entries) {
		t.Error("busy with no manager")
	}
}

// A set sent while the core boots tells the manager so, which leaves a container with
// start-on-boot=no stopped; the same set sent by a commit does not, which starts it (the control)
// (CT-STARTBOOT-1).
func TestSetSentAtBootIsMarked(t *testing.T) {
	s, _, m := setup()
	set := &Model{Containers: []spec.Container{{ID: "a", Name: "web", StartOnBoot: false}, {ID: "b", Name: "db", StartOnBoot: true}}}
	if err := s.send(recon.WithBoot(context.Background()), set); err != nil {
		t.Fatal(err)
	}
	if err := s.send(context.Background(), set); err != nil {
		t.Fatal(err)
	}
	if len(m.boots) != 2 || !m.boots[0] || m.boots[1] {
		t.Errorf("Boot on the sets sent: %v, want [true false]", m.boots)
	}
}

// What an enabled container's log ring may hold is counted in the manager's memory, the control
// being a container that is held, which counts for nothing.
func TestLogRingIsCountedForEnabledContainers(t *testing.T) {
	s, _, _ := setup()
	e := eff(t, true, web())
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	m := d.(*Model)
	if m.Wanted != 1 || m.LogRing != int64(m.Containers[0].Log.Buffer)*int64(m.Containers[0].Log.MaxLine) || m.LogRing == 0 {
		t.Errorf("wanted %d, ring %d for %+v", m.Wanted, m.LogRing, m.Containers[0].Log)
	}
}

// A dry run, a validate and a refused commit read Desired for a candidate, and that must not change
// what this box tells its pair: a candidate that renames the running container leaves the old name busy.
// The control: once the candidate is applied and verified, the new name is the one that counts.
func TestDesiredOfACandidateDoesNotChangeWhatThePeerIsTold(t *testing.T) {
	s, _, m := setup()
	e := eff(t, true, web())
	pass(t, s, e)
	id := e.Config.Rows(ct.Path)[0].ID
	m.statuses = []ctl.Status{{ID: id, State: "running"}}
	if !s.ActiveOnlyBusy([]string{"/container:web"}) {
		t.Fatal("control: the running container is not busy")
	}
	// A candidate with the row renamed.
	reg, _ := all.Registry()
	row, _ := e.Config.Row(ct.Path, id)
	nm, err := reg.Object(ct.Path).Field("name").Type.Normalize("renamed")
	if err != nil {
		t.Fatal(err)
	}
	cand := *e
	b := e.Config.Edit()
	b.Put(ct.Path, row.With("name", nm))
	cand.Config = b.Done()
	d, err := s.Desired(&cand)
	if err != nil {
		t.Fatal(err)
	}
	if !s.ActiveOnlyBusy([]string{"/container:web"}) {
		t.Error("a dry run of a rename made the running container look idle")
	}
	if s.ActiveOnlyBusy([]string{"/container:renamed"}) {
		t.Error("the candidate's name is already taken for a running container")
	}
	s.Verify(context.Background(), d)
	if !s.ActiveOnlyBusy([]string{"/container:renamed"}) {
		t.Error("once applied and verified, the new name is not the one that counts")
	}
}

// A-2952: Settle tells a running manager that what it removed is final, and does nothing for one that is
// not running. The control: a set sent is not a settle.
func TestSettleTellsTheManager(t *testing.T) {
	s, o, m := setup()
	pass(t, s, eff(t, true, web()))
	m.reqs = nil
	if err := s.Settle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(m.reqs, " ") != "settle0" {
		t.Errorf("requests %v", m.reqs)
	}
	o.running = false
	m.reqs = nil
	if err := s.Settle(context.Background()); err != nil || len(m.reqs) != 0 {
		t.Errorf("a manager that is not running was called: %v %v", err, m.reqs)
	}
}

// A-3166: the last row removed with the component still on is told to the manager, as the set it now has, and
// the manager is not stopped while it holds the removed container, so the removal can finish once the commit is
// final. The control: with the container held (nothing pending), the manager goes at once.
func TestLastRowRemovedIsToldAndKeptUntilItIsRemoved(t *testing.T) {
	s, o, m := setup()
	pass(t, s, eff(t, true, web()))
	id := "01J00000000000000000000C00"
	m.statuses = []ctl.Status{{ID: id, State: "stopped"}}
	m.reqs = nil
	pass(t, s, eff(t, true))
	if r := strings.Join(m.reqs, " "); !strings.Contains(r, "apply0") || strings.Contains(r, "hold") {
		t.Errorf("the removal was not told to the manager as a set: %v", m.reqs)
	}
	if !o.running {
		t.Fatal("the manager was stopped before the removal was told to it")
	}
	m.statuses = []ctl.Status{{ID: id, State: "stopped", Removing: true}}
	pass(t, s, eff(t, true))
	if !o.running {
		t.Error("the manager was stopped while it holds a removal that is not final")
	}
	m.statuses = nil
	pass(t, s, eff(t, true))
	if o.running {
		t.Error("the manager outlived its last container")
	}
}

// A host end the manager has attached that no wanted row holds keeps a neighbour chain that drops
// everything, until the manager detaches it. The control: an end a wanted row holds keeps its own checks.
func TestNeighbourTableClosesAnAttachedEndNoRowHolds(t *testing.T) {
	s, _, _ := setup()
	d := &Model{Ends: []nft.ContainerEnd{{ID: "a", Dev: "ct1", MAC: "02:00:00:00:00:01", V4: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}}}
	a := &Actual{Ready: map[string]bool{"ct1/attached": true, "ct2/attached": true, "ct3/attached": false}}
	text, on := s.neighbourText(d, a)
	if !on["ct1"] || !on["ct2"] || on["ct3"] {
		t.Errorf("chains for %v", on)
	}
	if !strings.Contains(text, "ct1 ether saddr != 02:00:00:00:00:01") {
		t.Errorf("control: the wanted end lost its checks:\n%s", text)
	}
	if !strings.Contains(text, "add rule netdev flintwall-ct ct2 counter drop") || strings.Contains(text, "ct2 ether saddr") {
		t.Errorf("the held end has no drop-all chain:\n%s", text)
	}
}

// A stored pool-dataset the box refuses raises container-pool-refused, with the component on or off.
// Controls: an allowed place and the default raise nothing.
func TestRefusedStoredPoolRaisesAnAlarm(t *testing.T) {
	s, _, _ := setup()
	has := func(d *Model) bool {
		for _, a := range s.Alerts(context.Background(), d) {
			if a.Kind == "container-pool-refused" {
				return true
			}
		}
		return false
	}
	for _, on := range []bool{true, false} {
		if !has(&Model{Enabled: on, Pool: "zroot/data"}) {
			t.Errorf("enabled=%v: no alarm for a refused place", on)
		}
		for _, ok := range []string{"zroot/data/container", "zroot/data/container-x", "tank/containers"} {
			if has(&Model{Enabled: on, Pool: ok}) {
				t.Errorf("enabled=%v: control: an alarm for %s", on, ok)
			}
		}
	}
}

// The logs action answers the last `lines` of the ring, 50 when unset, and never more than are there.
// Controls: the whole ring when it is shorter, and an empty ring is an empty list.
func TestLogsAnswersTheLastLines(t *testing.T) {
	var ring []string
	for i := 1; i <= 120; i++ {
		ring = append(ring, fmt.Sprintf("line %d", i))
	}
	raw, _ := json.Marshal(ring)
	if got := tailLines(raw, nil); len(got) != 50 || got[0] != "line 71" || got[49] != "line 120" {
		t.Errorf("the default: %d lines, first %v last %v", len(got), got[0], got[len(got)-1])
	}
	if got := tailLines(raw, map[string]any{"lines": json.Number("3")}); len(got) != 3 || got[0] != "line 118" {
		t.Errorf("lines=3: %v", got)
	}
	if got := tailLines(raw, map[string]any{"lines": float64(500)}); len(got) != 120 {
		t.Errorf("control: lines above the ring: %d", len(got))
	}
	if got := tailLines(nil, nil); got == nil || len(got) != 0 {
		t.Errorf("control: an empty ring: %#v", got)
	}
}

// While the manager does not answer, a container that was failed, or whose image was missing, is not read as
// well: the alarms are held, where the pass used to report none and clear them. With the manager running (the control)
// it answers, and there is no hold.
func TestAlarmsAreHeldWhileTheManagerDoesNotAnswer(t *testing.T) {
	s, _, _ := setup()
	d, _ := s.Desired(eff(t, true, web()))
	holds := func() bool {
		for _, a := range s.Alerts(context.Background(), d) {
			if a.Kind == "" && slices.Contains(a.Hold, "container-failed:") && slices.Contains(a.Hold, "container-image-missing:") {
				return true
			}
		}
		return false
	}
	if !holds() {
		t.Error("a manager that is not running holds nothing")
	}
	pass(t, s, eff(t, true, web()))
	if holds() {
		t.Error("a manager that answers still holds the alarms")

	}
}
