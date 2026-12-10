package bird

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/routing"
)

// fakeProc is BIRD's process.
type fakeProc struct {
	pid       int
	starts    []bool // recovering, per start
	stops     int
	failStart bool
}

func (p *fakeProc) PID() int { return p.pid }
func (p *fakeProc) Start(_ context.Context, recovering bool) error {
	p.starts = append(p.starts, recovering)
	if p.failStart {
		return errors.New("bird: cannot start")
	}
	p.pid = 4242
	return nil
}
func (p *fakeProc) Stop() error { p.stops++; p.pid = 0; return nil }

// fakeCtl records commands and answers from a table, by prefix.
type fakeCtl struct {
	cmds    []string
	answers map[string]string
	// errs fails a command, by prefix, as a control socket error does.
	errs map[string]error
	// cancelOn cancels the apply's context when a command with this prefix arrives, and a command whose own
	// context is already over fails as a real control connection's does.
	cancelOn string
	cancel   func()
}

func (c *fakeCtl) Do(ctx context.Context, cmd string) (ctl.Reply, error) {
	c.cmds = append(c.cmds, cmd)
	if c.cancel != nil && c.cancelOn != "" && strings.HasPrefix(cmd, c.cancelOn) {
		c.cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for prefix, err := range c.errs {
		if strings.HasPrefix(cmd, prefix) {
			return nil, err
		}
	}
	for prefix, a := range c.answers {
		if strings.HasPrefix(cmd, prefix) {
			var out ctl.Reply
			for _, l := range strings.Split(strings.TrimSuffix(a, "\n"), "\n") {
				var code int
				fmt.Sscanf(l[:4], "%d", &code)
				out = append(out, ctl.Line{Code: code, Text: l[5:]})
			}
			return out, nil
		}
	}
	if strings.HasPrefix(cmd, "configure") {
		return ctl.Reply{{Code: 3, Text: "Reconfigured"}}, nil
	}
	return ctl.Reply{{Code: 0, Text: ""}}, nil
}

type secrets map[string]string

func (s secrets) Get(ref string) ([]byte, error) {
	if v, ok := s[ref]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such secret")
}

type row struct {
	path   string
	fields map[string]any
}

func m(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func rid(i int) string { return fmt.Sprintf("01J00000000000000000000%03d", i) }

func effective(t *testing.T, rows ...row) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := rid(i)
		if o.Kind == schema.Singleton {
			id = schema.SingletonID
		}
		rw := schema.NewRow(id, "")
		if o.Kind == schema.Ordered {
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for k, v := range r.fields {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	// The running config, as a pass builds it: what Desired keeps for status and alerts is kept (A-4005).
	return &schema.Effective{Registry: reg, Config: b.Done(), Running: true}
}

const pwRef = "secret:01J0000000000000000000PASS"

func peerRows(extra ...any) []row {
	return []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0"}, "action", "accept")},
		{routing.BGPPeerPath, m(append([]any{"name", "isp", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in"}, extra...)...)},
	}
}

type rig struct {
	s     *Subsystem
	p     *fakeProc
	c     *fakeCtl
	now   time.Time
	flush int
	parse []string
}

func newRig(t *testing.T) *rig {
	r := &rig{p: &fakeProc{}, c: &fakeCtl{answers: map[string]string{}}, now: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	r.s = New(Options{Dir: filepath.Join(dir, "state"), RunDir: filepath.Join(dir, "run"), Proc: r.p, Ctl: r.c,
		Secrets: secrets{pwRef: `pa\ss`}, Now: func() time.Time { return r.now },
		Parse: func(_ context.Context, path string) error {
			data, _ := os.ReadFile(path)
			r.parse = append(r.parse, string(data))
			if strings.Contains(string(data), "{{") {
				return errors.New("a placeholder reached BIRD")
			}
			return nil
		},
		Flush: func() (int, error) { r.flush++; return 7, nil }})
	return r
}

// commit runs one pass, as the engine does: desired, actual, plan, check, apply, verify.
func (r *rig) commit(t *testing.T, e *schema.Effective) []recon.Op {
	t.Helper()
	d, err := r.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ops := r.s.Plan(d, a)
	if err := r.s.Check(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if drift := r.s.Verify(context.Background(), d); len(drift) > 0 {
		t.Fatalf("drift after apply: %v", drift)
	}
	return ops
}

func kinds(ops []recon.Op) string {
	var out []string
	for _, o := range ops {
		out = append(out, o.Kind)
	}
	return strings.Join(out, ",")
}

func TestStartConfigureAndStop(t *testing.T) {
	r := newRig(t)
	if ops := r.commit(t, effective(t, row{routing.BGPInstancePath, m("name", "edge", "as", 64512)})); len(ops) != 0 {
		t.Fatalf("nothing needs BIRD, and: %s", kinds(ops))
	}
	if ops := r.commit(t, effective(t, peerRows()...)); kinds(ops) != "start" || len(r.p.starts) != 1 || r.p.starts[0] {
		t.Fatalf("first peer: %s, starts %v", kinds(ops), r.p.starts)
	}
	// R-01: the same config again sends nothing.
	if ops := r.commit(t, effective(t, peerRows()...)); len(ops) != 0 {
		t.Fatalf("an unchanged config: %s", kinds(ops))
	}
	if len(r.c.cmds) != 0 {
		t.Fatalf("commands sent for nothing: %v", r.c.cmds)
	}
	// A filter-only change: configure soft and reload filters, no session named.
	rows := peerRows()
	rows[1].fields["set-local-pref"] = 200
	ops := r.commit(t, effective(t, rows...))
	if kinds(ops) != "configure-soft" || ops[0].Impact != schema.Live {
		t.Fatalf("a chain change: %s %v", kinds(ops), ops)
	}
	if strings.Join(r.c.cmds, "|") != fmt.Sprintf("configure soft %q|reload filters all", r.s.conf()) {
		t.Errorf("commands: %v", r.c.cmds)
	}
	// A peer setting: configure, naming the session.
	r.c.cmds = nil
	rows = peerRows("hold-time", 30)
	rows[1].fields["set-local-pref"] = 200
	ops = r.commit(t, effective(t, rows...))
	if kinds(ops) != "configure" || ops[0].Impact != schema.Flap || !strings.Contains(ops[0].Detail, "bgp/peer isp") {
		t.Fatalf("a peer change: %v", ops)
	}
	// A daemon-wide change restarts BIRD.
	rows = append(rows, row{routing.BirdPath, m("threads", 2)})
	if ops := r.commit(t, effective(t, rows...)); kinds(ops) != "restart" {
		t.Fatalf("threads: %s", kinds(ops))
	}
	// Nothing left: BIRD stops, and its routes go at once (A-360).
	if ops := r.commit(t, effective(t)); kinds(ops) != "stop" || r.flush != 1 || r.p.pid != 0 {
		t.Fatalf("stop: %s, flushed %d", kinds(ops), r.flush)
	}
	if _, err := os.Stat(r.s.conf()); err == nil {
		t.Error("the config, which holds secrets, stays after BIRD stops")
	}
}

func TestSecretsRenderedAndMasked(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, peerRows("password", pwRef)...))
	data, _ := os.ReadFile(r.s.conf())
	if !strings.Contains(string(data), `password "pa\ss";`) {
		t.Error("the password isn't in BIRD's file as it is")
	}
	model, _ := os.ReadFile(r.s.model())
	if strings.Contains(string(model), `pa\ss`) {
		t.Error("the model holds the secret")
	}
	out, err := r.s.Action(context.Background(), routing.BirdPath, "show-config", nil, "", nil)
	if err != nil || strings.Contains(out["config"].(string), `pa\ss`) {
		t.Errorf("show-config: %v %v", out, err)
	}
}

func TestRouterIDMadeOnceWithNoLoopback(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, peerRows()...))
	a, _ := os.ReadFile(r.s.conf())
	r2 := newRig(t)
	r2.s.o.Dir = r.s.o.Dir
	r2.s.hist.path = filepath.Join(r.s.o.Dir, "history.json")
	r2.commit(t, effective(t, peerRows()...))
	b, _ := os.ReadFile(r2.s.conf())
	first := strings.SplitN(string(a), "\n", 3)[1]
	if !strings.HasPrefix(first, "router id ") || first == "router id 0.0.0.0;" || first != strings.SplitN(string(b), "\n", 3)[1] {
		t.Errorf("router id: %q then %q", first, strings.SplitN(string(b), "\n", 3)[1])
	}
}

// A-360: BIRD dies, is restarted with -R, and its routes go if sessions aren't back in time.
func TestCrashRecovery(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.c.answers["show protocols all"] = "1002-bgp_" + strings.ToLower(rid(2)) + " BGP --- up 2026-11-07 11:00:00 Established\n0000 "
	r.s.Tick(context.Background(), nil) // the session was up before BIRD died
	r.p.pid = 0                         // it died
	triggered := ""
	r.s.Tick(context.Background(), func(c string) { triggered = c })
	if triggered == "" {
		t.Fatal("a dead BIRD didn't ask for a reconcile")
	}
	if ops := r.commit(t, e); kinds(ops) != "recover" || !r.p.starts[len(r.p.starts)-1] {
		t.Fatalf("recovery: %s, starts %v", kinds(ops), r.p.starts)
	}
	r.c.answers["show protocols all"] = "1002-bgp_" + strings.ToLower(rid(2)) + " BGP --- start 2026-11-07 12:00:00 Active\n0000 "
	r.now = r.now.Add(100 * time.Second)
	r.s.Tick(context.Background(), nil)
	if r.flush != 0 {
		t.Fatal("routes removed before graceful-restart-wait")
	}
	r.now = r.now.Add(200 * time.Second)
	r.s.Tick(context.Background(), nil)
	if r.flush != 1 {
		t.Fatal("routes kept after graceful-restart-wait with the session still down")
	}
	if a := r.s.Alerts(context.Background(), mustDesired(t, r.s, e)); !hasAlert(a, "bird-routes-removed") {
		t.Errorf("no alarm: %v", a)
	}
}

// The control: a session back in time keeps the routes.
func TestCrashRecoveryInTime(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.p.pid = 0
	r.commit(t, e)
	r.c.answers["show protocols all"] = "1002-bgp_" + strings.ToLower(rid(2)) + " BGP --- up 2026-11-07 12:00:00 Established\n0000 "
	r.now = r.now.Add(300 * time.Second)
	r.s.Tick(context.Background(), nil)
	if r.flush != 0 {
		t.Fatal("routes removed though the session came back")
	}
}

func TestCrashAndCantStart(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.p.pid, r.p.failStart = 0, true
	d, _ := r.s.Desired(e)
	a, _ := r.s.Actual(context.Background())
	if err := r.s.Apply(context.Background(), r.s.Plan(d, a)); err == nil || r.flush != 1 {
		t.Fatalf("a BIRD that can't start: %v, flushed %d", err, r.flush)
	}
}

func TestDeliberateStopIsNotACrash(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, peerRows()...))
	r.commit(t, effective(t))
	a, _ := r.s.Actual(context.Background())
	if a.(State).Recover {
		t.Error("a stopped BIRD looks dead")
	}
}

func TestCheckDownWritesPeerDisabled(t *testing.T) {
	r := newRig(t)
	down := map[string]bool{}
	r.s.o.ChecksDown = func(*schema.Effective) map[string]bool { return down }
	rows := append(peerRows(), row{"/routing/check", m("name", "c", "target", "192.0.2.99")})
	rows[2].fields["check"] = rid(3)
	e := effective(t, rows...)
	r.commit(t, e)
	down[rid(3)] = true
	ops := r.commit(t, e)
	if kinds(ops) != "configure" {
		t.Fatalf("a check going down: %s", kinds(ops))
	}
	data, _ := os.ReadFile(r.s.conf())
	if !strings.Contains(string(data), "disabled yes;") {
		t.Error("the peer isn't written disabled (A-624)")
	}
}

func TestLimitRestartAfter(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows("limit-restart-after", "10m")...)
	r.commit(t, e)
	name := "bgp_" + strings.ToLower(rid(2))
	r.c.answers["show protocols all"] = "1002-" + name + " BGP --- start 2026-11-07 12:00:00 Idle Route limit exceeded\n0000 "
	r.s.Tick(context.Background(), nil)
	if a := r.s.Alerts(context.Background(), mustDesired(t, r.s, e)); !hasAlert(a, "bgp-limit-hit") {
		t.Errorf("no limit alarm: %v", a)
	}
	r.now = r.now.Add(9 * time.Minute)
	r.c.cmds = nil
	r.s.Tick(context.Background(), nil)
	if strings.Contains(strings.Join(r.c.cmds, "|"), "enable") {
		t.Fatal("enabled before limit-restart-after")
	}
	r.now = r.now.Add(2 * time.Minute)
	r.s.Tick(context.Background(), nil)
	if !strings.Contains(strings.Join(r.c.cmds, "|"), `enable "`+name+`"`) {
		t.Fatalf("not enabled after limit-restart-after: %v", r.c.cmds)
	}
}

func TestSessionHistory(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	name := "bgp_" + strings.ToLower(rid(2))
	r.c.answers["show protocols all"] = "1002-" + name + " BGP --- start 2026-11-07 12:00:00 Active\n0000 "
	r.s.Tick(context.Background(), nil)
	r.c.answers["show protocols all"] = "1002-" + name + " BGP --- up 2026-11-07 12:00:00 Established\n0000 "
	r.now = r.now.Add(time.Minute)
	r.s.Tick(context.Background(), nil)
	r.c.answers["show protocols all"] = "1002-" + name + " BGP --- start 2026-11-07 12:00:00 Active\n1006-  Last error: Received: Cease: Administrative shutdown: \"maintenance\"\n0000 "
	r.now = r.now.Add(time.Hour)
	r.s.Tick(context.Background(), nil)
	rows, err := r.s.View(context.Background(), routing.BGPHistoryPath, nil)
	if err != nil || len(rows) != 1 || rows[0]["duration"] != "1h0m0s" || rows[0]["peer"] != "bgp/peer isp" || rows[0]["shutdown-message"] != "maintenance" {
		t.Fatalf("%v %v", rows, err)
	}
}

func TestPlaceholderNeverReachesBIRD(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, peerRows("password", pwRef)...))
	for _, p := range r.parse {
		if strings.Contains(p, "{{") {
			t.Error("bird -p saw a placeholder")
		}
	}
	r2 := newRig(t)
	r2.s.o.Secrets = secrets{}
	d, _ := r2.s.Desired(effective(t, peerRows("password", pwRef)...))
	if err := r2.s.Check(context.Background(), r2.s.Plan(d, nil)); err == nil {
		t.Error("a secret that can't be read passed the check")
	}
}

// haRows is a dual-session IPv4 peer, an active-only IPv6 peer, and OSPFv2 and OSPFv3 on a LAN.
func haRows() []row {
	return []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0", "::/0"}, "action", "accept")},
		{routing.BGPPeerPath, m("name", "isp4", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in", "next-hop-address", []any{"192.0.2.1"})},
		{routing.BGPPeerPath, m("name", "isp6", "instance", rid(0), "remote-address", "2001:db8::2", "remote-as", 64500, "in-filter", "in")},
		{routing.OSPFInstancePath, m("name", "v2", "version", "2")},
		{routing.OSPFInstancePath, m("name", "v3", "version", "3")},
		{routing.OSPFAreaPath, m("name", "b4", "instance", rid(4), "area-id", "0")},
		{routing.OSPFAreaPath, m("name", "b6", "instance", rid(5), "area-id", "0")},
		{routing.OSPFInterfacePath, m("area", rid(6), "interfaces", []any{"lan0"}, "passive", "yes")},
		{routing.OSPFInterfacePath, m("area", rid(7), "interfaces", []any{"lan0"}, "passive", "yes")},
	}
}

// A-397: the role reaches BIRD as a configure, never a restart: on the standby both families' OSPF
// is a stub router with every interface at the most cost, and back on the active it's as
// configured.
func TestStandbyOSPF(t *testing.T) {
	r := newRig(t)
	standby := false
	r.s.o.Standby = func() bool { return standby }
	e := effective(t, haRows()...)
	if ops := r.commit(t, e); kinds(ops) != "start" {
		t.Fatalf("start: %s", kinds(ops))
	}
	written := func() string { data, _ := os.ReadFile(r.s.conf()); return string(data) }
	if w := written(); strings.Contains(w, "stub router yes;") || strings.Contains(w, "cost 65535;") {
		t.Fatal("the active is a stub router")
	}
	standby = true
	ops := r.commit(t, e)
	if kinds(ops) != "configure" || !strings.Contains(ops[0].Detail, "ospf/instance v2") || !strings.Contains(ops[0].Detail, "ospf/instance v3") {
		t.Fatalf("to standby: %v", ops)
	}
	if w := written(); strings.Count(w, "stub router yes;") != 2 || strings.Count(w, "cost 65535;") != 2 {
		t.Errorf("the standby's OSPF isn't a stub router at the most cost on both families:\n%s", w)
	}
	standby = false
	if ops := r.commit(t, e); kinds(ops) != "configure" || strings.Contains(written(), "stub router yes;") {
		t.Fatalf("back to active: %s", kinds(ops))
	}
	if len(r.p.starts) != 1 || r.p.stops != 0 {
		t.Errorf("BIRD restarted on a role change: starts %v, stops %d", r.p.starts, r.p.stops)
	}
}

// A-359 before a planned failover: with an active-only peer about to close, announcements carry
// GRACEFUL_SHUTDOWN for graceful-shutdown-wait, applied without restarting BIRD, and it's off
// again after. Peers with nothing closing, or a wait of 0, aren't drained: the controls.
func TestDrainBeforeFailover(t *testing.T) {
	r := newRig(t)
	var slept []time.Duration
	r.s.o.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	e := effective(t, haRows()...)
	r.commit(t, e)
	calls := 0
	reconcile := func(context.Context) error {
		calls++
		ops := r.commit(t, e)
		if k := kinds(ops); k != "configure" && k != "configure-soft" {
			t.Errorf("graceful shutdown applied with %s", k)
		}
		return nil
	}
	ctx := context.Background()
	// Nothing closing, a peer that isn't there, and another object of a BGP peer's name.
	for _, closing := range [][]string{nil, {"/routing/bgp/peer:nope"}, {"/interface/pppoe-client:isp6", "/interface/wireguard:isp4"}} {
		if did, err := r.s.Drain(ctx, closing, reconcile); did || err != nil || calls != 0 {
			t.Fatalf("drained for %v: %v %v, %d reconciles", closing, did, err, calls)
		}
	}
	did, err := r.s.Drain(ctx, []string{"/interface/pppoe-client:wan", "/routing/bgp/peer:isp6"}, reconcile)
	if !did || err != nil || calls != 1 || len(slept) != 1 || slept[0] != 30*time.Second {
		t.Fatalf("the IPv6 active-only peer: %v %v, %d reconciles, slept %v", did, err, calls, slept)
	}
	data, _ := os.ReadFile(r.s.conf())
	if !strings.Contains(string(data), "define fw_gshut = 1;") {
		t.Error("BIRD's config doesn't carry graceful shutdown during the wait")
	}
	if len(r.p.starts) != 1 || r.p.stops != 0 {
		t.Errorf("BIRD restarted: starts %v, stops %d", r.p.starts, r.p.stops)
	}
	ops := r.commit(t, e)
	data, _ = os.ReadFile(r.s.conf())
	if len(ops) != 1 || !strings.Contains(string(data), "define fw_gshut = 0;") {
		t.Errorf("graceful shutdown wasn't turned off after: %s", kinds(ops))
	}
	// The IPv4 peer too, and a wait of 0 drains nothing.
	if did, _ := r.s.Drain(ctx, []string{"/routing/bgp/peer:isp4"}, reconcile); !did || calls != 2 {
		t.Error("the IPv4 active-only peer wasn't drained")
	}
	r.commit(t, e)
	e0 := effective(t, append(haRows(), row{routing.BirdPath, m("graceful-shutdown-wait", "0s")})...)
	r.commit(t, e0)
	if did, _ := r.s.Drain(ctx, []string{"/routing/bgp/peer:isp4"}, reconcile); did || calls != 2 {
		t.Error("drained with graceful-shutdown-wait=0")
	}
}

// W-HA-9's heartbeat: the router id each active-only peer uses here, on both families, the box's
// own made-once value when nothing is set, read back from the file BIRD's config was rendered
// with; an instance's ha-router-id once set. The dual-session IPv4 peer, a box before its first
// config, and HA off are the controls.
func TestActiveOnlyRouterIDs(t *testing.T) {
	r := newRig(t)
	if got := r.s.ActiveOnlyRouterIDs(); got != nil {
		t.Fatalf("before the first config: %v", got)
	}
	ha := row{"/system/ha", m("disabled", false, "config-role", "primary", "active-only", []any{"/routing/bgp/peer:isp6", "/routing/bgp/peer:isp6b"})}
	extra := row{routing.BGPPeerPath, m("name", "isp6b", "instance", rid(0), "remote-address", "2001:db8:3::6", "remote-as", 64500, "in-filter", "in", "disabled", true)}
	rows := append(haRows(), ha, extra)
	r.commit(t, effective(t, rows...))
	own, ok := r.s.storedRouterID()
	if !ok {
		t.Fatal("no router id was made")
	}
	if !strings.Contains(r.parse[len(r.parse)-1], "router id "+own+";") {
		t.Fatalf("BIRD's config doesn't have the stored id %s", own)
	}
	got := r.s.ActiveOnlyRouterIDs()
	// isp6b is disabled, as the standby holds an active-only peer, and still says.
	if len(got) != 2 || got["isp6"] != own || got["isp6b"] != own {
		t.Errorf("with nothing set: %v, want isp6 and isp6b at %s", got, own)
	}
	rows[0] = row{routing.BGPInstancePath, m("name", "edge", "as", 64512, "ha-router-id", "192.0.2.250")}
	r.commit(t, effective(t, rows...))
	if got := r.s.ActiveOnlyRouterIDs(); len(got) != 2 || got["isp6"] != "192.0.2.250" || got["isp6b"] != "192.0.2.250" {
		t.Errorf("with ha-router-id: %v", got)
	}
	r.commit(t, effective(t, append(haRows(), extra)...))
	if got := r.s.ActiveOnlyRouterIDs(); got != nil {
		t.Errorf("HA off: %v", got)
	}

	// A standby whose only peer is active-only, held disabled, runs no BIRD, so nothing has made the
	// box's own id: the heartbeat makes it, and BIRD uses that one once the peer is enabled at
	// takeover.
	r = newRig(t)
	standby := []row{{routing.BGPInstancePath, m("name", "edge", "as", 64512)}, haRows()[1], ha, extra}
	r.commit(t, effective(t, standby...))
	if len(r.p.starts) != 0 {
		t.Fatal("BIRD runs for a disabled peer")
	}
	got = r.s.ActiveOnlyRouterIDs()
	if own, ok := r.s.storedRouterID(); !ok || len(got) != 1 || got["isp6b"] != own {
		t.Fatalf("on the standby: %v, stored %q", got, own)
	}
	standby[3] = row{routing.BGPPeerPath, m("name", "isp6b", "instance", rid(0), "remote-address", "2001:db8:3::6", "remote-as", 64500, "in-filter", "in")}
	r.commit(t, effective(t, standby...))
	if len(r.parse) == 0 || !strings.Contains(r.parse[len(r.parse)-1], "router id "+got["isp6b"]+";") {
		t.Errorf("BIRD doesn't use the id the heartbeat sent, %s", got["isp6b"])
	}
}

func mustDesired(t *testing.T, s *Subsystem, e *schema.Effective) recon.State {
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func hasAlert(as []recon.Alert, kind string) bool {
	for _, a := range as {
		if a.Kind == kind || strings.HasPrefix(a.Kind, kind+":") {
			return true
		}
	}
	return false
}

// A pass in which many sessions change state writes the history once, not once a session
// (the file is up to 10,000 periods, 2.7 ms and about 1.5 MB to rewrite). The history file and
// status still read every period: 40 sessions come up and go down, and each has its closed period.
// Measured on a Ryzen 9 7950X3D: parsing a 500-session "show protocols all" is 1.7 ms, so that
// part of that fix is not changed.
func TestFlapStormWritesHistoryOnce(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, peerRows()...))
	reply := func(state string) string {
		var b strings.Builder
		for i := 0; i < 40; i++ {
			info := "Established"
			if state != "up" {
				info = "Active"
			}
			fmt.Fprintf(&b, "1002-peer%d BGP --- %s 2026-11-07 12:00:00 %s\n", i, state, info)
		}
		return b.String() + "0000 "
	}
	ctx := context.Background()
	for _, st := range []string{"up", "start", "up", "start"} {
		r.c.answers["show protocols all"] = reply(st)
		r.s.Tick(ctx, nil)
	}
	if r.s.hist.writes > 2 {
		t.Fatalf("the history was written %d times in two passes that changed 40 sessions each", r.s.hist.writes)
	}
	ps := r.s.hist.load()
	if len(ps) != 40 {
		t.Fatalf("%d periods, want 40", len(ps))
	}
	for _, p := range ps {
		if p.End.IsZero() {
			t.Fatalf("period %+v not closed", p)
		}
	}
	data, _ := os.ReadFile(r.s.hist.path)
	if !strings.Contains(string(data), `"peer39"`) {
		t.Fatal("the history file lacks a period")
	}
}

// BIRD's strings have no escapes: a secret with a quote or a line break can't be carried and
// is refused at the check; one with a backslash is written as it is (the control), since the file's
// backslash is BIRD's key.
func TestSecretBIRDCannotCarryIsRefused(t *testing.T) {
	for name, v := range map[string]string{"quote": `pa"ss`, "quote then config": "a\"; protocol device x { # ", "newline": "pa\nss", "carriage return": "pa\rss"} {
		r := newRig(t)
		r.s.o.Secrets = secrets{pwRef: v}
		d, _ := r.s.Desired(effective(t, peerRows("password", pwRef)...))
		err := r.s.Check(context.Background(), r.s.Plan(d, nil))
		if err == nil || !strings.Contains(err.Error(), "can't carry") {
			t.Errorf("%s: a secret BIRD can't carry passed the check: %v", name, err)
		}
		for _, p := range r.parse {
			if strings.Contains(p, "protocol device x") {
				t.Errorf("%s: the secret's text reached the file", name)
			}
		}
	}
	for name, v := range map[string]string{"backslash": `a\b`, "double backslash": `a\b`, "trailing backslash": `ab\`, "plain": "pass", "unicode": "pässwörd"} {
		r := newRig(t)
		r.s.o.Secrets = secrets{pwRef: v}
		r.commit(t, effective(t, peerRows("password", pwRef)...))
		data, _ := os.ReadFile(r.s.conf())
		if !strings.Contains(string(data), `password "`+v+`";`) {
			t.Errorf("%s: the password isn't in the file as it is:\n%s", name, data)
		}
	}
}

// limitAnswer is a recorded-shape BIRD show protocols all answer for an established peer: an IPv4
// channel with a receive limit and an IPv6 channel with an import and an export limit.
func limitAnswer(name string, v4imp, v4filt, v6imp, v6exp int) string {
	lines := []string{
		"1002-" + name + " BGP --- up 2026-11-07 11:30:01.250 Established",
		"1006-  BGP state:          Established",
		"1006-    Neighbor address: 192.0.2.2",
		"1006-  Channel ipv4",
		"1006-    State:          UP",
		"1006-    Receive limit:  10",
		"1006-      Action:       disable",
		fmt.Sprintf("1006-    Routes:         %d imported, %d filtered, 0 exported, 0 preferred", v4imp, v4filt),
		"1006-  Channel ipv6",
		"1006-    State:          UP",
		"1006-    Import limit:   100",
		"1006-      Action:       restart",
		"1006-    Export limit:   50",
		"1006-      Action:       warn",
		fmt.Sprintf("1006-    Routes:         %d imported, %d exported, 0 preferred", v6imp, v6exp),
		"0000 ",
	}
	return strings.Join(lines, "\n")
}

func limitWarnings(t *testing.T, r *rig, e *schema.Effective) []recon.Alert {
	t.Helper()
	r.s.Tick(context.Background(), nil)
	var out []recon.Alert
	for _, a := range r.s.Alerts(context.Background(), mustDesired(t, r.s, e)) {
		if strings.HasPrefix(a.Kind, "bgp-limit-warning:") {
			out = append(out, a)
		}
	}
	return out
}

func TestLimitWarning(t *testing.T) {
	name := "bgp_" + strings.ToLower(rid(2))
	// 6 imported and 3 filtered of a receive limit of 10 is 90%, over the default 80%; the IPv6
	// channel's 85 of an import limit of 100 is over it too, and its 20 exported of 50 is under.
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.c.answers["show protocols all"] = limitAnswer(name, 6, 3, 85, 20)
	got := limitWarnings(t, r, e)
	// One alarm for the peer, with a line for each channel.
	if len(got) != 1 || !strings.Contains(got[0].Detail, "ipv4 receive limit: 9 routes of 10") || !strings.Contains(got[0].Detail, "ipv6 import limit: 85 routes of 100") {
		t.Errorf("warnings at the default 80%%: %+v", got)
	}
	// Controls: below the share nothing is raised, on either family.
	r.c.answers["show protocols all"] = limitAnswer(name, 1, 3, 79, 20)
	if got := limitWarnings(t, r, e); len(got) != 0 {
		t.Errorf("warned under the share: %+v", got)
	}
	// An export limit counts exported routes, and the share is read from the setting.
	r.c.answers["show protocols all"] = limitAnswer(name, 0, 0, 0, 40)
	if got := limitWarnings(t, r, e); len(got) != 1 || !strings.Contains(got[0].Detail, "ipv6 export limit: 40 routes of 50") {
		t.Errorf("export limit: %+v", got)
	}
	r2 := newRig(t)
	e2 := effective(t, peerRows("limit-warning", 95)...)
	r2.commit(t, e2)
	r2.c.answers["show protocols all"] = limitAnswer(name, 6, 3, 85, 20)
	if got := limitWarnings(t, r2, e2); len(got) != 0 {
		t.Errorf("limit-warning 95 not read: %+v", got)
	}
	r2.c.answers["show protocols all"] = limitAnswer(name, 6, 4, 95, 20)
	if got := limitWarnings(t, r2, e2); len(got) != 1 || strings.Count(got[0].Detail, "routes of") != 2 {
		t.Errorf("at 95%%: %+v", got)
	}
}

// A peer that isn't established is not warned about, whatever its channels last said: the control for
// TestLimitWarning's warnings, which the same answer gives for an established one.
func TestLimitWarningNeedsAnEstablishedPeer(t *testing.T) {
	name := "bgp_" + strings.ToLower(rid(2))
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.c.answers["show protocols all"] = limitAnswer(name, 6, 3, 85, 20)
	if got := limitWarnings(t, r, e); len(got) != 1 {
		t.Fatalf("established: %+v", got)
	}
	r.c.answers["show protocols all"] = strings.Replace(limitAnswer(name, 6, 3, 85, 20), "BGP --- up 2026-11-07 11:30:01.250 Established", "BGP --- start 2026-11-07 11:30:01.250 Active", 1)
	if got := limitWarnings(t, r, e); len(got) != 0 {
		t.Errorf("a peer that is down: %+v", got)
	}
}

// ospfAnswer is a recorded-shape BIRD show ospf answer for one instance.
func ospfAnswer(name string, lsas int) string {
	return strings.Join([]string{
		"1014-" + name + ":",
		"1014-RFC1583 compatibility:   disabled",
		"1014-Stub router:             No",
		"1014-RT scheduler tick:       1",
		"1014-Number of areas:         1",
		fmt.Sprintf("1014-Number of LSAs in DB:\t%d", lsas),
		"0000 ",
	}, "\n")
}

func lsaAlarms(t *testing.T, r *rig, e *schema.Effective) []recon.Alert {
	t.Helper()
	r.s.Tick(context.Background(), nil)
	var out []recon.Alert
	for _, a := range r.s.Alerts(context.Background(), mustDesired(t, r.s, e)) {
		if strings.HasPrefix(a.Kind, "ospf-lsa-count:") {
			out = append(out, a)
		}
	}
	return out
}

// lsa-alarm raises ospf-lsa-count when the database holds more LSAs than it says (A-2510).
func TestOSPFLSAAlarm(t *testing.T) {
	name := "ospf_" + strings.ToLower(rid(0))
	row := func(extra ...any) []row {
		return []row{{routing.OSPFInstancePath, m(append([]any{"name", "site", "version", "2"}, extra...)...)}}
	}
	r := newRig(t)
	e := effective(t, row("lsa-alarm", 10)...)
	r.commit(t, e)
	r.c.answers["show ospf"] = ospfAnswer(name, 11)
	got := lsaAlarms(t, r, e)
	if len(got) != 1 || !strings.Contains(got[0].Detail, "instance site: 11 LSAs") || !strings.Contains(got[0].Detail, "alarm at 10") {
		t.Errorf("over the alarm: %+v", got)
	}
	// Controls: the number itself is not over it, and neither is less.
	for _, n := range []int{10, 3} {
		r.c.answers["show ospf"] = ospfAnswer(name, n)
		if got := lsaAlarms(t, r, e); len(got) != 0 {
			t.Errorf("%d LSAs against an alarm at 10: %+v", n, got)
		}
	}
	// With no lsa-alarm a large database raises nothing, and a protocol BIRD prints no count for raises nothing.
	r2 := newRig(t)
	e2 := effective(t, row()...)
	r2.commit(t, e2)
	r2.c.answers["show ospf"] = ospfAnswer(name, 5000)
	if got := lsaAlarms(t, r2, e2); len(got) != 0 {
		t.Errorf("no lsa-alarm set: %+v", got)
	}
	r.c.answers["show ospf"] = strings.Replace(ospfAnswer(name, 99), "Number of LSAs in DB:", "Number of nothing:", 1)
	if got := lsaAlarms(t, r, e); len(got) != 0 {
		t.Errorf("no count printed: %+v", got)
	}
}

// A placeholder in a raw row is never a secret. A user who may commit /routing but not read
// secrets must not be able to pull one into BIRD's file, where print or a match would show it. The
// generator refuses {{ in raw text, and render replaces only the references the generator wrote.
func TestRawTextNeverReadsASecret(t *testing.T) {
	const other = "secret:01J000000000000000000OTHER"
	leak := "print \"leak {{" + other + "}}\";"
	rows := peerRows()
	rows = append(rows, row{routing.FilterPath, m("chain", "in", "action", "raw", "raw", leak)})
	r := newRig(t)
	r.s.o.Secrets = secrets{pwRef: "pw", other: "topsecret"}
	if _, err := r.s.Desired(effective(t, rows...)); err == nil {
		t.Error("a raw row with a placeholder was generated")
	}
	// Even a model that holds one (an older plan, a different generator) is refused at render.
	rows = peerRows("password", pwRef)
	r2 := newRig(t)
	r2.s.o.Secrets = secrets{pwRef: "pw", other: "topsecret"}
	st, err := r2.s.Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	m := st.(State).Model
	m.Filters += "print \"{{" + other + "}}\";\n"
	if text, err := r2.s.render(m); err == nil || strings.Contains(text, "topsecret") {
		t.Errorf("a reference the generator didn't write was replaced: %v %q", err, text)
	}
	// The same reference as one the generator did write, but written once more by text: counted, so refused.
	m = st.(State).Model
	m.Filters += "print \"{{" + pwRef + "}}\";\n"
	if text, err := r2.s.render(m); err == nil || strings.Contains(text, "pw\"") && strings.Count(text, "pw") > 1 {
		t.Errorf("a second use of a written reference was replaced: %v", err)
	}
	// Control: the peer's own password is replaced.
	m = st.(State).Model
	text, err := r2.s.render(m)
	if err != nil || !strings.Contains(text, `password "pw";`) {
		t.Errorf("the peer's own password isn't in the file: %v\n%s", err, text)
	}
}

// After a crash only a session that was Established before it and isn't back costs the
// routes. A peer that was never up (switched off, a backup) doesn't, in either family. The controls
// are the same crash with the established session not back, which removes the routes.
func TestCrashRecoveryIgnoresSessionsThatWereNeverUp(t *testing.T) {
	for _, fam := range []struct{ a1, a2 string }{{"192.0.2.2", "192.0.2.3"}, {"2001:db8::2", "2001:db8::3"}} {
		for _, back := range []bool{true, false} {
			r := newRig(t)
			rows := peerRows()
			rows[2].fields["remote-address"] = fam.a1
			rows = append(rows, row{routing.BGPPeerPath, m("name", "spare", "instance", rid(0), "remote-address", fam.a2, "remote-as", 64501, "in-filter", "in")})
			e := effective(t, rows...)
			r.commit(t, e)
			n1, n2 := "bgp_"+strings.ToLower(rid(2)), "bgp_"+strings.ToLower(rid(3))
			r.c.answers["show protocols all"] = "1002-" + n1 + " BGP --- up 2026-11-07 11:00:00 Established\n1002-" + n2 + " BGP --- start 2026-11-07 11:00:00 Active\n0000 "
			r.s.Tick(context.Background(), nil)
			r.p.pid = 0
			r.commit(t, e)
			first := "up 2026-11-07 12:00:00 Established"
			if !back {
				first = "start 2026-11-07 12:00:00 Active"
			}
			r.c.answers["show protocols all"] = "1002-" + n1 + " BGP --- " + first + "\n1002-" + n2 + " BGP --- start 2026-11-07 12:00:00 Active\n0000 "
			r.now = r.now.Add(300 * time.Second)
			r.s.Tick(context.Background(), nil)
			if want := map[bool]int{true: 0, false: 1}[back]; r.flush != want {
				t.Errorf("%s, established session back=%v: flushed %d times, want %d", fam.a1, back, r.flush, want)
			}
		}
	}
}

// A Cease the neighbour sent for its own prefix limit is not this box's limit: no alarm and
// no enable. The control is the same words written by this box (BGP Error:), which are this box's.
func TestNeighbourPrefixLimitIsNotOurs(t *testing.T) {
	for _, addr := range []string{"192.0.2.2", "2001:db8::2"} {
		for _, c := range []struct {
			class string
			ours  bool
		}{{"Received:", false}, {"BGP Error:", true}} {
			r := newRig(t)
			rows := peerRows("limit-restart-after", "10m")
			rows[2].fields["remote-address"] = addr
			e := effective(t, rows...)
			r.commit(t, e)
			name := "bgp_" + strings.ToLower(rid(2))
			r.c.answers["show protocols all"] = "1002-" + name + " BGP --- start 2026-11-07 12:00:00 Idle\n1006-  Last error: " + c.class + " Cease: Maximum number of prefixes reached\n0000 "
			r.s.Tick(context.Background(), nil)
			alarm := hasAlert(r.s.Alerts(context.Background(), mustDesired(t, r.s, e)), "bgp-limit-hit")
			r.now = r.now.Add(11 * time.Minute)
			r.c.cmds = nil
			r.s.Tick(context.Background(), nil)
			enabled := strings.Contains(strings.Join(r.c.cmds, "|"), "enable")
			if alarm != c.ours || enabled != c.ours {
				t.Errorf("%s %s: alarm %v, enable %v, want both %v", addr, c.class, alarm, enabled, c.ours)
			}
		}
	}
}

// A shutdown message is written between plain quotes with no escapes, as BIRD reads it. A
// backslash reaches the peer once, and a message BIRD's string can't carry is refused before any
// command is sent (the control is a plain message, which is sent).
func TestShutdownMessageQuoting(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	name := "bgp_" + strings.ToLower(rid(2))
	for _, c := range []struct {
		msg, want string
		refused   bool
	}{
		{"maintenance", `disable "` + name + `" "maintenance"`, false},
		{`a\b`, `disable "` + name + `" "a\b"`, false},
		{`say "no"`, "", true},
		{"two\nlines", "", true},
	} {
		r.c.cmds = nil
		_, err := r.s.Action(context.Background(), routing.BGPSessionPath, "disable", nil, "isp", map[string]any{"message": c.msg})
		got := strings.Join(r.c.cmds, "|")
		if c.refused && (err == nil || got != "") || !c.refused && (err != nil || got != c.want) {
			t.Errorf("%q: err %v, sent %q, want %q", c.msg, err, got, c.want)
		}
	}
}

// txAnswer is a show protocols all answer for an established peer with n bytes waiting to be sent, and the same with
// the session down.
func txAnswer(name string, n int, up bool) string {
	head := "1002-" + name + " BGP --- up 2026-11-07 11:30:01.250 Established"
	if !up {
		head = "1002-" + name + " BGP --- start 2026-11-07 11:30:01.250 Active"
	}
	return strings.Join([]string{head, "1006-  BGP state:          Established", "1006-    Neighbor address: 192.0.2.2",
		fmt.Sprintf("1006-    TX pending:       %d bytes", n), "0000 "}, "\n")
}

func txAlarms(t *testing.T, r *rig, e *schema.Effective) []recon.Alert {
	t.Helper()
	r.s.Tick(context.Background(), nil)
	var out []recon.Alert
	for _, a := range r.s.Alerts(context.Background(), mustDesired(t, r.s, e)) {
		if strings.HasPrefix(a.Kind, "bgp-tx-queue:") {
			out = append(out, a)
		}
	}
	return out
}

// bgp-tx-queue is raised from the session's TX pending bytes against tx-size-warning: the default 2M, a peer's own
// value, and one a template gives. Under it, nothing; a session that is down is not warned about.
func TestTxQueueWarning(t *testing.T) {
	name := "bgp_" + strings.ToLower(rid(2))
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	r.c.answers["show protocols all"] = txAnswer(name, 2<<20, true)
	if got := txAlarms(t, r, e); len(got) != 1 || !strings.Contains(got[0].Detail, "2097152 bytes") || got[0].Kind != "bgp-tx-queue:isp" {
		t.Errorf("at the default: %+v", got)
	}
	r.c.answers["show protocols all"] = txAnswer(name, 2<<20-1, true)
	if got := txAlarms(t, r, e); len(got) != 0 {
		t.Errorf("just under the default: %+v", got)
	}
	r.c.answers["show protocols all"] = txAnswer(name, 2<<20, false)
	if got := txAlarms(t, r, e); len(got) != 0 {
		t.Errorf("a session that is down: %+v", got)
	}
	r2 := newRig(t)
	e2 := effective(t, peerRows("tx-size-warning", "8M")...)
	r2.commit(t, e2)
	r2.c.answers["show protocols all"] = txAnswer(name, 9<<20, true)
	if got := txAlarms(t, r2, e2); len(got) != 1 || !strings.Contains(got[0].Detail, "at 8388608") {
		t.Errorf("the peer's own value: %+v", got)
	}
	r2.c.answers["show protocols all"] = txAnswer(name, 3<<20, true)
	if got := txAlarms(t, r2, e2); len(got) != 0 {
		t.Errorf("under the peer's own value (over the default): %+v", got)
	}
}

// A change BIRD's OSPF can't take in place (the router id, RFC 1583 compatibility, the routing table, whether the box is
// an area border router) makes BIRD restart the protocol inside the configure, and with BFD sessions in the instance
// BIRD 3.2.4 then ended, so the commit was reverted (TestP5OSPFInstanceStopsWithBFD, A-3087). With an interface on
// bfd yes in the applied block the daemon is restarted instead, and the plan says so. Controls: the same changes
// with no BFD in the instance are a configure, and so are a stub-router change (HA flips it) and a cost change with BFD.
func TestOSPFProtocolRestartWithBFDRestartsTheDaemon(t *testing.T) {
	type inst struct {
		bfd, rfc1583, stub bool
		routerID, table    string
		areas              int
	}
	rows := func(c inst) []row {
		in := m("name", "v2", "version", "2", "router-id", c.routerID, "rfc1583-compat", c.rfc1583, "stub-router", c.stub)
		if c.table != "" {
			in["routing-table"] = c.table
		}
		out := []row{
			{routing.Table.Path, m("name", "isp", "table-id", 200)},
			{routing.OSPFInstancePath, in},
			{routing.OSPFAreaPath, m("name", "b0", "instance", rid(1), "area-id", "0")},
			{routing.OSPFInterfacePath, m("area", rid(2), "interfaces", []any{"lan0"}, "use-bfd", c.bfd)},
		}
		if c.areas > 1 {
			out = append(out, row{routing.OSPFAreaPath, m("name", "b1", "instance", rid(1), "area-id", "1")},
				row{routing.OSPFInterfacePath, m("area", rid(4), "interfaces", []any{"lan1"})})
		}
		return out
	}
	base := inst{routerID: "192.0.2.66", table: "main", areas: 1}
	changes := []struct {
		name string
		to   func(inst) inst
		hard bool // with BFD: does the change restart the protocol in BIRD
	}{
		{"router id", func(c inst) inst { c.routerID = "192.0.2.77"; return c }, true},
		{"rfc1583", func(c inst) inst { c.rfc1583 = true; return c }, true},
		{"second area", func(c inst) inst { c.areas = 2; return c }, true},
		{"table", func(c inst) inst { c.table = rid(0); return c }, true},
		{"stub router", func(c inst) inst { c.stub = true; return c }, false},
	}
	// The running BIRD's version, as show status gives it ("" answers nothing, so it is unknown). Only a version the lab
	// has shown not to end there (3.4.0, ten runs of each change and the restart action with no abort, A-3087) takes these
	// changes in a configure; an older one, a newer one nobody has tested, a version that can't be read, and a control
	// socket that fails, restart the daemon (fail closed).
	versions := []struct {
		status    string
		ctlErr    bool
		inPlaceOK bool
	}{
		{"", false, false},
		{"0001 BIRD 3.2.4\n1011-Router ID is 192.0.2.66\n0013 Daemon is up and running", false, false},
		{"0001 BIRD 3.4.0\n1011-Router ID is 192.0.2.66\n0013 Daemon is up and running", false, true},
		{"0001 BIRD 3.4.1\n1011-Router ID is 192.0.2.66\n0013 Daemon is up and running", false, false},
		{"0001 BIRD 3.4.0-rc1\n0013 Daemon is up and running", false, false},
		{"0001 BIRD 3.4.0\n0013 Daemon is up and running", true, false},
	}
	for _, v := range versions {
		for _, bfd := range []bool{true, false} {
			for _, ch := range changes {
				r := newRig(t)
				if v.status != "" {
					r.c.answers["show status"] = v.status
				}
				from := base
				from.bfd = bfd
				r.commit(t, effective(t, rows(from)...))
				if v.ctlErr {
					r.c.errs = map[string]error{"show status": errors.New("control socket closed")}
				}
				stops := r.p.stops
				ops := r.commit(t, effective(t, rows(ch.to(from))...))
				detail, kind := "", ""
				for _, op := range ops {
					detail, kind = detail+op.Detail, kind+op.Kind
				}
				restarted := r.p.stops == stops+1 && kind == "restart" && strings.Contains(detail, "restarts the routing daemon") && strings.Contains(detail, "ospf/instance v2")
				if want := bfd && ch.hard && !v.inPlaceOK; restarted != want {
					t.Errorf("%q (socket error %v), bfd %v, %s: daemon restarted %v, want %v (%s %q)", v.status, v.ctlErr, bfd, ch.name, restarted, want, kind, detail)
				}
				if !restarted && kind != "configure" {
					t.Errorf("%q, bfd %v, %s: the plan is %q, not a configure", v.status, bfd, ch.name, kind)
				}
				// A configure on the tested version still says the instance restarts in BIRD (its adjacencies drop).
				if bfd && ch.hard && v.inPlaceOK && !strings.Contains(detail, "ospf/instance v2") {
					t.Errorf("%q, %s: the configure does not name the instance BIRD restarts: %q", v.status, ch.name, detail)
				}
			}
		}
	}
}

// A bfd change on an interface of an instance that holds BFD sessions restarts the daemon, except on a BIRD the lab
// has shown take it inside a configure (3.4.0, ten runs, A-2761): there it is a configure that says so. Turning bfd on
// for an instance with none is a configure on every version (the instance is shut down first), and is no part of the
// gate: left out, 3.4.0 aborted in all ten runs. Controls: an older version, a newer one nobody has tested, an unreadable
// status and a control socket that fails each restart the daemon (the gate fails closed), and a version in the list
// that has no BFD session to drop is a configure all the same.
func TestOSPFBFDChangeIsGatedByVersion(t *testing.T) {
	rows := func(bfd bool) []row {
		return []row{
			{routing.OSPFInstancePath, m("name", "v2", "version", "2")},
			{routing.OSPFAreaPath, m("name", "b0", "instance", rid(0), "area-id", "0")},
			{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan0"}, "use-bfd", bfd)},
		}
	}
	versions := []struct {
		status  string
		ctlErr  bool
		inPlace bool
	}{
		{"0001 BIRD 3.4.0\n0013 Daemon is up and running", false, true},
		{"0001 BIRD 3.2.4\n0013 Daemon is up and running", false, false},
		{"0001 BIRD 3.4.1\n0013 Daemon is up and running", false, false},
		{"0001 BIRD 3.4.0-rc1\n0013 Daemon is up and running", false, false},
		{"", false, false},
		{"0001 BIRD 3.4.0\n0013 Daemon is up and running", true, false},
	}
	for _, v := range versions {
		for _, from := range []bool{true, false} {
			r := newRig(t)
			if v.status != "" {
				r.c.answers["show status"] = v.status
			}
			r.commit(t, effective(t, rows(from)...))
			if v.ctlErr {
				r.c.errs = map[string]error{"show status": errors.New("control socket closed")}
			}
			stops := r.p.stops
			ops := r.commit(t, effective(t, rows(!from)...))
			detail := ""
			for _, op := range ops {
				detail += op.Detail
			}
			want := "configure"
			if from && !v.inPlace {
				want = "restart"
			}
			if kinds(ops) != want {
				t.Errorf("%q (socket error %v), use-bfd %v to %v: %s, want %s", v.status, v.ctlErr, from, !from, kinds(ops), want)
			}
			if restarted := r.p.stops == stops+1; restarted != (want == "restart") {
				t.Errorf("%q, use-bfd %v to %v: daemon restarted %v, plan %s", v.status, from, !from, restarted, kinds(ops))
			}
			if from && v.inPlace && !strings.Contains(detail, "a bfd change on ospf/instance v2 is made inside the configure") {
				t.Errorf("%q: the configure does not say it takes the bfd change: %q", v.status, detail)
			}
		}
	}
}

// The two version lists are separate (A-3087 for the changes BIRD restarts an instance for, A-2761 for a bfd change):
// a version in one only takes only its own kind in a configure. Made up versions stand in for the lists' members.
func TestTheTwoVersionGatesAreSeparate(t *testing.T) {
	was1, was2 := inBIRDRestartSafe, bfdChangeSafe
	inBIRDRestartSafe, bfdChangeSafe = map[string]bool{"7.1.0": true}, map[string]bool{"7.2.0": true}
	t.Cleanup(func() { inBIRDRestartSafe, bfdChangeSafe = was1, was2 })
	rows := func(bfd bool, routerID string) []row {
		return []row{
			{routing.OSPFInstancePath, m("name", "v2", "version", "2", "router-id", routerID)},
			{routing.OSPFAreaPath, m("name", "b0", "instance", rid(0), "area-id", "0")},
			{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan0"}, "use-bfd", bfd)},
		}
	}
	for _, c := range []struct {
		version string
		bfdMove bool // a bfd change, else a router id change
		restart bool
	}{
		{"7.1.0", false, false}, {"7.1.0", true, true},
		{"7.2.0", true, false}, {"7.2.0", false, true},
	} {
		r := newRig(t)
		r.c.answers["show status"] = "0001 BIRD " + c.version + "\n0013 Daemon is up and running"
		r.commit(t, effective(t, rows(true, "192.0.2.66")...))
		next := rows(true, "192.0.2.77")
		if c.bfdMove {
			next = rows(false, "192.0.2.66")
		}
		kind := kinds(r.commit(t, effective(t, next...)))
		if want := map[bool]string{true: "restart", false: "configure"}[c.restart]; kind != want {
			t.Errorf("%s, bfd change %v: %s, want %s", c.version, c.bfdMove, kind, want)
		}
	}
}

// A change to use-bfd on an OSPF interface: with no BFD session in the instance, it is shut down before the configure so
// BIRD restarts it; with one, BIRD 3.2.4 would crash dropping it, so the daemon is restarted (OSPF-BFD-LOCK-1). The plan
// says so. Controls: a change to another interface field, a first commit with use-bfd, and no change run nothing.
func TestOSPFUseBFDRestartsTheInstance(t *testing.T) {
	rows := func(bfd bool, cost int) []row {
		return []row{
			{routing.OSPFInstancePath, m("name", "v2", "version", "2")},
			{routing.OSPFInstancePath, m("name", "v3", "version", "3")},
			{routing.OSPFAreaPath, m("name", "b2", "instance", rid(0), "area-id", "0")},
			{routing.OSPFAreaPath, m("name", "b3", "instance", rid(1), "area-id", "0")},
			{routing.OSPFInterfacePath, m("area", rid(2), "interfaces", []any{"lan0"}, "use-bfd", bfd, "cost", cost)},
			{routing.OSPFInterfacePath, m("area", rid(3), "interfaces", []any{"lan0"}, "cost", cost)},
		}
	}
	disables := func(r *rig) []string {
		var out []string
		for _, c := range r.c.cmds {
			if strings.HasPrefix(c, "disable ") {
				out = append(out, c)
			}
		}
		return out
	}
	step := func(r *rig, e *schema.Effective) (string, []string) {
		r.c.cmds = nil
		ops := r.commit(t, e)
		detail := ""
		for _, op := range ops {
			detail += op.Detail
		}
		return detail, disables(r)
	}
	r := newRig(t)
	if _, d := step(r, effective(t, rows(true, 10)...)); len(d) != 0 {
		t.Errorf("a first commit with use-bfd ran %v", d)
	}
	if detail, d := step(r, effective(t, rows(true, 20)...)); len(d) != 0 || strings.Contains(detail, "bfd change") {
		t.Errorf("a cost change ran %v, %q", d, detail)
	}
	// Turned off, with a BFD session to drop: the daemon is restarted, as stopping the instance would crash it.
	stops := r.p.stops
	detail, d := step(r, effective(t, rows(false, 20)...))
	if len(d) != 0 || r.p.stops != stops+1 || !strings.Contains(detail, "restarts the routing daemon") || !strings.Contains(detail, "ospf/instance v2") {
		t.Errorf("use-bfd turned off: disables %v, stops %d, %q", d, r.p.stops-stops, detail)
	}
	// Turned on, with none to drop: the instance is shut down and the configure restarts it, the daemon stays.
	stops = r.p.stops
	detail, d = step(r, effective(t, rows(true, 20)...))
	if len(d) != 1 || !strings.Contains(d[0], "ospf_") || r.p.stops != stops || !strings.Contains(detail, "a bfd change restarts ospf/instance v2") || strings.Contains(detail, "v3 (its") {
		t.Errorf("use-bfd turned on: %v, stops %d, %q", d, r.p.stops-stops, detail)
	}
	if !strings.HasPrefix(r.c.cmds[0], "disable ") || !strings.HasPrefix(r.c.cmds[1], "configure") {
		t.Errorf("the disable did not come before the configure: %v", r.c.cmds)
	}
	// Nothing changed: nothing runs.
	if detail, d := step(r, effective(t, rows(true, 20)...)); len(d) != 0 || detail != "" {
		t.Errorf("no change ran %v, %q", d, detail)
	}
}

// The send queue of the session's connection counts with BIRD's own TX pending: a neighbour that stopped reading has the
// routes in the kernel's queue, where BIRD's number is one packet (the lab, TestBGPTxQueueAlarm). Each of the two is
// under the warning alone and over it together; the queue of another neighbour is not this peer's.
func TestTxQueueWarningCountsTheKernelsSendQueue(t *testing.T) {
	name := "bgp_" + strings.ToLower(rid(2))
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	queued := map[netip.Addr]int64{netip.MustParseAddr("192.0.2.2"): 1500 << 10, netip.MustParseAddr("192.0.2.99"): 9 << 20}
	r.s.o.SendQueue = func(a netip.Addr) int64 { return queued[a] }
	r.c.answers["show protocols all"] = txAnswer(name, 100<<10, true)
	if got := txAlarms(t, r, e); len(got) != 0 {
		t.Errorf("1.5 MiB queued and 100 KiB pending, under 2 MiB: %+v", got)
	}
	r.c.answers["show protocols all"] = txAnswer(name, 700<<10, true)
	if got := txAlarms(t, r, e); len(got) != 1 || !strings.Contains(got[0].Detail, "2252800 bytes") {
		t.Errorf("1.5 MiB queued and 700 KiB pending: %+v", got)
	}
	queued[netip.MustParseAddr("192.0.2.2")] = 0
	if got := txAlarms(t, r, e); len(got) != 0 {
		t.Errorf("700 KiB pending and nothing queued, with another neighbour's 9 MiB beside it: %+v", got)
	}
}

// /proc/net/tcp's addresses and the send queue: IPv4 and IPv6, a connection to the neighbour on port 179 from either
// end counted, an unrelated port, another neighbour and a connection not established not.
func TestSendQueueFromProc(t *testing.T) {
	dir := t.TempDir()
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		// 192.0.2.2 is 0200 00C0 in the file's byte order, 203.0.113.9 is 0971 00CB; 0xB3 is 179.
		"   0: 0100000A:D431 020200C0:00B3 01 00000400:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   1: 0100000A:00B3 020200C0:D432 01 00000200:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   2: 0100000A:D433 020200C0:0050 01 00004000:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   3: 0100000A:D434 090000CB:00B3 01 00008000:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   4: 0100000A:D435 020200C0:00B3 02 00010000:00000000 00:00000000 00000000     0        0 1 1\n"
	// 2001:db8::2: words 0xB80D0120, 0, 0, 0x02000000 in the file's order.
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000001000000:D431 B80D0120000000000000000002000000:00B3 01 00000800:00000000 00:00000000 00000000     0        0 1 1\n"
	os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcp), 0o644)
	os.WriteFile(filepath.Join(dir, "tcp6"), []byte(tcp6), 0o644)
	files := []string{filepath.Join(dir, "tcp"), filepath.Join(dir, "tcp6")}
	if got := sendQueueIn(netip.MustParseAddr("192.0.2.2"), files...); got != 0x400+0x200 {
		t.Errorf("IPv4 neighbour: %d, want %d", got, 0x600)
	}
	if got := sendQueueIn(netip.MustParseAddr("2001:db8::2"), files...); got != 0x800 {
		t.Errorf("IPv6 neighbour: %d, want %d", got, 0x800)
	}
	if got := sendQueueIn(netip.MustParseAddr("192.0.2.77"), files...); got != 0 {
		t.Errorf("a neighbour with no connection: %d", got)
	}
}

// The default send-queue read takes the kernel's socket table once for a pass, and the queue it finds is
// the peer's own (192.0.2.2's 3 MiB here, with another neighbour's connection beside it as the control).
func TestTxQueueWarningFromTheSocketTable(t *testing.T) {
	name := "bgp_" + strings.ToLower(rid(2))
	r := newRig(t)
	e := effective(t, peerRows()...)
	r.commit(t, e)
	tcp := filepath.Join(t.TempDir(), "tcp")
	write := func(q int) {
		os.WriteFile(tcp, []byte("  sl  local_address rem_address   st tx_queue rx_queue\n"+
			fmt.Sprintf("   0: 0100000A:D431 020200C0:00B3 01 %08X:00000000 00:00000000\n", q)+
			"   1: 0100000A:D432 090000CB:00B3 01 00900000:00000000 00:00000000\n"), 0o644)
	}
	r.s.tcpFiles = []string{tcp}
	r.c.answers["show protocols all"] = txAnswer(name, 100, true)
	write(3 << 20)
	if got := txAlarms(t, r, e); len(got) != 1 || !strings.Contains(got[0].Detail, "3145828 bytes") {
		t.Errorf("3 MiB queued to the neighbour: %+v", got)
	}
	write(0)
	if got := txAlarms(t, r, e); len(got) != 0 {
		t.Errorf("nothing queued to the neighbour, 9 MiB to another: %+v", got)
	}
}

// A template's tx-size-warning is the peer's when the peer has none of its own, and the peer's own wins.
func TestTxQueueWarningFromATemplate(t *testing.T) {
	rows := func(own ...any) []row {
		return []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0"}, "action", "accept")},
			{routing.BGPTemplatePath, m("name", "t", "instance", rid(0), "tx-size-warning", "16M")},
			{routing.BGPPeerPath, m(append([]any{"name", "isp", "template", rid(2), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in"}, own...)...)},
		}
	}
	name := "bgp_" + strings.ToLower(rid(3))
	for _, c := range []struct {
		why     string
		own     []any
		pending int
		want    int
	}{
		{"the template's 16 MiB, passed", nil, 17 << 20, 1},
		{"the template's 16 MiB, not reached, though over the default (control)", nil, 3 << 20, 0},
		{"the peer's own 8 MiB wins over the template's 16 MiB", []any{"tx-size-warning", "8M"}, 9 << 20, 1},
		{"the peer's own 8 MiB, not reached (control)", []any{"tx-size-warning", "8M"}, 7 << 20, 0},
	} {
		r := newRig(t)
		e := effective(t, rows(c.own...)...)
		r.commit(t, e)
		r.c.answers["show protocols all"] = txAnswer(name, c.pending, true)
		if got := txAlarms(t, r, e); len(got) != c.want {
			t.Errorf("%s: %+v", c.why, got)
		}
	}
}

// BGP-AUTOSRC-1: an auto peer's source address follows the kernel's route lookup for the neighbour. It is written on the
// first commit, a change asks for one reconcile and is applied as a configure, a lookup with no answer (the route is gone)
// neither asks nor rewrites, and an unchanged answer asks for nothing (control). IPv4 and IPv6.
func TestAutoSourceFollowsTheKernel(t *testing.T) {
	for _, c := range []struct{ name, remote, a, b, fam string }{
		{"IPv4", "192.0.2.2", "192.0.2.10", "192.0.2.11", "0.0.0.0/0"},
		{"IPv6", "2001:db8::2", "2001:db8::10", "2001:db8::11", "::/0"},
	} {
		e := effective(t, []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{routing.FilterPath, m("chain", "in", "match-prefix", []any{c.fam}, "action", "accept")},
			{routing.BGPPeerPath, m("name", "isp", "instance", rid(0), "remote-address", c.remote, "remote-as", 64500, "in-filter", "in")},
		}...)
		r := newRig(t)
		now := netip.MustParseAddr(c.a)
		r.s.o.AutoSource = func(n netip.Addr) netip.Addr {
			if n.String() != c.remote {
				t.Errorf("%s: asked about %s", c.name, n)
			}
			return now
		}
		asks := 0
		trig := func(string) { asks++ }
		r.commit(t, e)
		if last := r.parse[len(r.parse)-1]; !strings.Contains(last, "source address "+c.a+";") {
			t.Fatalf("%s: first commit:\n%s", c.name, last)
		}
		r.now = r.now.Add(time.Minute)
		r.s.Tick(context.Background(), trig)
		if asks != 0 {
			t.Errorf("%s: an unchanged source asked for a reconcile", c.name)
		}
		now = netip.Addr{}
		r.now = r.now.Add(time.Minute)
		r.s.Tick(context.Background(), trig)
		if ops := r.commit(t, e); asks != 0 || len(ops) != 0 {
			t.Errorf("%s: a lost route asked %d times or planned %+v", c.name, asks, ops)
		}
		now = netip.MustParseAddr(c.b)
		r.now = r.now.Add(time.Minute)
		r.s.Tick(context.Background(), trig)
		if asks != 1 {
			t.Errorf("%s: a changed source asked %d times, want 1", c.name, asks)
		}
		ops := r.commit(t, e)
		if len(ops) != 1 || ops[0].Kind != "configure" || !strings.Contains(r.parse[len(r.parse)-1], "source address "+c.b+";") {
			t.Errorf("%s: the change applied as %+v", c.name, ops)
		}
		r.now = r.now.Add(time.Minute)
		r.s.Tick(context.Background(), trig)
		if asks != 1 {
			t.Errorf("%s: asked again after it was applied", c.name)
		}
	}
}

// An entry of a fetched alias that doesn't fit the list's alias-lengths is left out with an
// alarm, and the pass still compiles. The control is the same list whose entries all fit: no alarm.
func TestFetchedAliasEntryThatDoesNotFitIsAnAlarmNotAnError(t *testing.T) {
	rows := func(l string) []row {
		return []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{"/firewall/alias-list", m("name", "feed", "type", "url-import", "url", "https://192.0.2.9/list.txt")},
			{routing.PrefixListPath, m("name", "customers", "alias", "feed", "alias-lengths", l)},
			{routing.FilterPath, m("chain", "in", "match-prefix-list", []any{"customers"}, "action", "accept")},
			{routing.BGPPeerPath, m("name", "isp", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")},
		}
	}
	for _, c := range []struct {
		lengths string
		alarm   bool
	}{{"{24,32}", true}, {"+", false}} {
		r := newRig(t)
		r.s.o.AliasPrefixes = func(*schema.Config, string) []string {
			return []string{"192.0.2.0/25", "198.51.100.0/24", "2001:db8::/48"}
		}
		d, err := r.s.Desired(effective(t, rows(c.lengths)...))
		if err != nil {
			t.Fatalf("%s: a fetched entry stopped the compile: %v", c.lengths, err)
		}
		a := r.s.Alerts(context.Background(), d)
		if got := hasAlert(a, "bird-alias-entries-skipped"); got != c.alarm {
			t.Errorf("%s: alarm %v, want %v: %v", c.lengths, got, c.alarm, a)
		}
	}
}

// Two lists that each leave entries out are named in the one alarm, and each list's status holds its
// own count of what was left out (a list whose entries all fit says 0).
func TestTwoListsLeavingEntriesOutAreBothNamed(t *testing.T) {
	rows := []row{
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{"/firewall/alias-list", m("name", "feed", "type", "url-import", "url", "https://192.0.2.9/list.txt")},
		{routing.PrefixListPath, m("name", "one", "alias", "feed", "alias-lengths", "{24,32}", "alias-lengths-ipv6", "{48,128}")}, // 2
		{routing.PrefixListPath, m("name", "two", "alias", "feed", "alias-lengths", "{24,32}", "alias-lengths-ipv6", "{48,128}")}, // 3
		{routing.PrefixListPath, m("name", "fits", "alias", "feed", "alias-lengths", "+", "alias-lengths-ipv6", "+")},             // 4
		{routing.FilterPath, m("chain", "in", "match-prefix-list", []any{"one", "two", "fits"}, "action", "accept")},
		{routing.BGPPeerPath, m("name", "isp", "instance", rid(0), "remote-address", "192.0.2.2", "remote-as", 64500, "in-filter", "in")},
	}
	r := newRig(t)
	r.s.o.AliasPrefixes = func(*schema.Config, string) []string {
		return []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/25"}
	}
	e := effective(t, rows...)
	d, err := r.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var detail string
	for _, a := range r.s.Alerts(context.Background(), d) {
		if a.Kind == "bird-alias-entries-skipped" {
			n++
			detail = a.Detail
		}
	}
	if n != 1 || !strings.Contains(detail, "prefix list one") || !strings.Contains(detail, "prefix list two") || strings.Contains(detail, "prefix list fits") {
		t.Errorf("%d alerts, detail %q: want one naming one and two but not fits", n, detail)
	}
	for id, want := range map[int]int{2: 1, 3: 1, 4: 0} {
		er, _ := e.Row(routing.PrefixListPath, rid(id))
		st, err := r.s.Status(context.Background(), er)
		if err != nil {
			t.Fatal(err)
		}
		if st["entries-left-out"] != want {
			t.Errorf("list row %d: entries-left-out %v, want %d", id, st["entries-left-out"], want)
		}
	}
}

// The first RPKI cache, the first peer on a routing table of its own, and the last of each going, are a
// configure and never a restart, which would drop every session on the box. The control is a daemon-wide
// setting, which does restart.
func TestFirstCacheAndFirstTableDoNotRestartTheDaemon(t *testing.T) {
	r := newRig(t)
	rows := peerRows()
	r.commit(t, effective(t, rows...))
	starts := len(r.p.starts)
	withCache := append(slices.Clone(rows), row{routing.RPKIPath, m("name", "cache", "remote", "192.0.2.50")})
	if ops := r.commit(t, effective(t, withCache...)); kinds(ops) != "configure" {
		t.Fatalf("the first cache: %s", kinds(ops))
	}
	if ops := r.commit(t, effective(t, rows...)); kinds(ops) != "configure" {
		t.Fatalf("the last cache going: %s", kinds(ops))
	}
	withTable := append(slices.Clone(rows), row{routing.Table.Path, m("name", "isp")})
	withTable[2] = row{withTable[2].path, maps.Clone(withTable[2].fields)}
	withTable[2].fields["routing-table"] = rid(len(rows))
	te := effective(t, withTable...)
	te.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {rid(len(rows)): 1000}}
	if ops := r.commit(t, te); kinds(ops) != "configure" {
		t.Fatalf("the first peer on a table of its own: %s", kinds(ops))
	}
	if ops := r.commit(t, effective(t, rows...)); kinds(ops) != "configure" {
		t.Fatalf("the last peer leaving a table: %s", kinds(ops))
	}
	if len(r.p.starts) != starts || r.p.stops != 0 {
		t.Errorf("BIRD was restarted: starts %v, stops %d", r.p.starts, r.p.stops)
	}
	if ops := r.commit(t, effective(t, append(slices.Clone(rows), row{routing.BirdPath, m("threads", 2)})...)); kinds(ops) != "restart" {
		t.Fatalf("control, a daemon-wide setting: %s", kinds(ops))
	}
}

// A configure that fails after an OSPF instance was shut down for a bfd change enables it again, so the
// old config's instance isn't left disabled with nothing to bring it back. The control is a configure that works,
// which sends no enable.
func TestFailedConfigureEnablesTheInstanceItShutDown(t *testing.T) {
	rows := func(bfd bool) []row {
		return []row{
			{routing.OSPFInstancePath, m("name", "v2", "version", "2")},
			{routing.OSPFAreaPath, m("name", "b2", "instance", rid(0), "area-id", "0")},
			{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"lan0"}, "use-bfd", bfd)},
		}
	}
	enables := func(r *rig) int {
		n := 0
		for _, c := range r.c.cmds {
			if strings.HasPrefix(c, "enable ") {
				n++
			}
		}
		return n
	}
	// The control: turned on, nothing fails.
	ok := newRig(t)
	ok.commit(t, effective(t, rows(false)...))
	ok.c.cmds = nil
	ok.commit(t, effective(t, rows(true)...))
	if enables(ok) != 0 {
		t.Errorf("a configure that worked sent an enable: %v", ok.c.cmds)
	}
	r := newRig(t)
	r.commit(t, effective(t, rows(false)...))
	r.c.cmds = nil
	r.c.errs = map[string]error{"configure": errors.New("unexpected EOF")}
	d, err := r.s.Desired(effective(t, rows(true)...))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := r.s.Actual(context.Background())
	ops := r.s.Plan(d, a)
	if err := r.s.Apply(context.Background(), ops); err == nil {
		t.Fatal("the failing configure did not fail")
	}
	var disabled, enabled string
	for _, c := range r.c.cmds {
		if strings.HasPrefix(c, "disable ") {
			disabled = strings.TrimPrefix(c, "disable ")
		}
		if strings.HasPrefix(c, "enable ") {
			enabled = strings.TrimPrefix(c, "enable ")
		}
	}
	if disabled == "" || enabled != disabled {
		t.Errorf("disabled %q, enabled %q: %v", disabled, enabled, r.c.cmds)
	}
	// The configure failed because the apply's context ended. The enable must not use that context,
	// and when it fails too the error says the instance is still down.
	for _, enableFails := range []bool{false, true} {
		r := newRig(t)
		r.commit(t, effective(t, rows(false)...))
		r.c.cmds = nil
		ctx, cancel := context.WithCancel(context.Background())
		r.c.cancelOn, r.c.cancel = "configure", cancel
		if enableFails {
			r.c.errs = map[string]error{"enable": errors.New("control socket closed")}
		}
		d, _ := r.s.Desired(effective(t, rows(true)...))
		a, _ := r.s.Actual(context.Background())
		err := r.s.Apply(ctx, r.s.Plan(d, a))
		if err == nil {
			t.Fatal("the cancelled configure did not fail")
		}
		var sentEnable bool
		for _, c := range r.c.cmds {
			sentEnable = sentEnable || strings.HasPrefix(c, "enable ")
		}
		if !sentEnable {
			t.Errorf("enableFails=%v: no enable went out after the apply's context ended: %v", enableFails, r.c.cmds)
		}
		if got := strings.Contains(fmt.Sprint(err), "still shut down"); got != enableFails {
			t.Errorf("enableFails=%v: the error says it is still shut down = %v: %v", enableFails, got, err)
		}
	}
}

// show-config of the whole config, of an instance and of a peer never holds the password the peer
// signs with, which the generator writes as a placeholder and BIRD's file gets only when it is written
// (A-3473). The control: the secret is in BIRD's own file, and the masked form is what show-config shows
// in its place, so the test can tell a masked answer from an empty one.
func TestShowConfigHasNoSecret(t *testing.T) {
	r := newRig(t)
	eff := effective(t, peerRows("password", pwRef)...)
	r.commit(t, eff)
	file, _ := os.ReadFile(r.s.conf())
	if !strings.Contains(string(file), `pa\ss`) {
		t.Fatal("control: the secret is not in BIRD's file, so the test proves nothing")
	}
	peer, ok := eff.Row(routing.BGPPeerPath, rid(2))
	if !ok {
		t.Fatal("no peer row")
	}
	inst, _ := eff.Row(routing.BGPInstancePath, rid(0))
	for name, c := range map[string]struct {
		path string
		row  *schema.EffRow
	}{"whole": {routing.BirdPath, nil}, "instance": {routing.BGPInstancePath, &inst}, "peer": {routing.BGPPeerPath, &peer}} {
		out, err := r.s.Action(context.Background(), c.path, "show-config", c.row, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text, _ := out["config"].(string)
		if strings.Contains(text, `pa\ss`) {
			t.Errorf("%s: the answer holds the secret", name)
		}
		if name != "instance" && !strings.Contains(text, `password "********"`) {
			t.Errorf("%s: the masked password is not in the answer: %.200s", name, text)
		}
	}
}

// Two sessions down are two alarms, one for each peer, so neither is lost and the second does
// not take the first's place. A daemon that does not answer is not a daemon with no session down: the alarms it
// raised before are held, not cleared. The control is the answer coming back, which gives the alarms again and no hold.
func TestSessionAlarmsAreOneForEachPeerAndHeldWhenTheDaemonDoesNotAnswer(t *testing.T) {
	r := newRig(t)
	rows := append(peerRows(), row{routing.BGPPeerPath, m("name", "backup", "instance", rid(0), "remote-address", "192.0.2.3", "remote-as", 64501, "in-filter", "in")})
	e := effective(t, rows...)
	r.commit(t, e)
	down := func(id string) string { return "1002-bgp_" + strings.ToLower(id) + " BGP --- start 2026-11-07 12:00:00 Idle\n" }
	r.c.answers["show protocols all"] = down(rid(2)) + down(rid(3)) + "0000 "
	r.s.Tick(context.Background(), nil)
	kinds := func(as []recon.Alert) (set []string, holds []string) {
		for _, a := range as {
			if a.Kind != "" {
				set = append(set, a.Kind)
			}
			holds = append(holds, a.Hold...)
		}
		return
	}
	got, holds := kinds(r.s.Alerts(context.Background(), mustDesired(t, r.s, e)))
	if !slices.Contains(got, "bgp-session-down:isp") || !slices.Contains(got, "bgp-session-down:backup") || len(holds) != 0 {
		t.Fatalf("two sessions down: kinds %v, holds %v", got, holds)
	}
	r.c.errs = map[string]error{"show protocols all": errors.New("the control socket did not answer")}
	got, holds = kinds(r.s.Alerts(context.Background(), mustDesired(t, r.s, e)))
	if !slices.Contains(got, "bird-not-answering") || slices.ContainsFunc(got, func(k string) bool { return strings.HasPrefix(k, "bgp-session-down") }) {
		t.Errorf("not answering: kinds %v", got)
	}
	if !slices.Contains(holds, "bgp-session-down:") || !slices.Contains(holds, "ospf-stuck:") || !slices.Contains(holds, "bird-automatic-shutdown:") {
		t.Errorf("not answering holds %v: the alarms raised before would be cleared", holds)
	}
}
