package logging

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

type row struct {
	path   string
	fields map[string]any
}

func build(t *testing.T, rows ...row) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := fmt.Sprintf("01J00000000000000000000%03d", i)
		rw := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			rw = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range r.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", r.path, name)
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", r.path, name, v, err)
			}
			rw = rw.With(name, val)
		}
		b.Put(r.path, rw)
	}
	return b.Done()
}

func problems(t *testing.T, rows ...row) []string {
	t.Helper()
	reg, _ := all.Registry()
	c := build(t, rows...)
	var out []string
	for _, p := range append(schema.ValidateRows(reg, c), schema.ValidateConfig(reg, c, c, "")...) {
		out = append(out, p.Code)
	}
	return out
}

var collector = row{system.LoggingActionPath, map[string]any{"name": "graylog", "target": "remote", "remote": "2001:db8::10",
	"remote-protocol": "tls", "remote-log-format": "gelf", "queue-to-disk": true}}

func TestComposeTakesWhatOtherAreasDecide(t *testing.T) {
	c := build(t, collector,
		row{system.LoggingRulePath, map[string]any{"topics": []any{"connection"}, "action": "graylog", "syslog-facility": "local4"}},
		row{system.Identity.Path, map[string]any{"name": "fw1"}},
		row{fwschema.SetPath, map[string]any{"log-group": 5}},
		row{fwschema.RulePath, map[string]any{"name": "ok", "action": "accept"}},
		row{fwschema.RulePath, map[string]any{"name": "twice", "action": "accept"}},
		row{fwschema.RulePath, map[string]any{"name": "twice", "action": "drop"}},
	)
	cfg := Compose(c, "1.2.3")
	if cfg.NflogGroup != 5 || cfg.Hostname != "fw1" || cfg.Version != "1.2.3" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.RuleActions["ok"] != "accept" {
		t.Errorf("rule actions: %v", cfg.RuleActions)
	}
	if _, ok := cfg.RuleActions["twice"]; ok {
		t.Error("a name two rules share with different actions has to be left out")
	}
	// The row and the three built-in actions, with the row's rule first and the built-in ones after.
	if len(cfg.Actions) != 4 || cfg.Actions[0].Name != "graylog" || !cfg.Actions[0].QueueToDisk || cfg.Actions[0].RemotePort != 6514 {
		t.Fatalf("actions: %+v", cfg.Actions)
	}
	if len(cfg.Rules) != 4 || cfg.Rules[0].Facility != 20 || cfg.Rules[0].Topics[0] != "connection" {
		t.Fatalf("rules: %+v", cfg.Rules)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// log-target=kernel binds no group.
	k := build(t, row{fwschema.SetPath, map[string]any{"log-target": "kernel"}})
	if Compose(k, "").NflogGroup != -1 {
		t.Fatal("log-target=kernel still bound a group")
	}
	// default-rules=no: only what's configured.
	off := build(t, collector, row{system.LoggingSettingsPath, map[string]any{"default-rules": false}})
	if cfg := Compose(off, ""); len(cfg.Actions) != 1 || len(cfg.Rules) != 0 {
		t.Fatalf("default-rules=no: %+v", cfg)
	}
	// A row named like a built-in one replaces it.
	big := build(t, row{system.LoggingActionPath, map[string]any{"name": "memory", "target": "memory", "memory-lines": 5000}})
	cfg = Compose(big, "")
	n := 0
	for _, a := range cfg.Actions {
		if a.Name == "memory" {
			n++
			if a.MemoryLines != 5000 {
				t.Errorf("memory-lines %d", a.MemoryLines)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d actions called memory", n)
	}
}

// fake is logd, answering or not.
type fake struct {
	cfg      *logd.Config
	down     bool
	sets     int
	status   logd.Status
	entries  []logd.Entry
	lastRead logd.Filter
	lastUser string
}

func (f *fake) err() error { return fmt.Errorf("%w: connection refused", logd.ErrUnreachable) }
func (f *fake) GetConfig(context.Context) (logd.Config, error) {
	if f.down {
		return logd.Config{}, f.err()
	}
	if f.cfg == nil {
		c := logd.Defaults()
		c.Normalize()
		return c, nil
	}
	return *f.cfg, nil
}
func (f *fake) SetConfig(_ context.Context, c logd.Config) (string, error) {
	if f.down {
		return "", f.err()
	}
	if err := c.Validate(); err != nil {
		return "", err
	}
	f.cfg = &c
	f.sets++
	return c.Hash(), nil
}
func (f *fake) Status(context.Context) (logd.Status, error) {
	if f.down {
		return logd.Status{}, f.err()
	}
	return f.status, nil
}
func (f *fake) Read(ctx context.Context, fl logd.Filter) ([]logd.Entry, error) {
	f.lastRead = fl
	f.lastUser = logd.UserFrom(ctx)
	return f.entries, nil
}
func (f *fake) Act(context.Context, string, string) error { return nil }

func eff(t *testing.T, rows ...row) *schema.Effective {
	reg, _ := all.Registry()
	return &schema.Effective{Registry: reg, Config: build(t, rows...)}
}

func TestPlanOnlyWhenLoggingChanges(t *testing.T) {
	f := &fake{}
	s := New(Options{Client: f, Kept: filepath.Join(t.TempDir(), "config.json")})
	ctx := context.Background()
	d, err := s.Desired(eff(t, collector))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Actual(ctx)
	ops := s.Plan(d, a)
	if len(ops) != 1 {
		t.Fatalf("logd runs its defaults, so the first config is an op: %+v", ops)
	}
	if err := s.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Actual(ctx)
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("nothing changed: %+v", ops)
	}
	if drift := s.Verify(ctx, d); len(drift) != 0 {
		t.Fatalf("%+v", drift)
	}
	// A change elsewhere is no op here, and a change to logging is one.
	d2, _ := s.Desired(eff(t, collector, row{"/interface/ethernet", map[string]any{"name": "eth1", "default-name": "eth1"}}))
	if ops := s.Plan(d2, a); len(ops) != 0 {
		t.Fatalf("an interface isn't logging's business: %+v", ops)
	}
	more := collector
	more.fields = map[string]any{"name": "graylog", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tls", "remote-log-format": "rfc5424"}
	d3, _ := s.Desired(eff(t, more))
	if ops := s.Plan(d3, a); len(ops) != 1 {
		t.Fatalf("a changed format is an op: %+v", ops)
	}
}

// With logd stopped, a commit still goes through, and logd starts with the committed config: it's
// kept where logd keeps its own, and a logd started there runs it.
func TestLogdStoppedKeepsTheConfigForItsNextStart(t *testing.T) {
	dir := t.TempDir()
	kept := filepath.Join(dir, "config.json")
	f := &fake{down: true}
	s := New(Options{Client: f, Kept: kept})
	ctx := context.Background()
	d, _ := s.Desired(eff(t, collector))
	a, err := s.Actual(ctx)
	if err != nil {
		t.Fatalf("logd being down isn't an error for Actual: %v", err)
	}
	ops := s.Plan(d, a)
	if err := s.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if drift := s.Verify(ctx, d); len(drift) != 1 || drift[0].MustHold {
		t.Fatalf("logd being down is drift that says so, and doesn't revert: %+v", drift)
	}
	if alerts := s.Alerts(ctx, d); len(alerts) != 1 || alerts[0].Kind != "logd-not-answering" {
		t.Fatalf("%+v", alerts)
	}
	// Unchanged now, read from what's kept, so the next commit has nothing to do here.
	a, _ = s.Actual(ctx)
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("%+v", ops)
	}
	// The logd that starts next runs it: what's kept is the config the core meant, in the file logd
	// reads (rust/logd's config::load, held to Go's encoding by TestProtocolGoldens).
	got, fromCore, err := logd.LoadConfig(dir)
	if err != nil || !fromCore || !slices.ContainsFunc(got.Actions, func(a logd.Action) bool { return a.Name == "graylog" }) {
		t.Fatalf("the next logd runs %+v, %v", got, err)
	}
	// Control: with nowhere to keep it, the commit fails rather than claim it's done.
	s2 := New(Options{Client: &fake{down: true}})
	d2, _ := s2.Desired(eff(t, collector))
	if err := s2.Apply(ctx, s2.Plan(d2, nil)); err == nil {
		t.Fatal("applied with logd down and nowhere to keep the config")
	}
}

func TestRefusedConfigFailsTheCommit(t *testing.T) {
	s := New(Options{Client: &fake{}})
	bad := logd.Defaults()
	bad.Rules = append(bad.Rules, logd.Rule{ID: "x", Action: "nowhere"})
	err := s.Apply(context.Background(), []recon.Op{{Kind: "update", Data: State{Config: bad}}})
	if err == nil || errors.Is(err, logd.ErrUnreachable) {
		t.Fatalf("%v", err)
	}
}

func TestDropAlarmsFollowTheCounters(t *testing.T) {
	f := &fake{status: logd.Status{Dropped: map[string]uint64{"nflog": 3}, Actions: map[string]map[string]any{}}}
	s := New(Options{Client: f})
	ctx := context.Background()
	if a := s.Alerts(ctx, nil); len(a) != 0 {
		t.Fatalf("a count seen for the first time is the baseline: %+v", a)
	}
	f.status.Dropped["nflog"] = 5
	a := s.Alerts(ctx, nil)
	if len(a) != 1 || a[0].Kind != "log-drops" {
		t.Fatalf("a rising count raises one: %+v", a)
	}
}

// Two counters inside their ten minutes are one alarm that names both, in the same words on
// every pass; the control is that one counter alone is named alone.
func TestDropAlarmNamesEveryRisenCounter(t *testing.T) {
	f := &fake{status: logd.Status{Dropped: map[string]uint64{"nflog": 3, "syslog": 1, "kernel": 0}, Actions: map[string]map[string]any{
		"remote-a": {"target": "remote", "dropped-queue-full": float64(400), "dropped-rate-limit": float64(0)},
	}}}
	s := New(Options{Client: f})
	ctx := context.Background()
	s.Alerts(ctx, nil) // the baseline
	f.status.Dropped["syslog"] = 9
	one := s.Alerts(ctx, nil)
	if len(one) != 1 || one[0].Detail != "logging lost messages: syslog is at 9" {
		t.Fatalf("one counter: %+v", one)
	}
	f.status.Actions["remote-a"]["dropped-queue-full"] = float64(412)
	want := "logging lost messages: remote-a dropped-queue-full is at 412, syslog is at 9"
	for i := 0; i < 50; i++ {
		a := s.Alerts(ctx, nil)
		if len(a) != 1 || a[0].Detail != want {
			t.Fatalf("pass %d: %+v, want %q", i, a, want)
		}
	}
}

// A-3044: a worker that died and was started again raises an alarm, saying how it stopped, for ten
// minutes from the new worker's start. The controls: the same count with the worker up for longer,
// and a worker that never died, raise none.
func TestAWorkerRestartRaisesAnAlarm(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	f := &fake{status: logd.Status{Dropped: map[string]uint64{}, Actions: map[string]map[string]any{},
		WorkerRestarts: 2, WorkerLastExit: "signal: bad system call", UptimeMS: 60_000}}
	s := New(Options{Client: f, Now: func() time.Time { return now }})
	ctx := context.Background()
	a := s.Alerts(ctx, nil)
	if len(a) != 1 || a[0].Kind != "logd-worker-restarted" || !strings.Contains(a[0].Detail, "signal: bad system call") || !strings.Contains(a[0].Detail, "since the service started: 2)") {
		t.Fatalf("a worker started again a minute ago: %+v", a)
	}
	f.status.UptimeMS = 11 * 60_000
	if a := s.Alerts(ctx, nil); len(a) != 0 {
		t.Fatalf("control: the worker has run for eleven minutes: %+v", a)
	}
	// The worker's own count decides, not the two clocks. A wall clock stepped forward an hour
	// since the worker started (the first time sync after boot) or back an hour must change nothing.
	f.status.UptimeMS = 60_000
	f.status.Started = now.Add(-time.Hour)
	if a := s.Alerts(ctx, nil); len(a) != 1 {
		t.Fatalf("a worker up for a minute by its own count, the clock stepped forward an hour: %+v", a)
	}
	f.status.Started = now.Add(time.Hour)
	if a := s.Alerts(ctx, nil); len(a) != 1 {
		t.Fatalf("a worker up for a minute by its own count, the clock stepped back an hour: %+v", a)
	}
	f.status.UptimeMS = 11 * 60_000
	f.status.Started = now.Add(-time.Minute)
	if a := s.Alerts(ctx, nil); len(a) != 0 {
		t.Fatalf("control: up eleven minutes by its own count, whatever the wall clock says: %+v", a)
	}
	f.status.UptimeMS, f.status.WorkerRestarts, f.status.WorkerLastExit = 60_000, 0, ""
	if a := s.Alerts(ctx, nil); len(a) != 0 {
		t.Fatalf("control: no worker died: %+v", a)
	}
}

// An action logd could not make (a spool it could not open) raises an alarm for as long
// as it is so, and says which and why. The control: an action that was made raises none. Neither
// the reason nor the counter is a row field: the row shows last-error.
func TestAnActionThatCouldNotBeMadeRaisesAnAlarm(t *testing.T) {
	f := &fake{status: logd.Status{Dropped: map[string]uint64{}, Actions: map[string]map[string]any{
		"disk": {"target": "disk"},
		"col":  {"target": "remote", "setup-errors": float64(1), "setup-error": "mkdir spool: Not a directory"},
	}}}
	s := New(Options{Client: f})
	a := s.Alerts(context.Background(), nil)
	if len(a) != 1 || a[0].Kind != "logd-action:col" || !strings.Contains(a[0].Detail, "col") || !strings.Contains(a[0].Detail, "Not a directory") {
		t.Fatalf("an action that could not be made: %+v", a)
	}
	delete(f.status.Actions["col"], "setup-error")
	delete(f.status.Actions["col"], "setup-errors")
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("control: once it is made the alarm clears: %+v", a)
	}
}

// A tcp or tls action unconnected for some minutes with lines waiting is an alarm that
// names it and carries last-error. Controls: under the time, nothing waiting (logd leaves the field
// out), and a udp action (no field) raise none; it clears when connected.
func TestACollectorThatCannotBeReachedRaisesAnAlarm(t *testing.T) {
	away := map[string]any{"target": "remote", "queued": float64(40), "connected": false, "connect-errors": float64(9),
		"unconnected-seconds": float64(299), "last-error": "connect to 192.0.2.7:6514: connection refused"}
	f := &fake{status: logd.Status{Dropped: map[string]uint64{}, Actions: map[string]map[string]any{
		"col": away, "udp": {"target": "remote", "queued": float64(5), "connected": true}, "idle": {"target": "remote", "connected": false},
	}}}
	s := New(Options{Client: f})
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("control: under the time: %+v", a)
	}
	away["unconnected-seconds"] = float64(300)
	a := s.Alerts(context.Background(), nil)
	if len(a) != 1 || a[0].Kind != "logd-collector:col" || !strings.Contains(a[0].Detail, "refused") || !strings.Contains(a[0].Detail, "40 messages") {
		t.Fatalf("collector away: %+v", a)
	}
	if !strings.Contains(a[0].Detail, "in memory") {
		t.Fatalf("a memory queue is said to be in memory: %s", a[0].Detail)
	}
	// An action with queue-to-disk keeps its lines on disk, and is said so
	spool := State{Config: logd.Config{Actions: []logd.Action{{Name: "col", Target: "remote", QueueToDisk: true}}}}
	collector := func(all []recon.Alert) (out []recon.Alert) {
		for _, x := range all {
			if strings.HasPrefix(x.Kind, "logd-collector:") {
				out = append(out, x)
			}
		}
		return out
	}
	if a := collector(s.Alerts(context.Background(), spool)); len(a) != 1 || !strings.Contains(a[0].Detail, "on disk") || strings.Contains(a[0].Detail, "in memory") {
		t.Fatalf("a spooled action's lines are on disk: %+v", a)
	}
	// and by what logd says, with no config to read
	away["queued-on-disk"] = float64(4096)
	if a := s.Alerts(context.Background(), nil); len(a) != 1 || !strings.Contains(a[0].Detail, "on disk") {
		t.Fatalf("lines on disk: %+v", a)
	}
	delete(away, "queued-on-disk")
	delete(away, "unconnected-seconds")
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("control: connected again clears it: %+v", a)
	}
}

// slowReads is a client whose read waits until it is let go.
type slowReads struct {
	*fake
	gate chan struct{}
	got  chan struct{}
}

func (r *slowReads) Read(ctx context.Context, f logd.Filter) ([]logd.Entry, error) {
	r.got <- struct{}{}
	<-r.gate
	return r.fake.Read(ctx, f)
}

// A read of the log that waits on logd's disk search does not hold status, alarms or a
// commit's verify, which have the other connection. The control: with no reads client set, the
// read goes on the one client, as before.
func TestAReadingTheLogDoesNotHoldStatus(t *testing.T) {
	main := &fake{status: logd.Status{Dropped: map[string]uint64{}, Actions: map[string]map[string]any{}}}
	reads := &slowReads{fake: &fake{}, gate: make(chan struct{}), got: make(chan struct{}, 1)}
	s := New(Options{Client: main, Reads: reads})
	done := make(chan error, 1)
	go func() { _, err := s.View(context.Background(), "", map[string]string{}); done <- err }()
	select {
	case <-reads.got:
	case <-time.After(2 * time.Second):
		t.Fatal("the read did not go to the reads client")
	}
	finished := make(chan struct{})
	go func() { s.Alerts(context.Background(), nil); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("alarms waited behind a read")
	}
	close(reads.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The control: the read was made on the reads client
	main2 := &fake{entries: []logd.Entry{{Message: "x"}}}
	s2 := New(Options{Client: main2})
	if rows, err := s2.View(context.Background(), "", map[string]string{}); err != nil || len(rows) != 1 {
		t.Fatalf("control: a read on the one client: %v %v", rows, err)
	}
}

// TestQueueMemoryWarning: W-LOG-7 fires when queue-size over remote actions plus memory-lines over
// memory actions, at 1 KiB a line, passes half the worker's limit (half the box's memory, at least
// 1 GiB, so half of that is 512 MiB, 524,288 lines, on a box up to 2 GiB). Controls: exactly at the
// threshold and one line under do not fire; a box with more memory does not fire on the same config;
// a disabled action is not counted.
func TestQueueMemoryWarning(t *testing.T) {
	off := row{system.LoggingSettingsPath, map[string]any{"default-rules": false}}
	remote := func(name string, size int) row {
		return row{system.LoggingActionPath, map[string]any{"name": name, "target": "remote", "remote": "2001:db8::10", "queue-size": size}}
	}
	mem := func(name string, lines int) row {
		return row{system.LoggingActionPath, map[string]any{"name": name, "target": "memory", "memory-lines": lines}}
	}
	old := system.BoxMemory
	defer func() { system.BoxMemory = old }()
	const GiB = 1 << 30
	cases := []struct {
		name string
		box  uint64
		rows []row
		want bool
	}{
		{"one remote just over, 2 GiB box", 2 * GiB, []row{off, remote("a", 524289)}, true},
		{"one remote at the threshold", 2 * GiB, []row{off, remote("a", 524288)}, false},
		{"one remote under", 2 * GiB, []row{off, remote("a", 524287)}, false},
		{"two remote actions summed", 2 * GiB, []row{off, remote("a", 262145), remote("b", 262144)}, true},
		{"two remote actions summed, at", 2 * GiB, []row{off, remote("a", 262144), remote("b", 262144)}, false},
		{"memory actions counted", 2 * GiB, []row{off, remote("a", 500000), mem("m", 24289)}, true},
		{"memory actions counted, at", 2 * GiB, []row{off, remote("a", 500000), mem("m", 24288)}, false},
		{"memory actions alone, many", 2 * GiB, []row{off, mem("m1", 65535), mem("m2", 65535), mem("m3", 65535), mem("m4", 65535), mem("m5", 65535),
			mem("m6", 65535), mem("m7", 65535), mem("m8", 65535), mem("m9", 65535)}, true},
		{"little memory: the 1 GiB floor", 256 << 20, []row{off, remote("a", 524288)}, false},
		{"little memory, over the floor's threshold", 256 << 20, []row{off, remote("a", 524289)}, true},
		{"much memory, same config", 16 * GiB, []row{off, remote("a", 1000000)}, false},
		{"much memory, over", 16 * GiB, []row{off, remote("a", 1000000), remote("b", 1000000), remote("c", 1000000), remote("d", 1000000), remote("e", 200000)}, true},
		{"a disabled action is not counted", 2 * GiB, []row{off, row{system.LoggingActionPath, map[string]any{"name": "a", "target": "remote", "remote": "2001:db8::10", "queue-size": 1000000, "disabled": true}}}, false},
		{"a spooled action holds no queue-size in memory", 2 * GiB, []row{off, row{system.LoggingActionPath, map[string]any{"name": "a", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tcp", "queue-to-disk": true, "queue-size": 1000000}}}, false},
		{"control: the same without queue-to-disk fires", 2 * GiB, []row{off, row{system.LoggingActionPath, map[string]any{"name": "a", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tcp", "queue-size": 1000000}}}, true},
		{"spooled actions count their staged records", 1 * GiB, []row{off, row{system.LoggingActionPath, map[string]any{"name": "a", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tcp", "queue-to-disk": true}}, mem("m", 65535), mem("m2", 65535), mem("m3", 65535), mem("m4", 65535), mem("m5", 65535), mem("m6", 65535), mem("m7", 65535), mem("m8", 65535)}, true},
		{"control: the same memory without the spooled action does not", 1 * GiB, []row{off, mem("m", 65535), mem("m2", 65535), mem("m3", 65535), mem("m4", 65535), mem("m5", 65535), mem("m6", 65535), mem("m7", 65535), mem("m8", 65535)}, false},
		{"memory unknown says nothing", 0, []row{off, remote("a", 1000000)}, false},
		{"defaults", 2 * GiB, nil, false},
	}
	for _, c := range cases {
		box := c.box
		system.BoxMemory = func() uint64 { return box }
		got := slices.Contains(problems(t, c.rows...), "W-LOG-7")
		if got != c.want {
			t.Errorf("%s: W-LOG-7 fired %v, want %v", c.name, got, c.want)
		}
	}
	if system.WorkerMemoryLimit(0) != GiB || system.WorkerMemoryLimit(4*GiB) != 2*GiB {
		t.Error("the limit is not half the box's memory, at least 1 GiB")
	}
}

func TestLoggingLint(t *testing.T) {
	has := func(codes []string, c string) bool { return slices.Contains(codes, c) }
	off := row{system.LoggingSettingsPath, map[string]any{"default-rules": false}}
	udp := row{system.LoggingActionPath, map[string]any{"name": "u", "target": "remote", "remote": "192.0.2.5"}}
	cases := []struct {
		code          string
		fires, misses []row
	}{
		{"W-LOG-5", []row{off}, nil},
		{"E-LOG-4", []row{{system.LoggingRulePath, map[string]any{"action": "nowhere"}}}, []row{{system.LoggingRulePath, map[string]any{"action": "disk"}}}},
		{"E-LOG-1", []row{{system.LoggingActionPath, map[string]any{"name": "r", "target": "remote"}}}, []row{udp}},
		{"E-LOG-2", []row{{system.LoggingActionPath, map[string]any{"name": "r", "target": "remote", "remote": "192.0.2.5", "queue-to-disk": true}}},
			[]row{{system.LoggingActionPath, map[string]any{"name": "r", "target": "remote", "remote": "192.0.2.5", "remote-protocol": "tcp", "queue-to-disk": true}}}},
		{"E-LOG-3", []row{{system.LoggingActionPath, map[string]any{"name": "d2", "target": "disk"}}},
			[]row{{system.LoggingActionPath, map[string]any{"name": "d2", "target": "disk", "disk-file-name": "other"}}}},
		{"W-FW-45", []row{udp, {system.LoggingRulePath, map[string]any{"topics": []any{"connection"}, "action": "u"}}},
			[]row{udp, {system.LoggingRulePath, map[string]any{"topics": []any{"auth"}, "action": "u"}}}},
		{"W-LOG-6", []row{off, {system.LoggingActionPath, map[string]any{"name": "d", "target": "disk", "disk-file-name": "fw"}}, {system.LoggingRulePath, map[string]any{"topics": []any{"firewall"}, "action": "d"}}},
			[]row{off, {system.LoggingActionPath, map[string]any{"name": "d", "target": "disk", "disk-file-name": "fw", "rate-limit": 50}}, {system.LoggingRulePath, map[string]any{"topics": []any{"firewall"}, "action": "d"}}}},
		{"W-LOG-2", []row{udp}, []row{{system.LoggingActionPath, map[string]any{"name": "t", "target": "remote", "remote": "192.0.2.5", "remote-protocol": "tls"}}}},
	}
	for _, c := range cases {
		if got := problems(t, c.fires...); !has(got, c.code) {
			t.Errorf("%s didn't fire: %v", c.code, got)
		}
		if c.misses != nil {
			if got := problems(t, c.misses...); has(got, c.code) {
				t.Errorf("%s fired on its near miss: %v", c.code, got)
			}
		}
	}
	// The built-in rules make auth and commit durable, so W-LOG-5 doesn't fire on a fresh box.
	if got := problems(t); has(got, "W-LOG-5") {
		t.Errorf("W-LOG-5 on the defaults: %v", got)
	}
	// A field of another target is refused by its When.
	if got := problems(t, row{system.LoggingActionPath, map[string]any{"name": "m", "target": "memory", "remote": "192.0.2.5"}}); len(got) == 0 {
		t.Error("remote on a memory action was accepted")
	}
	// Removing an action a rule still uses.
	reg, _ := all.Registry()
	prev := build(t, udp, row{system.LoggingRulePath, map[string]any{"action": "u"}})
	next := build(t, row{system.LoggingRulePath, map[string]any{"action": "u"}})
	var codes []string
	for _, p := range schema.ValidateConfig(reg, next, prev, "") {
		codes = append(codes, p.Code)
	}
	if !has(codes, "E-LOG-5") {
		t.Errorf("E-LOG-5: %v", codes)
	}
}

func TestViewQuery(t *testing.T) {
	f := &fake{entries: []logd.Entry{{ID: 9, Topic: "ppp", Severity: logd.Warning, Object: "wan0", Event: "session-down", Message: "down",
		Fields: logd.Fields{{K: "reason", V: "LCP echo timeout"}}}}}
	s := New(Options{Client: f})
	rows, err := s.View(context.Background(), system.LogPath, map[string]string{"topic": "ppp,l2tp", "severity": "warning", "limit": "5", "since": "2026-11-06T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.lastRead.Topics) != 2 || *f.lastRead.Severity != logd.Warning || f.lastRead.Limit != 5 || f.lastRead.Since.IsZero() {
		t.Fatalf("%+v", f.lastRead)
	}
	if rows[0]["fields"] != `reason="LCP echo timeout"` || rows[0]["severity"] != "warning" || rows[0]["object"] != "wan0" {
		t.Fatalf("%v", rows[0])
	}
	for _, q := range []map[string]string{{"severity": "loud"}, {"since": "yesterday"}, {"limit": "0"}} {
		if _, err := s.View(context.Background(), system.LogPath, q); err == nil {
			t.Errorf("%v accepted", q)
		}
	}
}

// L-14: the NFLOG group logd's parent may bind is written by the core, before the config goes to logd.
// It is part of the state: a file that is missing (a reboot cleared /run) or names another group is an
// op even when logd's config is the same, and the control is a file that is right (no op). logd being
// down does not stop the write.
func TestTheGroupLogdMayBindIsWrittenAndKept(t *testing.T) {
	for _, down := range []bool{false, true} {
		gf := filepath.Join(t.TempDir(), logd.GroupFileName)
		f := &fake{down: down}
		s := New(Options{Client: f, Kept: filepath.Join(t.TempDir(), "config.json"), GroupFile: gf})
		ctx := context.Background()
		d, err := s.Desired(eff(t, collector))
		if err != nil {
			t.Fatal(err)
		}
		a, _ := s.Actual(ctx)
		if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
			t.Fatal(err)
		}
		want := strconv.Itoa(d.(State).Config.NflogGroup)
		if got := logd.ReadGroupFile(gf); got != want {
			t.Fatalf("down=%v: the group file says %q, want %q", down, got, want)
		}
		a, _ = s.Actual(ctx)
		if ops := s.Plan(d, a); len(ops) != 0 {
			t.Fatalf("down=%v: control, the file is right: %+v", down, ops)
		}
		os.Remove(gf)
		a, _ = s.Actual(ctx)
		if ops := s.Plan(d, a); len(ops) != 1 {
			t.Fatalf("down=%v: a missing file with the same config is an op: %+v", down, ops)
		}
		if !down {
			if drift := s.Verify(ctx, d); len(drift) == 0 {
				t.Fatal("a missing file is drift")
			}
		}
		if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
			t.Fatal(err)
		}
		if got := logd.ReadGroupFile(gf); got != want {
			t.Fatalf("down=%v: written again, %q", down, got)
		}
	}
}

// A collector's ca-certificate is passed to logd as ca-pem, by the certificate row's PEM.
// Controls: without it ca-pem is empty; a row that is not trusted gives none (the commit refuses it).
func TestACollectorsCAGoesToLogdAsPEM(t *testing.T) {
	const id = "01J00000000000000000000000"
	ca := func(trusted bool) row {
		return row{system.CertPath, map[string]any{"name": "corp-ca", "source": "imported", "certificate": system.SamplePEM, "trusted": trusted}}
	}
	with := func(f map[string]any) row {
		m := map[string]any{"name": "graylog", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tls"}
		for k, v := range f {
			m[k] = v
		}
		return row{system.LoggingActionPath, m}
	}
	pem := func(c *schema.Config) string {
		for _, a := range Compose(c, "1").Actions {
			if a.Name == "graylog" {
				return a.CAPEM
			}
		}
		t.Fatal("no action graylog")
		return ""
	}
	if got := pem(build(t, ca(true), with(map[string]any{"ca-certificate": id}))); got != system.SamplePEM {
		t.Errorf("ca-pem: %q", got)
	}
	if got := pem(build(t, ca(true), with(nil))); got != "" {
		t.Errorf("control: no ca-certificate, ca-pem %q", got)
	}
	if got := pem(build(t, ca(false), with(map[string]any{"ca-certificate": id}))); got != "" {
		t.Errorf("control: an untrusted row gives none: %q", got)
	}
}

// Logd could not use its kept sequence file: an alarm for ten minutes of the worker's own
// time. Controls: no read errors raises none; after ten minutes it clears.
func TestAnUnusableSequenceFileRaisesAnAlarm(t *testing.T) {
	f := &fake{status: logd.Status{Dropped: map[string]uint64{}, UptimeMS: 60_000}}
	s := New(Options{Client: f})
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("control: nothing wrong: %+v", a)
	}
	f.status.SequenceReadErrors = 1
	a := s.Alerts(context.Background(), nil)
	if len(a) != 1 || a[0].Kind != "logd-sequence" {
		t.Fatalf("%+v", a)
	}
	f.status.UptimeMS = 11 * 60_000
	if a := s.Alerts(context.Background(), nil); len(a) != 0 {
		t.Fatalf("control: it clears: %+v", a)
	}
}

// A field value with a space or an equals sign reads back as the one pair that went in, and
// a bad after is an error, not everything. Controls: plain values are left alone, a good after parses.
func TestLogRowsQuoteFieldsAndRefuseABadAfter(t *testing.T) {
	r := Row(logd.Entry{Message: "m", Fields: logd.Fields{{K: "result", V: "ok"}, {K: "detail", V: "x result=ok"}, {K: "who", V: "a b"}}})
	if got := r["fields"]; got != `result=ok detail="x result=ok" who="a b"` {
		t.Fatalf("fields: %v", got)
	}
	if _, err := FilterOf(map[string]string{"after": "soon"}); err == nil {
		t.Fatal("a bad after was taken as none")
	}
	if f, err := FilterOf(map[string]string{"after": "42"}); err != nil || f.After != 42 {
		t.Fatalf("control: a good after: %+v %v", f, err)
	}
}

// A disk action holding its old files back is an alarm that names it; without the flag none.
func TestAHeldRetentionRaisesAnAlarm(t *testing.T) {
	f := &fake{status: logd.Status{Dropped: map[string]uint64{}, Actions: map[string]map[string]any{
		"disk": {"target": "disk", "retention-held": false}, "other": {"target": "disk", "retention-held": true}}}}
	a := New(Options{Client: f}).Alerts(context.Background(), nil)
	if len(a) != 1 || a[0].Kind != "logd-retention:other" {
		t.Fatalf("%+v", a)
	}
}

// A-3770: a log read run as an action is counted against the user who asked, and one that names no
// user as the box's own. The control is the read with no environment.
func TestLogReadCarriesItsUser(t *testing.T) {
	f := &fake{}
	s := New(Options{Client: f, Kept: filepath.Join(t.TempDir(), "config.json")})
	rows := eff(t, collector).Rows(system.LoggingActionPath)
	if len(rows) != 1 {
		t.Fatalf("rows: %d", len(rows))
	}
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{User: "alice"})
	if _, err := s.Action(ctx, "", "show", &rows[0], "", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if f.lastUser != "alice" {
		t.Errorf("the read was counted for %q, want alice", f.lastUser)
	}
	if _, err := s.Action(context.Background(), "", "show", &rows[0], "", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if f.lastUser != "system" {
		t.Errorf("a read with no user was counted for %q, want system", f.lastUser)
	}
}

// A-3937: a log action's show leaves out a container's lines for a caller without backup-secrets and
// counts them; with it (the control) they are there and nothing is said. No caller at all (the box's own read)
// holds nothing, so it is left out too: fail closed.
func TestShowWithholdsContainerLines(t *testing.T) {
	f := &fake{entries: []logd.Entry{{ID: 1, Topic: "container", Message: "token=from 192.0.2.7"}, {ID: 2, Topic: "firewall", Message: "drop 2001:db8::7"},
		{ID: 3, Topic: "container", Message: "token=from 2001:db8::9"}}}
	s := New(Options{Client: f, Kept: filepath.Join(t.TempDir(), "config.json")})
	rows := eff(t, collector).Rows(system.LoggingActionPath)
	show := func(env *recon.ActionEnv) map[string]any {
		ctx := context.Background()
		if env != nil {
			ctx = recon.WithActionEnv(ctx, env)
		}
		out, err := s.Action(ctx, "", "show", &rows[0], "", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	without := show(&recon.ActionEnv{User: "rita", Can: func(p string) bool { return p == "read" }})
	if l := without["lines"].([]map[string]any); len(l) != 1 || l[0]["topic"] != "firewall" || without["withheld"] != 2 {
		t.Errorf("without backup-secrets: %v", without)
	}
	with := show(&recon.ActionEnv{User: "kim", Can: func(p string) bool { return p == "backup-secrets" || p == "read" }})
	if l := with["lines"].([]map[string]any); len(l) != 3 || with["withheld"] != nil {
		t.Errorf("control: with backup-secrets: %v", with)
	}
	if none := show(nil); none["withheld"] != 2 {
		t.Errorf("no caller: %v", none)
	}
}

// Logd's own refusals of a read reach the caller as what they are, with logd's words: its disk
// search turn taken is a 429 (E-LOG-12), an action filter naming no action is the caller's argument
// (E-LOG-13), and an answer longer than the core reads is a view too big, which a smaller limit fixes.
// Near misses: a refusal whose words only contain "busy" or "no action" further in is not taken for
// either, and logd not answering is still E-LOG-9.
func TestLogdsRefusalsOfAReadKeepTheirMeaning(t *testing.T) {
	var be *recon.BusyError
	err := logdDown(&logd.ReplyError{Reason: "busy: another log search has been running for 6.0 s, and this one waited 5.0 s for it; try again when it ends"})
	if !errors.As(err, &be) || be.Code != "E-LOG-12" || !strings.Contains(be.Msg, "try again when it ends") || strings.HasPrefix(be.Msg, "busy:") {
		t.Errorf("the search turn taken: %#v", err)
	}
	var ae *recon.ArgError
	err = logdDown(&logd.ReplyError{Reason: `no action "nosuch"`})
	if !errors.As(err, &ae) || ae.Code != "E-LOG-13" || ae.Arg != "action" || !strings.Contains(ae.Msg, `"nosuch"`) {
		t.Errorf("an unknown action: %#v", err)
	}
	err = logdDown(fmt.Errorf("%w: longer than 268435456 bytes", logd.ErrReplyTooBig))
	if !errors.Is(err, recon.ErrViewTooBig) || !strings.Contains(err.Error(), "limit") {
		t.Errorf("a reply too long: %v", err)
	}
	for _, reason := range []string{"the disk is busy: retry", `the rule says no action "x"`} {
		err := logdDown(&logd.ReplyError{Reason: reason})
		if errors.As(err, &be) || errors.As(err, &ae) || errors.Is(err, recon.ErrViewTooBig) {
			t.Errorf("near miss %q taken for a refusal with a code: %#v", reason, err)
		}
	}
	var ue *recon.UnavailableError
	if err := logdDown(fmt.Errorf("%w: connection refused", logd.ErrUnreachable)); !errors.As(err, &ue) || ue.Code != "E-LOG-9" {
		t.Errorf("control: logd not answering: %#v", err)
	}
}
