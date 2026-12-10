package platform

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

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// /system/cpu against a fake sysfs (T-CPU-1 to T-CPU-3). IPv6 does not apply: nothing here touches the network.
//
// The fake kernel models what CPUFREQ-1 measured on the reference box and not what the code under test
// does: a write is clamped into the hardware range, a minimum above the maximum is cut to the maximum,
// a maximum below the minimum drags the minimum down, and every such change is counted and the write
// still succeeds. Only text that is not a number is refused.

type fakeCPU struct {
	t              *testing.T
	sys            string
	cores          int
	hwMin, hwMax   int64
	governors, epp []string
	writes         []string          // "cpuN file value", in order
	changed        []string          // writes the kernel altered on its own
	lie            map[string]string // "cpuN file" -> what the kernel silently keeps instead
	coreMax        map[int]int64     // a core whose hardware maximum is lower than hwMax (a processor with two kinds of core)
}

func (k *fakeCPU) dir(n int) string {
	return filepath.Join(k.sys, "devices", "system", "cpu", fmt.Sprintf("cpu%d", n), "cpufreq")
}

func (k *fakeCPU) put(n int, file, val string) {
	k.t.Helper()
	if err := os.WriteFile(filepath.Join(k.dir(n), file), []byte(val+"\n"), 0o644); err != nil {
		k.t.Fatal(err)
	}
}

func (k *fakeCPU) get(n int, file string) string {
	k.t.Helper()
	data, err := os.ReadFile(filepath.Join(k.dir(n), file))
	if err != nil {
		k.t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// newFakeCPU is the reference box: four cores, intel_pstate, 400 to 2400 MHz, powersave.
func newFakeCPU(t *testing.T) *fakeCPU {
	k := &fakeCPU{t: t, sys: t.TempDir(), cores: 4, hwMin: 400000, hwMax: 2400000,
		governors: []string{"performance", "powersave"},
		epp:       []string{"default", "performance", "balance_performance", "balance_power", "power"}, lie: map[string]string{}}
	for n := 0; n < k.cores; n++ {
		if err := os.MkdirAll(k.dir(n), 0o755); err != nil {
			t.Fatal(err)
		}
		k.put(n, "scaling_driver", "intel_pstate")
		k.put(n, "scaling_available_governors", strings.Join(k.governors, " "))
		k.put(n, "scaling_governor", "powersave")
		k.put(n, "cpuinfo_min_freq", strconv.FormatInt(k.hwMin, 10))
		k.put(n, "cpuinfo_max_freq", strconv.FormatInt(k.hwMax, 10))
		k.put(n, "scaling_min_freq", strconv.FormatInt(k.hwMin, 10))
		k.put(n, "scaling_max_freq", strconv.FormatInt(k.hwMax, 10))
		k.put(n, "scaling_cur_freq", "800000")
		k.put(n, "energy_performance_available_preferences", strings.Join(k.epp, " "))
		k.put(n, "energy_performance_preference", "balance_performance")
	}
	return k
}

// withoutEPP is a driver with no energy preference (acpi-cpufreq).
func (k *fakeCPU) withoutEPP() {
	for n := 0; n < k.cores; n++ {
		k.put(n, "scaling_driver", "acpi-cpufreq")
		os.Remove(filepath.Join(k.dir(n), "energy_performance_available_preferences"))
		os.Remove(filepath.Join(k.dir(n), "energy_performance_preference"))
	}
	k.epp = nil
}

func (k *fakeCPU) setLimits(min, max int64) {
	for n := 0; n < k.cores; n++ {
		k.put(n, "scaling_min_freq", strconv.FormatInt(min, 10))
		k.put(n, "scaling_max_freq", strconv.FormatInt(max, 10))
	}
}

// write is the kernel.
func (k *fakeCPU) write(path string, data []byte) error {
	file := filepath.Base(path)
	n, _ := strconv.Atoi(strings.TrimPrefix(filepath.Base(filepath.Dir(filepath.Dir(path))), "cpu"))
	v := strings.TrimSpace(string(data))
	k.writes = append(k.writes, fmt.Sprintf("cpu%d %s %s", n, file, v))
	note := func(what string) { k.changed = append(k.changed, fmt.Sprintf("cpu%d %s: %s", n, file, what)) }
	var store string
	switch file {
	case "scaling_governor":
		if !slices.Contains(k.governors, v) {
			return errors.New("invalid argument")
		}
		store = v
	case "energy_performance_preference":
		if !slices.Contains(k.epp, v) {
			return errors.New("invalid argument")
		}
		store = v
	case "scaling_min_freq", "scaling_max_freq":
		want, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return errors.New("invalid argument")
		}
		cur := func(f string) int64 { x, _ := strconv.ParseInt(k.get(n, f), 10, 64); return x }
		hi := k.hwMax
		if m, ok := k.coreMax[n]; ok {
			hi = m
		}
		got := min(max(want, k.hwMin), hi)
		if got != want {
			note("clamped to the hardware range")
		}
		if file == "scaling_min_freq" && got > cur("scaling_max_freq") {
			got = cur("scaling_max_freq")
			note("cut to the maximum")
		}
		if file == "scaling_max_freq" && got < cur("scaling_min_freq") {
			k.put(n, "scaling_min_freq", strconv.FormatInt(got, 10))
			note("dragged the minimum down")
		}
		store = strconv.FormatInt(got, 10)
	default:
		return errors.New("no such file")
	}
	if l, ok := k.lie[fmt.Sprintf("cpu%d %s", n, file)]; ok {
		store = l
	}
	k.put(n, file, store)
	return nil
}

func cpuConfig(t *testing.T, fields map[string]string) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.CPU, &system.Console, &system.Resource, &system.Settings})
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	if fields != nil {
		r := schema.NewRow(schema.SingletonID, "")
		for name, v := range fields {
			val, err := reg.Object(system.CPUPath).Field(name).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s=%s: %v", name, v, err)
			}
			r = r.With(name, val)
		}
		b.Put(system.CPUPath, r)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func (k *fakeCPU) sub() *Subsystem {
	return New(Options{Sys: k.sys, WriteFile: k.write, Proc: k.t.TempDir(), CPUSettle: time.Millisecond})
}

// files is every cpufreq file of every core, to prove a refusal or an unset setting changed none.
func (k *fakeCPU) files() map[string]string {
	out := map[string]string{}
	for n := 0; n < k.cores; n++ {
		entries, _ := os.ReadDir(k.dir(n))
		for _, e := range entries {
			out[fmt.Sprintf("cpu%d/%s", n, e.Name())] = k.get(n, e.Name())
		}
	}
	return out
}

func problemOf(t *testing.T, err error) *schema.Problem {
	t.Helper()
	var p *schema.Problem
	if !errors.As(err, &p) {
		t.Fatalf("not a problem: %v", err)
	}
	return p
}

// T-CPU-1: a valid setting sticks on every core (the positive control for the refusals below), and the order the
// limits are written in never lets the kernel cut one: the maximum first when it goes up, the minimum
// first when it goes down. The fake counts every cut and drag, so a wrong order fails here: the order was
// reversed once by hand (min always first) and this test failed with the cuts listed.
func TestCPUApplyStickAndOrder(t *testing.T) {
	k := newFakeCPU(t)
	s := k.sub()
	ctx := context.Background()
	steps := []struct {
		name          string
		fields        map[string]string
		wantMin       string
		wantMax       string
		wantGov       string
		order         []string // per core, in the order written
		governorTouch bool
	}{
		// lower both: 400000..2400000 to 800000..1200000. The maximum goes down, so the minimum is first.
		{"lower both", map[string]string{"min-frequency": "800MHz", "max-frequency": "1.2GHz"}, "800000", "1200000", "powersave", []string{"scaling_min_freq 800000", "scaling_max_freq 1200000"}, false},
		// raise both: to 1500000..2400000. The maximum goes up, so it is first. A minimum first would be cut to 1200000.
		{"raise both", map[string]string{"min-frequency": "1.5GHz", "max-frequency": "2.4GHz"}, "1500000", "2400000", "powersave", []string{"scaling_max_freq 2400000", "scaling_min_freq 1500000"}, false},
		// pin the clock: equal limits, the maximum went down so the minimum first.
		{"pin", map[string]string{"min-frequency": "1.2GHz", "max-frequency": "1.2GHz", "governor": "performance"}, "1200000", "1200000", "performance", []string{"scaling_governor performance", "scaling_min_freq 1200000", "scaling_max_freq 1200000"}, true},
		// the maximum alone, up from the pin: one write.
		{"maximum alone", map[string]string{"max-frequency": "2GHz"}, "1200000", "2000000", "performance", []string{"scaling_max_freq 2000000"}, false},
	}
	for _, st := range steps {
		k.writes, k.changed = nil, nil
		e := cpuConfig(t, st.fields)
		ops, err := pass(t, s, e)
		if err != nil || len(ops) != 1 {
			t.Fatalf("%s: ops %v, err %v", st.name, ops, err)
		}
		if len(k.changed) != 0 {
			t.Errorf("%s: the kernel had to change a write: %v", st.name, k.changed)
		}
		for n := 0; n < k.cores; n++ {
			var got []string
			for _, w := range k.writes {
				if f := strings.Fields(w); f[0] == fmt.Sprintf("cpu%d", n) {
					got = append(got, f[1]+" "+f[2])
				}
			}
			if !slices.Equal(got, st.order) {
				t.Errorf("%s: cpu%d was written %v, want %v", st.name, n, got, st.order)
			}
			if k.get(n, "scaling_min_freq") != st.wantMin || k.get(n, "scaling_max_freq") != st.wantMax || k.get(n, "scaling_governor") != st.wantGov {
				t.Errorf("%s: cpu%d holds %s..%s %s", st.name, n, k.get(n, "scaling_min_freq"), k.get(n, "scaling_max_freq"), k.get(n, "scaling_governor"))
			}
			if k.get(n, "energy_performance_preference") != "balance_performance" {
				t.Errorf("%s: cpu%d's energy preference changed, and was not set", st.name, n)
			}
		}
		d, _ := s.Desired(e)
		if drift := s.Verify(ctx, d); len(drift) != 0 {
			t.Errorf("%s: drift after a good write: %v", st.name, drift)
		}
		if al := s.Alerts(ctx, d); len(al) != 0 {
			t.Errorf("%s: an alarm after a good write: %v", st.name, al)
		}
		// A second pass changes nothing.
		k.writes = nil
		if ops, err := pass(t, s, e); err != nil || len(ops) != 0 || len(k.writes) != 0 {
			t.Errorf("%s: a second pass planned %v and wrote %v", st.name, ops, k.writes)
		}
	}
	// The energy preference, which the box has, is written and sticks.
	k.writes = nil
	if _, err := pass(t, s, cpuConfig(t, map[string]string{"energy-preference": "balance_power"})); err != nil {
		t.Fatal(err)
	}
	if len(k.writes) != 4 || k.get(3, "energy_performance_preference") != "balance_power" {
		t.Errorf("energy-preference: wrote %v, cpu3 holds %s", k.writes, k.get(3, "energy_performance_preference"))
	}
}

// Nothing unset is written, and a config with no row at all touches no file. The files are compared
// whole, before and after.
func TestCPUUnsetIsNeverWritten(t *testing.T) {
	k := newFakeCPU(t)
	k.put(0, "scaling_governor", "performance") // the box's own tuning, which an unset governor leaves
	k.put(2, "scaling_max_freq", "2000000")
	s := k.sub()
	before := k.files()
	for _, f := range []map[string]string{nil, {}} {
		if ops, err := pass(t, s, cpuConfig(t, f)); err != nil || len(ops) != 0 {
			t.Errorf("config %v: ops %v, err %v", f, ops, err)
		}
	}
	if len(k.writes) != 0 || !equalFiles(before, k.files()) {
		t.Errorf("an empty config wrote %v", k.writes)
	}
	// One setting: only its file is written, on each core that differs.
	if _, err := pass(t, s, cpuConfig(t, map[string]string{"min-frequency": "800MHz"})); err != nil {
		t.Fatal(err)
	}
	for _, w := range k.writes {
		if !strings.Contains(w, "scaling_min_freq 800000") {
			t.Errorf("min-frequency alone wrote %q", w)
		}
	}
	if len(k.writes) != 4 {
		t.Errorf("min-frequency alone wrote %v", k.writes)
	}
	after := k.files()
	for name, v := range before {
		if strings.Contains(name, "scaling_min_freq") {
			continue
		}
		if after[name] != v {
			t.Errorf("%s changed from %q to %q and was not set", name, v, after[name])
		}
	}
	if k.get(0, "scaling_governor") != "performance" || k.get(2, "scaling_max_freq") != "2000000" {
		t.Error("the box's own governor or maximum was overwritten")
	}
}

func equalFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// T-CPU-2: a value the machine cannot hold is refused at check, and nothing is written, by Check or by Apply.
// Each refusal has its exact text, and each has a near-miss that is accepted (T-LINT-1, T-LINT-2).
func TestCPURefusedBeforeAnyWrite(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, code string
		fields     map[string]string
		msg        string
		near       map[string]string // accepted
	}{
		{"min above the hardware's maximum", "E-CPU-3", map[string]string{"min-frequency": "3GHz"},
			"min-frequency 3GHz is outside this processor's 400MHz to 2.4GHz; pick a value inside it", map[string]string{"min-frequency": "2.4GHz", "max-frequency": "2.4GHz"}},
		{"max below the hardware's minimum", "E-CPU-3", map[string]string{"max-frequency": "300MHz"},
			"max-frequency 300MHz is outside this processor's 400MHz to 2.4GHz; pick a value inside it", map[string]string{"min-frequency": "400MHz", "max-frequency": "400MHz"}},
		{"a governor the driver does not offer", "E-CPU-1", map[string]string{"governor": "ondemand"},
			"governor ondemand is not offered by the intel_pstate driver; it offers performance, powersave", map[string]string{"governor": "performance"}},
		{"an energy preference the driver does not offer", "E-CPU-4", map[string]string{"energy-preference": "turbo"},
			"energy-preference turbo is not offered; this driver offers default, performance, balance_performance, balance_power, power", map[string]string{"energy-preference": "power"}},
		// One limit set, against the other as the kernel holds it: the kernel would cut or drag one.
		{"a minimum above the maximum the kernel holds", "E-CPU-2", map[string]string{"min-frequency": "2GHz"},
			"min-frequency 2GHz is above max-frequency 1.2GHz; lower the minimum or raise the maximum", map[string]string{"min-frequency": "1.2GHz"}},
		{"a maximum below the minimum the kernel holds", "E-CPU-2", map[string]string{"max-frequency": "600MHz"},
			"min-frequency 800MHz is above max-frequency 600MHz; lower the minimum or raise the maximum", map[string]string{"max-frequency": "800MHz"}},
	} {
		k := newFakeCPU(t)
		k.setLimits(800000, 1200000)
		s := k.sub()
		before := k.files()
		d, _ := s.Desired(cpuConfig(t, c.fields))
		a, _ := s.Actual(ctx)
		ops := s.Plan(d, a)
		if len(ops) != 1 {
			t.Fatalf("%s: planned %v", c.name, ops)
		}
		p := problemOf(t, s.Check(ctx, ops))
		if p.Code != c.code || p.Severity != schema.SevError || p.Message != c.msg || p.Path != system.CPUPath {
			t.Errorf("%s: %+v", c.name, p)
		}
		// Apply refuses too, for a reconcile that does not check first.
		if p := problemOf(t, s.Apply(ctx, ops)); p.Code != c.code {
			t.Errorf("%s: apply said %s", c.name, p.Code)
		}
		if len(k.writes) != 0 || !equalFiles(before, k.files()) {
			t.Errorf("%s: wrote %v before refusing", c.name, k.writes)
		}
		// The control: the near-miss goes through, and sticks, so the refusal above is not a broken fake.
		if _, err := pass(t, s, cpuConfig(t, c.near)); err != nil || len(k.writes) == 0 || len(k.changed) != 0 {
			t.Errorf("%s: control %v: err %v, wrote %v, kernel changed %v", c.name, c.near, err, k.writes, k.changed)
		}
		if _, ok := c.near["energy-preference"]; ok && k.get(0, "energy_performance_preference") != "power" {
			t.Errorf("%s: the control did not stick", c.name)
		}
	}
}

// A driver with no energy preference refuses it, and says it offers none. The control is the same
// config's other settings, which that driver takes.
func TestCPUEnergyPreferenceWithoutDriverSupport(t *testing.T) {
	k := newFakeCPU(t)
	k.withoutEPP()
	s := k.sub()
	ctx := context.Background()
	d, _ := s.Desired(cpuConfig(t, map[string]string{"energy-preference": "power"}))
	a, _ := s.Actual(ctx)
	p := problemOf(t, s.Check(ctx, s.Plan(d, a)))
	if p.Code != "E-CPU-4" || p.Message != "energy-preference power is not offered; this driver offers none" {
		t.Errorf("%+v", p)
	}
	if len(k.writes) != 0 {
		t.Errorf("wrote %v", k.writes)
	}
	if _, err := pass(t, s, cpuConfig(t, map[string]string{"governor": "performance", "max-frequency": "2GHz"})); err != nil || k.get(1, "scaling_governor") != "performance" {
		t.Errorf("the other settings on that driver: %v", err)
	}
	st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0])
	if st["driver"] != "acpi-cpufreq" || len(st["energy-preferences-available"].([]string)) != 0 || st["energy-preference"] != "" {
		t.Errorf("status on a driver with no preference: %v", st)
	}
}

// T-CPU-3: a kernel that silently keeps another value than the one written is reported: as drift, as an alarm
// and in the status, naming the core and what it holds. Apply is not an error, as the kernel's value is
// what is true. The control is an honest kernel, which reports nothing.
func TestCPUSilentChangeIsMismatch(t *testing.T) {
	ctx := context.Background()
	fields := map[string]string{"min-frequency": "800MHz", "max-frequency": "1.2GHz"}
	e := cpuConfig(t, fields)
	row := e.Rows(system.CPUPath)[0]

	good := newFakeCPU(t)
	gs := good.sub()
	if _, err := pass(t, gs, e); err != nil {
		t.Fatal(err)
	}
	d, _ := gs.Desired(e)
	st, _ := gs.Status(ctx, row)
	if len(gs.Verify(ctx, d)) != 0 || len(gs.Alerts(ctx, d)) != 0 || len(st["mismatch"].([]string)) != 0 {
		t.Errorf("an honest kernel was reported: %v %v %v", gs.Verify(ctx, d), gs.Alerts(ctx, d), st["mismatch"])
	}

	k := newFakeCPU(t)
	k.lie["cpu2 scaling_max_freq"] = "1500000"
	s := k.sub()
	if _, err := pass(t, s, e); err != nil {
		t.Fatalf("a changed value is not a commit error: %v", err)
	}
	d, _ = s.Desired(e)
	want := "cpu2 max-frequency: config 1.2GHz, kernel holds 1.5GHz"
	st, err := s.Status(ctx, row)
	if err != nil {
		t.Fatal(err)
	}
	if m := st["mismatch"].([]string); len(m) != 1 || m[0] != want {
		t.Errorf("status mismatch %v, want [%s]", m, want)
	}
	al := s.Alerts(ctx, d)
	if len(al) != 1 || al[0].Kind != "cpu-mismatch" || !strings.Contains(al[0].Detail, want) {
		t.Errorf("alerts %v", al)
	}
	dr := s.Verify(ctx, d)
	if len(dr) != 1 || dr[0].Object != "cpu" || dr[0].Field != "cpu2.max-frequency" || !strings.Contains(dr[0].Got, "1.5GHz") || dr[0].MustHold {
		t.Errorf("drift %v", dr)
	}
	// The other cores are fine, so only cpu2 is named.
	if k.get(0, "scaling_max_freq") != "1200000" || k.get(2, "scaling_max_freq") != "1500000" {
		t.Error("the fake did not model the change")
	}
}

// No cpufreq, as on a VM: the status says no and why, nothing is planned or written, and W-CPU-1 names
// each setting that is set. The control is a machine with cpufreq, which warns of nothing.
func TestCPUNoCpufreq(t *testing.T) {
	ctx := context.Background()
	k := newFakeCPU(t)
	vm := New(Options{Sys: t.TempDir(), Proc: t.TempDir(), WriteFile: func(p string, _ []byte) error { t.Errorf("wrote %s", p); return nil }})
	e := cpuConfig(t, map[string]string{"governor": "performance", "min-frequency": "800MHz"})
	if ops, err := pass(t, vm, e); err != nil || len(ops) != 0 {
		t.Errorf("a machine with no cpufreq: ops %v, err %v", ops, err)
	}
	// A full apply (no actual) plans it, and Apply has nothing to write and says nothing wrong.
	d, _ := vm.Desired(e)
	if err := vm.Apply(ctx, vm.Plan(d, nil)); err != nil {
		t.Error(err)
	}
	st, _ := vm.Status(ctx, e.Rows(system.CPUPath)[0])
	if sup, _ := st["supported"].(string); !strings.HasPrefix(sup, "CPU frequency control is not available on this machine: ") || strings.HasPrefix(sup, "no") || !strings.Contains(sup, "no cpufreq") {
		t.Errorf("supported: %q", sup)
	}
	if st["driver"] != "" || st["turbo"] != "not reported by this driver" {
		t.Errorf("status of a machine with no cpufreq: %v", st)
	}
	got := vm.CPUWarnings(e.Config)
	if len(got) != 2 {
		t.Fatalf("warnings %v", got)
	}
	msgs := map[string]string{}
	for _, p := range got {
		if p.Code != "W-CPU-1" || p.Severity != schema.SevWarning || p.Path != system.CPUPath {
			t.Errorf("%+v", p)
		}
		msgs[p.Field] = p.Message
	}
	if msgs["governor"] != "no cpufreq on this machine, so governor is not applied" || msgs["min-frequency"] != "no cpufreq on this machine, so min-frequency is not applied" {
		t.Errorf("%v", msgs)
	}
	// Near-misses: nothing set, and a machine that has cpufreq.
	if w := vm.CPUWarnings(cpuConfig(t, nil).Config); len(w) != 0 {
		t.Errorf("nothing set: %v", w)
	}
	if w := k.sub().CPUWarnings(e.Config); len(w) != 0 {
		t.Errorf("a machine with cpufreq: %v", w)
	}
	// CommitWarnings is what the engine calls: it carries this one.
	if w := vm.CommitWarnings(e.Config); len(w) != 2 {
		t.Errorf("commit warnings %v", w)
	}
	// A cpufreq directory with no control files is a driver with no control, said differently.
	odd := t.TempDir()
	os.MkdirAll(filepath.Join(odd, "devices", "system", "cpu", "cpu0", "cpufreq"), 0o755)
	st, _ = New(Options{Sys: odd}).Status(ctx, e.Rows(system.CPUPath)[0])
	if sup, _ := st["supported"].(string); !strings.Contains(sup, "offers no control") {
		t.Errorf("supported: %q", sup)
	}
}

// The status reads the kernel's files: driver, lists, hardware range, the first core, each core, turbo and
// idle, from values written by hand into the fake. Turbo is read, never written.
func TestCPUStatus(t *testing.T) {
	ctx := context.Background()
	k := newFakeCPU(t)
	k.put(1, "scaling_cur_freq", "2400000")
	cpu := filepath.Join(k.sys, "devices", "system", "cpu")
	os.MkdirAll(filepath.Join(cpu, "intel_pstate"), 0o755)
	os.WriteFile(filepath.Join(cpu, "intel_pstate", "no_turbo"), []byte("1\n"), 0o644)
	os.MkdirAll(filepath.Join(cpu, "cpuidle"), 0o755)
	os.WriteFile(filepath.Join(cpu, "cpuidle", "current_driver"), []byte("intel_idle\n"), 0o644)
	os.WriteFile(filepath.Join(cpu, "cpuidle", "current_governor"), []byte("menu\n"), 0o644)
	s := k.sub()
	if !slices.Contains(s.StatusPaths(), system.CPUPath) {
		t.Fatal("no status source for /system/cpu")
	}
	st, err := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"supported": "yes", "driver": "intel_pstate", "hardware-min-frequency": "400MHz", "hardware-max-frequency": "2.4GHz",
		"governor": "powersave", "min-frequency": "400MHz", "max-frequency": "2.4GHz", "energy-preference": "balance_performance",
		"turbo": "supported, disabled", "idle-driver": "intel_idle", "idle-governor": "menu"} {
		if st[name] != want {
			t.Errorf("%s = %v, want %s", name, st[name], want)
		}
	}
	if g := st["available-governors"].([]string); !slices.Equal(g, []string{"performance", "powersave"}) {
		t.Errorf("governors %v", g)
	}
	// Each core is a record, its clocks in hertz from the kernel's kHz (A-4663); a clock that is no whole
	// megahertz, as a real core's often is, is a number all the same and never text in kHz.
	rows := st["cpu"].([]map[string]any)
	if len(rows) != 4 || fmt.Sprint(rows[1]) != fmt.Sprint(map[string]any{"core": 1, "governor": "powersave", "min-frequency": int64(400000000), "max-frequency": int64(2400000000), "frequency": int64(2400000000), "hardware-max-frequency": int64(2400000000), "energy-preference": "balance_performance"}) ||
		rows[0]["frequency"] != int64(800000000) {
		t.Errorf("cpu rows %v", rows)
	}
	k.put(2, "scaling_cur_freq", "599976")
	st, _ = s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0])
	if r := st["cpu"].([]map[string]any)[2]; r["frequency"] != int64(599976000) {
		t.Errorf("a clock of 599976 kHz is %v, want 599976000 Hz", r["frequency"])
	}
	for _, f := range system.CPU.Status {
		if f.Name != "cpu" {
			continue
		}
		if err := schema.CheckStatusValue(f.Type, schema.NormalizeStatusValueOnly(f.Type, st["cpu"])); err != nil {
			t.Errorf("the cores do not fit their declared records: %v", err)
		}
	}
	// A processor whose highest speed is its base speed has no turbo, though no_turbo reads 0 (the reference box).
	os.WriteFile(filepath.Join(cpu, "intel_pstate", "no_turbo"), []byte("0\n"), 0o644)
	k.put(0, "base_frequency", "2400000")
	if st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0]); st["turbo"] != "not available: this processor's highest speed is its base speed" {
		t.Errorf("turbo with no state above base: %v", st["turbo"])
	}
	// The control: a base below the highest speed is a turbo state, and no_turbo says whether it is on.
	k.put(0, "base_frequency", "2000000")
	if st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0]); st["turbo"] != "supported, enabled" {
		t.Errorf("turbo with a state above base: %v", st["turbo"])
	}
	os.Remove(filepath.Join(k.dir(0), "base_frequency"))
	// Turbo on, and not reported.
	os.WriteFile(filepath.Join(cpu, "intel_pstate", "no_turbo"), []byte("0\n"), 0o644)
	if st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0]); st["turbo"] != "supported, enabled" {
		t.Errorf("turbo %v", st["turbo"])
	}
	os.RemoveAll(filepath.Join(cpu, "intel_pstate"))
	if st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0]); st["turbo"] != "not reported by this driver" {
		t.Errorf("turbo %v", st["turbo"])
	}
	os.MkdirAll(filepath.Join(cpu, "cpufreq"), 0o755)
	os.WriteFile(filepath.Join(cpu, "cpufreq", "boost"), []byte("1\n"), 0o644)
	if st, _ := s.Status(ctx, cpuConfig(t, nil).Rows(system.CPUPath)[0]); st["turbo"] != "supported, enabled" {
		t.Errorf("boost turbo %v", st["turbo"])
	}
}

// A write the kernel refuses (not a number, or a file that is not there) is an error and not a
// success: nothing is silent.
func TestCPUWriteErrorIsReported(t *testing.T) {
	k := newFakeCPU(t)
	s := New(Options{Sys: k.sys, Proc: t.TempDir(), WriteFile: func(string, []byte) error { return errors.New("invalid argument") }})
	_, err := pass(t, s, cpuConfig(t, map[string]string{"max-frequency": "2GHz"}))
	if err == nil || !strings.Contains(err.Error(), "scaling_max_freq") {
		t.Errorf("a refused write: %v", err)
	}
}

// T-CPU-5: the kernel shows a write on every core only a few milliseconds later (CPUFREQ-1: about 3 ms on the
// reference box, and a core can show its old value in between). The read-back waits for it, so a good
// write is not a mismatch. The fake applies each write 20 ms late, which a read-back with no wait
// reports as a mismatch on every core: the wait was taken out once by hand (CPUSettle of one
// microsecond) and this test failed with the stale values. The control is a kernel that never applies a
// write, which is still reported after the wait.
func TestCPUReadBackWaitsForKernel(t *testing.T) {
	ctx := context.Background()
	e := cpuConfig(t, map[string]string{"min-frequency": "800MHz", "max-frequency": "1.2GHz"})
	late := func(k *fakeCPU, apply bool) *Subsystem {
		type w struct {
			path string
			data []byte
		}
		q := make(chan w, 64)
		go func() { // the kernel's own order, each write shown 20 ms after it was made
			for x := range q {
				time.Sleep(20 * time.Millisecond)
				k.write(x.path, x.data)
			}
		}()
		t.Cleanup(func() { close(q) })
		return New(Options{Sys: k.sys, Proc: t.TempDir(), CPUSettle: 2 * time.Second, WriteFile: func(path string, data []byte) error {
			if apply {
				q <- w{path, data}
			}
			return nil
		}})
	}
	k := newFakeCPU(t)
	s := late(k, true)
	start := time.Now()
	if _, err := pass(t, s, e); err != nil {
		t.Fatal(err)
	}
	ds, _ := s.Desired(e)
	if m := s.cpuMismatch(ds.(State).CPU); len(m) != 0 {
		t.Errorf("a write the kernel showed 20 ms late was reported: %v", m)
	}
	if took := time.Since(start); took < 15*time.Millisecond || took > 1500*time.Millisecond {
		t.Errorf("the pass took %v, want 8 writes at 20 ms each: it did not wait for the kernel, or waited the whole time", took)
	}
	// The control: a write that never shows is still a mismatch, after the wait.
	n := newFakeCPU(t)
	ns := late(n, false)
	ns.o.CPUSettle = 50 * time.Millisecond
	if _, err := pass(t, ns, e); err != nil {
		t.Fatal(err)
	}
	nd, _ := ns.Desired(e)
	if m := ns.cpuMismatch(nd.(State).CPU); len(m) != 8 || len(ns.Alerts(ctx, nd)) != 1 {
		t.Errorf("a write that never shows: %v", m)
	}
}

// On a processor with two kinds of core a limit is valid when some core can hold it, and each core is
// given the value held to its own range, which is what it reads back as. Cores 0 and 1 run to 1.8GHz, cores
// 2 and 3 to 2.4GHz. A maximum of 2GHz is a valid cap for the fast cores; the slow ones stay at their own
// top. The controls: 3GHz, above every core, is still refused, and so is the same value on a box whose
// cores are all slow.
func TestCPUTwoKindsOfCore(t *testing.T) {
	k := newFakeCPU(t)
	k.coreMax = map[int]int64{0: 1800000, 1: 1800000}
	for _, n := range []int{0, 1} {
		k.put(n, "cpuinfo_max_freq", "1800000")
		k.put(n, "scaling_max_freq", "1800000")
	}
	s := k.sub()
	ctx := context.Background()
	e := cpuConfig(t, map[string]string{"max-frequency": "2GHz", "min-frequency": "800MHz"})
	if _, err := pass(t, s, e); err != nil {
		t.Fatalf("a cap the fast cores can hold was refused: %v", err)
	}
	for n, want := range []string{"1800000", "1800000", "2000000", "2000000"} {
		if got := k.get(n, "scaling_max_freq"); got != want {
			t.Errorf("cpu%d max is %s, want %s", n, got, want)
		}
	}
	if len(k.changed) != 0 {
		t.Errorf("the kernel had to change a write: %v", k.changed)
	}
	d, _ := s.Desired(e)
	if m := s.cpuMismatch(d.(State).CPU); len(m) != 0 {
		t.Errorf("a good write reads back as a mismatch: %v", m)
	}
	if al := s.Alerts(ctx, d); len(al) != 0 {
		t.Errorf("an alarm after a good write: %v", al)
	}
	k.writes = nil
	if ops, err := pass(t, s, e); err != nil || len(ops) != 0 || len(k.writes) != 0 {
		t.Errorf("a second pass planned %v and wrote %v", ops, k.writes)
	}
	st, _ := s.Status(ctx, e.Rows(system.CPUPath)[0])
	if st["hardware-max-frequency"] != "2.4GHz" || st["hardware-min-frequency"] != "400MHz" {
		t.Errorf("the range shown is %v to %v, want the widest, 400MHz to 2.4GHz", st["hardware-min-frequency"], st["hardware-max-frequency"])
	}
	// Control: above every core.
	_, err := pass(t, s, cpuConfig(t, map[string]string{"max-frequency": "3GHz"}))
	if err == nil || problemOf(t, err).Code != "E-CPU-3" {
		t.Errorf("3GHz is above every core and was not refused: %v", err)
	}
	// Control: the same 2GHz where every core tops out at 1.8GHz.
	k2 := newFakeCPU(t)
	k2.hwMax = 1800000
	for n := 0; n < k2.cores; n++ {
		k2.put(n, "cpuinfo_max_freq", "1800000")
		k2.put(n, "scaling_max_freq", "1800000")
	}
	if _, err := pass(t, k2.sub(), cpuConfig(t, map[string]string{"max-frequency": "2GHz"})); err == nil {
		t.Error("control: 2GHz on a box whose cores all stop at 1.8GHz was accepted")
	}
}

// The status does not run the core-state script on every read. Within the TTL a second read uses the
// answer it has; after it, a new one is made. The control: with the TTL at zero every read runs it.
func TestCoreStateIsKeptForTheStatusTTL(t *testing.T) {
	runs := 0
	s := New(Options{Sys: t.TempDir(), Proc: t.TempDir(), CoreState: "x"})
	s.runCoreState = func(context.Context, string) string { runs++; return fmt.Sprintf("answer %d", runs) }
	ctx := context.Background()
	s.statusTTL = time.Hour
	a, b := s.coreStateOf(ctx), s.coreStateOf(ctx)
	if runs != 1 || a != b {
		t.Errorf("two reads within the TTL ran the script %d times: %q %q", runs, a, b)
	}
	s.statusTTL = 0
	if c := s.coreStateOf(ctx); runs != 2 || c != "answer 2" {
		t.Errorf("control: with no TTL a read did not run the script: %d %q", runs, c)
	}
}

// A-4606: past the status TTL the core-state answer stands while what it reads has not changed (the key), up
// to coreStateHold. A new key, an answer older than the hold, and no key (the control: the TTL alone) each run
// the script again.
func TestCoreStateIsKeptWhileItsKeyStands(t *testing.T) {
	runs := 0
	key := "gen=1"
	s := New(Options{Sys: t.TempDir(), Proc: t.TempDir(), CoreState: "x", CoreStateKey: func() string { return key }})
	s.runCoreState = func(context.Context, string) string { runs++; return fmt.Sprintf("answer %d", runs) }
	ctx := context.Background()
	s.statusTTL = 0
	a, b := s.coreStateOf(ctx), s.coreStateOf(ctx)
	if runs != 1 || a != b {
		t.Fatalf("two reads under one key ran the script %d times: %q %q", runs, a, b)
	}
	key = "gen=2"
	if c := s.coreStateOf(ctx); runs != 2 || c != "answer 2" {
		t.Fatalf("a new key did not run the script: %d %q", runs, c)
	}
	s.coreStateAt = time.Now().Add(-coreStateHold)
	if c := s.coreStateOf(ctx); runs != 3 || c != "answer 3" {
		t.Fatalf("an answer as old as the hold was kept: %d %q", runs, c)
	}
	key = ""
	s.coreStateOf(ctx)
	s.coreStateOf(ctx)
	if runs != 5 {
		t.Fatalf("control: with no key and no TTL each read runs the script, ran %d", runs)
	}
}
