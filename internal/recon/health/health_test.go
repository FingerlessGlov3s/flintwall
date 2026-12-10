package health

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type fx struct {
	t     *testing.T
	root  string
	links map[string]string
}

func newFx(t *testing.T) *fx {
	return &fx{t: t, root: t.TempDir(), links: map[string]string{}}
}

func (f *fx) put(rel, content string) {
	p := filepath.Join(f.root, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) tree() Tree {
	return Tree{Hwmon: filepath.Join(f.root, "hwmon"), Thermal: filepath.Join(f.root, "thermal"), Edac: filepath.Join(f.root, "edac"),
		CPU: filepath.Join(f.root, "cpu"), MemInfo: filepath.Join(f.root, "meminfo"), VmStat: filepath.Join(f.root, "vmstat"),
		Readlink: func(p string) (string, error) {
			if l, ok := f.links[filepath.Base(filepath.Dir(p))]; ok {
				return l, nil
			}
			return "", errors.New("no link")
		}}
}

// hwmon makes a hwmon device the way a driver does, under hwmonN, with its name and device link.
func (f *fx) hwmon(n int, name, device string, files map[string]string) {
	d := fmt.Sprintf("hwmon/hwmon%d", n)
	f.put(d+"/name", name)
	f.links[fmt.Sprintf("hwmon%d", n)] = "../../../" + device
	for k, v := range files {
		f.put(d+"/"+k, v)
	}
}

func kinds(a []recon.Alert) map[string]string {
	m := map[string]string{}
	for _, x := range a {
		m[x.Kind] = x.Severity
	}
	return m
}

var defaults = Settings{Interval: 30 * time.Second, MemoryWarn: 10, ECC: true, Throttle: true, DriftAfter: 10 * time.Minute, Overrides: map[string]Limits{}}

func TestSensorIDsSurviveRenumbering(t *testing.T) {
	a := newFx(t)
	a.hwmon(0, "coretemp", "coretemp.0", map[string]string{"temp1_input": "45000", "temp1_label": "Package id 0", "temp1_max": "80000", "temp1_crit": "100000"})
	a.hwmon(1, "nct6775", "nct6775.656", map[string]string{"fan1_input": "1200", "fan1_min": "300", "in0_input": "1008", "in0_alarm": "0"})
	b := newFx(t)
	b.hwmon(3, "nct6775", "nct6775.656", map[string]string{"fan1_input": "1200", "fan1_min": "300", "in0_input": "1008", "in0_alarm": "0"})
	b.hwmon(0, "coretemp", "coretemp.0", map[string]string{"temp1_input": "45000", "temp1_label": "Package id 0", "temp1_max": "80000", "temp1_crit": "100000"})
	ids := func(f *fx) string {
		var s []string
		for _, x := range f.tree().ReadHwmon() {
			s = append(s, x.ID)
		}
		return strings.Join(s, "|")
	}
	want := "coretemp/coretemp.0/Package id 0|nct6775/nct6775.656/fan1|nct6775/nct6775.656/in0"
	if ids(a) != want {
		t.Errorf("%s", ids(a))
	}
	got := b.tree().ReadHwmon()
	m := map[string]Sensor{}
	for _, x := range got {
		m[x.ID] = x
	}
	if len(m) != 3 || m["coretemp/coretemp.0/Package id 0"].Value != 45 || m["nct6775/nct6775.656/in0"].Value != 1.008 || m["nct6775/nct6775.656/fan1"].Value != 1200 {
		t.Errorf("renumbered: %v", got)
	}
	if s := m["coretemp/coretemp.0/Package id 0"]; !s.HasWarn || s.DriverWarn != 80 || !s.HasCrit || s.DriverCrit != 100 {
		t.Errorf("driver limits: %+v", s)
	}
}

func TestLimitsDriverTripOverrideAndNone(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "k10temp", "0000:00:18.3", map[string]string{"temp1_input": "70000", "temp1_label": "Tctl"}) // no limit at all
	f.put("thermal/thermal_zone0/type", "acpitz")
	f.put("thermal/thermal_zone0/temp", "72000")
	f.put("thermal/thermal_zone0/trip_point_0_type", "passive")
	f.put("thermal/thermal_zone0/trip_point_0_temp", "70000")
	f.put("thermal/thermal_zone0/trip_point_1_type", "critical")
	f.put("thermal/thermal_zone0/trip_point_1_temp", "105000")
	sensors := append(f.tree().ReadHwmon(), f.tree().ReadThermal()...)
	st := NewState()
	// A sensor with no limit is shown and never alarms, however hot it reads (A-1502).
	k := kinds(Evaluate(&st, defaults, sensors, Counters{}, nil, "", t0))
	if k["temperature:k10temp/0000:00:18.3/Tctl"] != "" {
		t.Errorf("a sensor with no limit alarmed: %v", k)
	}
	// The thermal zone is judged by its passive trip point, 70 C: 72 C is a warning.
	if k["temperature:thermal/acpitz"] != "warning" {
		t.Errorf("trip point: %v", k)
	}
	zone := Judge(sensors[1], Limits{}, false)
	if zone.Crit != 100 || zone.CritFrom != "trip point" || zone.WarnFrom != "trip point" {
		t.Errorf("the critical trip less 5 C: %+v", zone)
	}
	j := Judge(sensors[0], Limits{}, false)
	if j.Judged || j.WarnFrom != "none" || j.CritFrom != "none" {
		t.Errorf("no limit: %+v", j)
	}
	// An override gives it one, and then it alarms; at the critical limit it is an error.
	set := defaults
	set.Overrides = map[string]Limits{"k10temp/0000:00:18.3/Tctl": {Warn: 65, HasWarn: true, Crit: 69, HasCrit: true}}
	k = kinds(Evaluate(&st, set, sensors, Counters{}, nil, "", t0))
	if k["temperature:k10temp/0000:00:18.3/Tctl"] != "error" {
		t.Errorf("override: %v", k)
	}
	// A warn alone is a warning, with the override named as where it came from.
	only := defaults
	only.Overrides = map[string]Limits{"k10temp/0000:00:18.3/Tctl": {Warn: 65, HasWarn: true}}
	a := Evaluate(&st, only, sensors, Counters{}, nil, "", t0)
	if kinds(a)["temperature:k10temp/0000:00:18.3/Tctl"] != "warning" || !strings.Contains(fmt.Sprint(a), "(override)") {
		t.Errorf("warn alone: %v", a)
	}
	// Ignore: shown, never alarms, even with the zone's trip points at hand.
	set.Overrides["thermal/acpitz"] = Limits{Ignore: true}
	k = kinds(Evaluate(&st, set, sensors, Counters{}, nil, "", t0))
	if k["temperature:thermal/acpitz"] != "" {
		t.Errorf("ignored: %v", k)
	}
	if Judge(sensors[1], Limits{Ignore: true}, true).Judged {
		t.Error("an ignored sensor reads as judged")
	}
	// Below the warning limit: nothing (the control). A box with other sensors: a fresh memory of them.
	st = NewState()
	f2 := newFx(t)
	f2.hwmon(0, "coretemp", "coretemp.0", map[string]string{"temp1_input": "60000", "temp1_max": "80000", "temp1_crit": "100000"})
	if k = kinds(Evaluate(&st, defaults, f2.tree().ReadHwmon(), Counters{}, nil, "", t0)); len(k) != 0 {
		t.Errorf("a cool sensor: %v", k)
	}
	f2.put("hwmon/hwmon0/temp1_input", "80000")
	if k = kinds(Evaluate(&st, defaults, f2.tree().ReadHwmon(), Counters{}, nil, "", t0)); k["temperature:coretemp/coretemp.0/temp1"] != "warning" {
		t.Errorf("at the limit: %v", k)
	}
}

func TestFansDriverFlagsAndIntrusion(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "nct6775", "nct6775.656", map[string]string{"fan1_input": "0", "fan1_min": "300", "fan2_input": "0", "fan3_input": "900", "fan3_min": "300", "fan3_alarm": "1",
		"in1_input": "3300", "in1_alarm": "1", "intrusion0_alarm": "1"})
	k := kinds(Evaluate(ptr(NewState()), defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0))
	if k["fan-stopped:nct6775/nct6775.656/fan1"] != "error" {
		t.Errorf("a stopped fan with a minimum: %v", k)
	}
	// An ignored sensor raises none of its alarms, whatever they are.
	ign := defaults
	ign.Overrides = map[string]Limits{"nct6775/nct6775.656/fan1": {Ignore: true}, "nct6775/nct6775.656/in1": {Ignore: true}}
	ki := kinds(Evaluate(ptr(NewState()), ign, f.tree().ReadHwmon(), Counters{}, nil, "", t0))
	if ki["fan-stopped:nct6775/nct6775.656/fan1"] != "" || ki["sensor-alarm:nct6775/nct6775.656/in1"] != "" || ki["sensor-alarm:nct6775/nct6775.656/fan3"] == "" {
		t.Errorf("ignore: %v", ki)
	}
	if _, ok := k["fan-stopped:nct6775/nct6775.656/fan2"]; ok {
		t.Errorf("a fan at zero with no minimum is not stopped: %v", k)
	}
	if k["sensor-alarm:nct6775/nct6775.656/fan3"] != "warning" || k["sensor-alarm:nct6775/nct6775.656/in1"] != "warning" || k["sensor-alarm:nct6775/nct6775.656/intrusion0"] != "warning" {
		t.Errorf("driver flags: %v", k)
	}
	if _, ok := k["sensor-alarm:nct6775/nct6775.656/fan1"]; ok {
		t.Errorf("no flag, no alarm: %v", k)
	}
}

func ptr(s State) *State { return &s }

func TestThrottleAndECCOnlyOnARise(t *testing.T) {
	f := newFx(t)
	f.put("cpu/cpu0/thermal_throttle/core_throttle_count", "5")
	f.put("cpu/cpu0/thermal_throttle/package_throttle_count", "2")
	f.put("edac/mc0/ce_count", "3")
	f.put("edac/mc0/ue_count", "0")
	st := NewState()
	read := func(now time.Time) map[string]string {
		return kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", now))
	}
	// The first reading only sets the baseline: counts from before this start are not news. This is the
	// control for the rises below, and for steady counts raising nothing.
	if k := read(t0); len(k) != 0 {
		t.Fatalf("first: %v", k)
	}
	if k := read(t0.Add(time.Minute)); len(k) != 0 {
		t.Fatalf("steady: %v", k)
	}
	f.put("cpu/cpu0/thermal_throttle/core_throttle_count", "6")
	f.put("edac/mc0/ce_count", "4")
	k := read(t0.Add(2 * time.Minute))
	if k["cpu-throttled"] != "warning" || k["ecc-corrected:mc0"] != "warning" {
		t.Fatalf("a rise: %v", k)
	}
	// The throttle alarm ends an hour after the last rise; the ECC one a day.
	if k = read(t0.Add(2*time.Minute + 59*time.Minute)); k["cpu-throttled"] != "warning" {
		t.Errorf("59 minutes: %v", k)
	}
	k = read(t0.Add(2*time.Minute + 61*time.Minute))
	if k["cpu-throttled"] != "" || k["ecc-corrected:mc0"] != "warning" {
		t.Errorf("61 minutes: %v", k)
	}
	if k = read(t0.Add(2*time.Minute + 25*time.Hour)); k["ecc-corrected:mc0"] != "" {
		t.Errorf("a day later: %v", k)
	}
	// Uncorrected errors are critical for as long as the count is above zero.
	f.put("edac/mc0/ue_count", "1")
	if k = read(t0.Add(26 * time.Hour)); k["ecc-uncorrected:mc0"] != "critical" {
		t.Errorf("ue: %v", k)
	}
	// The switches turn them off.
	off := defaults
	off.ECC, off.Throttle = false, false
	f.put("cpu/cpu0/thermal_throttle/core_throttle_count", "9")
	if k = kinds(Evaluate(&st, off, nil, f.tree().ReadCounters(), nil, "", t0.Add(27*time.Hour))); len(k) != 0 {
		t.Errorf("switched off: %v", k)
	}
	// A box with no EDAC driver and no throttle files raises nothing and does not guess.
	empty := newFx(t)
	if k = kinds(Evaluate(ptr(NewState()), defaults, nil, empty.tree().ReadCounters(), nil, "", t0)); len(k) != 0 {
		t.Errorf("empty: %v", k)
	}
}

func TestMemoryAndOOM(t *testing.T) {
	f := newFx(t)
	f.put("meminfo", "MemTotal:        1000000 kB\nMemAvailable:      50000 kB")
	f.put("vmstat", "nr_free_pages 1\noom_kill 2")
	st := NewState()
	var k map[string]string
	for i := 0; i < 2; i++ { // two low readings are not enough
		k = kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", t0.Add(time.Duration(i)*time.Minute)))
	}
	if k["memory-low"] != "" {
		t.Fatalf("two readings: %v", k)
	}
	if k = kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", t0.Add(2*time.Minute))); k["memory-low"] != "warning" {
		t.Fatalf("three: %v", k)
	}
	// A good reading in between starts the count again.
	f.put("meminfo", "MemTotal:        1000000 kB\nMemAvailable:     500000 kB")
	if k = kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", t0.Add(3*time.Minute))); k["memory-low"] != "" {
		t.Errorf("recovered: %v", k)
	}
	off := defaults
	off.MemoryWarn = 0
	f.put("meminfo", "MemTotal:        1000000 kB\nMemAvailable:      10000 kB")
	for i := 0; i < 4; i++ {
		k = kinds(Evaluate(&st, off, nil, f.tree().ReadCounters(), nil, "", t0.Add(time.Duration(4+i)*time.Minute)))
	}
	if k["memory-low"] != "" {
		t.Errorf("off: %v", k)
	}
	// An OOM kill is news only when the count rises, and names the process from the kernel's log.
	log := "<3>Out of memory: Killed process 4242 (unbound) total-vm:1kB\n"
	cnt := f.tree().ReadCounters()
	a := Evaluate(&st, defaults, nil, cnt, nil, "", t0.Add(10*time.Minute)) // baseline
	if len(kinds(a)) != 0 && kinds(a)["oom-kill"] != "" {
		t.Fatalf("baseline: %v", kinds(a))
	}
	f.put("vmstat", "oom_kill 3")
	a = Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, OOMProcess(log), t0.Add(11*time.Minute))
	var detail string
	for _, x := range a {
		if x.Kind == "oom-kill" {
			detail = x.Detail
		}
	}
	if !strings.Contains(detail, "unbound (pid 4242)") {
		t.Errorf("oom: %q", detail)
	}
	if k = kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", t0.Add(11*time.Minute+61*time.Minute))); k["oom-kill"] != "" {
		t.Errorf("an hour on: %v", k)
	}
	if OOMProcess("nothing to see") != "" {
		t.Error("no OOM line, a process named")
	}
}

func TestDriftStanding(t *testing.T) {
	st := NewState()
	drift := []DriftItem{{Object: "nft table", Owner: "firewall", Since: t0.Add(-11 * time.Minute)}, {Object: "an address", Owner: "external", Since: t0.Add(-5 * time.Hour)}}
	k := kinds(Evaluate(&st, defaults, nil, Counters{}, drift, "", t0))
	if k["drift-standing"] != "warning" {
		t.Errorf("%v", k)
	}
	// Younger than the limit, or someone else's: nothing. Never: nothing.
	if k = kinds(Evaluate(&st, defaults, nil, Counters{}, drift[1:], "", t0)); len(k) != 0 {
		t.Errorf("external drift is not ours to alarm on: %v", k)
	}
	if k = kinds(Evaluate(&st, defaults, nil, Counters{}, []DriftItem{{Owner: "firewall", Since: t0.Add(-9 * time.Minute)}}, "", t0)); len(k) != 0 {
		t.Errorf("young: %v", k)
	}
	never := defaults
	never.DriftAfter = 0
	if k = kinds(Evaluate(&st, never, nil, Counters{}, drift, "", t0)); len(k) != 0 {
		t.Errorf("never: %v", k)
	}
}

func TestUnreadableSensorKeepsItsAlarms(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "coretemp", "coretemp.0", map[string]string{"temp1_input": "95000", "temp1_max": "80000"})
	st := NewState()
	a := Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0)
	if kinds(a)["temperature:coretemp/coretemp.0/temp1"] != "warning" {
		t.Fatalf("%v", kinds(a))
	}
	// The reading goes bad: unreadable, with the temperature alarm held.
	f.put("hwmon/hwmon0/temp1_input", "garbage")
	a = Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(time.Minute))
	var un *recon.Alert
	for i := range a {
		if strings.HasPrefix(a[i].Kind, "health-sensor-unreadable:") {
			un = &a[i]
		}
	}
	if un == nil || !contains(un.Hold, "temperature:coretemp/coretemp.0/temp1") {
		t.Fatalf("%+v", a)
	}
	// The driver unloads: the sensor is gone, and that is said too.
	os.RemoveAll(filepath.Join(f.root, "hwmon"))
	a = Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(2*time.Minute))
	if len(a) != 1 || !strings.Contains(a[0].Detail, "no longer there") || len(a[0].Hold) == 0 {
		t.Errorf("%+v", a)
	}
	// Said for a day, then forgotten. Control: still said just before the day is up.
	a = Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(2*time.Minute+goneForget-time.Second))
	if len(a) != 1 {
		t.Errorf("a sensor gone for less than the time was forgotten: %+v", a)
	}
	a = Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(2*time.Minute+goneForget+time.Second))
	if len(a) != 0 || len(st.Known) != 0 {
		t.Errorf("a sensor gone for good is still said: %+v", a)
	}
	// Control: a box that never had the sensor says nothing.
	if a = Evaluate(ptr(NewState()), defaults, nil, Counters{}, nil, "", t0); len(a) != 0 {
		t.Errorf("%+v", a)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestCheckRefusesWarnAtOrAboveCrit(t *testing.T) {
	s := New(Options{})
	mk := func(w, c float64) []recon.Op {
		set := defaults
		set.Overrides = map[string]Limits{"x/y/z": {Warn: w, HasWarn: true, Crit: c, HasCrit: true}}
		return []recon.Op{{Data: set}}
	}
	var p *schema.Problem
	for _, c := range [][2]float64{{90, 80}, {80, 80}} {
		if err := s.Check(context.Background(), mk(c[0], c[1])); !errors.As(err, &p) || p.Code != "E-HEALTH-2" {
			t.Errorf("%v: %v", c, err)
		}
	}
	if err := s.Check(context.Background(), mk(70, 80)); err != nil {
		t.Errorf("a valid pair: %v", err)
	}
	// One limit alone is fine.
	set := defaults
	set.Overrides = map[string]Limits{"x": {Warn: 90, HasWarn: true}}
	if err := s.Check(context.Background(), []recon.Op{{Data: set}}); err != nil {
		t.Errorf("warn alone: %v", err)
	}
}

func TestReadNowFillsTheViewAndAlerts(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "coretemp", "coretemp.0", map[string]string{"temp1_input": "90000", "temp1_max": "80000", "temp1_label": "Package id 0"})
	s := New(Options{Tree: f.tree(), Now: func() time.Time { return t0 }})
	s.set, s.applied = defaults, true
	s.ReadNow(context.Background())
	rows, _ := s.View(context.Background(), "", nil)
	if len(rows) != 1 || rows[0]["sensor"] != "coretemp/coretemp.0/Package id 0" || rows[0]["value"] != "90" || rows[0]["warn"] != "80 (driver)" ||
		rows[0]["crit"] != "none" || rows[0]["judged"] != true || rows[0]["unit"] != "C" || rows[0]["type"] != "temp" {
		t.Errorf("%v", rows)
	}
	if k := kinds(s.Alerts(context.Background(), nil)); k["temperature:coretemp/coretemp.0/Package id 0"] != "warning" {
		t.Errorf("%v", k)
	}
}

// A kill inside a control group at its memory limit is logged with another wording, and it is the kill
// this image makes by design (zed, containers, addons). The alarm names the process and says it was the
// group's limit; the last kill in the log is the one named; the box-wide wording still reads as before.
func TestOOMProcessReadsBothWordings(t *testing.T) {
	cg := "<3>Memory cgroup out of memory: Killed process 777 (zed) total-vm:1kB, anon-rss:2kB\n"
	got := OOMProcess(cg)
	if !strings.Contains(got, "zed (pid 777)") || !strings.Contains(got, "memory limit") {
		t.Errorf("a control group's kill: %q", got)
	}
	box := "<3>Out of memory: Killed process 4242 (unbound) total-vm:1kB\n"
	if got := OOMProcess(box); got != "unbound (pid 4242)" {
		t.Errorf("the control, a whole-box kill: %q", got)
	}
	// Both in the log: the newest is named, whichever wording it has.
	if got := OOMProcess(box + cg); !strings.Contains(got, "zed (pid 777)") {
		t.Errorf("box kill then group kill: %q", got)
	}
	if got := OOMProcess(cg + box); got != "unbound (pid 4242)" {
		t.Errorf("group kill then box kill: %q", got)
	}
}

// An input that is there and can't be read is unreadable, not 0. A directory in the input's
// place makes the read fail on every platform. The control: a garbage input was already unreadable,
// and a good one is read.
func TestAnInputThatCannotBeReadIsNotZero(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "drivetemp", "nvme0", map[string]string{"temp2_input": "garbage", "temp3_input": "41000", "temp3_max": "70000"})
	f.hwmon(1, "nct6775", "nct6775.656", map[string]string{"fan1_min": "300"})
	if err := os.MkdirAll(filepath.Join(f.root, "hwmon/hwmon0/temp1_input"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.root, "hwmon/hwmon1/fan1_input"), 0o755); err != nil {
		t.Fatal(err)
	}
	st := NewState()
	a := Evaluate(&st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0)
	k := kinds(a)
	for _, id := range []string{"drivetemp/nvme0/temp1", "drivetemp/nvme0/temp2", "nct6775/nct6775.656/fan1"} {
		if k["health-sensor-unreadable:"+id] != "warning" {
			t.Errorf("%s: no unreadable alarm in %v", id, k)
		}
	}
	for kind := range k {
		if strings.HasPrefix(kind, "fan-stopped:") {
			t.Errorf("an unreadable fan is not a stopped one: %v", k)
		}
	}
	if _, bad := k["health-sensor-unreadable:drivetemp/nvme0/temp3"]; bad {
		t.Errorf("control: a readable input raised one: %v", k)
	}
	for _, s := range f.tree().ReadHwmon() {
		if s.ID == "drivetemp/nvme0/temp1" && s.Err == "" {
			t.Errorf("temp1 reads %v with no error", s.Value)
		}
		if s.ID == "drivetemp/nvme0/temp3" && (s.Err != "" || s.Value != 41) {
			t.Errorf("control: %+v", s)
		}
	}
}

// An override on an id that is shared with another sensor says so, as the id follows the
// kernel's probe order. The control: an override on a unique id says nothing, nor does a sensor with
// no override.
func TestAnOverrideOnAnAmbiguousIDIsSaid(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "acpitz", "virtual", map[string]string{"temp1_input": "40000"})
	f.hwmon(1, "acpitz", "virtual", map[string]string{"temp1_input": "41000"})
	f.hwmon(2, "coretemp", "coretemp.0", map[string]string{"temp1_input": "45000"})
	set := defaults
	set.Overrides = map[string]Limits{"acpitz/virtual/temp1#2": {Warn: 50, HasWarn: true}, "coretemp/coretemp.0/temp1": {Warn: 90, HasWarn: true}}
	st := NewState()
	k := kinds(Evaluate(&st, set, f.tree().ReadHwmon(), Counters{}, nil, "", t0))
	if k["health-sensor-ambiguous:acpitz/virtual/temp1#2"] != "warning" {
		t.Errorf("ambiguous override not said: %v", k)
	}
	if len(k) != 1 {
		t.Errorf("only that one: %v", k)
	}
	// no override, no alarm
	if k = kinds(Evaluate(ptr(NewState()), defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0)); len(k) != 0 {
		t.Errorf("no override: %v", k)
	}
}

// A processor that goes offline and comes back with the count it had raises nothing; one
// whose own count rises does. The control for the rise is the first and last readings.
func TestAProcessorGoingOfflineIsNotAThrottle(t *testing.T) {
	f := newFx(t)
	f.put("cpu/cpu0/thermal_throttle/core_throttle_count", "5")
	f.put("cpu/cpu1/thermal_throttle/core_throttle_count", "7")
	st := NewState()
	read := func(now time.Time) map[string]string {
		return kinds(Evaluate(&st, defaults, nil, f.tree().ReadCounters(), nil, "", now))
	}
	if k := read(t0); len(k) != 0 {
		t.Fatalf("first: %v", k)
	}
	// cpu1 goes offline: its directory goes with it
	os.RemoveAll(filepath.Join(f.root, "cpu/cpu1"))
	if k := read(t0.Add(time.Minute)); len(k) != 0 {
		t.Fatalf("offline: %v", k)
	}
	// and returns with what it had
	f.put("cpu/cpu1/thermal_throttle/core_throttle_count", "7")
	if k := read(t0.Add(2 * time.Minute)); len(k) != 0 {
		t.Fatalf("back with its history, a false throttle: %v", k)
	}
	f.put("cpu/cpu1/thermal_throttle/core_throttle_count", "8")
	if k := read(t0.Add(3 * time.Minute)); k["cpu-throttled"] != "warning" {
		t.Fatalf("a real rise: %v", k)
	}
}
