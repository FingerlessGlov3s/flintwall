package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// /system/cpu: the processor's speed policy, written to the kernel's cpufreq files for every core and
// read back (settings/platform.md, A-2732). The kernel clamps a write it cannot honour and still
// reports success, and a maximum written below the minimum drags the minimum down (CPUFREQ-1), so the
// core checks first, writes in an order that never crosses the two limits, and reads everything back.

// cpuWant is what the config asks for. An empty field is unset and is never written. Min and Max are
// kilohertz as decimal text, the form the kernel's files hold.
type cpuWant struct{ Governor, Min, Max, EPP string }

func (w cpuWant) set() bool { return w != cpuWant{} }

// cpuOp is an op's data for the policy.
type cpuOp struct{ Want cpuWant }

// cpuCore is one core's cpufreq files as read. A file that is not there is empty.
type cpuCore struct {
	N                   int
	Dir                 string
	Gov, Min, Max, EPP  string
	HWMin, HWMax, Cur   string
	Driver              string
	Governors, EPPAvail []string
}

func (s *Subsystem) cpuRoot() string { return filepath.Join(s.o.Sys, "devices", "system", "cpu") }

func readTrim(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(strings.TrimRight(string(data), "\x00")), true
}

// cpuCores reads every core that has cpufreq control, in core order. None is a machine with no cpufreq
// (a VM, or the driver off) or a driver that offers no control.
func (s *Subsystem) cpuCores() []cpuCore {
	dirs, _ := filepath.Glob(filepath.Join(s.cpuRoot(), "cpu[0-9]*", "cpufreq"))
	var out []cpuCore
	for _, d := range dirs {
		n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(filepath.Dir(d)), "cpu"))
		if err != nil {
			continue
		}
		c := cpuCore{N: n, Dir: d}
		var ok1, ok2, ok3 bool
		c.Gov, ok1 = readTrim(filepath.Join(d, "scaling_governor"))
		c.Min, ok2 = readTrim(filepath.Join(d, "scaling_min_freq"))
		c.Max, ok3 = readTrim(filepath.Join(d, "scaling_max_freq"))
		if !ok1 && !ok2 && !ok3 {
			continue // no control here
		}
		c.EPP, _ = readTrim(filepath.Join(d, "energy_performance_preference"))
		c.HWMin, _ = readTrim(filepath.Join(d, "cpuinfo_min_freq"))
		c.HWMax, _ = readTrim(filepath.Join(d, "cpuinfo_max_freq"))
		c.Cur, _ = readTrim(filepath.Join(d, "scaling_cur_freq"))
		c.Driver, _ = readTrim(filepath.Join(d, "scaling_driver"))
		g, _ := readTrim(filepath.Join(d, "scaling_available_governors"))
		c.Governors = strings.Fields(g)
		e, _ := readTrim(filepath.Join(d, "energy_performance_available_preferences"))
		c.EPPAvail = strings.Fields(e)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N < out[j].N })
	return out
}

// encodeCores and decodeCores carry the cores through a State, which has to stay comparable.
func encodeCores(cs []cpuCore) string {
	lines := make([]string, len(cs))
	for i, c := range cs {
		lines[i] = strings.Join([]string{strconv.Itoa(c.N), c.Gov, c.Min, c.Max, c.EPP, c.HWMin, c.HWMax}, "\t")
	}
	return strings.Join(lines, "\n")
}

func decodeCores(s string) []cpuCore {
	var out []cpuCore
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 7 {
			continue
		}
		n, _ := strconv.Atoi(f[0])
		out = append(out, cpuCore{N: n, Gov: f[1], Min: f[2], Max: f[3], EPP: f[4], HWMin: f[5], HWMax: f[6]})
	}
	return out
}

// cpuWantOf reads the config's row.
func cpuWantOf(get func(string) string) cpuWant {
	w := cpuWant{Governor: get("governor"), EPP: get("energy-preference")}
	if v := get("min-frequency"); v != "" {
		if khz, err := system.ParseFrequency(v); err == nil {
			w.Min = strconv.FormatInt(khz, 10)
		}
	}
	if v := get("max-frequency"); v != "" {
		if khz, err := system.ParseFrequency(v); err == nil {
			w.Max = strconv.FormatInt(khz, 10)
		}
	}
	return w
}

// forCore is what the config asks of one core: a limit held to that core's own hardware range, as the
// kernel would hold it. On a processor with two kinds of core a cap between the slower cores' top and the
// faster cores' top is valid for the faster ones, and the slower ones keep their own top. A core
// whose range is not known is asked for the value as given.
func (w cpuWant) forCore(c cpuCore) cpuWant {
	lo, okLo := khz(c.HWMin)
	hi, okHi := khz(c.HWMax)
	hold := func(v string) string {
		n, ok := khz(v)
		if !ok || !okLo || !okHi {
			return v
		}
		return strconv.FormatInt(min(max(n, lo), hi), 10)
	}
	w.Min, w.Max = hold(w.Min), hold(w.Max)
	return w
}

// hardwareRange is the lowest minimum and the highest maximum over the cores, the range a limit is
// checked against and the status shows.
func hardwareRange(cores []cpuCore) (lo, hi string) {
	var l, h int64
	var haveL, haveH bool
	for _, c := range cores {
		if n, ok := khz(c.HWMin); ok && (!haveL || n < l) {
			l, haveL = n, true
		}
		if n, ok := khz(c.HWMax); ok && (!haveH || n > h) {
			h, haveH = n, true
		}
	}
	if haveL {
		lo = strconv.FormatInt(l, 10)
	}
	if haveH {
		hi = strconv.FormatInt(h, 10)
	}
	return lo, hi
}

// cpuDiffers is whether any core holds something other than what is wanted.
func cpuDiffers(w cpuWant, cores []cpuCore) bool {
	// A limit no core can hold is a difference that is not about what the cores hold: it plans the op, so
	// the check refuses it, whatever the cores read.
	wlo, whi := hardwareRange(cores)
	lo, okLo := khz(wlo)
	hi, okHi := khz(whi)
	for _, v := range []string{w.Min, w.Max} {
		if n, ok := khz(v); v != "" && ok && okLo && okHi && (n < lo || n > hi) {
			return true
		}
	}
	for _, c := range cores {
		w := w.forCore(c)
		if (w.Governor != "" && c.Gov != w.Governor) || (w.Min != "" && c.Min != w.Min) ||
			(w.Max != "" && c.Max != w.Max) || (w.EPP != "" && c.EPP != w.EPP) {
			return true
		}
	}
	return false
}

func khz(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func freq(s string) string {
	if n, ok := khz(s); ok {
		return system.FormatFrequency(n)
	}
	return s
}

func cpuProblem(code, field, rule, msg string) error {
	return &schema.Problem{Severity: schema.SevError, Code: code, Path: system.CPUPath, ID: schema.SingletonID, Field: field, Rule: rule, Message: msg}
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// validateCPU is E-CPU-1 to E-CPU-4 against what each core offers, before anything is written.
func validateCPU(w cpuWant, cores []cpuCore) error {
	wlo, whi := hardwareRange(cores)
	for _, c := range cores {
		if w.Governor != "" && !contains(c.Governors, w.Governor) {
			return cpuProblem("E-CPU-1", "governor", "governor-not-offered",
				fmt.Sprintf("governor %s is not offered by the %s driver; it offers %s", w.Governor, c.Driver, listOrNone(c.Governors)))
		}
		if w.EPP != "" && !contains(c.EPPAvail, w.EPP) {
			return cpuProblem("E-CPU-4", "energy-preference", "preference-not-offered",
				fmt.Sprintf("energy-preference %s is not offered; this driver offers %s", w.EPP, listOrNone(c.EPPAvail)))
		}
		lo, okLo := khz(wlo)
		hi, okHi := khz(whi)
		for _, f := range []struct{ name, val string }{{"min-frequency", w.Min}, {"max-frequency", w.Max}} {
			v, ok := khz(f.val)
			if f.val != "" && ok && okLo && okHi && (v < lo || v > hi) {
				return cpuProblem("E-CPU-3", f.name, "outside-hardware-range",
					fmt.Sprintf("%s %s is outside this processor's %s to %s; pick a value inside it", f.name, system.FormatFrequency(v), system.FormatFrequency(lo), system.FormatFrequency(hi)))
			}
		}
		// The limit that is not set is the core's own now, and the kernel would cut or drag one to the other.
		tmin, tmax := c.Min, c.Max
		held := w.forCore(c)
		if held.Min != "" {
			tmin = held.Min
		}
		if held.Max != "" {
			tmax = held.Max
		}
		a, ok1 := khz(tmin)
		b, ok2 := khz(tmax)
		if ok1 && ok2 && a > b {
			return cpuProblem("E-CPU-2", "min-frequency", "min-above-max",
				fmt.Sprintf("min-frequency %s is above max-frequency %s; lower the minimum or raise the maximum", system.FormatFrequency(a), system.FormatFrequency(b)))
		}
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type cpuStep struct{ file, val string }

// cpuSteps is the writes one core needs, in an order that never lets the minimum pass the maximum: when
// the maximum goes up (or stays) it is written first, so the new minimum is under it; when it goes down
// the minimum is written first, so the new maximum is over it. Only what is set and differs is written.
func cpuSteps(c cpuCore, w cpuWant) []cpuStep {
	var out []cpuStep
	if w.Governor != "" && c.Gov != w.Governor {
		out = append(out, cpuStep{"scaling_governor", w.Governor})
	}
	if w.EPP != "" && c.EPP != w.EPP {
		out = append(out, cpuStep{"energy_performance_preference", w.EPP})
	}
	minStep, maxStep := cpuStep{"scaling_min_freq", w.Min}, cpuStep{"scaling_max_freq", w.Max}
	if w.Min == "" || w.Min == c.Min {
		minStep.val = ""
	}
	if w.Max == "" || w.Max == c.Max {
		maxStep.val = ""
	}
	curMax, _ := khz(c.Max)
	newMax, _ := khz(w.Max)
	lower := w.Max != "" && newMax < curMax
	first, second := maxStep, minStep
	if lower {
		first, second = minStep, maxStep
	}
	for _, st := range []cpuStep{first, second} {
		if st.val != "" {
			out = append(out, st)
		}
	}
	return out
}

func (s *Subsystem) writeFile(path string, data []byte) error {
	if s.o.WriteFile != nil {
		return s.o.WriteFile(path, data)
	}
	return os.WriteFile(path, data, 0o644)
}

// applyCPU validates for every core, writes nothing if anything is refused, then writes. A machine with
// no cpufreq has nothing to write: W-CPU-1 said so at commit and the status says it.
func (s *Subsystem) applyCPU(w cpuWant) error {
	cores := s.cpuCores()
	if len(cores) == 0 {
		return nil
	}
	if err := validateCPU(w, cores); err != nil {
		return err
	}
	for _, c := range cores {
		for _, st := range cpuSteps(c, w.forCore(c)) {
			if err := s.writeFile(filepath.Join(c.Dir, st.file), []byte(st.val+"\n")); err != nil {
				return fmt.Errorf("cpu%d %s: %w", c.N, st.file, err)
			}
		}
	}
	// The kernel shows a write on every core only after a few milliseconds, and in between a core can
	// show what it held before. Wait for the read-back to agree, up to CPUSettle, so a good write is not
	// reported as a mismatch. A value that never agrees is left for the status and the alarm to report.
	deadline := time.Now().Add(s.o.CPUSettle)
	for len(s.cpuMismatch(w)) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return nil
}

// cpuMismatch reads every file of every core back and lists what differs from the config, with what the
// kernel holds. The kernel changes a write it cannot honour and still says it worked.
func (s *Subsystem) cpuMismatch(w cpuWant) []string {
	var out []string
	for _, c := range s.cpuCores() {
		w := w.forCore(c)
		if w.Governor != "" && c.Gov != w.Governor {
			out = append(out, fmt.Sprintf("cpu%d governor: config %s, kernel holds %s", c.N, w.Governor, orNone(c.Gov)))
		}
		if w.Min != "" && c.Min != w.Min {
			out = append(out, fmt.Sprintf("cpu%d min-frequency: config %s, kernel holds %s", c.N, freq(w.Min), orNone(freq(c.Min))))
		}
		if w.Max != "" && c.Max != w.Max {
			out = append(out, fmt.Sprintf("cpu%d max-frequency: config %s, kernel holds %s", c.N, freq(w.Max), orNone(freq(c.Max))))
		}
		if w.EPP != "" && c.EPP != w.EPP {
			out = append(out, fmt.Sprintf("cpu%d energy-preference: config %s, kernel holds %s", c.N, w.EPP, orNone(c.EPP)))
		}
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}

// Alerts implements recon.Alerter: a core that holds something other than the config is an alarm while
// it does.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	out := s.consoleAlerts()
	d, ok := desired.(State)
	if !ok || !d.CPU.set() {
		return out
	}
	if m := s.cpuMismatch(d.CPU); len(m) > 0 {
		out = append(out, recon.Alert{Kind: "cpu-mismatch", Severity: "warning",
			Detail: fmt.Sprintf("the processor's speed policy is not what the config says on %d setting(s) across the cores, first: %s", len(m), m[0])})
	}
	return out
}

// CPUWarnings is W-CPU-1: a CPU setting on a machine with no cpufreq. A warning and not an error, so a
// config backed up from real hardware restores on a virtual machine.
func (s *Subsystem) CPUWarnings(cfg *schema.Config) []schema.Problem {
	rows := cfg.Rows(system.CPUPath)
	if len(rows) == 0 || len(s.cpuCores()) > 0 {
		return nil
	}
	var out []schema.Problem
	for _, f := range []string{"governor", "min-frequency", "max-frequency", "energy-preference"} {
		if rows[0].Get(f).IsZero() {
			continue
		}
		out = append(out, schema.Problem{Severity: schema.SevWarning, Code: "W-CPU-1", Path: system.CPUPath, ID: rows[0].ID, Field: f, Rule: "no-cpufreq",
			Message: fmt.Sprintf("no cpufreq on this machine, so %s is not applied", f)})
	}
	return out
}

// CommitWarnings is every warning only the running box can know about a config.
func (s *Subsystem) CommitWarnings(cfg *schema.Config) []schema.Problem {
	return append(append(s.ModuleWarnings(cfg), s.CPUWarnings(cfg)...), s.ConsoleWarnings(cfg)...)
}

// cpuStatus is /system/cpu's status, read from the kernel's files now.
func (s *Subsystem) cpuStatus(row schema.EffRow) map[string]any {
	w := cpuWantOf(func(n string) string { return row.Get(n).Str() })
	out := map[string]any{"supported": "", "driver": "", "available-governors": []string{}, "energy-preferences-available": []string{},
		"hardware-min-frequency": "", "hardware-max-frequency": "", "governor": "", "min-frequency": "", "max-frequency": "", "energy-preference": "",
		"cpu": []map[string]any{}, "turbo": "not reported by this driver", "idle-driver": "", "idle-governor": "", "mismatch": []string{}}
	cores := s.cpuCores()
	if len(cores) == 0 {
		why := "CPU frequency control is not available on this machine: it has no cpufreq, as a virtual machine has none, so nothing here is applied"
		if _, err := os.Stat(filepath.Join(s.cpuRoot(), "cpu0", "cpufreq")); err == nil {
			why = "CPU frequency control is not available on this machine: the driver offers no control over the clock"
		}
		out["supported"] = why
	} else {
		c := cores[0]
		out["supported"] = "yes"
		out["driver"] = c.Driver
		out["available-governors"] = nonNil(c.Governors)
		out["energy-preferences-available"] = nonNil(c.EPPAvail)
		lo, hi := hardwareRange(cores)
		out["hardware-min-frequency"], out["hardware-max-frequency"] = freq(lo), freq(hi)
		out["governor"], out["min-frequency"], out["max-frequency"], out["energy-preference"] = c.Gov, freq(c.Min), freq(c.Max), c.EPP
		out["cpu"] = coreRecords(cores)
		out["mismatch"] = nonNil(s.cpuMismatch(w))
	}
	if v, ok := readTrim(filepath.Join(s.cpuRoot(), "intel_pstate", "no_turbo")); ok {
		switch v {
		case "0":
			out["turbo"] = "supported, enabled"
		case "1":
			out["turbo"] = "supported, disabled"
		}
	} else if v, ok := readTrim(filepath.Join(s.cpuRoot(), "cpufreq", "boost")); ok {
		switch v {
		case "1":
			out["turbo"] = "supported, enabled"
		case "0":
			out["turbo"] = "supported, disabled"
		}
	}
	// A processor whose highest speed is its base speed has no turbo state, whatever no_turbo says: the
	// reference box reads no_turbo 0 on a processor that has none (CPUFREQ-1).
	if len(cores) > 0 {
		if base, ok := readTrim(filepath.Join(cores[0].Dir, "base_frequency")); ok {
			b, bok := khz(base)
			m, mok := khz(cores[0].HWMax)
			if bok && mok && m <= b {
				out["turbo"] = "not available: this processor's highest speed is its base speed"
			}
		}
	}
	idle := filepath.Join(s.cpuRoot(), "cpuidle")
	out["idle-driver"], _ = readTrim(filepath.Join(idle, "current_driver"))
	if g, ok := readTrim(filepath.Join(idle, "current_governor")); ok {
		out["idle-governor"] = g
	} else {
		out["idle-governor"], _ = readTrim(filepath.Join(idle, "current_governor_ro"))
	}
	return out
}

// coreRecords is each core as the status's cpu holds it (A-4663): its clocks in hertz, from the kernel's kHz, and
// a part the kernel does not give left out rather than written as nothing.
func coreRecords(cores []cpuCore) []map[string]any {
	out := make([]map[string]any, 0, len(cores))
	for _, k := range cores {
		r := map[string]any{"core": k.N}
		if k.Gov != "" {
			r["governor"] = k.Gov
		}
		if k.EPP != "" {
			r["energy-preference"] = k.EPP
		}
		for part, v := range map[string]string{"min-frequency": k.Min, "max-frequency": k.Max, "frequency": k.Cur, "hardware-max-frequency": k.HWMax} {
			if n, ok := khz(v); ok && n > 0 {
				r[part] = n * 1000
			}
		}
		out = append(out, r)
	}
	return out
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}
