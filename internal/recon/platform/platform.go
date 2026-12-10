// Package platform answers the box's own objects: /system/resource's status, the parts of
// /system/console the core applies itself, its keys and kernel messages, and its status, and
// /system/settings smt, which fw-platform puts on the kernel's command line for the next boot.
// The console's ports, speeds and boot menu are the kernel's command line, which the image writes
// (settings/platform.md).
package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/health"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Options say where things are.
type Options struct {
	// ConsoleFile is where the console's settings for the image's getty and init wrappers go:
	// CTRL_ALT_DEL, SERIAL_TERM and SERIAL_COLOR, as shell assignments. Empty leaves the console alone, as the
	// tests' daemons do, which share a kernel with the machine running them.
	ConsoleFile string
	// Proc and Sys are /proc and /sys, so tests can point elsewhere.
	Proc, Sys string
	// Version is the image's version.
	Version string
	// CoreState is core-state's program, if there is one.
	CoreState string
	// Sessions lists who's logged in on a console, from the core.
	Sessions func() []string
	// BootConf is the box's boot file, /config/bootstrap/boot.conf, whose MODULE_LOCK and PRELOAD_MODULES the
	// core owns (module-lock, preload-modules). Empty, as in the tests' daemons, a change that needs it is
	// refused, E-SETTINGS-1, and the defaults need nothing. ModulesAllow is the image's list of modules.
	BootConf, ModulesAllow string
	// FWPlatform is the image's fw-platform, which edits the kernel's command line for the next
	// boot: /system/settings smt. Empty, as in the tests' daemons, a change that needs it is
	// refused, E-SETTINGS-1, and the default needs nothing.
	FWPlatform string
	// Dev is /dev, where a console named on the command line must be a device (/dev when empty); tests replace it.
	Dev string
	// Cmdline is the file the kernel's command line is read from, for the console-missing alarm and the
	// reboot-pending status (Proc/cmdline when empty). Only the net tests set it, through --cmdline-file, so a
	// lab VM's own boot line does not decide their alarms (A-3299).
	Cmdline string
	// CoreStateKey says what the core-state script's answer depends on that can change while the core runs
	// (the kernel's ruleset generation and the boot's marker files): while it is the same the last answer
	// stands, up to coreStateHold (A-4606). Nil, or an empty key, keeps an answer for the status TTL only.
	CoreStateKey func() string
	// Exec runs a program and returns its output. Tests replace it.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
	// WriteFile writes a cpufreq file (/system/cpu). Nil is os.WriteFile. Tests replace it with a
	// kernel that cuts out-of-range writes, as the real one does.
	WriteFile func(path string, data []byte) error
	// CPUSettle is how long after a cpufreq write the read-back waits for the kernel to show it. The
	// kernel takes a few milliseconds to show a write on every core (measured on the reference box,
	// about 3 ms, CPUFREQ-1). Zero is 500 ms; tests with a fake kernel set one millisecond.
	CPUSettle time.Duration
}

// Subsystem is the platform subsystem.
type Subsystem struct {
	o Options
	// cache is the last console-show for the status, and statusTTL how long it is kept.
	cache     consoleStatusCache
	statusTTL time.Duration
	// coreState is the last answer of the core-state script and when it was read: the script lists the
	// firewall table and starts the CLI, so a status read every few seconds does not run it every time.
	coreStateMu   sync.Mutex
	coreStateAt   time.Time
	coreStateText string
	coreStateHave bool
	coreStateKey  string
	// usage is the CPU usage's previous sample (A-4723); now is the clock, which a test replaces.
	usage cpuUsage
	now   func() time.Time
	// runCoreState runs the script; a test replaces it.
	runCoreState func(ctx context.Context, path string) string
	// pools is the last zpool listing for the resource status and when it was read, kept for the status TTL
	// (A-4644): each listing starts zpool, about 5 ms of CPU on the reference hardware, and the dashboard and the
	// top bar read the resource status every few seconds.
	poolsMu   sync.Mutex
	poolsAt   time.Time
	pools     []string
	poolsHave bool
	// runPools lists the pools as zpool list -H -o name,size,free,health prints them; a test replaces it.
	runPools func(ctx context.Context) ([]byte, error)
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Proc == "" {
		o.Proc = "/proc"
	}
	if o.CPUSettle == 0 {
		o.CPUSettle = 500 * time.Millisecond
	}
	if o.Sys == "" {
		o.Sys = "/sys"
	}
	if o.Sessions == nil {
		o.Sessions = func() []string { return nil }
	}
	if o.Exec == nil {
		o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			// A program that has started another (fw-platform runs zpool) leaves that one holding the output
			// when it is killed at the time limit: without this the call waits for it to end by itself.
			cmd.WaitDelay = 3 * time.Second
			return cmd.CombinedOutput()
		}
	}
	return &Subsystem{o: o, statusTTL: consoleStatusTTL}
}

var (
	_ recon.Subsystem    = (*Subsystem)(nil)
	_ recon.StatusSource = (*Subsystem)(nil)
	_ recon.Alerter      = (*Subsystem)(nil)
	_ recon.ReadVerifier = (*Subsystem)(nil)
)

// State is the console's settings as the kernel and the wrappers' file have them, and SMT for
// the next boot as the kernel's command line has it.
type State struct {
	SysRq     string // kernel.sysrq
	Printk    string // the console's level, kernel.printk's first number
	CtrlAltDl string // kernel.ctrl-alt-del
	File      string // ConsoleFile's content
	// SMT is on or off at the next boot. Actual has it from fw-platform, and has it empty with
	// no fw-platform to ask.
	SMT string
	// Boot is the consoles and the boot menu for the next boot, as fw-platform console-show reads them. It is
	// the zero value with no fw-platform to ask.
	Boot bootState
	// Lock, Preload and InUse are module-lock, preload-modules and the modules the config needs, as the
	// boot file and its list hold them (empty when the daemon keeps no boot file).
	Lock, Preload, InUse string
	// CPU is /system/cpu's settings, and Cores what each core's cpufreq files hold (Actual only), encoded
	// so the State stays comparable.
	CPU   cpuWant
	Cores string
}

// console is the state's console part alone.
func (st State) console() State {
	st.SMT, st.Lock, st.Preload, st.InUse, st.Boot, st.CPU, st.Cores = "", "", "", "", bootState{}, cpuWant{}, ""
	return st
}

// smtOp is an op's data for SMT: what fw-platform is to make the next boot.
type smtOp struct{ Want string }

// sysrqValue is kernel.sysrq for each choice: safe is sync (16), remount read-only (32) and
// reboot (128).
var sysrqValue = map[string]string{"no": "0", "safe": "176", "all": "1"}

// printkLevel is the console log level that shows a level and everything worse.
var printkLevel = map[string]string{"emerg": "1", "alert": "2", "crit": "3", "err": "4", "warn": "5", "notice": "6", "info": "7"}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "platform" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := State{SMT: "on", Lock: defLock, Preload: defPreload}
	if rows := e.Rows(system.SettingsPath); len(rows) > 0 {
		// fw-platform and the boot file keep their own words, on and off, yes and no.
		if v := rows[0].Get("smt"); !v.IsZero() {
			st.SMT = map[bool]string{true: "on", false: "off"}[v.Bool()]
		}
		if v := rows[0].Get("module-lock"); !v.IsZero() {
			st.Lock = map[bool]string{true: "yes", false: "no"}[v.Bool()]
		}
		if v := rows[0].Get("preload-modules").Str(); v != "" {
			st.Preload = v
		}
		st.InUse = modulesFor(e, readAllow(s.o.ModulesAllow))
	}
	if rows := e.Rows(system.CPUPath); len(rows) > 0 {
		st.CPU = cpuWantOf(func(n string) string { return rows[0].Get(n).Str() })
	}
	rows := e.Rows(system.ConsolePath)
	if len(rows) > 0 {
		st.Boot = s.desiredBoot(rows[0])
	} else {
		st.Boot = s.defaultBoot()
	}
	if s.o.ConsoleFile == "" {
		return st, nil
	}
	r := rows[0]
	// The kernel passes Ctrl-Alt-Del to init, whose entry runs the wrapper, which reads the file:
	// so ignore is the wrapper doing nothing, and init's own reboot never runs.
	st.File = fmt.Sprintf("CTRL_ALT_DEL=%s\nSERIAL_TERM=%s\nSERIAL_COLOR=%s\n", r.Get("ctrl-alt-del").Str(), r.Get("serial-terminal").Str(), yesNo(r.Get("serial-color").Bool()))
	st.SysRq, st.Printk, st.CtrlAltDl = sysrqValue[r.Get("sysrq").Str()], printkLevel[r.Get("kernel-messages").Str()], "0"
	return st, nil
}

// nextBootSMT asks fw-platform what the kernel's command line holds for the next boot.
func (s *Subsystem) nextBootSMT(ctx context.Context) (string, error) {
	out, err := s.o.Exec(ctx, s.o.FWPlatform, "smt")
	text := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("%s smt: %w: %s", s.o.FWPlatform, err, text)
	}
	if text != "on" && text != "off" {
		return "", fmt.Errorf("%s smt said %q, not on or off", s.o.FWPlatform, text)
	}
	return text, nil
}

func (s *Subsystem) sysctl(name string) string {
	data, _ := os.ReadFile(filepath.Join(s.o.Proc, "sys", strings.ReplaceAll(name, ".", "/")))
	return strings.TrimSpace(string(data))
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	var st State
	if s.o.BootConf != "" {
		l, p, u, err := s.readBoot()
		if err != nil {
			return nil, err
		}
		st.Lock, st.Preload, st.InUse = norm(l, defLock), norm(p, defPreload), u
	}
	if s.o.FWPlatform != "" {
		var err error
		if st.SMT, err = s.nextBootSMT(ctx); err != nil {
			return nil, err
		}
	}
	if s.o.FWPlatform != "" {
		rep, err := s.readConsole(ctx)
		if err != nil {
			// Not the pass's failure: see bootState.Unread.
			st.Boot = bootState{Unread: err.Error()}
		} else {
			st.Boot = s.actualBoot(rep)
		}
	}
	st.Cores = encodeCores(s.cpuCores())
	if s.o.ConsoleFile == "" {
		return st, nil
	}
	st.SysRq, st.CtrlAltDl = s.sysctl("kernel.sysrq"), s.sysctl("kernel.ctrl-alt-del")
	if f := strings.Fields(s.sysctl("kernel.printk")); len(f) > 0 {
		st.Printk = f[0]
	}
	data, err := os.ReadFile(s.o.ConsoleFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	st.File = string(data)
	return st, nil
}

// Plan implements recon.Subsystem. With no fw-platform, smt=off is still planned, so Check
// refuses it, rather than it being accepted and never happening (A-31). The default, on, needs
// nothing then, as a box with no fw-platform has nothing that could have put nosmt there.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	var a State
	if actual != nil {
		a = actual.(State)
	}
	var ops []recon.Op
	if s.o.ConsoleFile != "" && (actual == nil || a.console() != d.console()) {
		ops = append(ops, recon.Op{Kind: "update", Object: "console", Detail: "keys and kernel messages", Impact: schema.Live, Data: d.console()})
	}
	if s.o.FWPlatform != "" && (actual == nil || a.SMT != d.SMT) || s.o.FWPlatform == "" && d.SMT == "off" {
		detail := "nosmt off the kernel's command line: every thread from the next boot"
		if d.SMT == "off" {
			detail = "nosmt on the kernel's command line: one thread per core from the next boot"
		}
		ops = append(ops, recon.Op{Kind: "update", Object: "smt", Detail: detail, Impact: schema.Live, Data: smtOp{Want: d.SMT}})
	}
	if s.o.FWPlatform != "" && (actual == nil || bootDiffers(d.Boot, a.Boot)) || s.o.FWPlatform == "" && s.differsFromDefault(d.Boot) != "" {
		ops = append(ops, recon.Op{Kind: "update", Object: "console-boot", Detail: describeBoot(d.Boot), Impact: schema.Live, Data: consoleOp{Want: d.Boot}})
	}
	if d.CPU.set() && (actual == nil || len(a.Cores) > 0 && cpuDiffers(d.CPU, decodeCores(a.Cores))) {
		ops = append(ops, recon.Op{Kind: "update", Object: "cpu", Detail: "the processor's speed policy, on every core", Impact: schema.Live, Data: cpuOp{Want: d.CPU}})
	}
	if s.o.BootConf != "" {
		if actual == nil || a.Lock != d.Lock || a.Preload != d.Preload || a.InUse != d.InUse {
			detail := fmt.Sprintf("the boot file: module-lock=%s, preload-modules=%s, from the next boot", d.Lock, d.Preload)
			ops = append(ops, recon.Op{Kind: "update", Object: "boot-file", Detail: detail, Impact: schema.Live, Data: bootOp{d.Lock, d.Preload, d.InUse}})
		}
	} else if d.Lock != defLock || d.Preload != defPreload {
		ops = append(ops, recon.Op{Kind: "update", Object: "boot-file", Detail: "the boot file", Impact: schema.Live, Data: bootOp{d.Lock, d.Preload, d.InUse}})
	}
	return ops
}

// errNoFWPlatform is E-SETTINGS-1: SMT can't be changed by a daemon with no fw-platform.
func errNoFWPlatform(want string) error {
	return &schema.Problem{Severity: schema.SevError, Code: "E-SETTINGS-1", Path: system.SettingsPath, ID: schema.SingletonID, Field: "smt", Rule: "no-fw-platform",
		Message: "smt=" + want + " needs fw-platform to change the kernel's command line, and this daemon has none (--fw-platform), so it can't take effect"}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if w, ok := op.Data.(smtOp); ok && s.o.FWPlatform == "" {
			return errNoFWPlatform(w.Want)
		}
		if c, ok := op.Data.(consoleOp); ok && s.o.FWPlatform == "" {
			return errNoFWPlatformConsole(s.differsFromDefault(c.Want))
		}
		if c, ok := op.Data.(cpuOp); ok {
			if err := validateCPU(c.Want, s.cpuCores()); err != nil {
				return err
			}
		}
		if b, ok := op.Data.(bootOp); ok && s.o.BootConf == "" {
			if b.Lock != defLock {
				return errNoBootConf("module-lock", b.Lock)
			}
			return errNoBootConf("preload-modules", b.Preload)
		}
	}
	return nil
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if c, ok := op.Data.(cpuOp); ok {
			if err := s.applyCPU(c.Want); err != nil {
				return err
			}
			continue
		}
		if b, ok := op.Data.(bootOp); ok {
			if s.o.BootConf == "" {
				return errNoBootConf("module-lock", b.Lock)
			}
			if err := s.writeBoot(b); err != nil {
				return err
			}
			continue
		}
		if c, ok := op.Data.(consoleOp); ok {
			if s.o.FWPlatform == "" {
				return errNoFWPlatformConsole(s.differsFromDefault(c.Want))
			}
			args := consoleArgs(c.Want)
			out, err := s.o.Exec(ctx, s.o.FWPlatform, args...)
			s.forgetConsole()
			if err != nil {
				return fmt.Errorf("%s console-set: %w: %s", s.o.FWPlatform, err, strings.TrimSpace(string(out)))
			}
			continue
		}
		if w, ok := op.Data.(smtOp); ok {
			if s.o.FWPlatform == "" {
				return errNoFWPlatform(w.Want)
			}
			if out, err := s.o.Exec(ctx, s.o.FWPlatform, "smt", w.Want); err != nil {
				return fmt.Errorf("%s smt %s: %w: %s", s.o.FWPlatform, w.Want, err, strings.TrimSpace(string(out)))
			}
			continue
		}
		d := op.Data.(State)
		for name, v := range map[string]string{"kernel.sysrq": d.SysRq, "kernel.ctrl-alt-del": d.CtrlAltDl} {
			if err := os.WriteFile(filepath.Join(s.o.Proc, "sys", strings.ReplaceAll(name, ".", "/")), []byte(v), 0o644); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		// kernel.printk is four numbers, and only the first is the console's.
		f := strings.Fields(s.sysctl("kernel.printk"))
		if len(f) == 4 && f[0] != d.Printk {
			f[0] = d.Printk
			if err := os.WriteFile(filepath.Join(s.o.Proc, "sys", "kernel", "printk"), []byte(strings.Join(f, " ")), 0o644); err != nil {
				return fmt.Errorf("kernel.printk: %w", err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(s.o.ConsoleFile), 0o755); err != nil {
			return err
		}
		if err := store.WriteAtomic(s.o.ConsoleFile, []byte(d.File), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Verify implements recon.Subsystem. Each is reported as drift, not a reason to undo a commit.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "platform", Field: "read", Want: "readable", Got: err.Error()}}
	}
	return s.VerifyRead(ctx, desired, got)
}

// VerifyRead implements recon.ReadVerifier: Verify against a read the pass has made.
func (s *Subsystem) VerifyRead(_ context.Context, desired, actual recon.State) []recon.Drift {
	d := desired.(State)
	a := actual.(State)
	var out []recon.Drift
	if s.o.FWPlatform != "" && a.SMT != d.SMT {
		out = append(out, recon.Drift{Object: "smt", Field: "next-boot", Want: d.SMT, Got: a.SMT})
	}
	if s.o.FWPlatform != "" && a.Boot.Unread != "" {
		out = append(out, recon.Drift{Object: "console-boot", Field: "read", Want: "readable", Got: a.Boot.Unread})
	}
	if s.o.FWPlatform != "" && bootDiffers(d.Boot, a.Boot) {
		want, got := describeBoot(d.Boot), "the next boot isn't set to that"
		if a.Boot.Split != "" {
			got = a.Boot.Split
		} else if a.Boot.NoMenu {
			got = "no boot menu file was found on any disk, and the command line is not as wanted"
		}
		out = append(out, recon.Drift{Object: "console-boot", Field: "next-boot", Want: want, Got: got})
	}
	if s.o.BootConf != "" {
		for _, c := range []struct{ field, want, got string }{{"module-lock", d.Lock, a.Lock}, {"preload-modules", d.Preload, a.Preload}, {"modules.in-use", d.InUse, a.InUse}} {
			if c.want != c.got {
				out = append(out, recon.Drift{Object: "boot-file", Field: c.field, Want: c.want, Got: c.got})
			}
		}
	}
	if d.CPU.set() {
		for _, m := range s.cpuMismatch(d.CPU) {
			field, rest, _ := strings.Cut(m, ": ")
			out = append(out, recon.Drift{Object: "cpu", Field: strings.Replace(field, " ", ".", 1), Want: "the config's value", Got: rest})
		}
	}
	if s.o.ConsoleFile == "" {
		return out
	}
	for _, c := range []struct{ field, want, got string }{
		{"kernel.sysrq", d.SysRq, a.SysRq}, {"kernel.printk", d.Printk, a.Printk}, {"kernel.ctrl-alt-del", d.CtrlAltDl, a.CtrlAltDl}, {"file", d.File, a.File},
	} {
		if c.want != c.got {
			out = append(out, recon.Drift{Object: "console", Field: c.field, Want: c.want, Got: c.got})
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.ResourcePath, system.ConsolePath, system.SettingsPath, system.CPUPath}
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	switch row.Path() {
	case system.ConsolePath:
		out := s.console()
		s.bootStatus(ctx, out)
		return out, nil
	case system.SettingsPath:
		return s.settings(ctx)
	case system.CPUPath:
		return s.cpuStatus(row), nil
	}
	return s.resource(ctx), nil
}

// settings is /system/settings' status: SMT now, from the kernel, and at the next boot, from
// the command line fw-platform reads.
func (s *Subsystem) settings(ctx context.Context) (map[string]any, error) {
	dir := filepath.Join(s.o.Sys, "devices", "system", "cpu", "smt")
	out := map[string]any{"smt-control": strings.TrimSpace(read(filepath.Join(dir, "control"))), "smt-next-boot": "", "preload-next-boot": ""}
	// A reading the kernel doesn't give is left out, never made up.
	switch strings.TrimSpace(read(filepath.Join(dir, "active"))) {
	case "1":
		out["smt-active"] = true
	case "0":
		out["smt-active"] = false
	}
	switch strings.TrimSpace(read(filepath.Join(s.o.Proc, "sys", "kernel", "modules_disabled"))) {
	case "1":
		out["module-lock-active"] = true
	case "0":
		out["module-lock-active"] = false
	}
	if s.o.BootConf != "" {
		l, p, _, err := s.readBoot()
		if err != nil {
			return nil, err
		}
		out["module-lock-next-boot"], out["preload-next-boot"] = norm(l, defLock) == "yes", norm(p, defPreload)
	}
	if s.o.FWPlatform != "" {
		next, err := s.nextBootSMT(ctx)
		if err != nil {
			return nil, err
		}
		out["smt-next-boot"] = next
	}
	return out, nil
}

func (s *Subsystem) resource(ctx context.Context) map[string]any {
	out := map[string]any{"version": s.o.Version, "kernel": "", "cpu-count": runtime.NumCPU(), "cpu-load": "",
		"storage": []string{}, "temperatures": []string{}}
	if f := strings.Fields(read(filepath.Join(s.o.Proc, "uptime"))); len(f) > 0 {
		if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
			out["uptime"] = int64(secs)
		}
	}
	out["kernel"] = strings.TrimSpace(read(filepath.Join(s.o.Proc, "sys", "kernel", "osrelease")))
	stat := read(filepath.Join(s.o.Proc, "stat"))
	if n := strings.Count(stat, "\ncpu"); n > 0 {
		out["cpu-count"] = n
	}
	// Usage is worked out from the change since the last read (A-4723), with no timer of its own.
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	if total, ok, cores := s.usage.read(now(), stat); ok || len(cores) > 0 {
		if ok {
			out["cpu-usage"] = total
		}
		per := make([]any, len(cores))
		for i, c := range cores {
			per[i] = c
		}
		out["cpu-core-usage"] = per
	}
	if f := strings.Fields(read(filepath.Join(s.o.Proc, "loadavg"))); len(f) >= 3 {
		out["cpu-load"] = strings.Join(f[:3], " ")
	}
	for _, l := range strings.Split(read(filepath.Join(s.o.Proc, "meminfo")), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			out["memory-total"] = kb << 10
		case "MemAvailable:":
			out["memory-free"] = kb << 10
		}
	}
	if pools := s.poolsOf(ctx); pools != nil {
		out["storage"] = pools
	}
	if t := s.temperatures(); t != nil {
		out["temperatures"] = t
	}
	if s.o.CoreState != "" {
		if _, err := os.Stat(s.o.CoreState); err == nil {
			out["core-state"] = s.coreStateOf(ctx)
		}
	}
	return out
}

// coreStateHold is the longest the core-state script's answer is kept while what it depends on stands (A-4606).
const coreStateHold = 5 * time.Minute

// coreStateOf is the core-state script's answer, kept for the status TTL, and while what it reads has
// not changed (CoreStateKey) for up to coreStateHold (A-4606): the script lists the firewall's tables and asks
// the core about itself through the CLI, which on the reference hardware was 0.12 s of CPU at each read.
func (s *Subsystem) coreStateOf(ctx context.Context) string {
	s.coreStateMu.Lock()
	defer s.coreStateMu.Unlock()
	key := ""
	if s.o.CoreStateKey != nil {
		key = s.o.CoreStateKey()
	}
	age := time.Since(s.coreStateAt)
	if s.coreStateHave && (age < s.statusTTL || key != "" && key == s.coreStateKey && age >= 0 && age < coreStateHold) {
		return s.coreStateText
	}
	run := s.runCoreState
	if run == nil {
		run = func(ctx context.Context, path string) string {
			data, _ := exec.CommandContext(ctx, path).CombinedOutput()
			return strings.TrimSpace(string(data))
		}
	}
	text := run(ctx, s.o.CoreState)
	if ctx.Err() != nil {
		// The caller's request ended part way, so the script's answer may be cut short or empty, and an empty one
		// reads as "nothing is wrong": it is given to that caller and not kept for the next.
		return text
	}
	s.coreStateText, s.coreStateAt, s.coreStateHave, s.coreStateKey = text, time.Now(), true, key
	return s.coreStateText
}

// poolsOf is the pools' lines for the resource status: zpool's listing, kept for the status TTL (A-4644), as the
// console's and the core state's are. A listing that failed, or whose caller went away part way, is not kept.
func (s *Subsystem) poolsOf(ctx context.Context) []string {
	s.poolsMu.Lock()
	defer s.poolsMu.Unlock()
	if age := time.Since(s.poolsAt); s.poolsHave && age >= 0 && age < s.statusTTL {
		return s.pools
	}
	run := s.runPools
	if run == nil {
		run = func(ctx context.Context) ([]byte, error) {
			path, err := exec.LookPath("zpool")
			if err != nil {
				return nil, err
			}
			return exec.CommandContext(ctx, path, "list", "-H", "-o", "name,size,free,health").Output()
		}
	}
	data, err := run(ctx)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	var pools []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if f := strings.Fields(l); len(f) == 4 {
			pools = append(pools, fmt.Sprintf("%s: %s, %s free, %s", f[0], f[1], f[2], f[3]))
		}
	}
	s.pools, s.poolsAt, s.poolsHave = pools, time.Now(), true
	return pools
}

func (s *Subsystem) temperatures() []string {
	dirs, _ := filepath.Glob(filepath.Join(s.o.Sys, "class", "hwmon", "hwmon*"))
	var out []string
	for _, d := range dirs {
		name := strings.TrimSpace(read(filepath.Join(d, "name")))
		inputs, _ := filepath.Glob(filepath.Join(d, "temp*_input"))
		for _, in := range inputs {
			milli, err := strconv.Atoi(strings.TrimSpace(read(in)))
			if err != nil {
				continue
			}
			// An input with nothing wired to it reads -70 C or so: it is not a temperature, so it is left out.
			base := strings.TrimSuffix(in, "_input")
			if health.NoProbeReading(float64(milli)/1000, read(base+"_max") != "" || read(base+"_crit") != "") {
				continue
			}
			label := strings.TrimSpace(read(strings.TrimSuffix(in, "_input") + "_label"))
			if label == "" {
				label = strings.TrimSuffix(filepath.Base(in), "_input")
			}
			out = append(out, fmt.Sprintf("%s %s: %.1f C", name, label, float64(milli)/1000))
		}
	}
	sort.Strings(out)
	return out
}

func (s *Subsystem) console() map[string]any {
	ports := []string{}
	ttys, _ := filepath.Glob(filepath.Join(s.o.Sys, "class", "tty", "tty*"))
	for _, t := range ttys {
		name := filepath.Base(t)
		if strings.HasPrefix(name, "tty") && len(name) > 3 && name[3] >= '0' && name[3] <= '9' {
			continue // the display's virtual terminals
		}
		drv, err := os.Readlink(filepath.Join(t, "device", "driver"))
		if err != nil {
			continue
		}
		// An 8250 port that's there has a non-zero type; one the driver only reserved has 0.
		if typ := strings.TrimSpace(read(filepath.Join(t, "type"))); typ == "0" {
			continue
		}
		ports = append(ports, name+" ("+filepath.Base(drv)+")")
	}
	consoles := []string{}
	for _, l := range strings.Split(strings.TrimSpace(read(filepath.Join(s.o.Proc, "consoles"))), "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			consoles = append(consoles, l)
		}
	}
	sessions := s.o.Sessions()
	if sessions == nil {
		sessions = []string{}
	}
	return map[string]any{"ports-found": ports, "active-kernel-consoles": consoles, "sessions": sessions}
}

func read(path string) string {
	data, _ := os.ReadFile(path)
	return string(bytes.TrimRight(data, "\x00"))
}

func size(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", b>>10)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
