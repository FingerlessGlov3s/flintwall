package fw

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Helpers loads the modules /firewall/helper needs, ahead of the firewall, and keeps their
// parameters as /firewall/conntrack says (A-250, A-251). nft loads a helper's conntrack module itself
// as it makes the object, and never its NAT module, measured on 6.18.60, so without this FTP through
// NAT would send the inside address. A module is never unloaded: one in use can't be, and taking one
// out under a connection it tracks would break it.
type Helpers struct {
	// SysModule is /sys/module, and Exec runs modprobe. Tests replace them.
	SysModule string
	Exec      func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Sealed reads whether module loading is sealed until the next boot (08-os-platform).
	Sealed func() bool
	// OptionsFile is where the boot reads each module's load-time parameters, as fw-modules loads
	// them before the seal (A-251). Empty writes none.
	OptionsFile string
}

// NewHelpers builds the subsystem.
func NewHelpers() *Helpers {
	return &Helpers{
		SysModule: "/sys/module",
		Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		Sealed: func() bool {
			b, err := os.ReadFile("/proc/sys/kernel/modules_disabled")
			return err == nil && strings.TrimSpace(string(b)) == "1"
		},
	}
}

// HelpersDesired is each module the config needs, with the parameters it's loaded with, and the
// live parameters of those modules.
type HelpersDesired struct {
	Modules []string
	// Load is each module's parameters given to modprobe, as k=v, and Live those written to sysfs.
	Load map[string][]string
	Live map[string]string // "<module>/<param>" to value
	// Options is the boot's file of load-time parameters, a line a module: "<module> k=v ...".
	Options string
	// Used is the modules the config's enabled helper rows need. The others are loaded for the next
	// type's sake, and one of them missing refuses nothing.
	Used []string
}

// HelpersActual is what the kernel has: the modules loaded, and each parameter's value.
type HelpersActual struct {
	Loaded  map[string]bool
	Params  map[string]string // "<module>/<param>" to value
	Options string
}

// Name implements recon.Subsystem.
func (s *Helpers) Name() string { return "conntrack-helpers" }

// DependsOn implements recon.Subsystem.
func (s *Helpers) DependsOn() []string { return nil }

// Before implements recon.Preceder: the modules are in before the table names their helpers.
func (s *Helpers) Before() []string { return []string{"firewall"} }

// Desired implements recon.Subsystem.
func (s *Helpers) Desired(e *schema.Effective) (recon.State, error) {
	return helpersDesired(e.Config), nil
}

func helpersDesired(c *schema.Config) HelpersDesired {
	// Every helper module, used or not, as the boot loads them all (A-251): one nothing attaches does
	// nothing, and a new type never waits for a reboot.
	d := HelpersDesired{Modules: fwschema.AllHelperModules(), Load: map[string][]string{}, Live: map[string]string{}, Used: fwschema.HelperModules(c)}
	for _, p := range fwschema.HelperParams {
		if !slices.Contains(d.Modules, p.Module) {
			continue
		}
		v := fwschema.HelperParamValue(c, p)
		if p.Live {
			d.Live[p.Module+"/"+p.Param] = v
		}
		d.Load[p.Module] = append(d.Load[p.Module], p.Param+"="+v)
	}
	for _, m := range d.Modules {
		if len(d.Load[m]) > 0 {
			d.Options += m + " " + strings.Join(d.Load[m], " ") + "\n"
		}
	}
	return d
}

func (s *Helpers) readParam(module, param string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(s.SysModule, module, "parameters", param))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func (s *Helpers) loaded(module string) bool {
	_, err := os.Stat(filepath.Join(s.SysModule, module))
	return err == nil
}

// Actual implements recon.Subsystem.
func (s *Helpers) Actual(context.Context) (recon.State, error) {
	a := HelpersActual{Loaded: map[string]bool{}, Params: map[string]string{}}
	for _, t := range fwschema.HelperTypes {
		for _, m := range t.Modules {
			a.Loaded[m] = s.loaded(m)
		}
	}
	for _, p := range fwschema.HelperParams {
		if v, ok := s.readParam(p.Module, p.Param); ok {
			a.Params[p.Module+"/"+p.Param] = v
		}
	}
	if s.OptionsFile != "" {
		if b, err := os.ReadFile(s.OptionsFile); err == nil {
			a.Options = string(b)
		}
	}
	return a, nil
}

// Plan implements recon.Subsystem. A module not loaded is loaded with its parameters, and a live
// parameter that differs is written. A load-time one that differs on a loaded module can't change
// until the next boot, which Alerts says rather than an op that could never be done.
func (s *Helpers) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(HelpersDesired)
	a, _ := actual.(HelpersActual)
	var ops []recon.Op
	for _, m := range d.Modules {
		if !a.Loaded[m] {
			kind := "load"
			if !slices.Contains(d.Used, m) {
				kind = "load-spare" // loaded if it can be; no row needs it, so it never refuses a commit
				if s.Sealed != nil && s.Sealed() {
					continue // it can't be, and the alarm says so
				}
			}
			ops = append(ops, recon.Op{Kind: kind, Object: m, Detail: strings.Join(d.Load[m], " "), Impact: schema.Live, Data: d.Load[m]})
		}
	}
	keys := make([]string, 0, len(d.Live))
	for k := range d.Live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		mod, _, _ := strings.Cut(k, "/")
		if !a.Loaded[mod] {
			continue // loaded with it, above
		}
		if got, ok := a.Params[k]; !ok || got != d.Live[k] {
			ops = append(ops, recon.Op{Kind: "update", Object: k, Detail: d.Live[k], Impact: schema.Live, Data: d.Live[k]})
		}
	}
	if s.OptionsFile != "" && a.Options != d.Options {
		ops = append(ops, recon.Op{Kind: "write", Object: s.OptionsFile, Detail: "the load-time parameters the next boot loads the helper modules with", Impact: schema.Live, Data: d.Options})
	}
	return ops
}

// Check implements recon.Subsystem: the boot loads every helper module before the seal (A-251), so
// one missing on a sealed box means the boot didn't. A commit that needs it is refused with why, rather
// than nft's own No such file or directory; one that doesn't is not touched by it, and the alarm
// helper-module-missing says which module.
func (s *Helpers) Check(_ context.Context, ops []recon.Op) error {
	if !s.Sealed() {
		return nil
	}
	var need []string
	for _, o := range ops {
		if o.Kind == "load" {
			need = append(need, o.Object)
		}
	}
	if len(need) == 0 {
		return nil
	}
	return fmt.Errorf("the helper modules %s aren't loaded, and module loading is sealed until the next boot. The boot loads every helper module, so this one failed to load then: the boot's log says why", strings.Join(need, ", "))
}

// Apply implements recon.Subsystem.
func (s *Helpers) Apply(ctx context.Context, ops []recon.Op) error {
	var errs []error
	for _, o := range ops {
		switch o.Kind {
		case "load", "load-spare":
			args := append([]string{o.Object}, o.Data.([]string)...)
			if out, err := s.Exec(ctx, "modprobe", args...); err != nil {
				errs = append(errs, fmt.Errorf("modprobe %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out))))
			}
		case "write":
			if err := os.MkdirAll(filepath.Dir(o.Object), 0o755); err != nil {
				errs = append(errs, err)
			} else if err := os.WriteFile(o.Object+".tmp", []byte(o.Data.(string)), 0o644); err != nil {
				errs = append(errs, err)
			} else if err := os.Rename(o.Object+".tmp", o.Object); err != nil {
				errs = append(errs, err)
			}
		case "update":
			mod, param, _ := strings.Cut(o.Object, "/")
			if err := os.WriteFile(filepath.Join(s.SysModule, mod, "parameters", param), []byte(o.Data.(string)), 0o644); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", o.Object, err))
			}
		}
	}
	return errors.Join(errs...)
}

// Verify implements recon.Subsystem. A module a row needs and that isn't loaded is a drift that must
// hold. One no row needs never fails a commit, as Plan and Check have it: on a sealed box it can't be
// loaded and the alarm says which, so it is no drift; elsewhere it is one a pass repairs (A-4064).
func (s *Helpers) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d := desired.(HelpersDesired)
	sealed := s.Sealed != nil && s.Sealed()
	var out []recon.Drift
	for _, m := range d.Modules {
		if s.loaded(m) {
			continue
		}
		used := slices.Contains(d.Used, m)
		if !used && sealed {
			continue
		}
		out = append(out, recon.Drift{Object: m, Want: "loaded", Got: "not loaded", MustHold: used})
	}
	for k, want := range d.Live {
		mod, param, _ := strings.Cut(k, "/")
		if got, ok := s.readParam(mod, param); ok && got != want {
			out = append(out, recon.Drift{Object: k, Want: want, Got: got})
		}
	}
	return out
}

// Pending is each load-time parameter whose module is loaded with another value, as
// "<module> <param>=<kernel's> (config <wanted>)": it takes effect at the next boot.
func (s *Helpers) Pending(d HelpersDesired) []string {
	var out []string
	for _, m := range d.Modules {
		for _, kv := range d.Load[m] {
			param, want, _ := strings.Cut(kv, "=")
			if _, live := d.Live[m+"/"+param]; live {
				continue
			}
			if got, ok := s.readParam(m, param); ok && got != want {
				out = append(out, fmt.Sprintf("%s %s=%s (config %s)", m, param, got, want))
			}
		}
	}
	sort.Strings(out)
	return out
}

// Alerts implements recon.Alerter: a parameter waiting for the next boot, and conntrack's
// expectations at their maximum, as a helper's next expected connection then fails with nothing said.
func (s *Helpers) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(HelpersDesired)
	if !ok {
		return nil
	}
	var out []recon.Alert
	for _, p := range s.Pending(d) {
		mod, _, _ := strings.Cut(p, " ")
		out = append(out, recon.Alert{Kind: "helper-parameter:" + mod, Detail: p + ": read only at load, so it takes effect at the next boot"})
	}
	if s.Sealed != nil && s.Sealed() {
		for _, m := range d.Modules {
			if !s.loaded(m) {
				out = append(out, recon.Alert{Kind: "helper-module-missing:" + m, Detail: "the helper module " + m + " isn't loaded, and module loading is sealed until the next boot, so a helper that needs it can't be used. The boot loads every helper module, so it failed to load then: the boot's log says why"})
			}
		}
	}
	if n, ok := expectCount(); !ok {
		// Neither source answered: an alarm that stands stays, and nothing is read as 0.
		out = append(out, recon.HoldOnly("conntrack-expect-full"))
	} else if max := sysctlInt("nf_conntrack_expect_max"); max > 0 && n >= max {
		out = append(out, recon.Alert{Kind: "conntrack-expect-full", Detail: fmt.Sprintf("%d expectations, at nf_conntrack_expect_max: helpers can't open more expected connections until some end", n)})
	}
	return out
}

// expectDump and expectProc are where expectCount reads, so a test can point them elsewhere.
var (
	expectDump = dumpExpectations
	expectProc = "/proc/net/nf_conntrack_expect"
)

// expectCount is how many expectations conntrack holds, counted from the kernel's own list over netlink,
// as the image's kernel is built without conntrack's proc files and a count from them is always 0
// The proc file is the fallback where netlink gives nothing.
// ok is false when neither answered: the count is then not known, and is never 0.
func expectCount() (n int64, ok bool) {
	if all, err := expectDump(); err == nil {
		return int64(len(all)), true
	}
	b, err := os.ReadFile(expectProc)
	if err != nil {
		return 0, false
	}
	return int64(strings.Count(string(b), "\n")), true
}

// helperStatus is a helper row: its objects and whether the kernel has them, its modules, its
// expectations now, and the connections its kernel helpers track, all read from the kernel.
func (s *Firewall) helperStatus(ctx context.Context, c *schema.Config, r schema.Row) (map[string]any, error) {
	t, _ := fwschema.HelperTypeOf(r.Get("type").Str())
	raw, err := s.hActual.get(time.Now(), func() (recon.State, error) { return s.Actual(ctx) })
	if err != nil {
		return nil, err
	}
	objs := []string{}
	compiled := nft.HelperObjectsFor(r)
	// raw-disabled: status of a helper row as configured; its loaded state is read from the kernel beside it
	loaded := len(compiled) > 0 && !r.Get("disabled").Bool()
	for _, o := range compiled {
		have := raw.(*Actual).Counters["ct-helper:"+o.Name]
		loaded = loaded && have
		objs = append(objs, fmt.Sprintf("%s %s, %s (%s)", o.Name, o.Body, map[bool]string{true: "loaded", false: "not loaded"}[have], o.Kernel.Name))
	}
	mods := []string{}
	for _, m := range t.Modules {
		_, err := os.Stat(filepath.Join("/sys/module", m))
		mods = append(mods, m+" "+map[bool]string{true: "loaded", false: "not loaded"}[err == nil])
	}
	names := t.KernelNames()
	exps := []string{}
	if all, err := s.hExps.get(time.Now(), dumpExpectations); err == nil {
		for _, x := range all {
			if slices.Contains(names, x.Helper) {
				exps = append(exps, x.Helper+": "+x.String())
			}
		}
	}
	conns := 0
	if byHelper, err := s.hConns.get(time.Now(), helperConnCounts); err == nil {
		for _, n := range names {
			conns += byHelper[n]
		}
	}
	name := r.Get("name").Str()
	refs := []string{}
	for _, row := range c.Rows(fwschema.RulePath) {
		if row.Get("helper").Str() == name {
			refs = append(refs, "rule "+row.ID)
		}
	}
	return map[string]any{"objects": objs, "loaded": loaded, "modules": mods, "ports": t.Ports, "expectations": exps,
		"expect-count": len(exps), "connections": conns, "referenced-by": refs}, nil
}

// helperParamStatus is each helper module parameter the kernel has, for /firewall/conntrack.
func helperParamStatus(c *schema.Config) []string {
	h := NewHelpers()
	d := helpersDesired(c)
	pending := h.Pending(d)
	out := []string{}
	for _, p := range fwschema.HelperParams {
		got, ok := h.readParam(p.Module, p.Param)
		if !ok {
			continue
		}
		line := fmt.Sprintf("%s: %s %s=%s", p.Field, p.Module, p.Param, got)
		for _, w := range pending {
			if strings.HasPrefix(w, p.Module+" "+p.Param+"=") {
				line += ", the config's value waits for the next boot"
			}
		}
		out = append(out, line)
	}
	return out
}

// helperConnCounts walks the connection table once and counts the connections each helper tracks.
// One walk answers every helper row of a listing.
func helperConnCounts() (map[string]int, error) {
	out := map[string]int{}
	_, err := connWalk(func(x *Conn) bool {
		if x.Helper != "" {
			out[x.Helper]++
		}
		return true
	})
	return out, err
}

func (s *Firewall) clearStatusReads() {
	s.hActual.clear()
	s.hExps.clear()
	s.hConns.clear()
}
