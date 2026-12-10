package fw

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// reloadHelperTime is how long the confirmed half of reload-helper may take.
const reloadHelperTime = 2 * time.Minute

// reloadHelper is /firewall/conntrack reload-helper (A-408): a helper type's modules unloaded and
// loaded again now, with the load-time parameters the config sets, rather than at the next boot.
// Every type sharing a module with it goes too, as snmp and snmp-trap do. nft's objects hold the
// modules, so the table is applied without those types' objects first, then the modules are reloaded,
// then the table is applied whole again. Without confirm it says what it would drop, and does nothing.
func (s *Firewall) reloadHelper(ctx context.Context, args map[string]any) (map[string]any, error) {
	typ, _ := args["type"].(string)
	t, ok := fwschema.HelperTypeOf(typ)
	if !ok {
		return nil, recon.BadArg("type", "E-FW-90", "no helper type %q", typ)
	}
	env := s.environment(ctx)
	if env == nil || env.Running == nil || env.Reconcile == nil {
		return nil, errors.New("reload-helper needs the engine")
	}
	// The types to take out, and their modules, conntrack's before NAT's.
	types := map[string]bool{}
	var mods []string
	for _, o := range fwschema.HelperTypes {
		if slices.ContainsFunc(o.Modules, func(m string) bool { return slices.Contains(t.Modules, m) }) {
			types[o.Type] = true
			for _, m := range o.Modules {
				if !slices.Contains(mods, m) {
					mods = append(mods, m)
				}
			}
		}
	}
	slices.SortFunc(mods, func(a, b string) int {
		an, bn := strings.HasPrefix(a, "nf_nat_"), strings.HasPrefix(b, "nf_nat_")
		switch {
		case an == bn:
			return strings.Compare(a, b)
		case an:
			return 1
		}
		return -1
	})
	var names []string
	for ty := range types {
		tt, _ := fwschema.HelperTypeOf(ty)
		names = append(names, tt.KernelNames()...)
	}
	conns, exps := 0, 0
	// Walked, holding only the expected connections, whose master's helper is known at the end
	var expected []Conn
	if helperOf, err := connWalk(func(c *Conn) bool {
		switch {
		case slices.Contains(names, c.Helper):
			conns++
		case c.master.src.IsValid():
			expected = append(expected, *c)
		}
		return true
	}); err == nil {
		for i := range expected {
			resolveMaster(&expected[i], helperOf)
			if slices.Contains(names, expected[i].MasterHelper) {
				conns++
			}
		}
	}
	if all, err := dumpExpectations(); err == nil {
		for _, x := range all {
			if slices.Contains(names, x.Helper) {
				exps++
			}
		}
	}
	d := helpersDesired(env.Running().Config)
	var opts []string
	for _, m := range mods {
		opts = append(opts, strings.TrimSpace(m+" "+strings.Join(d.Load[m], " ")))
	}
	typeList := make([]string, 0, len(types))
	for ty := range types {
		typeList = append(typeList, ty)
	}
	slices.Sort(typeList)
	out := map[string]any{"types": typeList, "modules": opts, "connections": conns, "expectations": exps}
	if c, _ := args["confirm"].(bool); !c {
		out["would"] = fmt.Sprintf("unload and load again %s, which drops %d expectations and the helper state of %d connections tracked by %s: their expected connections are no longer let in, and NAT stops rewriting them. Run again with confirm=yes to do it",
			strings.Join(mods, ", "), exps, conns, strings.Join(typeList, " and "))
		return out, nil
	}
	if b, err := os.ReadFile("/proc/sys/kernel/modules_disabled"); err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil, recon.Refused("E-FW-91", "module loading is sealed until the next boot, so the modules can't be loaded again: the parameters take effect at the next boot")
	}
	// The three steps are one piece of work: a caller that goes away part way would leave the modules
	// unloaded and the table without its helper objects until the next pass. So it runs under a
	// context the request does not cancel, with its own deadline.
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), reloadHelperTime)
	defer cancel()
	set := func(on bool) {
		s.mu.Lock()
		if s.skipHelpers == nil {
			s.skipHelpers = map[string]bool{}
		}
		for ty := range types {
			if on {
				s.skipHelpers[ty] = true
			} else {
				delete(s.skipHelpers, ty)
			}
		}
		s.mu.Unlock()
	}
	set(true)
	if err := env.Reconcile(ctx, "reload-helper "+typ+": the table without its objects"); err != nil {
		set(false)
		env.Reconcile(ctx, "reload-helper "+typ+": put back")
		return nil, fmt.Errorf("taking the helper objects out: %w", err)
	}
	var errs []error
	for _, m := range slices.Backward(mods) {
		if _, err := os.Stat("/sys/module/" + m); err != nil {
			continue
		}
		if o, err := exec.CommandContext(ctx, "modprobe", "-r", m).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("modprobe -r %s: %v: %s", m, err, strings.TrimSpace(string(o))))
		}
	}
	for _, m := range mods {
		args := append([]string{m}, d.Load[m]...)
		if o, err := exec.CommandContext(ctx, "modprobe", args...).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("modprobe %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(o))))
		}
	}
	set(false)
	if err := env.Reconcile(ctx, "reload-helper "+typ+": the table whole again"); err != nil {
		errs = append(errs, fmt.Errorf("putting the helper objects back: %w", err))
	}
	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	out["reloaded"] = true
	return out, nil
}
