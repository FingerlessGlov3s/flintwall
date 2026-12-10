package platform

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// The boot file (/config/bootstrap/boot.conf) is shell assignments the image's boot services read
// before the core runs: MODULE_LOCK for fw-seal and PRELOAD_MODULES for fw-modules. The installer
// writes it once; the core owns the two keys from then on, and writes them only when they differ
// from what the config says (A-1523). Every other line of it is left as it is. It is per boot
// environment, as /config is each one's clone, so a revert keeps the old version's choice.
const (
	keyLock    = "MODULE_LOCK"
	keyPreload = "PRELOAD_MODULES"
	// Defaults, which a missing key means to the image's boot services.
	defLock, defPreload = "yes", "in-use"
)

// parseBootConf reads the two keys. A key that is absent is "", not its default.
func parseBootConf(text string) (lock, preload string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		switch k {
		case keyLock:
			lock = strings.TrimSpace(v)
		case keyPreload:
			preload = strings.TrimSpace(v)
		}
	}
	return lock, preload
}

// renderBootConf sets the two keys in the file's text, replacing a line that has one and adding what
// is missing at the end, and leaving every other line, comments included, where it was.
func renderBootConf(old, lock, preload string) string {
	want := map[string]string{keyLock: lock, keyPreload: preload}
	var out []string
	done := map[string]bool{}
	for _, l := range strings.Split(strings.TrimRight(old, "\n"), "\n") {
		if l == "" && len(out) == 0 && old == "" {
			continue
		}
		k, _, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok {
			if v, mine := want[k]; mine {
				if !done[k] {
					out = append(out, k+"="+v)
					done[k] = true
				}
				continue
			}
		}
		out = append(out, l)
	}
	for _, k := range []string{keyLock, keyPreload} {
		if !done[k] {
			out = append(out, k+"="+want[k])
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// bootOp is an op's data for the boot file: the two settings, and the modules the config needs.
type bootOp struct{ Lock, Preload, InUse string }

// errNoBootConf is E-SETTINGS-1 for the two kernel settings: a daemon with no boot file can't change
// what the next boot does, so it refuses rather than accept and ignore.
func errNoBootConf(field, want string) error {
	return &schema.Problem{Severity: schema.SevError, Code: "E-SETTINGS-1", Path: "/system/settings", ID: schema.SingletonID, Field: field, Rule: "no-boot-file",
		Message: field + "=" + want + " needs the box's boot file to change what the next boot does, and this daemon has none (--boot-conf), so it can't take effect"}
}

// modulesFor maps the config to the modules it needs beyond the core set (A-1402): a kind of interface
// that is configured needs the modules its driver is. Only modules the image allows are named. The
// map is by object path, so a new kind of interface is one line here and a test.
var moduleMap = map[string][]string{
	"/interface/vlan":         {"8021q"},
	"/interface/bridge":       {"bridge"},
	"/interface/bridge/port":  {"bridge"},
	"/interface/bridge/vlan":  {"bridge"},
	"/interface/bond":         {"bonding"},
	"/interface/veth":         {"veth"},
	"/interface/loopback":     {"dummy"}, // a loopback row is a link of kind dummy
	"/interface/gre":          {"gre", "ip_gre", "ip6_gre"},
	"/interface/ipip":         {"ipip", "ip6_tunnel"},
	"/interface/sit":          {"sit"},
	"/interface/vxlan":        {"vxlan"},
	"/interface/wireguard":    {"wireguard"},
	"/interface/pppoe-client": {"ppp_generic", "pppoe", "pppox", "ppp_async"},
	"/interface/l2tp-client":  {"l2tp_core", "l2tp_netlink", "l2tp_ppp", "l2tp_ip", "l2tp_ip6", "ppp_generic", "pppox", "ppp_async", "ppp_mppe"},
}

// fieldNeed is a driver a field asks for (A-4050): a row of the path, with the field
// set to a value that needs the modules the function returns. The map above is by object path alone;
// these need the field too, because the same object makes the link with or without it.
type fieldNeed struct {
	path, field, label string
	mods               func(v schema.Value) []string
}

var fieldNeeds = []fieldNeed{
	// keepalived makes a macvlan on the parent for the virtual MAC.
	{"/system/ha/vrrp", "use-vmac", "virtual MAC", func(v schema.Value) []string {
		if v.Bool() {
			return []string{"macvlan"}
		}
		return nil
	}},
	// Every container attached to a network gets a veth pair, with or without a /interface/veth row.
	{"/container", "network", "container network", func(v schema.Value) []string {
		if v.Str() != "" {
			return []string{"veth"}
		}
		return nil
	}},
	// A route, or a filter that sets one, naming a congestion control that is a module: the kernel
	// asks for tcp_<name> when the route is made, which a sealed kernel refuses.
	{"/ip/route", "congctl", "TCP congestion control", congModule},
	{"/ipv6/route", "congctl", "TCP congestion control", congModule},
	{"/routing/filter", "set-congctl", "TCP congestion control", congModule},
}

func congModule(v schema.Value) []string {
	if n := v.Str(); n != "" && n != "cubic" && n != "reno" { // those two are built in
		return []string{"tcp_" + n}
	}
	return nil
}

// need is one thing the config asks for: the row that asks, what to call it, and the modules.
type need struct {
	path, id, label string
	mods            []string
}

// needsOf lists everything the config asks a driver for, by the map and by the fields. rows gives a
// path's rows as an id and a way to read a field, so the commit's config and the effective one both use it.
func needsOf(rows func(path string) []needRow) []need {
	var out []need
	paths := make([]string, 0, len(moduleMap))
	for p := range moduleMap {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		if r := rows(p); len(r) > 0 {
			out = append(out, need{p, r[0].id, strings.TrimPrefix(p, "/interface/") + " driver", moduleMap[p]})
		}
	}
	for _, n := range fieldNeeds {
		for _, r := range rows(n.path) {
			if mods := n.mods(r.get(n.field)); len(mods) > 0 {
				out = append(out, need{n.path, r.id, n.label + " driver", mods})
				break
			}
		}
	}
	return out
}

type needRow struct {
	id  string
	get func(string) schema.Value
}

func cfgRows(cfg *schema.Config) func(string) []needRow {
	return func(path string) []needRow {
		var out []needRow
		for _, r := range cfg.Rows(path) {
			out = append(out, needRow{r.ID, r.Get})
		}
		return out
	}
}

// ModuleWarnings is W-SETTINGS-1 for a config that needs a driver the sealed kernel hasn't loaded: the
// box seals module loading once it is up, so the apply that makes the first interface of a kind (a
// bridge, a VXLAN) is refused by the kernel with "operation not supported", and the commit reverts
// with no word of why (UPD-MOD-1). Warned at commit, naming the kind and the way out. A box not sealed,
// or a driver that is loaded, says nothing; the allowlist keeps a module the image doesn't carry out.
func (s *Subsystem) ModuleWarnings(cfg *schema.Config) []schema.Problem {
	if strings.TrimSpace(read(filepath.Join(s.o.Proc, "sys", "kernel", "modules_disabled"))) != "1" {
		return nil
	}
	allow := readAllow(s.o.ModulesAllow)
	var out []schema.Problem
	for _, n := range needsOf(cfgRows(cfg)) {
		var missing []string
		for _, m := range n.mods {
			if allow != nil && !allow[m] {
				continue
			}
			if _, err := os.Stat(filepath.Join(s.o.Sys, "module", m)); err != nil {
				missing = append(missing, m)
			}
		}
		if len(missing) == 0 {
			continue
		}
		out = append(out, schema.Problem{Severity: schema.SevWarning, Code: "W-SETTINGS-1", Path: n.path, ID: n.id, Rule: "module-not-loaded",
			Message: fmt.Sprintf("the %s (%s) isn't loaded and the kernel is sealed, so making this will fail: set preload-modules=all in /system/settings, or module-lock=no, and restart the box once, then commit again",
				n.label, strings.Join(missing, ", "))})
	}
	return out
}

// modulesFor lists them, sorted, one a line.
func modulesFor(e *schema.Effective, allow map[string]bool) string {
	set := map[string]bool{}
	for _, n := range needsOf(func(path string) []needRow {
		var out []needRow
		for _, r := range e.Rows(path) {
			out = append(out, needRow{r.ID, r.Get})
		}
		return out
	}) {
		for _, m := range n.mods {
			if allow == nil || allow[m] {
				set[m] = true
			}
		}
	}
	var out []string
	for m := range set {
		out = append(out, m)
	}
	slices.Sort(out)
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// readAllow reads the image's allow list: a module a line, with a "core" word after the core ones.
func readAllow(path string) map[string]bool {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			out[f[0]] = true
		}
	}
	return out
}

func (s *Subsystem) inUsePath() string {
	return filepath.Join(filepath.Dir(s.o.BootConf), "modules.in-use")
}

// readBoot reads what the boot file and the in-use list hold now.
func (s *Subsystem) readBoot() (lock, preload, inUse string, err error) {
	b, err := os.ReadFile(s.o.BootConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", "", err
	}
	lock, preload = parseBootConf(string(b))
	u, err := os.ReadFile(s.inUsePath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", "", err
	}
	return lock, preload, string(u), nil
}

// writeBoot changes the two keys and the list, each only if it differs, atomically.
func (s *Subsystem) writeBoot(op bootOp) error {
	old, err := os.ReadFile(s.o.BootConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.o.BootConf), 0o755); err != nil {
		return err
	}
	l, p := parseBootConf(string(old))
	if l != op.Lock || p != op.Preload {
		if err := store.WriteAtomic(s.o.BootConf, []byte(renderBootConf(string(old), op.Lock, op.Preload)), 0o644); err != nil {
			return fmt.Errorf("%s: %w", s.o.BootConf, err)
		}
	}
	cur, _ := os.ReadFile(s.inUsePath())
	if string(cur) != op.InUse {
		if err := store.WriteAtomic(s.inUsePath(), []byte(op.InUse), 0o644); err != nil {
			return fmt.Errorf("%s: %w", s.inUsePath(), err)
		}
	}
	return nil
}

// norm reads a missing key as the default the boot services give it.
func norm(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
